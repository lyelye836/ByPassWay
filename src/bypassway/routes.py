from __future__ import annotations

import ctypes
import ipaddress
import socket
import threading
from typing import Callable, Protocol

from bypassway.config import ConfigStore
from bypassway.network import (
    MIB_IPFORWARD_ROW2,
    NetworkSnapshot,
    read_windows_snapshot,
    resolve_ipv4,
)

BYPASSWAY_METRIC = 55
_MIB_IPPROTO_NETMGMT = 3
_INFINITE_LIFETIME = 0xFFFFFFFF
_ERROR_ACCESS_DENIED = 5
_ERROR_NOT_FOUND = 1168
_ERROR_OBJECT_ALREADY_EXISTS = 5010


class RouteBackend(Protocol):
    def snapshot(self) -> NetworkSnapshot: ...

    def add_host_route(
        self,
        interface_luid: int,
        interface_index: int,
        ip: str,
        gateway: str,
        metric: int = BYPASSWAY_METRIC,
    ) -> None: ...

    def delete_host_route(
        self,
        interface_luid: int,
        interface_index: int,
        ip: str,
        gateway: str,
        metric: int = BYPASSWAY_METRIC,
    ) -> None: ...


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:
        return False


def _fill_ipv4_row(
    row: MIB_IPFORWARD_ROW2,
    interface_luid: int,
    interface_index: int,
    ip: str,
    gateway: str,
    metric: int,
) -> None:
    dst_bytes = ipaddress.IPv4Address(ip).packed
    gw_bytes = ipaddress.IPv4Address(gateway).packed

    row.InterfaceLuid = interface_luid
    row.InterfaceIndex = interface_index
    row.DestinationPrefix.Prefix.si_family = socket.AF_INET
    row.DestinationPrefix.Prefix.Ipv4.sin_family = socket.AF_INET
    row.DestinationPrefix.Prefix.Ipv4.sin_addr[:] = dst_bytes
    row.DestinationPrefix.PrefixLength = 32
    row.NextHop.si_family = socket.AF_INET
    row.NextHop.Ipv4.sin_family = socket.AF_INET
    row.NextHop.Ipv4.sin_addr[:] = gw_bytes
    row.ValidLifetime = _INFINITE_LIFETIME
    row.PreferredLifetime = _INFINITE_LIFETIME
    row.Metric = metric
    row.Protocol = _MIB_IPPROTO_NETMGMT


class Win32RouteBackend:
    """Manage active non-persistent IPv4 host routes via iphlpapi.dll."""

    def snapshot(self) -> NetworkSnapshot:
        return read_windows_snapshot()

    def add_host_route(
        self,
        interface_luid: int,
        interface_index: int,
        ip: str,
        gateway: str,
        metric: int = BYPASSWAY_METRIC,
    ) -> None:
        dll = ctypes.WinDLL("iphlpapi")
        row = MIB_IPFORWARD_ROW2()
        dll.InitializeIpForwardEntry(ctypes.byref(row))
        _fill_ipv4_row(row, interface_luid, interface_index, ip, gateway, metric)
        rc = dll.CreateIpForwardEntry2(ctypes.byref(row))
        if rc == 0:
            return
        if rc == _ERROR_ACCESS_DENIED:
            raise PermissionError("Требуются права администратора для изменения маршрутов")
        if rc == _ERROR_OBJECT_ALREADY_EXISTS:
            raise FileExistsError(f"Маршрут для {ip}/32 уже существует")
        raise OSError(rc, ctypes.FormatError(rc))

    def delete_host_route(
        self,
        interface_luid: int,
        interface_index: int,
        ip: str,
        gateway: str,
        metric: int = BYPASSWAY_METRIC,
    ) -> None:
        dll = ctypes.WinDLL("iphlpapi")
        row = MIB_IPFORWARD_ROW2()
        dll.InitializeIpForwardEntry(ctypes.byref(row))
        _fill_ipv4_row(row, interface_luid, interface_index, ip, gateway, metric)
        rc = dll.DeleteIpForwardEntry2(ctypes.byref(row))
        if rc in (0, _ERROR_NOT_FOUND):
            return
        if rc == _ERROR_ACCESS_DENIED:
            raise PermissionError("Требуются права администратора для удаления маршрута")
        raise OSError(rc, ctypes.FormatError(rc))


class RouteManager:
    """Coordinate DNS resolution and host routes for configured sites."""

    def __init__(
        self,
        store: ConfigStore,
        backend: RouteBackend | None = None,
        resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._store = store
        self._backend = backend or Win32RouteBackend()
        self._resolver = resolver or resolve_ipv4
        self._lock = threading.RLock()

        # Domain -> resolved public IPv4 addresses from latest successful lookup.
        self._domain_ips: dict[str, list[str]] = {}
        # IP -> (interface_luid, interface_index, gateway) for routes created by BypassWay.
        self._owned_routes: dict[str, tuple[int, int, str]] = {}
        # Domain -> UI status payload.
        self._site_statuses: dict[str, dict[str, object]] = {}
        self._last_snapshot: NetworkSnapshot | None = None
        self._logged_issues: dict[str, str] = {}

    def refresh_snapshot(self) -> NetworkSnapshot:
        with self._lock:
            snap = self._backend.snapshot()
            self._last_snapshot = snap
            return snap

    def last_snapshot(self) -> NetworkSnapshot:
        with self._lock:
            if self._last_snapshot is None:
                return self.refresh_snapshot()
            return self._last_snapshot

    def site_statuses(self) -> dict[str, dict[str, object]]:
        with self._lock:
            return {k: dict(v) for k, v in self._site_statuses.items()}

    def sync_sites(self, sites: list[dict], *, force_resolve: bool = False) -> dict[str, object]:
        with self._lock:
            snap = self._backend.snapshot()
            self._last_snapshot = snap

            active_domains = {
                s["domain"]
                for s in sites
                if s.get("enabled") and s.get("route") == "direct"
            }

            for site in sites:
                domain = site["domain"]
                if not site.get("enabled"):
                    self._site_statuses[domain] = {"state": "disabled", "text": "Отключено", "ips": []}
                    self._clear_domain_issues(domain)
                elif site.get("route") != "direct":
                    self._site_statuses[domain] = {"state": "vpn", "text": "Через VPN", "ips": []}
                    self._clear_domain_issues(domain)

            for obsolete in list(self._domain_ips):
                if obsolete not in active_domains:
                    self._domain_ips.pop(obsolete, None)
                    self._clear_domain_issues(obsolete)
            for stale_status in list(self._site_statuses):
                if stale_status not in {s["domain"] for s in sites}:
                    self._site_statuses.pop(stale_status, None)
                    self._clear_domain_issues(stale_status)

            if not active_domains:
                removed = self._prune_unused_routes(set())
                return {"resolved": 0, "added": 0, "removed": removed, "snapshot": snap}

            if snap.gateway is None or snap.interface_index is None or snap.interface_luid is None:
                msg = snap.error or "Физический шлюз не найден"
                for domain in active_domains:
                    self._site_statuses[domain] = {"state": "error", "text": msg, "ips": []}
                self._log_once("__gateway__", "warn", msg)
                removed = self._prune_unused_routes(set())
                return {"resolved": 0, "added": 0, "removed": removed, "snapshot": snap}

            self._logged_issues.pop("__gateway__", None)

            # Drop owned routes if the physical gateway or adapter changed.
            self._invalidate_changed_gateway_routes(snap)

            existing_by_prefix: dict[str, list] = {}
            for route in snap.routes:
                existing_by_prefix.setdefault(route.prefix, []).append(route)

            needed_ips: set[str] = set()
            added_routes = 0
            resolved_domains = 0

            for domain in sorted(active_domains):
                prev_ips = self._domain_ips.get(domain)
                if force_resolve or prev_ips is None:
                    try:
                        ips = self._resolver(domain)
                    except ValueError as exc:
                        err_text = str(exc)
                        self._site_statuses[domain] = {"state": "error", "text": "Ошибка DNS", "ips": []}
                        self._log_once(f"dns:{domain}", "error", err_text)
                        continue
                    self._domain_ips[domain] = ips
                    if prev_ips is not None and set(ips) != set(prev_ips):
                        self._store.append_log("action", f"DNS обновлён для {domain}: {len(ips)} IPv4")
                else:
                    ips = prev_ips

                resolved_domains += 1
                self._logged_issues.pop(f"dns:{domain}", None)

                ok_count = 0
                conflict_count = 0
                no_admin = False
                error_msg: str | None = None

                for ip in ips:
                    needed_ips.add(ip)
                    prefix = f"{ip}/32"
                    matching = existing_by_prefix.get(prefix, [])
                    same_direct = any(
                        r.interface_index == snap.interface_index and r.next_hop == snap.gateway
                        for r in matching
                    )
                    if same_direct or ip in self._owned_routes:
                        ok_count += 1
                        continue
                    if matching:
                        conflict_count += 1
                        continue

                    try:
                        self._backend.add_host_route(
                            snap.interface_luid,
                            snap.interface_index,
                            ip,
                            snap.gateway,
                            BYPASSWAY_METRIC,
                        )
                        self._owned_routes[ip] = (snap.interface_luid, snap.interface_index, snap.gateway)
                        added_routes += 1
                        ok_count += 1
                    except PermissionError as exc:
                        no_admin = True
                        error_msg = str(exc)
                    except FileExistsError:
                        conflict_count += 1
                    except OSError as exc:
                        error_msg = str(exc)

                self._site_statuses[domain] = self._build_site_status(
                    domain, ips, ok_count, conflict_count, no_admin, error_msg
                )

            removed_routes = self._prune_unused_routes(needed_ips)
            return {
                "resolved": resolved_domains,
                "added": added_routes,
                "removed": removed_routes,
                "snapshot": snap,
            }

    def cleanup(self) -> int:
        with self._lock:
            return self._prune_unused_routes(set())

    def _build_site_status(
        self,
        domain: str,
        ips: list[str],
        ok_count: int,
        conflict_count: int,
        no_admin: bool,
        error_msg: str | None,
    ) -> dict[str, object]:
        total = len(ips)
        if no_admin:
            self._log_once(f"route:{domain}", "warn", f"{domain}: требуются права администратора для добавления маршрута")
            return {"state": "warn", "text": f"{total} IPv4 · нужны права администратора", "ips": ips}
        if error_msg:
            self._log_once(f"route:{domain}", "error", f"{domain}: {error_msg}")
            return {"state": "error", "text": f"{ok_count}/{total} IPv4 · ошибка маршрута", "ips": ips}
        if conflict_count and ok_count < total:
            self._log_once(f"route:{domain}", "warn", f"{domain}: конкурирующий маршрут для {conflict_count} IP")
            return {"state": "warn", "text": f"{ok_count}/{total} IPv4 · конфликт маршрута", "ips": ips}
        self._logged_issues.pop(f"route:{domain}", None)
        return {"state": "active", "text": f"{total} IPv4 · активен", "ips": ips}

    def _clear_domain_issues(self, domain: str) -> None:
        self._logged_issues.pop(f"dns:{domain}", None)
        self._logged_issues.pop(f"route:{domain}", None)

    def _invalidate_changed_gateway_routes(self, snap: NetworkSnapshot) -> None:
        stale = [
            ip
            for ip, (luid, if_idx, gw) in self._owned_routes.items()
            if luid != snap.interface_luid or if_idx != snap.interface_index or gw != snap.gateway
        ]
        for ip in stale:
            luid, if_idx, gw = self._owned_routes.pop(ip)
            try:
                self._backend.delete_host_route(luid, if_idx, ip, gw, BYPASSWAY_METRIC)
            except (PermissionError, OSError):
                pass

    def _prune_unused_routes(self, needed_ips: set[str]) -> int:
        removed = 0
        for ip in list(self._owned_routes):
            if ip in needed_ips:
                continue
            luid, if_idx, gw = self._owned_routes[ip]
            try:
                self._backend.delete_host_route(luid, if_idx, ip, gw, BYPASSWAY_METRIC)
                self._owned_routes.pop(ip, None)
                removed += 1
            except PermissionError as exc:
                self._log_once(f"del:{ip}", "warn", str(exc))
            except OSError as exc:
                self._log_once(f"del:{ip}", "error", f"Ошибка удаления маршрута {ip}: {exc}")
        return removed

    def _log_once(self, key: str, level: str, message: str) -> None:
        if self._logged_issues.get(key) == message:
            return
        self._logged_issues[key] = message
        self._store.append_log(level, message)


class DnsRefreshWorker:
    """Periodic background scheduler for DNS route refreshes."""

    def __init__(self, store: ConfigStore, routes: RouteManager) -> None:
        self._store = store
        self._routes = routes
        self._wakeup = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._wakeup.clear()
        self._thread = threading.Thread(target=self._run_loop, name="BypassWayDnsWorker", daemon=True)
        self._thread.start()

    def notify_settings_changed(self) -> None:
        self._wakeup.set()

    def stop(self) -> None:
        self._stop.set()
        self._wakeup.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _run_loop(self) -> None:
        while not self._stop.is_set():
            dns_cfg = self._store.snapshot()["dns"]
            interval_sec = int(dns_cfg["interval_minutes"]) * 60
            triggered = self._wakeup.wait(timeout=interval_sec)
            self._wakeup.clear()
            if self._stop.is_set():
                return
            if triggered:
                continue
            state = self._store.snapshot()
            if not state["dns"]["enabled"]:
                continue
            has_direct = any(s.get("enabled") and s.get("route") == "direct" for s in state["sites"])
            if has_direct:
                self._routes.sync_sites(state["sites"], force_resolve=True)
