from __future__ import annotations

from collections import OrderedDict
import ipaddress
import os
from pathlib import Path
import queue
import socket
import struct
import threading
import time
from typing import Any, Callable, Iterable

import psutil
import pydivert
from pydivert import windivert_dll
from pydivert.consts import Direction, Flag, Layer, Protocol

from bypassway.config import ConfigStore
from bypassway.network import (
    BYPASSWAY_APP_METRIC,
    NetworkSnapshot,
    RouteBackend,
    Win32RouteBackend,
    delete_ipv4_tcp_connection,
    parse_dns_packet_with_question,
    parse_dns_query_packet,
    probe_windows_route,
    reset_tcp_connections,
)

_PROTO_ICMP = 1
_PROTO_TCP = int(Protocol.TCP)
_PROTO_UDP = int(Protocol.UDP)

_SOCKET_BIND = 3
_SOCKET_CONNECT = 4
_SOCKET_LISTEN = 5
_SOCKET_ACCEPT = 6
_SOCKET_CLOSE = 7
_SOCKET_ACTIVE_EVENTS = {_SOCKET_BIND, _SOCKET_CONNECT, _SOCKET_LISTEN, _SOCKET_ACCEPT}

_SHUTDOWN_BOTH = 3
_DNS_SNIFF_FILTER = "(inbound and ip and udp and udp.SrcPort == 53) or (outbound and ip and udp and udp.DstPort == 53)"
_DNS_SNIFF_PRIORITY = 100
_DNS_QUEUE_MAX = 256
_DNS_QUERY_TTL_SECONDS = 5.0
_MAX_PENDING_DNS_QUERIES = 512
_MAX_EXACT_QUIC_IPS = 100

_NAT_TTL_SECONDS = 120.0
_NAT_TCP_TTL_SECONDS = 300.0
_NAT_UDP_TTL_SECONDS = 120.0
_PRUNE_INTERVAL_SECONDS = 30.0
_TABLE_REFRESH_COOLDOWN = 0.25
_PID_CTIME_TTL_SECONDS = 2.0
_FAILED_ROUTE_COOLDOWN = 10.0
_ERROR_ACCESS_DENIED = 5
_MAX_NAT_ENTRIES = 16384
_MAX_FRAGMENT_ENTRIES = 4096
_MAX_PORT_OWNERS = 16384
_MAX_ENDPOINT_PORTS = 16384
_MAX_APP_ROUTES = 2048
_RESTART_BASE_DELAY = 1.0
_RESTART_MAX_DELAY = 30.0


def _is_global_ip(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_global
    except ValueError:
        return False


def build_network_filter(local_ip: str, local_ip6: str | None = None) -> str:
    v4 = ipaddress.IPv4Address(local_ip)
    inbound = f"(ip and ip.DstAddr == {v4})"
    if local_ip6:
        v6 = ipaddress.IPv6Address(local_ip6)
        inbound = f"({inbound} or (ipv6 and ipv6.DstAddr == {v6}))"
    return f"(ip or ipv6) and (tcp or udp) and (outbound or (inbound and {inbound}))"


def build_site_assist_filter(direct_site_ips: Iterable[str] = ()) -> str:
    sorted_ips = sorted({str(ipaddress.IPv4Address(ip)) for ip in direct_site_ips if ip}, key=ipaddress.IPv4Address)
    if not sorted_ips:
        return ""
    if len(sorted_ips) <= _MAX_EXACT_QUIC_IPS:
        ip_clause = " or ".join(f"ip.DstAddr == {ip}" for ip in sorted_ips)
        exact = f"outbound and ip and udp and udp.DstPort == 443 and ({ip_clause})"
        ok, _, _ = pydivert.WinDivert.check_filter(exact)
        if ok:
            return exact
    return "outbound and ip and udp and udp.DstPort == 443"


def _build_ipv6_tcp_rst(packet: pydivert.Packet) -> pydivert.Packet | None:
    tcp = packet.tcp
    if tcp is None or not packet.src_addr or not packet.dst_addr:
        return None
    if not tcp.syn or tcp.ack:
        return None
    src_bytes = socket.inet_pton(socket.AF_INET6, packet.dst_addr)
    dst_bytes = socket.inet_pton(socket.AF_INET6, packet.src_addr)
    ip6_hdr = struct.pack("!IHBB16s16s", 6 << 28, 20, _PROTO_TCP, 64, src_bytes, dst_bytes)
    tcp_hdr = struct.pack(
        "!HHIIHHHH",
        int(packet.dst_port),
        int(packet.src_port),
        int(tcp.ack_num),
        (int(tcp.seq_num) + 1) & 0xFFFFFFFF,
        (5 << 12) | 0x14,
        0,
        0,
        0,
    )
    return pydivert.Packet(ip6_hdr + tcp_hdr, interface=packet.interface, direction=Direction.INBOUND)


def _build_ipv4_icmp_port_unreachable(packet: pydivert.Packet) -> pydivert.Packet | None:
    if packet.address_family != socket.AF_INET or not packet.src_addr or not packet.dst_addr:
        return None
    raw = bytes(packet.raw)
    if len(raw) < 28:
        return None
    ihl = (raw[0] & 0x0F) * 4
    if ihl < 20 or len(raw) < ihl + 8:
        return None
    quoted = raw[: ihl + 8]
    total_len = 20 + 8 + len(quoted)
    src_bytes = socket.inet_aton(packet.dst_addr)
    dst_bytes = socket.inet_aton(packet.src_addr)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0, 0, 64, _PROTO_ICMP, 0, src_bytes, dst_bytes)
    icmp_hdr = struct.pack("!BBHI", 3, 3, 0, 0)
    return pydivert.Packet(ip_hdr + icmp_hdr + quoted, interface=packet.interface, direction=Direction.INBOUND)


def _close_handle(handle: Any) -> None:
    if handle is None:
        return
    raw_handle = getattr(handle, "_handle", None)
    if raw_handle:
        try:
            windivert_dll.WinDivertShutdown(raw_handle, _SHUTDOWN_BOTH)
        except OSError:
            pass
    try:
        handle.close()
    except (OSError, RuntimeError):
        pass


class PacketEngine:
    """WinDivert packet engine for app split-tunneling, non-blocking DNS sniffing, and QUIC fallback."""

    def __init__(
        self,
        store: ConfigStore,
        *,
        divert_factory: Callable[..., Any] = pydivert.WinDivert,
        conn_provider: Callable[..., list] = psutil.net_connections,
        tcp_resetter: Callable[[str, int, str, int], bool] = delete_ipv4_tcp_connection,
        pid_exe_resolver: Callable[[int], str | None] | None = None,
        pid_ctime_resolver: Callable[[int], float | None] | None = None,
        on_dns_discovered: Callable[[str, tuple[str, ...], int | None], None] | None = None,
        route_backend: RouteBackend | None = None,
        route_prober: Callable[[str, int], tuple[int | None, str | None]] = probe_windows_route,
    ) -> None:
        self._store = store
        self._divert_factory = divert_factory
        self._conn_provider = conn_provider
        self._tcp_resetter = tcp_resetter
        self._custom_pid_resolver = pid_exe_resolver is not None
        self._custom_ctime_resolver = pid_ctime_resolver is not None
        self._pid_exe_resolver = pid_exe_resolver or self._default_pid_exe
        self._pid_ctime_resolver = pid_ctime_resolver or (
            (lambda _: None) if self._custom_pid_resolver else self._default_pid_ctime
        )
        self._on_dns_discovered = on_dns_discovered
        if route_backend is not None:
            self._route_backend: RouteBackend | None = route_backend
        elif divert_factory is pydivert.WinDivert:
            self._route_backend = Win32RouteBackend()
        else:
            self._route_backend = None
        self._route_prober = route_prober
        self._own_pid = os.getpid()

        self._lock = threading.RLock()
        self._lifecycle_lock = threading.RLock()
        self._stopped = False
        self._paused = False
        self._net_gen = 0
        self._dns_gen = 0
        self._table_refresh_in_progress = False
        self._socket_refresh_event = threading.Event()
        self._socket_refresh_thread: threading.Thread | None = None
        self._target_paths: set[str] = set()
        self._interface_index: int | None = None
        self._interface_luid: int | None = None
        self._gateway: str | None = None
        self._local_ip: str | None = None
        self._local_ip6: str | None = None

        self._direct_site_ips: frozenset[str] = frozenset()
        self._dns_sniff = False
        self._quic_fallback = True

        self._app_direct_ips: set[str] = set()
        self._app_owned_routes: dict[str, tuple[int, int, str]] = {}
        self._app_failed_routes: dict[str, float] = {}
        self._vpn_hops: set[str] = set()

        self._pid_exe: dict[int, tuple[float, float | None, str]] = {}
        self._port_owners: dict[tuple[int, int], str] = {}
        self._endpoint_ports: dict[int, tuple[int, int, str]] = {}
        self._nat: OrderedDict[tuple, tuple[str, float]] = OrderedDict()
        self._reverse: OrderedDict[tuple, tuple[str, float]] = OrderedDict()
        self._fragments: OrderedDict[tuple, tuple[str, int, str | None, str | None, float]] = OrderedDict()
        self._packets_by_app: dict[str, int] = {}
        self._last_prune = 0.0
        self._last_table_refresh = 0.0

        self._socket_handle: Any = None
        self._network_handle: Any = None
        self._dns_handle: Any = None
        self._running = False
        self._dns_running = False
        self._active_mode: tuple | None = None
        self._socket_thread: threading.Thread | None = None
        self._network_thread: threading.Thread | None = None
        self._dns_thread: threading.Thread | None = None
        self._dns_dispatch_thread: threading.Thread | None = None
        self._dns_queue: queue.Queue[tuple[str, tuple[str, ...], int | None] | None] = queue.Queue(
            maxsize=_DNS_QUEUE_MAX
        )
        self._pending_dns_queries: dict[tuple[str, int, int, str], float] = {}

        self._app_statuses: dict[str, dict[str, object]] = {}
        self._logged_issues: dict[str, str] = {}

        self._net_restart_timer: threading.Timer | None = None
        self._dns_restart_timer: threading.Timer | None = None
        self._net_restart_delay = _RESTART_BASE_DELAY
        self._dns_restart_delay = _RESTART_BASE_DELAY
        self._worker_failures = 0
        self._last_worker_error: str | None = None
        self._send_failures = 0
        self._dns_queue_drops = 0
        self._dns_callback_errors = 0

    @staticmethod
    def _default_pid_exe(pid: int) -> str | None:
        try:
            exe = psutil.Process(pid).exe()
            return os.path.normcase(str(Path(exe).resolve(strict=False))) if exe else None
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return None

    @staticmethod
    def _default_pid_ctime(pid: int) -> float | None:
        try:
            return float(psutil.Process(pid).create_time())
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return None

    def set_dns_callback(self, callback: Callable[[str, tuple[str, ...], int | None], None] | None) -> None:
        with self._lock:
            self._on_dns_discovered = callback

    def app_statuses(self) -> dict[str, dict[str, object]]:
        with self._lock:
            result: dict[str, dict[str, object]] = {}
            for key, st in self._app_statuses.items():
                entry = dict(st)
                entry["packets"] = self._packets_by_app.get(key, 0) if entry.get("state") == "active" else 0
                result[key] = entry
            return result

    def packet_stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "worker_failures": self._worker_failures,
                "send_failures": self._send_failures,
                "dns_queue_drops": self._dns_queue_drops,
                "dns_callback_errors": self._dns_callback_errors,
            }

    def owned_app_ips(self) -> set[str]:
        with self._lock:
            return set(self._app_owned_routes)

    def sync_site_assist(
        self,
        *,
        direct_site_ips: set[str] | frozenset[str],
        dns_sniff: bool,
        quic_fallback: bool,
        paused: bool | None = None,
    ) -> None:
        with self._lifecycle_lock:
            with self._lock:
                if self._stopped:
                    return
                if paused is not None:
                    self._paused = bool(paused)
                if self._paused:
                    self._direct_site_ips = frozenset()
                    self._dns_sniff = False
                    self._quic_fallback = False
                else:
                    self._direct_site_ips = frozenset(direct_site_ips)
                    self._dns_sniff = bool(dns_sniff)
                    self._quic_fallback = bool(quic_fallback)
            self._reconcile_handles()

    def sync_apps(
        self,
        apps: list[dict],
        snap: NetworkSnapshot,
        *,
        reconnect: bool = False,
        paused: bool | None = None,
    ) -> dict[str, int]:
        with self._lifecycle_lock:
            return self._sync_apps_locked_lifecycle(apps, snap, reconnect=reconnect, paused=paused)

    def _sync_apps_locked_lifecycle(
        self,
        apps: list[dict],
        snap: NetworkSnapshot,
        *,
        reconnect: bool = False,
        paused: bool | None = None,
    ) -> dict[str, int]:
        detached: tuple[Any, Any, threading.Thread | None, threading.Thread | None] | None = None
        routes_to_cleanup: dict[str, tuple[int, int, str]] = {}
        prev_local_ip: str | None = None
        should_reset: set[str] = set()
        paused_direct_keys: set[str] = set()

        with self._lock:
            if self._stopped:
                return {"removed": 0, "remaining": len(self._app_owned_routes)}
            if paused is not None:
                self._paused = bool(paused)
            prev_paths = set(self._target_paths)
            prev_local_ip = self._local_ip
            target_paths: set[str] = set()

            for app in apps:
                key = os.path.normcase(str(app.get("path") or app.get("executable") or ""))
                if not app.get("enabled"):
                    self._app_statuses[key] = {"state": "disabled", "text": "Отключено"}
                    self._packets_by_app.pop(key, None)
                elif app.get("route") != "direct":
                    self._app_statuses[key] = {"state": "vpn", "text": "Через VPN"}
                    self._packets_by_app.pop(key, None)
                elif self._paused:
                    paused_direct_keys.add(key)
                    self._packets_by_app.pop(key, None)
                else:
                    target_paths.add(key)

            current_keys = {os.path.normcase(str(a.get("path") or a.get("executable") or "")) for a in apps}
            for stale in list(self._app_statuses):
                if stale not in current_keys:
                    self._app_statuses.pop(stale, None)
                    self._packets_by_app.pop(stale, None)

            missing_gateway = self._route_backend is not None and snap.gateway is None
            if self._paused:
                self._target_paths = set()
                self._logged_issues.pop("adapter", None)
                self._logged_issues.pop("driver", None)
                adapter_changed = False
                if self._app_owned_routes or self._app_direct_ips:
                    routes_to_cleanup = dict(self._app_owned_routes)
                    self._app_owned_routes.clear()
                    self._app_direct_ips.clear()
                    self._app_failed_routes.clear()
                if self._running:
                    detached = self._detach_net_handles_locked()
            elif not target_paths:
                self._target_paths = set()
                self._logged_issues.pop("adapter", None)
                self._logged_issues.pop("driver", None)
                adapter_changed = False
                if self._app_owned_routes or self._app_direct_ips:
                    routes_to_cleanup = dict(self._app_owned_routes)
                    self._app_owned_routes.clear()
                    self._app_direct_ips.clear()
                    self._app_failed_routes.clear()
            elif snap.interface_index is None or snap.local_ip is None or missing_gateway:
                self._target_paths = set()
                msg = snap.error or "Физический шлюз или адаптер не найден"
                for key in target_paths:
                    self._app_statuses[key] = {"state": "error", "text": msg}
                self._log_once("adapter", "warn", f"Приложения: {msg}")
                adapter_changed = False
                if self._app_owned_routes or self._app_direct_ips:
                    routes_to_cleanup = dict(self._app_owned_routes)
                    self._app_owned_routes.clear()
                    self._app_direct_ips.clear()
                    self._app_failed_routes.clear()
            else:
                self._logged_issues.pop("adapter", None)
                adapter_changed = (
                    snap.interface_index != self._interface_index
                    or snap.local_ip != self._local_ip
                    or snap.local_ip6 != self._local_ip6
                    or snap.gateway != self._gateway
                )
                self._target_paths = target_paths
                self._interface_index = int(snap.interface_index)
                self._interface_luid = int(snap.interface_luid) if snap.interface_luid is not None else None
                self._gateway = snap.gateway
                self._local_ip = snap.local_ip
                self._local_ip6 = snap.local_ip6
                self._vpn_hops = {
                    r.next_hop
                    for r in snap.routes
                    if not r.prefix.endswith("/32")
                    and r.interface_index != snap.interface_index
                    and r.next_hop != "0.0.0.0"
                }
                if adapter_changed:
                    routes_to_cleanup = dict(self._app_owned_routes)
                    self._app_owned_routes.clear()
                    self._app_direct_ips.clear()
                    self._app_failed_routes.clear()
                if adapter_changed or target_paths != prev_paths:
                    self._nat.clear()
                    self._reverse.clear()
                    self._fragments.clear()
                newly_added = target_paths - prev_paths
                if newly_added or reconnect:
                    should_reset = target_paths if reconnect else newly_added

            if adapter_changed and self._running:
                detached = self._detach_net_handles_locked()

        if detached is not None:
            self._close_detached(*detached)
        removed_count = 0
        if routes_to_cleanup:
            deleted_count, failed_routes = self._cleanup_app_routes(routes_to_cleanup, prev_local_ip)
            removed_count = deleted_count
            if failed_routes:
                with self._lock:
                    for ip, info in failed_routes.items():
                        self._app_owned_routes.setdefault(ip, info)

        if self._paused:
            with self._lock:
                remaining = len(self._app_owned_routes)
                for key in paused_direct_keys:
                    if remaining:
                        self._app_statuses[key] = {
                            "state": "warn",
                            "text": "На паузе · часть маршрутов не удалена",
                        }
                    else:
                        self._app_statuses[key] = {"state": "paused", "text": "На паузе"}
            self._reconcile_handles()
            return {"removed": removed_count, "remaining": remaining}

        ok = self._reconcile_handles()

        local_ip_for_reset: str | None = None
        do_reset = False
        with self._lock:
            remaining = len(self._app_owned_routes)
            if self._stopped or not self._target_paths or not ok:
                return {"removed": removed_count, "remaining": remaining}
            self._logged_issues.pop("driver", None)
            for key in self._target_paths:
                self._app_statuses[key] = {"state": "active", "text": "Активно (WinDivert)"}
            if should_reset and self._running:
                local_ip_for_reset = self._local_ip
                do_reset = True
        if do_reset and local_ip_for_reset:
            self._refresh_socket_table(force=True)
            self._reset_existing_tcp(should_reset, local_ip_for_reset)
        return {"removed": removed_count, "remaining": remaining}

    def _desired_net_mode_locked(self) -> tuple | None:
        if self._paused:
            return None
        if self._target_paths and self._interface_index is not None and self._local_ip is not None:
            return ("apps", self._local_ip, self._local_ip6)
        if self._quic_fallback and self._direct_site_ips:
            return ("sites", build_site_assist_filter(self._direct_site_ips))
        return None

    def _desired_dns_sniff_locked(self) -> bool:
        if self._paused:
            return False
        return bool(self._dns_sniff and self._on_dns_discovered is not None)

    def _reconcile_handles(self) -> bool:
        # Step 1: Reconcile intercepting network/socket handles.
        with self._lock:
            desired_net = self._desired_net_mode_locked()
            need_close_net = self._running and desired_net != self._active_mode
            detached_net = self._detach_net_handles_locked() if need_close_net else None

            want_dns = self._desired_dns_sniff_locked()
            detached_dns = self._detach_dns_handles_locked() if (self._dns_running and not want_dns) else None

        if detached_net is not None:
            self._close_detached(*detached_net)
        if detached_dns is not None:
            self._close_dns_detached(*detached_dns)

        ok = True
        with self._lock:
            if self._stopped:
                return False
            desired_net = self._desired_net_mode_locked()
            if desired_net is not None and (not self._running or desired_net != self._active_mode):
                ok = self._start_net_handles_locked(desired_net)

            want_dns = self._desired_dns_sniff_locked()
            if want_dns and not self._dns_running:
                self._start_dns_handle_locked()

        return ok

    def _start_net_handles_locked(self, mode: tuple) -> bool:
        sock_handle: Any = None
        if mode[0] == "apps":
            try:
                sock_handle = self._divert_factory("tcp or udp", layer=Layer.SOCKET, flags=Flag.SNIFF | Flag.RECV_ONLY)
                sock_handle.open()
            except OSError as exc:
                self._handle_driver_error(exc, has_apps=True)
                return False
            net_filter = build_network_filter(mode[1], mode[2])
        else:
            net_filter = mode[1]

        try:
            net_handle = self._divert_factory(net_filter, layer=Layer.NETWORK)
            net_handle.open()
        except OSError as exc:
            _close_handle(sock_handle)
            self._handle_driver_error(exc, has_apps=(mode[0] == "apps"))
            return False

        self._net_gen += 1
        gen = self._net_gen
        self._socket_handle = sock_handle
        self._network_handle = net_handle
        self._running = True
        self._active_mode = mode
        self._logged_issues.pop("driver" if mode[0] == "apps" else "site_driver", None)
        if sock_handle is not None:
            self._socket_thread = threading.Thread(
                target=self._socket_loop,
                args=(gen,),
                name="BypassWaySocketMonitor",
                daemon=True,
            )
            self._socket_thread.start()
        self._network_thread = threading.Thread(
            target=self._network_loop,
            args=(gen,),
            name="BypassWayPacketRouter",
            daemon=True,
        )
        self._network_thread.start()
        return True

    def _start_dns_handle_locked(self) -> bool:
        try:
            dns_handle = self._divert_factory(
                _DNS_SNIFF_FILTER,
                layer=Layer.NETWORK,
                priority=_DNS_SNIFF_PRIORITY,
                flags=Flag.SNIFF | Flag.RECV_ONLY,
            )
            dns_handle.open()
        except OSError as exc:
            self._handle_driver_error(exc, has_apps=False)
            return False

        self._dns_gen += 1
        gen = self._dns_gen
        self._dns_queue = queue.Queue(maxsize=_DNS_QUEUE_MAX)
        self._dns_handle = dns_handle
        self._dns_running = True
        self._logged_issues.pop("site_driver", None)
        self._dns_dispatch_thread = threading.Thread(
            target=self._dns_dispatch_loop,
            name="BypassWayDnsDispatch",
            daemon=True,
        )
        self._dns_thread = threading.Thread(
            target=self._dns_sniff_loop,
            args=(gen,),
            name="BypassWayDnsSniffer",
            daemon=True,
        )
        self._dns_dispatch_thread.start()
        self._dns_thread.start()
        return True

    def _handle_driver_error(self, exc: OSError, *, has_apps: bool) -> None:
        winerror = getattr(exc, "winerror", None)
        is_denied = isinstance(exc, PermissionError) or winerror == _ERROR_ACCESS_DENIED
        prefix = "Приложения" if has_apps else "WinDivert (DNS/QUIC)"
        if is_denied:
            text = "Нужны права администратора"
            log_msg = f"{prefix}: требуются права администратора для запуска WinDivert"
            level = "warn"
            state = "warn"
        else:
            text = "Ошибка WinDivert"
            log_msg = f"{prefix}: ошибка WinDivert ({exc})"
            level = "error"
            state = "error"

        if has_apps:
            for key in self._target_paths:
                self._app_statuses[key] = {"state": state, "text": text}
        self._log_once("driver" if has_apps else "site_driver", level, log_msg)

    def _detach_net_handles_locked(self) -> tuple[Any, Any, threading.Thread | None, threading.Thread | None]:
        self._net_gen += 1
        self._running = False
        self._active_mode = None
        sock = self._socket_handle
        net = self._network_handle
        self._socket_handle = None
        self._network_handle = None
        sock_thread = self._socket_thread
        net_thread = self._network_thread
        self._socket_thread = None
        self._network_thread = None
        self._nat.clear()
        self._reverse.clear()
        self._fragments.clear()
        self._port_owners.clear()
        self._endpoint_ports.clear()
        return sock, net, sock_thread, net_thread

    def _detach_dns_handles_locked(self) -> tuple[Any, queue.Queue, threading.Thread | None, threading.Thread | None]:
        self._dns_gen += 1
        self._dns_running = False
        dns_h = self._dns_handle
        dns_q = self._dns_queue
        dns_t = self._dns_thread
        disp_t = self._dns_dispatch_thread
        self._dns_handle = None
        self._dns_thread = None
        self._dns_dispatch_thread = None
        return dns_h, dns_q, dns_t, disp_t

    @staticmethod
    def _close_detached(
        sock: Any,
        net: Any,
        sock_thread: threading.Thread | None,
        net_thread: threading.Thread | None,
    ) -> None:
        _close_handle(net)
        _close_handle(sock)
        for thread in (net_thread, sock_thread):
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=1.5)

    @staticmethod
    def _close_dns_detached(
        dns_h: Any,
        dns_q: queue.Queue,
        dns_t: threading.Thread | None,
        disp_t: threading.Thread | None,
    ) -> None:
        _close_handle(dns_h)
        while True:
            try:
                dns_q.put_nowait(None)
                break
            except queue.Full:
                try:
                    dns_q.get_nowait()
                except queue.Empty:
                    pass
        for thread in (dns_t, disp_t):
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=1.5)

    def stop(self) -> None:
        with self._lifecycle_lock:
            with self._lock:
                self._stopped = True
                for timer in (self._net_restart_timer, self._dns_restart_timer):
                    if timer is not None:
                        timer.cancel()
                self._net_restart_timer = None
                self._dns_restart_timer = None
                self._target_paths = set()
                self._direct_site_ips = frozenset()
                self._dns_sniff = False
                self._quic_fallback = False
                detached_net = self._detach_net_handles_locked()
                detached_dns = self._detach_dns_handles_locked()
                refresh_thread = self._socket_refresh_thread
                self._socket_refresh_thread = None
                self._socket_refresh_event.set()
                routes_to_cleanup = dict(self._app_owned_routes)
                prev_local_ip = self._local_ip
                self._app_owned_routes.clear()
                self._app_direct_ips.clear()
                self._app_failed_routes.clear()
            self._close_detached(*detached_net)
            self._close_dns_detached(*detached_dns)
            if refresh_thread is not None and refresh_thread is not threading.current_thread():
                refresh_thread.join(timeout=1.5)
            if routes_to_cleanup:
                self._cleanup_app_routes(routes_to_cleanup, prev_local_ip)

    def _cleanup_app_routes(
        self,
        owned_routes: dict[str, tuple[int, int, str]],
        local_ip: str | None,
    ) -> tuple[int, dict[str, tuple[int, int, str]]]:
        backend = self._route_backend
        if backend is None or not owned_routes:
            return 0, {}
        deleted_ips: set[str] = set()
        failed: dict[str, tuple[int, int, str]] = {}
        for ip, (luid, if_idx, gw) in owned_routes.items():
            try:
                backend.delete_host_route(luid, if_idx, ip, gw, BYPASSWAY_APP_METRIC)
                deleted_ips.add(ip)
            except (PermissionError, OSError) as exc:
                failed[ip] = (luid, if_idx, gw)
                self._log_once(f"app_del:{ip}", "warn", f"Приложения: не удалось удалить маршрут {ip}: {exc}")
        if deleted_ips and local_ip:
            reset_tcp_connections(
                target_ips=deleted_ips,
                match_local_ip=local_ip,
                conn_provider=self._conn_provider,
                tcp_resetter=self._tcp_resetter,
            )
        return len(deleted_ips), failed

    def _ensure_app_route(
        self,
        dst_ip: str,
        dst_port: int,
        luid: int,
        if_idx: int,
        gateway: str,
        backend: RouteBackend,
        ts: float,
    ) -> None:
        try:
            backend.add_host_route(luid, if_idx, dst_ip, gateway, BYPASSWAY_APP_METRIC)
        except FileExistsError:
            best_if, _ = self._route_prober(dst_ip, dst_port)
            with self._lock:
                if best_if == if_idx:
                    self._app_direct_ips.add(dst_ip)
                else:
                    self._app_failed_routes[dst_ip] = ts
            return
        except (PermissionError, OSError) as exc:
            with self._lock:
                self._app_failed_routes[dst_ip] = ts
            self._log_once("app_route", "warn", f"Приложения: не удалось добавить маршрут для {dst_ip}: {exc}")
            return

        with self._lock:
            # Verify the app rule wasn't turned off while add_host_route ran.
            if self._target_paths and self._interface_index == if_idx and self._gateway == gateway:
                self._app_owned_routes[dst_ip] = (luid, if_idx, gateway)
                self._app_direct_ips.add(dst_ip)
                return
        try:
            backend.delete_host_route(luid, if_idx, dst_ip, gateway, BYPASSWAY_APP_METRIC)
        except (PermissionError, OSError):
            pass

    def _socket_loop(self, gen: int | None = None) -> None:
        thread = threading.current_thread()
        while self._running and self._socket_thread is thread and (gen is None or self._net_gen == gen):
            handle = self._socket_handle
            if handle is None:
                return
            try:
                pkt = handle.recv()
            except (OSError, RuntimeError, ValueError) as exc:
                self._on_net_worker_failure(exc, source="socket", gen=gen)
                return
            sock_data = pkt.socket
            if sock_data is None:
                continue
            try:
                self.handle_socket_event(
                    int(pkt.event),
                    int(sock_data.EndpointId),
                    int(sock_data.ProcessId),
                    int(sock_data.Protocol),
                    int(sock_data.LocalPort),
                )
            except Exception as exc:
                self._log_worker_packet_error(exc, source="socket")

    def _network_loop(self, gen: int | None = None) -> None:
        thread = threading.current_thread()
        while self._running and self._network_thread is thread and (gen is None or self._net_gen == gen):
            handle = self._network_handle
            if handle is None:
                return
            try:
                pkt = handle.recv()
            except (OSError, RuntimeError, ValueError) as exc:
                self._on_net_worker_failure(exc, source="network", gen=gen)
                return
            try:
                self.process_network_packet(pkt, handle)
            except Exception as exc:
                self._log_worker_packet_error(exc, source="network")

    def _dns_sniff_loop(self, gen: int | None = None) -> None:
        thread = threading.current_thread()
        while self._dns_running and self._dns_thread is thread and (gen is None or self._dns_gen == gen):
            handle = self._dns_handle
            if handle is None:
                return
            try:
                pkt = handle.recv()
            except (OSError, RuntimeError, ValueError) as exc:
                self._on_dns_worker_failure(exc, source="dns-sniffer", gen=gen)
                return
            try:
                self.process_dns_sniff_packet(pkt)
            except Exception as exc:
                self._log_worker_packet_error(exc, source="dns-sniffer")

    def _log_worker_packet_error(self, exc: BaseException, *, source: str) -> None:
        with self._lock:
            self._worker_failures += 1
            self._last_worker_error = str(exc)
        self._log_once(f"worker_packet:{source}", "error", f"PacketEngine ({source}): ошибка обработки пакета ({type(exc).__name__})")

    def _acquire_lifecycle_for_worker(self, *, is_dns: bool, gen: int | None) -> bool:
        """Acquire _lifecycle_lock without deadlocking a thread waiting in join()."""
        while True:
            if self._lifecycle_lock.acquire(timeout=0.01):
                return True
            with self._lock:
                if self._stopped:
                    return False
                if is_dns:
                    if not self._dns_running or (gen is not None and gen != self._dns_gen):
                        return False
                else:
                    if not self._running or (gen is not None and gen != self._net_gen):
                        return False

    def _on_net_worker_failure(self, exc: BaseException, *, source: str, gen: int | None = None) -> None:
        """Stop a dead intercept worker, surface it in statuses, and schedule a restart."""
        with self._lock:
            if self._stopped or not self._running or (gen is not None and gen != self._net_gen):
                return
        if not self._acquire_lifecycle_for_worker(is_dns=False, gen=gen):
            return
        try:
            with self._lock:
                if self._stopped or not self._running or (gen is not None and gen != self._net_gen):
                    return
                detached = self._detach_net_handles_locked()
                for key in self._target_paths:
                    self._app_statuses[key] = {
                        "state": "error",
                        "text": "Перехват остановлен; перезапуск…",
                    }
                self._worker_failures += 1
                self._last_worker_error = str(exc)
                delay = self._net_restart_delay
                self._net_restart_delay = min(delay * 2.0, _RESTART_MAX_DELAY)
            self._log_once(
                "net_worker",
                "error",
                f"PacketEngine: поток {source} остановлен ({exc}); перезапуск через {delay:.0f} с",
            )
            self._close_detached(*detached)
        finally:
            self._lifecycle_lock.release()
        self._schedule_net_restart(delay)

    def _on_dns_worker_failure(self, exc: BaseException, *, source: str, gen: int | None = None) -> None:
        """Stop a dead DNS worker, log it, and schedule a restart."""
        with self._lock:
            if self._stopped or not self._dns_running or (gen is not None and gen != self._dns_gen):
                return
        if not self._acquire_lifecycle_for_worker(is_dns=True, gen=gen):
            return
        try:
            with self._lock:
                if self._stopped or not self._dns_running or (gen is not None and gen != self._dns_gen):
                    return
                detached = self._detach_dns_handles_locked()
                self._worker_failures += 1
                self._last_worker_error = str(exc)
                delay = self._dns_restart_delay
                self._dns_restart_delay = min(delay * 2.0, _RESTART_MAX_DELAY)
            self._log_once(
                "dns_worker",
                "error",
                f"PacketEngine: поток {source} остановлен ({exc}); перезапуск через {delay:.0f} с",
            )
            self._close_dns_detached(*detached)
        finally:
            self._lifecycle_lock.release()
        self._schedule_dns_restart(delay)

    def _schedule_net_restart(self, delay: float) -> None:
        timer = threading.Timer(delay, self._restart_net)
        timer.daemon = True
        with self._lock:
            if self._stopped:
                return
            previous = self._net_restart_timer
            self._net_restart_timer = timer
        if previous is not None:
            previous.cancel()
        timer.start()

    def _schedule_dns_restart(self, delay: float) -> None:
        timer = threading.Timer(delay, self._restart_dns)
        timer.daemon = True
        with self._lock:
            if self._stopped:
                return
            previous = self._dns_restart_timer
            self._dns_restart_timer = timer
        if previous is not None:
            previous.cancel()
        timer.start()

    def _restart_net(self) -> None:
        delay: float | None = None
        with self._lifecycle_lock:
            with self._lock:
                self._net_restart_timer = None
                if self._stopped or self._paused or self._desired_net_mode_locked() is None:
                    return
            ok = self._reconcile_handles()
            with self._lock:
                if self._stopped or self._paused:
                    return
                if ok and self._running:
                    self._net_restart_delay = _RESTART_BASE_DELAY
                    self._logged_issues.pop("net_worker", None)
                    for key in self._target_paths:
                        if self._app_statuses.get(key, {}).get("state") == "error":
                            self._app_statuses[key] = {"state": "active", "text": "Активно (WinDivert)"}
                    return
                delay = self._net_restart_delay
                self._net_restart_delay = min(delay * 2.0, _RESTART_MAX_DELAY)
        if delay is not None:
            self._schedule_net_restart(delay)

    def _restart_dns(self) -> None:
        delay: float | None = None
        with self._lifecycle_lock:
            with self._lock:
                self._dns_restart_timer = None
                if self._stopped or self._paused or not self._desired_dns_sniff_locked():
                    return
            self._reconcile_handles()
            with self._lock:
                if self._stopped or self._paused:
                    return
                if self._dns_running:
                    self._dns_restart_delay = _RESTART_BASE_DELAY
                    self._logged_issues.pop("dns_worker", None)
                    return
                delay = self._dns_restart_delay
                self._dns_restart_delay = min(delay * 2.0, _RESTART_MAX_DELAY)
        if delay is not None:
            self._schedule_dns_restart(delay)

    def _dns_dispatch_loop(self) -> None:
        q = self._dns_queue
        thread = threading.current_thread()
        while self._dns_running and self._dns_dispatch_thread is thread:
            try:
                item = q.get(timeout=0.3)
            except queue.Empty:
                continue
            if item is None or not self._dns_running:
                return
            qname, ips, min_ttl = item
            callback = self._on_dns_discovered
            if callback is not None:
                try:
                    callback(qname, ips, min_ttl)
                except Exception as exc:
                    with self._lock:
                        self._dns_callback_errors += 1
                    self._log_once(
                        "dns_callback",
                        "error",
                        f"PacketEngine: ошибка обработки DNS-находки ({type(exc).__name__})",
                    )

    def process_dns_sniff_packet(self, packet: Any, *, now: float | None = None) -> None:
        """Inspect sniffed DNS queries/responses and enqueue authenticated domain/IP discoveries."""
        if self._on_dns_discovered is None or not self._dns_sniff:
            return
        proto, _ = packet.protocol
        if proto != _PROTO_UDP or packet.address_family != socket.AF_INET:
            return
        udp = getattr(packet, "udp", None)
        if udp is None:
            return
        payload = bytes(udp.payload)
        if len(payload) < 12:
            return
        ts = time.monotonic() if now is None else now

        if packet.direction == Direction.OUTBOUND:
            if int(packet.dst_port) != 53 or not packet.dst_addr:
                return
            query_info = parse_dns_query_packet(payload)
            if query_info is None:
                return
            txid, qname = query_info
            key = (str(packet.dst_addr), int(packet.src_port), txid, qname)
            with self._lock:
                if len(self._pending_dns_queries) >= _MAX_PENDING_DNS_QUERIES:
                    expired = [k for k, exp in self._pending_dns_queries.items() if exp <= ts]
                    for k in expired:
                        self._pending_dns_queries.pop(k, None)
                    while len(self._pending_dns_queries) >= _MAX_PENDING_DNS_QUERIES:
                        oldest = next(iter(self._pending_dns_queries))
                        self._pending_dns_queries.pop(oldest, None)
                self._pending_dns_queries[key] = ts + _DNS_QUERY_TTL_SECONDS
            return

        if packet.direction != Direction.INBOUND or int(packet.src_port) != 53 or not packet.src_addr:
            return
        parsed = parse_dns_packet_with_question(payload)
        if parsed is None:
            return
        qname, result = parsed
        if not qname or not result.ips:
            return
        txid = struct.unpack("!H", payload[:2])[0]
        key = (str(packet.src_addr), int(packet.dst_port), txid, qname.strip().lower().rstrip("."))
        with self._lock:
            exp = self._pending_dns_queries.pop(key, None)
        if exp is None or exp <= ts:
            return
        try:
            self._dns_queue.put_nowait((qname, result.ips, result.min_ttl))
        except queue.Full:
            with self._lock:
                self._dns_queue_drops += 1
            self._log_once("dns_queue", "warn", "PacketEngine: очередь DNS-находок переполнена")

    def handle_socket_event(
        self,
        event_code: int,
        endpoint_id: int,
        pid: int,
        protocol: int,
        local_port: int,
    ) -> None:
        with self._lock:
            if event_code == _SOCKET_CLOSE:
                prev = self._endpoint_ports.pop(endpoint_id, None)
                if prev is not None:
                    proto, port, exe = prev
                    if self._port_owners.get((proto, port)) == exe:
                        still_used = any(
                            p == proto and pt == port for p, pt, _ in self._endpoint_ports.values()
                        )
                        if not still_used:
                            self._port_owners.pop((proto, port), None)
                return

            if event_code in _SOCKET_ACTIVE_EVENTS and local_port > 0 and protocol in (_PROTO_TCP, _PROTO_UDP):
                exe = self._resolve_pid_exe(pid)
                if exe:
                    self._port_owners[(protocol, local_port)] = exe
                    if endpoint_id not in self._endpoint_ports and len(self._endpoint_ports) >= _MAX_ENDPOINT_PORTS:
                        evicted = self._endpoint_ports.pop(next(iter(self._endpoint_ports)), None)
                        if evicted is not None:
                            old_proto, old_port, old_exe = evicted
                            if self._port_owners.get((old_proto, old_port)) == old_exe:
                                still_used = any(
                                    p == old_proto and pt == old_port
                                    for p, pt, _ in self._endpoint_ports.values()
                                )
                                if not still_used:
                                    self._port_owners.pop((old_proto, old_port), None)
                    self._endpoint_ports[endpoint_id] = (protocol, local_port, exe)

    def process_network_packet(self, packet: Any, handle: Any, *, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        proto, _ = packet.protocol
        family = packet.address_family

        # Fallback HTTP/3 QUIC (UDP:443) for direct site destinations so browsers switch cleanly to TCP HTTP/2.
        if (
            packet.direction == Direction.OUTBOUND
            and proto == _PROTO_UDP
            and family == socket.AF_INET
            and packet.dst_port == 443
            and self._quic_fallback
            and packet.dst_addr in self._direct_site_ips
        ):
            icmp = _build_ipv4_icmp_port_unreachable(packet)
            if icmp is not None:
                self._safe_send(handle, icmp, recalculate_checksum=True)
                return

        if family == socket.AF_INET and packet.ipv4 is not None:
            frag_offset = packet.ipv4.frag_offset
            more_fragments = bool(packet.ipv4.flags & 0x1)
            if frag_offset > 0:
                if self._process_ipv4_trailing_fragment(packet, handle, proto, ts):
                    return
                self._safe_send(handle, packet, recalculate_checksum=False)
                return
        else:
            more_fragments = False

        if (
            proto not in (_PROTO_TCP, _PROTO_UDP)
            or family not in (socket.AF_INET, socket.AF_INET6)
            or packet.src_port is None
            or packet.dst_port is None
            or not packet.src_addr
            or not packet.dst_addr
        ):
            self._safe_send(handle, packet, recalculate_checksum=False)
            return

        if packet.direction == Direction.INBOUND:
            orig_src: str | None = None
            with self._lock:
                self._maybe_prune_locked(ts)
                rev_key = (family, proto, packet.src_addr, int(packet.src_port), int(packet.dst_port))
                mapped = self._reverse.get(rev_key)
                if mapped is not None:
                    orig_src, _ = mapped
                    self._reverse[rev_key] = (orig_src, ts)
                    self._reverse.move_to_end(rev_key)
                    nat_key = (family, proto, int(packet.dst_port), packet.src_addr, int(packet.src_port))
                    if nat_key in self._nat:
                        self._nat[nat_key] = (orig_src, ts)
                        self._nat.move_to_end(nat_key)
                    if family == socket.AF_INET and more_fragments and packet.ipv4 is not None:
                        frag_key = (Direction.INBOUND, proto, packet.ipv4.ident, packet.src_addr, packet.dst_addr)
                        self._record_fragment_entry(frag_key, (orig_src, 0, None, None, ts))

            if orig_src is None:
                self._safe_send(handle, packet, recalculate_checksum=False)
                return
            packet.dst_addr = orig_src
            self._safe_send(handle, packet, recalculate_checksum=True)
            return

        if not _is_global_ip(packet.dst_addr):
            self._safe_send(handle, packet, recalculate_checksum=False)
            return

        passthrough = False
        rst_pkt: pydivert.Packet | None = None
        drop_v6 = False
        exe: str | None = None
        dst_ip = packet.dst_addr
        dst_port = int(packet.dst_port)
        need_route: tuple[int, int, str, RouteBackend] | None = None

        src_port_int = int(packet.src_port)
        with self._lock:
            self._maybe_prune_locked(ts)
            if not self._target_paths or self._interface_index is None or self._local_ip is None:
                passthrough = True
            else:
                exe = self._port_owners.get((proto, src_port_int))
                if exe is None:
                    if not self._table_refresh_in_progress and (ts - self._last_table_refresh) >= _TABLE_REFRESH_COOLDOWN:
                        self._schedule_socket_table_refresh_locked()
                    passthrough = True
                elif exe not in self._target_paths:
                    passthrough = True
                elif family == socket.AF_INET6 and self._local_ip6 is None:
                    rst_pkt = _build_ipv6_tcp_rst(packet)
                    drop_v6 = True
                elif (
                    family == socket.AF_INET
                    and self._route_backend is not None
                    and self._interface_luid is not None
                    and self._gateway is not None
                    and dst_ip not in self._app_direct_ips
                    and dst_ip not in self._vpn_hops
                    and len(self._app_owned_routes) < _MAX_APP_ROUTES
                ):
                    failed_ts = self._app_failed_routes.get(dst_ip)
                    if failed_ts is None or (ts - failed_ts) >= _FAILED_ROUTE_COOLDOWN:
                        need_route = (self._interface_luid, self._interface_index, self._gateway, self._route_backend)

        if passthrough:
            self._safe_send(handle, packet, recalculate_checksum=False)
            return
        if drop_v6:
            if rst_pkt is not None:
                self._safe_send(handle, rst_pkt, recalculate_checksum=True)
            return

        if need_route is not None:
            self._ensure_app_route(dst_ip, dst_port, *need_route, ts)

        passthrough_after_route = False
        with self._lock:
            if not self._target_paths or self._interface_index is None or self._local_ip is None:
                passthrough_after_route = True
            else:
                target_ip = self._local_ip if family == socket.AF_INET else self._local_ip6
                target_if = self._interface_index
                orig_src_addr = packet.src_addr

                if target_ip and packet.src_addr != target_ip:
                    nat_key = (family, proto, int(packet.src_port), dst_ip, dst_port)
                    existing = self._nat.get(nat_key)
                    is_tcp_syn = bool(packet.tcp is not None and packet.tcp.syn and not packet.tcp.ack)
                    orig_src = packet.src_addr if (is_tcp_syn or existing is None) else existing[0]
                    rev_key = (family, proto, dst_ip, dst_port, int(packet.src_port))
                    self._record_nat_pair(nat_key, rev_key, orig_src, ts)
                    packet.src_addr = target_ip

                if family == socket.AF_INET and more_fragments and packet.ipv4 is not None and target_ip:
                    frag_key = (Direction.OUTBOUND, proto, packet.ipv4.ident, orig_src_addr, dst_ip)
                    self._record_fragment_entry(frag_key, (target_ip, target_if, orig_src_addr, exe, ts))

                packet.interface = (target_if, 0)
                if exe is not None:
                    self._packets_by_app[exe] = self._packets_by_app.get(exe, 0) + 1

        if passthrough_after_route:
            self._safe_send(handle, packet, recalculate_checksum=False)
            return
        self._safe_send(handle, packet, recalculate_checksum=True)

    def _process_ipv4_trailing_fragment(
        self,
        packet: Any,
        handle: Any,
        proto: int | None,
        ts: float,
    ) -> bool:
        if proto not in (_PROTO_TCP, _PROTO_UDP) or not packet.src_addr or not packet.dst_addr:
            return False
        frag_key = (packet.direction, proto, packet.ipv4.ident, packet.src_addr, packet.dst_addr)
        with self._lock:
            entry = self._fragments.get(frag_key)
            if entry is None:
                return False
            rewritten_addr, target_if, orig_src, exe, _ = entry
            self._fragments[frag_key] = (rewritten_addr, target_if, orig_src, exe, ts)
            if packet.direction == Direction.OUTBOUND and exe:
                self._packets_by_app[exe] = self._packets_by_app.get(exe, 0) + 1

        if packet.direction == Direction.OUTBOUND:
            if rewritten_addr and packet.src_addr != rewritten_addr:
                packet.src_addr = rewritten_addr
            packet.interface = (target_if, 0)
        else:
            packet.dst_addr = rewritten_addr
        self._safe_send(handle, packet, recalculate_checksum=True)
        return True

    def _safe_send(self, handle: Any, packet: Any, *, recalculate_checksum: bool) -> None:
        try:
            handle.send(packet, recalculate_checksum=recalculate_checksum)
        except (OSError, RuntimeError) as exc:
            with self._lock:
                self._send_failures += 1
            self._log_once("send_fail", "error", f"PacketEngine: сбой отправки пакета ({type(exc).__name__})")

    def _resolve_pid_exe(self, pid: int) -> str | None:
        if pid <= 0 or pid == self._own_pid:
            return None
        now = time.monotonic()
        cached = self._pid_exe.get(pid)
        if cached is not None and not self._custom_ctime_resolver and (now - cached[0]) < _PID_CTIME_TTL_SECONDS:
            return cached[2]
        ctime = self._pid_ctime_resolver(pid)
        if cached is not None and cached[1] == ctime:
            self._pid_exe[pid] = (now, ctime, cached[2])
            return cached[2]
        resolved = self._pid_exe_resolver(pid)
        if resolved:
            norm = os.path.normcase(resolved)
            self._pid_exe[pid] = (now, ctime, norm)
            if len(self._pid_exe) > 4096:
                self._pid_exe.clear()
            return norm
        self._pid_exe.pop(pid, None)
        return None

    def _resolve_port_owner_locked(self, proto: int, local_port: int, now: float) -> str | None:
        return self._port_owners.get((proto, local_port))

    def _schedule_socket_table_refresh_locked(self) -> None:
        """Wake or lazily start the background socket-table refresh thread without blocking packet routing."""
        if self._stopped:
            return
        if self._socket_refresh_thread is None or not self._socket_refresh_thread.is_alive():
            self._socket_refresh_thread = threading.Thread(
                target=self._socket_refresh_loop,
                name="BypassWaySocketRefresh",
                daemon=True,
            )
            self._socket_refresh_thread.start()
        self._socket_refresh_event.set()

    def _socket_refresh_loop(self) -> None:
        while not self._stopped:
            self._socket_refresh_event.wait(timeout=1.0)
            self._socket_refresh_event.clear()
            if self._stopped:
                return
            if not self._running or not self._target_paths:
                continue
            try:
                self._refresh_socket_table(force=False)
            except Exception:
                pass

    def _refresh_socket_table(self, *, force: bool = False, now: float | None = None) -> None:
        """Refresh port->exe mapping without holding self._lock during psutil/OS calls."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            if not force and (self._table_refresh_in_progress or ts - self._last_table_refresh < _TABLE_REFRESH_COOLDOWN):
                return
            self._last_table_refresh = ts
            self._table_refresh_in_progress = True
            pid_cache_snapshot = dict(self._pid_exe)

        try:
            try:
                conns = self._conn_provider(kind="inet")
            except (psutil.AccessDenied, OSError):
                return

            now_mono = time.monotonic()
            resolved_ports: dict[tuple[int, int], str] = {}
            new_pid_entries: dict[int, tuple[float, float | None, str]] = {}
            dead_pids: set[int] = set()
            seen_pids: dict[int, str | None] = {}

            for conn in conns:
                if not conn.pid or not conn.laddr:
                    continue
                proto = _PROTO_TCP if conn.type == socket.SOCK_STREAM else _PROTO_UDP if conn.type == socket.SOCK_DGRAM else 0
                if not proto:
                    continue
                pid = int(conn.pid)
                if pid <= 0 or pid == self._own_pid:
                    continue
                if pid in seen_pids:
                    exe = seen_pids[pid]
                else:
                    cached = pid_cache_snapshot.get(pid)
                    if cached is not None and not self._custom_ctime_resolver and (now_mono - cached[0]) < _PID_CTIME_TTL_SECONDS:
                        exe = cached[2]
                    else:
                        ctime = self._pid_ctime_resolver(pid)
                        if cached is not None and cached[1] == ctime:
                            exe = cached[2]
                            new_pid_entries[pid] = (now_mono, ctime, exe)
                        else:
                            resolved = self._pid_exe_resolver(pid)
                            if resolved:
                                exe = os.path.normcase(resolved)
                                new_pid_entries[pid] = (now_mono, ctime, exe)
                            else:
                                exe = None
                                dead_pids.add(pid)
                    seen_pids[pid] = exe
                if exe:
                    resolved_ports[(proto, int(conn.laddr.port))] = exe

            with self._lock:
                if new_pid_entries:
                    self._pid_exe.update(new_pid_entries)
                    if len(self._pid_exe) > 4096:
                        self._pid_exe.clear()
                for pid in dead_pids:
                    self._pid_exe.pop(pid, None)

                active_ports: dict[tuple[int, int], str] = {
                    (p, port): owner for p, port, owner in self._endpoint_ports.values()
                }
                active_ports.update(resolved_ports)

                self._port_owners.clear()
                if len(active_ports) > _MAX_PORT_OWNERS:
                    for k in list(active_ports)[:_MAX_PORT_OWNERS]:
                        self._port_owners[k] = active_ports[k]
                else:
                    self._port_owners.update(active_ports)
        finally:
            with self._lock:
                self._table_refresh_in_progress = False

    def _reset_existing_tcp(self, paths: set[str], local_ip: str) -> None:
        if not paths or not local_ip:
            return
        reset_count = reset_tcp_connections(
            exclude_local_ip=local_ip,
            pid_filter=lambda pid: self._resolve_pid_exe(pid) in paths,
            conn_provider=self._conn_provider,
            tcp_resetter=self._tcp_resetter,
        )
        if reset_count:
            self._store.append_log("action", f"Сброшено существующих TCP-соединений через VPN: {reset_count}")

    @staticmethod
    def _nat_to_rev(nat_key: tuple) -> tuple | None:
        if len(nat_key) != 5:
            return None
        family, proto, src_port, dst_ip, dst_port = nat_key
        return (family, proto, dst_ip, dst_port, src_port)

    @staticmethod
    def _rev_to_nat(rev_key: tuple) -> tuple | None:
        if len(rev_key) != 5:
            return None
        family, proto, dst_ip, dst_port, src_port = rev_key
        return (family, proto, src_port, dst_ip, dst_port)

    def _record_nat_pair(self, nat_key: tuple, rev_key: tuple | None, orig_src: str, ts: float) -> None:
        if nat_key in self._nat:
            self._nat[nat_key] = (orig_src, ts)
            self._nat.move_to_end(nat_key)
        else:
            while len(self._nat) >= _MAX_NAT_ENTRIES:
                evicted_nat, _ = self._nat.popitem(last=False)
                evicted_rev = self._nat_to_rev(evicted_nat)
                if evicted_rev is not None:
                    self._reverse.pop(evicted_rev, None)
            self._nat[nat_key] = (orig_src, ts)

        if rev_key is None:
            return
        if rev_key in self._reverse:
            self._reverse[rev_key] = (orig_src, ts)
            self._reverse.move_to_end(rev_key)
        else:
            while len(self._reverse) >= _MAX_NAT_ENTRIES:
                evicted_rev, _ = self._reverse.popitem(last=False)
                evicted_nat = self._rev_to_nat(evicted_rev)
                if evicted_nat is not None:
                    self._nat.pop(evicted_nat, None)
            self._reverse[rev_key] = (orig_src, ts)

    def _record_nat_entry(self, key: tuple, val: tuple[str, float]) -> None:
        self._record_nat_pair(key, self._nat_to_rev(key), val[0], val[1])

    def _record_reverse_entry(self, key: tuple, val: tuple[str, float]) -> None:
        if key in self._reverse:
            self._reverse[key] = val
            self._reverse.move_to_end(key)
        else:
            while len(self._reverse) >= _MAX_NAT_ENTRIES:
                evicted_rev, _ = self._reverse.popitem(last=False)
                evicted_nat = self._rev_to_nat(evicted_rev)
                if evicted_nat is not None:
                    self._nat.pop(evicted_nat, None)
            self._reverse[key] = val

    def _record_fragment_entry(self, key: tuple, val: tuple[str, int, str | None, str | None, float]) -> None:
        if key in self._fragments:
            self._fragments[key] = val
            self._fragments.move_to_end(key)
            return
        while len(self._fragments) >= _MAX_FRAGMENT_ENTRIES:
            self._fragments.popitem(last=False)
        self._fragments[key] = val

    def _maybe_prune_locked(self, now: float) -> None:
        if now - self._last_prune < _PRUNE_INTERVAL_SECONDS:
            return
        self._last_prune = now
        tcp_cutoff = now - _NAT_TCP_TTL_SECONDS
        udp_cutoff = now - _NAT_UDP_TTL_SECONDS
        expired_nat = [
            k
            for k, (_, ts) in self._nat.items()
            if ts < (tcp_cutoff if len(k) >= 2 and k[1] == _PROTO_TCP else udp_cutoff)
        ]
        for k in expired_nat:
            self._nat.pop(k, None)
            rev = self._nat_to_rev(k)
            if rev is not None:
                self._reverse.pop(rev, None)
        expired_rev = [
            k
            for k, (_, ts) in self._reverse.items()
            if ts < (tcp_cutoff if len(k) >= 2 and k[1] == _PROTO_TCP else udp_cutoff)
        ]
        for k in expired_rev:
            self._reverse.pop(k, None)
            nat = self._rev_to_nat(k)
            if nat is not None:
                self._nat.pop(nat, None)
        for key in [k for k, (_, _, _, _, ts) in self._fragments.items() if ts < udp_cutoff]:
            self._fragments.pop(key, None)

    def _log_once(self, key: str, level: str, message: str) -> None:
        if self._logged_issues.get(key) == message:
            return
        self._logged_issues[key] = message
        self._store.append_log(level, message)
