from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import threading
import time
from typing import Callable, Iterable

import psutil

from bypassway.config import ConfigStore
from bypassway.network import (
    BYPASSWAY_METRIC,
    DnsQueryResult,
    NetworkSnapshot,
    RouteBackend,
    Win32RouteBackend,
    delete_ipv4_tcp_connection,
    query_dns_a,
    reset_tcp_connections,
    resolve_domain_bundle,
    resolve_ipv4,
)

_MIN_DOMAIN_TTL_SECONDS = 30
_MIN_WORKER_SLEEP_SECONDS = 15.0
_DEFAULT_DISCOVERED_TTL_SECONDS = 300
_MAX_DISCOVERED_TTL_SECONDS = 3600
_MAX_DISCOVERED_IPS_PER_SITE = 64
_MAX_OWNED_ROUTES = 2048


class RouteManager:
    """Coordinate DNS resolution, TTL refreshes, and host routes for configured sites."""

    def __init__(
        self,
        store: ConfigStore,
        backend: RouteBackend | None = None,
        resolver: Callable[[str], list[str]] | None = None,
        *,
        gateway_dns_lookup: Callable[[str, str], DnsQueryResult] | None = None,
        conn_provider: Callable[..., list] = psutil.net_connections,
        tcp_resetter: Callable[[str, int, str, int], bool] = delete_ipv4_tcp_connection,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._store = store
        self._backend = backend or Win32RouteBackend()
        self._custom_resolver = resolver is not None
        self._resolver = resolver or resolve_ipv4
        self._gateway_dns_lookup = gateway_dns_lookup if gateway_dns_lookup is not None else (
            None if self._custom_resolver else query_dns_a
        )
        self._conn_provider = conn_provider
        self._tcp_resetter = tcp_resetter
        self._clock = clock
        self._lock = threading.RLock()
        self._sync_lock = threading.RLock()
        self._closed = False
        self._paused = False
        self._pending_timers: set[threading.Timer] = set()

        # Domain -> resolved public IPv4 addresses from latest static bundle lookup.
        self._domain_ips: dict[str, list[str]] = {}
        # Domain -> (include_subdomains, tuple(linked_domains)) last synced.
        self._site_meta: dict[str, tuple[bool, tuple[str, ...]]] = {}
        # Domain -> (resolved_monotonic, raw_min_ttl_seconds)
        self._domain_ttl_info: dict[str, tuple[float, int | None]] = {}
        # Domain -> {ip: expires_monotonic} from passive DNS sniffing.
        self._discovered_ips: dict[str, dict[str, float]] = {}
        # IP -> (interface_luid, interface_index, gateway) for routes created by BypassWay.
        self._owned_routes: dict[str, tuple[int, int, str]] = {}
        # Domain -> UI status payload.
        self._site_statuses: dict[str, dict[str, object]] = {}
        self._last_snapshot: NetworkSnapshot | None = None
        self._logged_issues: dict[str, str] = {}

    def refresh_snapshot(self) -> NetworkSnapshot:
        snap = self._backend.snapshot()
        with self._lock:
            self._last_snapshot = snap
            return snap

    def last_snapshot(self) -> NetworkSnapshot:
        with self._lock:
            snap = self._last_snapshot
        if snap is None:
            return self.refresh_snapshot()
        return snap

    def site_statuses(self) -> dict[str, dict[str, object]]:
        with self._lock:
            return {k: dict(v) for k, v in self._site_statuses.items()}

    def owned_ips(self) -> set[str]:
        with self._lock:
            return set(self._owned_routes)

    def routed_site_ips(self) -> set[str]:
        with self._lock:
            ips = set(self._owned_routes)
            now = self._clock()
            for domain_ips in self._domain_ips.values():
                ips.update(domain_ips)
            for disc in self._discovered_ips.values():
                for ip, expires_at in disc.items():
                    if expires_at > now:
                        ips.add(ip)
            return ips

    def conflicted_domains(self) -> list[str]:
        with self._lock:
            return sorted(domain for domain, status in self._site_statuses.items() if status.get("conflict"))

    def resolve_conflicts(self, domains: Iterable[str]) -> dict[str, object]:
        """Delete competing /32 host routes for the given sites' IPs.

        A competing route is any /32 for these IPs that does not point to the
        current physical interface and gateway. The caller re-syncs afterwards
        so BypassWay can add its own direct routes.
        """
        targets = {domain for domain in domains if domain}
        if not targets:
            return {"removed": 0, "failed": 0, "permission_denied": False, "domains": []}
        with self._sync_lock:
            snap = self.refresh_snapshot()
            with self._lock:
                if self._closed:
                    return {"removed": 0, "failed": 0, "permission_denied": False, "domains": []}
                if snap.gateway is None or snap.interface_index is None:
                    return {
                        "removed": 0,
                        "failed": 0,
                        "permission_denied": False,
                        "domains": sorted(targets),
                        "error": snap.error or "Физический шлюз не найден",
                    }
                now = self._clock()
                ips: set[str] = set()
                for domain in targets:
                    ips.update(self._combined_domain_ips_locked(domain, now))
                    status_ips = self._site_statuses.get(domain, {}).get("ips") or ()
                    ips.update(str(ip) for ip in status_ips)

            removed = 0
            failed = 0
            permission_denied = False
            removed_routes: list[tuple[str, int, str]] = []
            for route in snap.routes:
                if not route.prefix.endswith("/32") or route.next_hop == "0.0.0.0":
                    continue
                ip = route.prefix[:-3]
                if ip not in ips:
                    continue
                if route.interface_index == snap.interface_index and route.next_hop == snap.gateway:
                    continue
                try:
                    self._backend.delete_host_route(
                        route.interface_luid,
                        route.interface_index,
                        ip,
                        route.next_hop,
                        route.metric,
                    )
                except PermissionError:
                    permission_denied = True
                    failed += 1
                    continue
                except OSError:
                    failed += 1
                    continue
                removed += 1
                removed_routes.append((ip, route.interface_index, route.next_hop))

        with self._lock:
            for ip, iface_index, next_hop in removed_routes:
                owner = self._owned_routes.get(ip)
                if owner is not None and (owner[1] != iface_index or owner[2] != next_hop):
                    self._owned_routes.pop(ip, None)
        return {
            "removed": removed,
            "failed": failed,
            "permission_denied": permission_denied,
            "domains": sorted(targets),
        }

    @staticmethod
    def _effective_ttl(raw_ttl: int | None, max_interval_sec: int) -> float:
        if raw_ttl is None:
            return float(max_interval_sec)
        clamped = max(_MIN_DOMAIN_TTL_SECONDS, min(int(raw_ttl), max_interval_sec))
        return float(clamped)

    def next_refresh_delay(self, max_interval_sec: int) -> float:
        with self._lock:
            now = self._clock()
            if self._paused:
                return float(max_interval_sec)
            if self._last_snapshot is not None and self._last_snapshot.gateway is None:
                return _MIN_WORKER_SLEEP_SECONDS
            if any(st.get("state") == "error" for st in self._site_statuses.values()):
                return _MIN_WORKER_SLEEP_SECONDS
            if not self._domain_ttl_info and not any(self._discovered_ips.values()):
                return float(max_interval_sec)
            soonest = float(max_interval_sec)
            for resolved_at, raw_ttl in self._domain_ttl_info.values():
                due_in = (resolved_at + self._effective_ttl(raw_ttl, max_interval_sec)) - now
                soonest = min(soonest, due_in)
            # Discovered subdomain IPs keep their own TTL and must be refreshed/pruned on time.
            for discovered in self._discovered_ips.values():
                for expires_at in discovered.values():
                    soonest = min(soonest, expires_at - now)
            return max(_MIN_WORKER_SLEEP_SECONDS, soonest)

    def refresh_due_sites(self, sites: list[dict], *, max_interval_sec: int) -> dict[str, object]:
        return self.sync_sites(sites, force_resolve=False, max_interval_sec=max_interval_sec, due_only=True, paused=None)

    @staticmethod
    def _hostname_matches_site(hostname: str, site_domain: str, include_subdomains: bool, linked_domains: Iterable[str]) -> bool:
        if hostname == site_domain:
            return True
        if include_subdomains and hostname.endswith("." + site_domain):
            return True
        for link in linked_domains:
            if hostname == link:
                return True
            if include_subdomains and hostname.endswith("." + link):
                return True
        return False

    def match_site_for_hostname(self, hostname: str) -> str | None:
        host = hostname.strip().lower().rstrip(".")
        if not host:
            return None
        with self._lock:
            for site_domain, (inc_sub, linked) in self._site_meta.items():
                if self._hostname_matches_site(host, site_domain, inc_sub, linked):
                    return site_domain
            return None

    def _combined_domain_ips_locked(self, domain: str, now: float) -> list[str]:
        merged: set[str] = set(self._domain_ips.get(domain, ()))
        disc = self._discovered_ips.get(domain)
        if disc:
            expired = [ip for ip, exp in disc.items() if exp <= now]
            for ip in expired:
                disc.pop(ip, None)
            merged.update(disc.keys())
        return sorted(merged, key=ipaddress.IPv4Address)

    def _apply_ips_for_domain(
        self,
        ips: list[str],
        snap: NetworkSnapshot,
        existing_by_prefix: dict[str, list],
        created_prefixes: set[str] | None = None,
    ) -> tuple[int, int, bool, str | None, set[str]]:
        ok_count = 0
        conflict_count = 0
        no_admin = False
        error_msg: str | None = None
        newly_added: set[str] = set()

        for ip in ips:
            prefix = f"{ip}/32"
            matching = existing_by_prefix.get(prefix, [])
            same_direct = any(
                r.interface_index == snap.interface_index and r.next_hop == snap.gateway
                for r in matching
            )
            if same_direct or (created_prefixes is not None and prefix in created_prefixes):
                ok_count += 1
                continue
            if matching:
                conflict_count += 1
                continue
            previous_owner = self._owned_routes.get(ip)

            if len(self._owned_routes) >= _MAX_OWNED_ROUTES:
                error_msg = f"Достигнут лимит маршрутов ({_MAX_OWNED_ROUTES})"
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
                newly_added.add(ip)
                if created_prefixes is not None:
                    created_prefixes.add(prefix)
                ok_count += 1
            except PermissionError as exc:
                if previous_owner is not None:
                    self._owned_routes[ip] = previous_owner
                no_admin = True
                error_msg = str(exc)
            except FileExistsError:
                # The route appeared concurrently (another worker or external tool).
                # Keep our previous ownership record so cleanup can still find it.
                if previous_owner is not None:
                    self._owned_routes[ip] = previous_owner
                conflict_count += 1
            except OSError as exc:
                if previous_owner is not None:
                    self._owned_routes[ip] = previous_owner
                error_msg = str(exc)

        return ok_count, conflict_count, no_admin, error_msg, newly_added

    def register_discovered_ips(
        self,
        qname: str,
        ips: Iterable[str],
        ttl: int | None = None,
    ) -> dict[str, object] | None:
        """Dynamically add host routes for passively sniffed subdomains of active direct sites."""
        host = qname.strip().lower().rstrip(".")
        if not host:
            return None

        valid_ips: list[str] = []
        for raw_ip in ips:
            try:
                ip_obj = ipaddress.IPv4Address(raw_ip)
            except ValueError:
                continue
            if ip_obj.is_global:
                valid_ips.append(str(ip_obj))
        if not valid_ips:
            return None

        ttl_val = max(
            _MIN_DOMAIN_TTL_SECONDS,
            min(
                int(ttl) if ttl is not None else _DEFAULT_DISCOVERED_TTL_SECONDS,
                _MAX_DISCOVERED_TTL_SECONDS,
            ),
        )

        with self._sync_lock:
            with self._lock:
                if self._closed or self._paused:
                    return None
                site_domain = self.match_site_for_hostname(host)
                if site_domain is None:
                    return None
                now = self._clock()
                expires_at = now + ttl_val
                disc = self._discovered_ips.setdefault(site_domain, {})
                static_ips = set(self._domain_ips.get(site_domain, ()))
                new_ips: list[str] = []
                for ip in valid_ips:
                    if ip in disc:
                        disc[ip] = expires_at
                        continue
                    if len(disc) >= _MAX_DISCOVERED_IPS_PER_SITE:
                        continue
                    disc[ip] = expires_at
                    if ip not in static_ips:
                        new_ips.append(ip)
                if not new_ips:
                    return None

            snap = self._backend.snapshot()
            added_ips: set[str] = set()
            log_msg: str | None = None
            with self._lock:
                self._last_snapshot = snap
                if self._closed or self._paused:
                    return None
                if snap.gateway is None or snap.interface_index is None or snap.interface_luid is None:
                    return None
                if site_domain not in self._site_meta:
                    return None

                ignored = self._invalidate_changed_gateway_routes(snap)
                existing_by_prefix = self._existing_by_prefix(snap, ignored)

                # Gateway invalidation removes every owned route, so re-apply all
                # active sites from cached IPs, not only the triggering one.
                created_prefixes: set[str] = set()
                if ignored:
                    for other in sorted(self._site_meta):
                        if other == site_domain:
                            continue
                        other_ips = self._combined_domain_ips_locked(other, self._clock())
                        if not other_ips:
                            continue
                        ok, conflict, no_admin, err, _ = self._apply_ips_for_domain(
                            other_ips,
                            snap,
                            existing_by_prefix,
                            created_prefixes,
                        )
                        self._site_statuses[other] = self._build_site_status(
                            other,
                            other_ips,
                            ok,
                            conflict,
                            no_admin,
                            err,
                        )

                combined = self._combined_domain_ips_locked(site_domain, self._clock())
                ok_count, conflict_count, no_admin, error_msg, added_ips = self._apply_ips_for_domain(
                    combined,
                    snap,
                    existing_by_prefix,
                    created_prefixes,
                )
                self._site_statuses[site_domain] = self._build_site_status(
                    site_domain,
                    combined,
                    ok_count,
                    conflict_count,
                    no_admin,
                    error_msg,
                )

                log_msg = f"Поддомен {host} → {site_domain}: {', '.join(sorted(new_ips))}"

        if log_msg:
            self._store.append_log("action", log_msg)

        if snap.local_ip:
            ips_for_reset = set(new_ips)
            reset_vpn = reset_tcp_connections(
                target_ips=ips_for_reset,
                exclude_local_ip=snap.local_ip,
                conn_provider=self._conn_provider,
                tcp_resetter=self._tcp_resetter,
            )
            if reset_vpn:
                self._store.append_log("action", f"Сброшено VPN-соединений для {host}: {reset_vpn}")

            # Follow-up reset catches sockets whose TCP handshake completed during route insertion.
            if self._conn_provider is psutil.net_connections:
                def _run_delayed_reset() -> None:
                    with self._lock:
                        self._pending_timers.discard(timer)
                        if self._closed:
                            return
                    reset_tcp_connections(
                        target_ips=ips_for_reset,
                        exclude_local_ip=snap.local_ip,
                        conn_provider=self._conn_provider,
                        tcp_resetter=self._tcp_resetter,
                    )

                timer = threading.Timer(0.15, _run_delayed_reset)
                timer.daemon = True
                with self._lock:
                    if not self._closed:
                        self._pending_timers.add(timer)
                        timer.start()

        return {
            "site": site_domain,
            "qname": host,
            "added": len(added_ips),
            "ips": sorted(new_ips, key=ipaddress.IPv4Address),
        }

    def sync_sites(
        self,
        sites: list[dict],
        *,
        force_resolve: bool = False,
        max_interval_sec: int = 300,
        due_only: bool = False,
        paused: bool | None = None,
    ) -> dict[str, object]:
        with self._sync_lock:
            with self._lock:
                if self._closed:
                    return {
                        "resolved": 0,
                        "added": 0,
                        "removed": 0,
                        "remaining": len(self._owned_routes),
                        "snapshot": self._last_snapshot,
                    }
            return self._sync_sites_serialized(
                sites,
                force_resolve=force_resolve,
                max_interval_sec=max_interval_sec,
                due_only=due_only,
                paused=paused,
            )

    def _sync_sites_serialized(
        self,
        sites: list[dict],
        *,
        force_resolve: bool = False,
        max_interval_sec: int = 300,
        due_only: bool = False,
        paused: bool | None = None,
    ) -> dict[str, object]:
        snap = self._backend.snapshot()
        active_sites = {
            s["domain"]: s
            for s in sites
            if s.get("enabled") and s.get("route") == "direct"
        }
        active_domains = set(active_sites)

        to_resolve: list[tuple[str, tuple[bool, tuple[str, ...]]]] = []
        with self._lock:
            self._last_snapshot = snap
            if paused is not None:
                self._paused = bool(paused)
            now = self._clock()

            for site in sites:
                domain = site["domain"]
                if not site.get("enabled"):
                    self._site_statuses[domain] = {"state": "disabled", "text": "Отключено", "ips": []}
                    self._clear_domain_issues(domain)
                elif site.get("route") != "direct":
                    self._site_statuses[domain] = {"state": "vpn", "text": "Через VPN", "ips": []}
                    self._clear_domain_issues(domain)

            for cache in (self._domain_ips, self._site_meta, self._domain_ttl_info, self._discovered_ips):
                for obsolete in list(cache):
                    if obsolete not in active_domains:
                        cache.pop(obsolete, None)
                        self._clear_domain_issues(obsolete)
            for stale_status in list(self._site_statuses):
                if stale_status not in {s["domain"] for s in sites}:
                    self._site_statuses.pop(stale_status, None)
                    self._clear_domain_issues(stale_status)

            if self._paused:
                for timer in list(self._pending_timers):
                    timer.cancel()
                self._pending_timers.clear()
                removed_ips = self._prune_unused_routes_locked(set())
                remaining = len(self._owned_routes)
                for domain in active_domains:
                    if remaining:
                        self._site_statuses[domain] = {
                            "state": "warn",
                            "text": "На паузе · часть маршрутов не удалена",
                            "ips": [],
                        }
                    else:
                        self._site_statuses[domain] = {"state": "paused", "text": "На паузе", "ips": []}
                early_res: dict[str, object] | None = {
                    "resolved": 0,
                    "added": 0,
                    "removed": len(removed_ips),
                    "remaining": remaining,
                    "snapshot": snap,
                }
            elif not active_domains:
                removed_ips = self._prune_unused_routes_locked(set())
                early_res = {
                    "resolved": 0,
                    "added": 0,
                    "removed": len(removed_ips),
                    "remaining": len(self._owned_routes),
                    "snapshot": snap,
                }
            elif snap.gateway is None or snap.interface_index is None or snap.interface_luid is None:
                msg = snap.error or "Физический шлюз не найден"
                for domain in active_domains:
                    self._site_statuses[domain] = {"state": "error", "text": msg, "ips": []}
                self._log_once("__gateway__", "warn", msg)
                removed_ips = self._prune_unused_routes_locked(set())
                early_res = {
                    "resolved": 0,
                    "added": 0,
                    "removed": len(removed_ips),
                    "remaining": len(self._owned_routes),
                    "snapshot": snap,
                }
            else:
                early_res = None
                self._logged_issues.pop("__gateway__", None)
                for domain in sorted(active_domains):
                    site_cfg = active_sites[domain]
                    meta = (
                        bool(site_cfg.get("include_subdomains", True)),
                        tuple(site_cfg.get("linked_domains") or ()),
                    )
                    prev_meta = self._site_meta.get(domain)
                    self._site_meta[domain] = meta
                    prev_ips = self._domain_ips.get(domain)
                    ttl_info = self._domain_ttl_info.get(domain)
                    is_expired = False
                    if due_only and ttl_info is not None:
                        resolved_at, raw_ttl = ttl_info
                        is_expired = (now - resolved_at) >= self._effective_ttl(raw_ttl, max_interval_sec)
                    if force_resolve or prev_ips is None or prev_meta != meta or is_expired:
                        to_resolve.append((domain, meta))

        if early_res is not None:
            self._reset_rollback_tcp(removed_ips, snap.local_ip)
            return early_res

        # Perform all network DNS lookups outside self._lock so diagnostics and UI never stall.
        resolved_bundles: dict[str, object] = {}
        if to_resolve:
            gw_arg = snap.gateway if self._gateway_dns_lookup is not None else None
            gw_fn = self._gateway_dns_lookup or query_dns_a

            def _lookup(item: tuple[str, tuple[bool, tuple[str, ...]]]):
                dom, meta = item
                return dom, resolve_domain_bundle(
                    dom,
                    gateway=gw_arg,
                    include_subdomains=meta[0],
                    linked_domains=meta[1],
                    gateway_dns_lookup=gw_fn,
                    system_lookup=self._resolver,
                )

            if len(to_resolve) == 1:
                dom, bundle = _lookup(to_resolve[0])
                resolved_bundles[dom] = bundle
            else:
                with ThreadPoolExecutor(max_workers=min(6, len(to_resolve))) as pool:
                    for dom, bundle in pool.map(_lookup, to_resolve):
                        resolved_bundles[dom] = bundle
            # Refresh snapshot after potentially slow DNS resolution so we never apply stale routes/gateway.
            snap = self._backend.snapshot()

        all_added_ips: set[str] = set()
        reset_candidate_ips: set[str] = set()
        removed_ips: set[str] = set()
        resolved_domains = 0

        with self._lock:
            self._last_snapshot = snap
            if self._closed or self._paused:
                return {
                    "resolved": 0,
                    "added": 0,
                    "removed": 0,
                    "remaining": len(self._owned_routes),
                    "snapshot": snap,
                }
            if snap.gateway is None or snap.interface_index is None or snap.interface_luid is None:
                msg = snap.error or "Физический шлюз не найден"
                for domain in active_domains:
                    self._site_statuses[domain] = {"state": "error", "text": msg, "ips": []}
                self._log_once("__gateway__", "warn", msg)
                removed_ips = self._prune_unused_routes_locked(set())
                remaining = len(self._owned_routes)
                gateway_lost = True
            else:
                gateway_lost = False
                now = self._clock()
                ignored = self._invalidate_changed_gateway_routes(snap)
                existing_by_prefix = self._existing_by_prefix(snap, ignored)

                needed_ips: set[str] = set()
                created_prefixes: set[str] = set()
                for domain in sorted(active_domains):
                    if domain not in self._site_meta:
                        continue
                    was_active = domain in self._domain_ips
                    if domain in resolved_bundles:
                        bundle = resolved_bundles[domain]
                        if getattr(bundle, "error", None) or not getattr(bundle, "ips", None):
                            err_text = getattr(bundle, "error", None) or f"Ошибка DNS для {domain}"
                            self._site_statuses[domain] = {"state": "error", "text": "Ошибка DNS", "ips": []}
                            self._log_once(f"dns:{domain}", "error", err_text)
                            # Drop cached addresses so routes and QUIC-assist state stay consistent.
                            self._domain_ips.pop(domain, None)
                            self._domain_ttl_info.pop(domain, None)
                            self._discovered_ips.pop(domain, None)
                            continue
                        prev_ips = self._domain_ips.get(domain)
                        ips = list(bundle.ips)
                        self._domain_ips[domain] = ips
                        self._domain_ttl_info[domain] = (now, bundle.min_ttl)
                        self._report_linked_domain_issues_locked(domain, bundle)
                        if prev_ips is not None and set(ips) != set(prev_ips):
                            self._store.append_log("action", f"DNS обновлён для {domain}: {len(ips)} IPv4")

                    if domain not in self._domain_ips:
                        continue

                    resolved_domains += 1
                    self._logged_issues.pop(f"dns:{domain}", None)

                    combined_ips = self._combined_domain_ips_locked(domain, now)
                    needed_ips.update(combined_ips)

                    ok_count, conflict_count, no_admin, error_msg, added_ips = self._apply_ips_for_domain(
                        combined_ips,
                        snap,
                        existing_by_prefix,
                        created_prefixes,
                    )
                    all_added_ips.update(added_ips)
                    reset_candidate_ips.update(added_ips)
                    # Also reset existing VPN sockets for newly enabled/updated sites even when a pre-existing /32 route matched.
                    if not was_active or domain in resolved_bundles:
                        reset_candidate_ips.update(combined_ips)
                    self._site_statuses[domain] = self._build_site_status(
                        domain,
                        combined_ips,
                        ok_count,
                        conflict_count,
                        no_admin,
                        error_msg,
                    )

                removed_ips = self._prune_unused_routes_locked(needed_ips)
                remaining = len(self._owned_routes)

        if gateway_lost:
            self._reset_rollback_tcp(removed_ips, snap.local_ip)
            return {
                "resolved": 0,
                "added": 0,
                "removed": len(removed_ips),
                "remaining": remaining,
                "snapshot": snap,
            }

        if reset_candidate_ips and snap.local_ip:
            reset_vpn = reset_tcp_connections(
                target_ips=reset_candidate_ips,
                exclude_local_ip=snap.local_ip,
                conn_provider=self._conn_provider,
                tcp_resetter=self._tcp_resetter,
            )
            if reset_vpn:
                self._store.append_log("action", f"Сброшено VPN-соединений для прямого маршрута: {reset_vpn}")

        self._reset_rollback_tcp(removed_ips, snap.local_ip)

        return {
            "resolved": resolved_domains,
            "added": len(all_added_ips),
            "removed": len(removed_ips),
            "remaining": remaining,
            "snapshot": snap,
        }

    def cleanup(self) -> int:
        with self._sync_lock:
            with self._lock:
                self._closed = True
                for timer in list(self._pending_timers):
                    timer.cancel()
                self._pending_timers.clear()
                local_ip = self._last_snapshot.local_ip if self._last_snapshot is not None else None
                removed_ips = self._prune_unused_routes_locked(set())
            self._reset_rollback_tcp(removed_ips, local_ip)
            return len(removed_ips)

    def _reset_rollback_tcp(self, removed_ips: set[str], local_ip: str | None) -> None:
        if removed_ips and local_ip:
            reset_direct = reset_tcp_connections(
                target_ips=removed_ips,
                match_local_ip=local_ip,
                conn_provider=self._conn_provider,
                tcp_resetter=self._tcp_resetter,
            )
            if reset_direct:
                self._store.append_log("action", f"Сброшено прямых соединений при откате на VPN: {reset_direct}")

    def _prune_unused_routes_locked(self, needed_ips: set[str]) -> set[str]:
        removed_ips: set[str] = set()
        for ip in list(self._owned_routes):
            if ip in needed_ips:
                continue
            luid, if_idx, gw = self._owned_routes[ip]
            try:
                self._backend.delete_host_route(luid, if_idx, ip, gw, BYPASSWAY_METRIC)
                self._owned_routes.pop(ip, None)
                removed_ips.add(ip)
            except PermissionError as exc:
                self._log_once(f"del:{ip}", "warn", str(exc))
            except OSError as exc:
                self._log_once(f"del:{ip}", "error", f"Ошибка удаления маршрута {ip}: {exc}")
        return removed_ips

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
            return {
                "state": "warn",
                "text": f"{ok_count}/{total} IPv4 · конфликт маршрута",
                "ips": ips,
                "conflict": True,
            }
        self._logged_issues.pop(f"route:{domain}", None)
        return {"state": "active", "text": f"{total} IPv4 · активен", "ips": ips}

    def _report_linked_domain_issues_locked(self, domain: str, bundle: object) -> None:
        host_errors = dict(getattr(bundle, "host_errors", ()) or ())
        prefix = f"linked:{domain}:"
        for host, reason in host_errors.items():
            self._log_once(f"{prefix}{host}", "warn", f"{domain}: связанный домен {host} не резолвится — {reason}")
        for key in [k for k in self._logged_issues if k.startswith(prefix) and k[len(prefix):] not in host_errors]:
            self._logged_issues.pop(key, None)

    def _clear_domain_issues(self, domain: str) -> None:
        self._logged_issues.pop(f"dns:{domain}", None)
        self._logged_issues.pop(f"route:{domain}", None)

    def _invalidate_changed_gateway_routes(self, snap: NetworkSnapshot) -> set[tuple[str, int, str]]:
        removed: set[tuple[str, int, str]] = set()
        stale = [
            ip
            for ip, (luid, if_idx, gw) in self._owned_routes.items()
            if luid != snap.interface_luid or if_idx != snap.interface_index or gw != snap.gateway
        ]
        for ip in stale:
            luid, if_idx, gw = self._owned_routes[ip]
            try:
                self._backend.delete_host_route(luid, if_idx, ip, gw, BYPASSWAY_METRIC)
            except (PermissionError, OSError) as exc:
                self._log_once(f"del:{ip}", "warn", f"Ошибка удаления устаревшего маршрута {ip}: {exc}")
                continue
            self._owned_routes.pop(ip, None)
            removed.add((f"{ip}/32", if_idx, gw))
        return removed

    @staticmethod
    def _existing_by_prefix(
        snap: NetworkSnapshot,
        ignored: set[tuple[str, int, str]],
    ) -> dict[str, list]:
        existing_by_prefix: dict[str, list] = {}
        for route in snap.routes:
            if (route.prefix, route.interface_index, route.next_hop) in ignored:
                continue
            existing_by_prefix.setdefault(route.prefix, []).append(route)
        return existing_by_prefix

    def _log_once(self, key: str, level: str, message: str) -> None:
        if self._logged_issues.get(key) == message:
            return
        self._logged_issues[key] = message
        self._store.append_log(level, message)


class DnsRefreshWorker:
    """Periodic background scheduler for TTL-aware DNS route refreshes."""

    def __init__(
        self,
        store: ConfigStore,
        routes: RouteManager,
        *,
        on_routes_updated: Callable[[], None] | None = None,
    ) -> None:
        self._store = store
        self._routes = routes
        self._on_routes_updated = on_routes_updated
        self._wakeup = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def set_on_routes_updated(self, callback: Callable[[], None] | None) -> None:
        self._on_routes_updated = callback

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
        failure_backoff = _MIN_WORKER_SLEEP_SECONDS
        last_error_msg: str | None = None
        while not self._stop.is_set():
            try:
                state = self._store.snapshot()
                dns_cfg = state["dns"]
                interval_sec = int(dns_cfg["interval_minutes"]) * 60
                if state.get("paused"):
                    wait_sec = float(interval_sec)
                else:
                    wait_sec = self._routes.next_refresh_delay(interval_sec) if dns_cfg["enabled"] else float(interval_sec)
                triggered = self._wakeup.wait(timeout=wait_sec)
                self._wakeup.clear()
                if self._stop.is_set():
                    return
                if triggered:
                    failure_backoff = _MIN_WORKER_SLEEP_SECONDS
                    continue
                state = self._store.snapshot()
                if state.get("paused") or not state["dns"]["enabled"]:
                    continue
                has_direct = any(s.get("enabled") and s.get("route") == "direct" for s in state["sites"])
                if has_direct:
                    summary = self._routes.refresh_due_sites(state["sites"], max_interval_sec=interval_sec)
                    if (summary.get("added") or summary.get("removed")) and self._on_routes_updated is not None:
                        self._on_routes_updated()
                failure_backoff = _MIN_WORKER_SLEEP_SECONDS
                last_error_msg = None
            except Exception as exc:
                msg = f"DnsRefreshWorker: сбой обновления ({type(exc).__name__}: {exc})"
                if msg != last_error_msg:
                    last_error_msg = msg
                    try:
                        self._store.append_log("warn", msg)
                    except Exception:
                        pass
                triggered = self._wakeup.wait(timeout=failure_backoff)
                self._wakeup.clear()
                if self._stop.is_set():
                    return
                failure_backoff = min(failure_backoff * 2.0, 120.0) if not triggered else _MIN_WORKER_SLEEP_SECONDS


class NetworkMonitor:
    """Debounced background detector for physical adapter, IP, gateway, and VPN changes."""

    def __init__(
        self,
        snapshot_provider: Callable[[], NetworkSnapshot],
        *,
        on_network_changed: Callable[[NetworkSnapshot], None] | None = None,
        poll_interval: float = 5.0,
        debounce_sec: float = 1.5,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._snapshot_provider = snapshot_provider
        self._on_network_changed = on_network_changed
        self._poll_interval = max(0.05, float(poll_interval))
        self._debounce_sec = max(0.0, float(debounce_sec))
        self._clock = clock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_sig: tuple | None = None
        self._pending_sig: tuple | None = None
        self._pending_snap: NetworkSnapshot | None = None
        self._pending_since: float = 0.0

    def set_on_network_changed(self, callback: Callable[[NetworkSnapshot], None] | None) -> None:
        self._on_network_changed = callback

    @staticmethod
    def _signature(snap: NetworkSnapshot) -> tuple:
        return (
            snap.interface_index,
            snap.interface_luid,
            snap.local_ip,
            snap.local_ip6,
            snap.gateway,
            snap.vpn_interfaces,
        )

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run_loop, name="BypassWayNetMonitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self._pending_sig = None
        self._pending_snap = None

    def check_once(self) -> bool:
        """Poll snapshot once; returns True if a debounced network change callback was fired."""
        if self._stop.is_set():
            return False
        try:
            snap = self._snapshot_provider()
        except Exception:
            return False

        if self._stop.is_set():
            return False

        sig = self._signature(snap)
        now = self._clock()

        if self._last_sig is None:
            self._last_sig = sig
            return False

        if sig == self._last_sig:
            self._pending_sig = None
            self._pending_snap = None
            return False

        if sig != self._pending_sig:
            self._pending_sig = sig
            self._pending_snap = snap
            self._pending_since = now
            if self._debounce_sec > 0.0:
                return False

        if (now - self._pending_since) < self._debounce_sec:
            return False

        self._last_sig = sig
        fired_snap = self._pending_snap or snap
        self._pending_sig = None
        self._pending_snap = None
        if self._stop.is_set():
            return False
        cb = self._on_network_changed
        if cb is not None:
            try:
                cb(fired_snap)
            except Exception:
                pass
        return True

    def _run_loop(self) -> None:
        while not self._stop.is_set():
            self.check_once()
            wait_sec = min(self._poll_interval, max(0.05, self._debounce_sec / 2.0)) if self._pending_sig is not None else self._poll_interval
            self._stop.wait(timeout=wait_sec)
