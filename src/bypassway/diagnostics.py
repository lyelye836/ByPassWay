from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import socket
from typing import Callable

import psutil

from bypassway.network import (
    NetworkSnapshot,
    RouteEntry,
    probe_windows_route,
    query_dns_a,
    resolve_ipv4,
    resolve_ipv6,
)
from bypassway.routes import RouteManager


def match_longest_ipv4_route(
    ip_str: str,
    routes: tuple[RouteEntry, ...],
    *,
    preferred_if_index: int | None = None,
) -> RouteEntry | None:
    target = ipaddress.IPv4Address(ip_str)
    best: tuple[int, int, int, RouteEntry] | None = None

    for route in routes:
        try:
            net = ipaddress.IPv4Network(route.prefix, strict=False)
        except ValueError:
            continue
        if target not in net:
            continue
        # Prefer longest prefix, then lower metric, then the OS-selected interface if known.
        if_penalty = 0 if preferred_if_index is None or route.interface_index == preferred_if_index else 1
        key = (-net.prefixlen, route.metric, if_penalty, route.interface_index)
        if best is None or key < best[:3] + (best[3].interface_index,):
            best = (key[0], key[1], key[2], route)

    return best[3] if best is not None else None


def find_external_host_routes(
    snap: NetworkSnapshot,
    owned_ips: set[str],
) -> list[dict[str, object]]:
    """Return active non-BypassWay /32 routes pointing to public IPv4 targets."""
    by_if = {iface.index: (iface.name or iface.description) for iface in snap.interfaces}
    result: list[dict[str, object]] = []
    for route in snap.routes:
        if not route.prefix.endswith("/32") or route.next_hop == "0.0.0.0":
            continue
        ip_str = route.prefix[:-3]
        try:
            if not ipaddress.IPv4Address(ip_str).is_global:
                continue
        except ValueError:
            continue
        if ip_str in owned_ips:
            continue
        result.append(
            {
                "prefix": route.prefix,
                "gateway": route.next_hop,
                "interface_index": route.interface_index,
                "interface_name": by_if.get(route.interface_index, f"if #{route.interface_index}"),
                "metric": route.metric,
                "points_to_physical": (
                    route.interface_index == snap.interface_index and route.next_hop == snap.gateway
                ),
            }
        )
    return sorted(result, key=lambda item: (not item["points_to_physical"], item["prefix"]))


def inspect_active_tcp_to_ips(
    target_ips: set[str],
    physical_ip: str | None,
    *,
    conn_provider: Callable[..., list] = psutil.net_connections,
    pid_name_resolver: Callable[[int], str] | None = None,
) -> list[dict[str, object]]:
    if not target_ips:
        return []

    def default_name(pid: int) -> str:
        try:
            exe = psutil.Process(pid).exe()
            return Path(exe).name if exe else f"PID {pid}"
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return f"PID {pid}"

    name_fn = pid_name_resolver or default_name
    pid_cache: dict[int, str] = {}
    items: list[dict[str, object]] = []

    try:
        conns = conn_provider(kind="tcp")
    except (psutil.AccessDenied, OSError):
        return items

    for conn in conns:
        if not conn.laddr or not conn.raddr:
            continue
        remote_ip = str(conn.raddr.ip)
        if remote_ip not in target_ips:
            continue
        local_ip = str(conn.laddr.ip)
        pid = int(conn.pid) if conn.pid else 0
        if pid not in pid_cache:
            pid_cache[pid] = name_fn(pid) if pid else "system"
        is_direct = bool(physical_ip and local_ip == physical_ip)
        items.append(
            {
                "process": pid_cache[pid],
                "pid": pid,
                "local": f"{local_ip}:{conn.laddr.port}",
                "remote": f"{remote_ip}:{conn.raddr.port}",
                "status": str(conn.status),
                "path": "direct" if is_direct else "vpn",
            }
        )
    return items


def diagnose_domain(
    domain: str,
    routes_manager: RouteManager,
    *,
    ipv4_resolver: Callable[[str], list[str]] = resolve_ipv4,
    ipv6_resolver: Callable[[str], list[str]] = resolve_ipv6,
    gateway_dns_lookup: Callable[[str, str], object] = query_dns_a,
    route_prober: Callable[[str, int], tuple[int | None, str | None]] = probe_windows_route,
    conn_provider: Callable[..., list] = psutil.net_connections,
) -> dict[str, object]:
    snap = routes_manager.refresh_snapshot()
    owned_ips = routes_manager.owned_ips()
    by_if = {iface.index: (iface.name or iface.description) for iface in snap.interfaces}

    sys_v4: list[str] = []
    sys_v4_error: str | None = None
    try:
        sys_v4 = ipv4_resolver(domain)
    except ValueError as exc:
        sys_v4_error = str(exc)

    sys_v6 = ipv6_resolver(domain)

    gw_v4: list[str] = []
    gw_cnames: list[str] = []
    gw_ttl: int | None = None
    gw_error: str | None = None
    if snap.gateway:
        gw_res = gateway_dns_lookup(domain, snap.gateway)
        gw_v4 = list(getattr(gw_res, "ips", ()))
        gw_cnames = list(getattr(gw_res, "cnames", ()))
        gw_ttl = getattr(gw_res, "min_ttl", None)
        gw_error = getattr(gw_res, "error", None)

    extra_ips = routes_manager.site_statuses().get(domain, {}).get("ips") or ()
    all_v4 = sorted(set(sys_v4) | set(gw_v4) | set(extra_ips), key=ipaddress.IPv4Address)
    ip_probes: list[dict[str, object]] = []
    conflicts: list[dict[str, object]] = []

    for ip in all_v4:
        best_if, src_ip = route_prober(ip, 443)
        matched = match_longest_ipv4_route(ip, snap.routes, preferred_if_index=best_if)
        prefix = f"{ip}/32"
        host_routes = [r for r in snap.routes if r.prefix == prefix]

        is_direct = bool(
            snap.interface_index is not None
            and snap.local_ip is not None
            and best_if == snap.interface_index
            and src_ip == snap.local_ip
        )
        if ip in owned_ips and is_direct:
            ownership = "bypassway"
        elif is_direct and any(r.interface_index == snap.interface_index and r.next_hop == snap.gateway for r in host_routes):
            ownership = "external_direct"
        elif is_direct:
            ownership = "direct"
        else:
            ownership = "vpn"

        for hr in host_routes:
            if hr.interface_index != snap.interface_index or hr.next_hop != snap.gateway:
                conflicts.append(
                    {
                        "prefix": hr.prefix,
                        "interface": by_if.get(hr.interface_index, f"if #{hr.interface_index}"),
                        "gateway": hr.next_hop,
                        "metric": hr.metric,
                        "kind": "competing",
                    }
                )
            elif ip not in owned_ips:
                conflicts.append(
                    {
                        "prefix": hr.prefix,
                        "interface": by_if.get(hr.interface_index, f"if #{hr.interface_index}"),
                        "gateway": hr.next_hop,
                        "metric": hr.metric,
                        "kind": "external_direct",
                    }
                )

        ip_probes.append(
            {
                "ip": ip,
                "family": 4,
                "in_system_dns": ip in sys_v4,
                "in_gateway_dns": ip in gw_v4,
                "interface": by_if.get(best_if, f"if #{best_if}") if best_if is not None else "—",
                "source_ip": src_ip or "—",
                "route": f"{matched.prefix} → {matched.next_hop} (метрика {matched.metric})" if matched else "—",
                "path": "direct" if is_direct else "vpn",
                "ownership": ownership,
            }
        )

    for ip6 in sys_v6:
        best_if6, src_ip6 = route_prober(ip6, 443)
        is_direct6 = bool(
            snap.interface_index is not None
            and snap.local_ip6 is not None
            and best_if6 == snap.interface_index
            and src_ip6 == snap.local_ip6
        )
        ip_probes.append(
            {
                "ip": ip6,
                "family": 6,
                "in_system_dns": True,
                "in_gateway_dns": False,
                "interface": by_if.get(best_if6, f"if #{best_if6}") if best_if6 is not None else "—",
                "source_ip": src_ip6 or "—",
                "route": "IPv6 маршрут",
                "path": "direct" if is_direct6 else "vpn",
                "ownership": "direct" if is_direct6 else "vpn",
            }
        )

    active_conns = inspect_active_tcp_to_ips(set(all_v4) | set(sys_v6), snap.local_ip, conn_provider=conn_provider)

    warnings: list[str] = []
    if sys_v4_error:
        warnings.append(sys_v4_error)
    if gw_v4 and sys_v4 and set(gw_v4) != set(sys_v4):
        warnings.append(
            "Системный DNS и DNS роутера вернули разные IPv4 (возможен Geo-DNS через VPN или DoH в браузере)."
        )
    if sys_v6 and not snap.local_ip6:
        warnings.append("Домен имеет IPv6 (AAAA), но на физическом адаптере нет IPv6 — возможна утечка через VPN по IPv6.")
    if any(c["kind"] == "competing" for c in conflicts):
        warnings.append("Обнаружен конкурирующий /32 маршрут через другой шлюз или интерфейс.")
    if any(c["kind"] == "external_direct" for c in conflicts):
        warnings.append("Часть IP уже маршрутизируется напрямую сторонним правилом (не BypassWay).")
    if any(conn["path"] == "vpn" for conn in active_conns):
        warnings.append("Есть открытые TCP-соединения через VPN — существующие вкладки не переключатся без сброса.")

    v4_probes = [p for p in ip_probes if p["family"] == 4]
    if snap.gateway is None:
        verdict = {"state": "error", "text": snap.error or "Физический шлюз не найден"}
    elif not v4_probes:
        verdict = {"state": "error", "text": "DNS не вернул публичных IPv4-адресов"}
    elif all(p["path"] == "direct" for p in v4_probes) and not warnings:
        verdict = {"state": "active", "text": f"Трафик идёт напрямую через {snap.adapter_name} ({snap.local_ip})"}
    elif all(p["path"] == "direct" for p in v4_probes):
        verdict = {"state": "warn", "text": "Новые IPv4-подключения идут напрямую, но есть предупреждения"}
    elif any(p["path"] == "direct" for p in v4_probes):
        verdict = {"state": "warn", "text": "Часть адресов идёт напрямую, часть — через VPN"}
    else:
        verdict = {"state": "warn", "text": "Фактический маршрут для этого домена сейчас идёт через VPN"}

    return {
        "domain": domain,
        "verdict": verdict,
        "dns": {
            "system_ipv4": sys_v4,
            "system_ipv4_error": sys_v4_error,
            "gateway_server": snap.gateway or "—",
            "gateway_ipv4": gw_v4,
            "gateway_cnames": gw_cnames,
            "gateway_ttl": gw_ttl,
            "gateway_error": gw_error if not gw_v4 else None,
            "system_ipv6": sys_v6,
            "physical_has_ipv6": bool(snap.local_ip6),
        },
        "probes": ip_probes,
        "conflicts": conflicts,
        "active_connections": active_conns,
        "warnings": warnings,
    }
