from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from bypassway.config import ConfigStore
from bypassway.diagnostics import (
    diagnose_domain,
    find_external_host_routes,
    inspect_active_tcp_to_ips,
    match_longest_ipv4_route,
)
from bypassway.network import DnsQueryResult, InterfaceInfo, NetworkSnapshot, RouteEntry
from bypassway.routes import BYPASSWAY_METRIC, RouteManager


class _DiagBackend:
    def __init__(self, snapshot: NetworkSnapshot) -> None:
        self._snapshot = snapshot

    def snapshot(self) -> NetworkSnapshot:
        return self._snapshot

    def add_host_route(self, interface_luid: int, interface_index: int, ip: str, gateway: str, metric: int = BYPASSWAY_METRIC) -> None:
        return None

    def delete_host_route(self, interface_luid: int, interface_index: int, ip: str, gateway: str, metric: int = BYPASSWAY_METRIC) -> None:
        return None


def _snapshot(extra_routes: tuple[RouteEntry, ...] = (), local_ip6: str | None = None) -> NetworkSnapshot:
    interfaces = (
        InterfaceInfo(8, 800, "Wi-Fi", "Intel Wireless", 71, True, False, True, ("192.168.1.90",)),
        InterfaceInfo(11, 1100, "VPN", "TAP-Windows", 53, False, False, True, ("10.119.134.186",)),
    )
    base_routes = (
        RouteEntry(8, 800, "0.0.0.0/0", "192.168.1.1", metric=0),
        RouteEntry(11, 1100, "0.0.0.0/1", "10.119.128.1", metric=0),
        RouteEntry(11, 1100, "128.0.0.0/1", "10.119.128.1", metric=0),
    )
    return NetworkSnapshot(
        gateway="192.168.1.1",
        interface_index=8,
        interface_luid=800,
        adapter_name="Wi-Fi",
        local_ip="192.168.1.90",
        local_ip6=local_ip6,
        vpn_interfaces=("TAP-Windows",),
        vpn_status="Обнаружен (TAP-Windows)",
        routes=base_routes + extra_routes,
        interfaces=interfaces,
    )


def test_match_longest_ipv4_route_prefers_host_route() -> None:
    snap = _snapshot((RouteEntry(8, 800, "188.40.167.82/32", "192.168.1.1", metric=55),))
    matched_direct = match_longest_ipv4_route("188.40.167.82", snap.routes)
    assert matched_direct is not None
    assert matched_direct.prefix == "188.40.167.82/32"

    matched_vpn = match_longest_ipv4_route("91.221.165.156", snap.routes)
    assert matched_vpn is not None
    assert matched_vpn.prefix == "0.0.0.0/1"


def test_find_external_host_routes_skips_owned_and_private() -> None:
    snap = _snapshot(
        (
            RouteEntry(8, 800, "188.40.167.82/32", "192.168.1.1", metric=55),
            RouteEntry(8, 800, "95.181.182.182/32", "192.168.1.1", metric=42),
            RouteEntry(8, 800, "192.168.1.255/32", "0.0.0.0", metric=256),
        )
    )
    ext = find_external_host_routes(snap, owned_ips={"188.40.167.82"})
    assert len(ext) == 1
    assert ext[0]["prefix"] == "95.181.182.182/32"
    assert ext[0]["points_to_physical"] is True


def test_diagnose_domain_detects_dns_mismatch_ipv6_leak_and_vpn_tcp(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    snap = _snapshot(
        (
            RouteEntry(8, 800, "188.40.167.82/32", "192.168.1.1", metric=55),
            RouteEntry(8, 800, "95.181.182.182/32", "192.168.1.1", metric=42),
        )
    )
    routes = RouteManager(store, backend=_DiagBackend(snap), resolver=lambda d: ["188.40.167.82"])
    store.add_sites(["2ip.ru"], "direct")
    routes.sync_sites(store.snapshot()["sites"])

    fake_conns = [
        SimpleNamespace(
            pid=1234,
            laddr=SimpleNamespace(ip="10.119.134.186", port=51234),
            raddr=SimpleNamespace(ip="188.40.167.82", port=443),
            status="ESTABLISHED",
        )
    ]

    report = diagnose_domain(
        "2ip.ru",
        routes,
        ipv4_resolver=lambda d: ["188.40.167.82"],
        ipv6_resolver=lambda d: ["2a01:4f8:1234::1"],
        gateway_dns_lookup=lambda d, gw: DnsQueryResult(("188.40.167.81",), ("2ip.io",), 120),
        route_prober=lambda ip, port: (8, "192.168.1.90") if ip == "188.40.167.82" else (11, "10.119.134.186"),
        conn_provider=lambda kind="tcp": fake_conns,
    )

    assert report["verdict"]["state"] == "warn"
    assert report["dns"]["gateway_ttl"] == 120
    assert report["dns"]["gateway_cnames"] == ["2ip.io"]
    assert len(report["active_connections"]) == 1
    assert report["active_connections"][0]["path"] == "vpn"
    warns = " ".join(report["warnings"])
    assert "IPv6" in warns
    assert "DNS" in warns
    assert "TCP-соединения через VPN" in warns


def test_diagnose_domain_clean_direct(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    snap = _snapshot((RouteEntry(8, 800, "77.88.55.88/32", "192.168.1.1", metric=55),))
    routes = RouteManager(store, backend=_DiagBackend(snap), resolver=lambda d: ["77.88.55.88"])
    store.add_sites(["ya.ru"], "direct")
    routes.sync_sites(store.snapshot()["sites"])
    # Mark IP as owned for external vs owned distinction.
    routes._owned_routes["77.88.55.88"] = (800, 8, "192.168.1.1")

    report = diagnose_domain(
        "ya.ru",
        routes,
        ipv4_resolver=lambda d: ["77.88.55.88"],
        ipv6_resolver=lambda d: [],
        gateway_dns_lookup=lambda d, gw: DnsQueryResult(("77.88.55.88",), (), 300),
        route_prober=lambda ip, port: (8, "192.168.1.90"),
        conn_provider=lambda kind="tcp": [],
    )
    assert report["verdict"]["state"] == "active"
    assert report["warnings"] == []
    assert report["probes"][0]["ownership"] == "bypassway"


def test_inspect_active_tcp_to_ips_identifies_direct_vs_vpn() -> None:
    conns = [
        SimpleNamespace(
            pid=10,
            laddr=SimpleNamespace(ip="192.168.1.90", port=1001),
            raddr=SimpleNamespace(ip="1.1.1.1", port=443),
            status="ESTABLISHED",
        ),
        SimpleNamespace(
            pid=20,
            laddr=SimpleNamespace(ip="10.119.134.186", port=1002),
            raddr=SimpleNamespace(ip="1.1.1.1", port=443),
            status="ESTABLISHED",
        ),
    ]
    rows = inspect_active_tcp_to_ips(
        {"1.1.1.1"},
        "192.168.1.90",
        conn_provider=lambda kind="tcp": conns,
        pid_name_resolver=lambda pid: f"app{pid}.exe",
    )
    assert [(r["process"], r["path"]) for r in rows] == [("app10.exe", "direct"), ("app20.exe", "vpn")]


def test_diagnose_domain_populates_competing_and_external_conflicts(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    snap = _snapshot(
        (
            RouteEntry(11, 1100, "95.181.182.181/32", "10.119.134.1", metric=5),
            RouteEntry(8, 800, "95.181.182.182/32", "192.168.1.1", metric=40),
        )
    )
    routes = RouteManager(store, backend=_DiagBackend(snap), resolver=lambda d: [])
    report = diagnose_domain(
        "example.com",
        routes,
        ipv4_resolver=lambda d: ["95.181.182.181", "95.181.182.182"],
        ipv6_resolver=lambda d: [],
        gateway_dns_lookup=lambda d, gw: DnsQueryResult(("95.181.182.181", "95.181.182.182"), (), 60),
        route_prober=lambda ip, port: (11, "10.119.134.186") if ip.endswith("181") else (8, "192.168.1.90"),
        conn_provider=lambda kind="tcp": [],
    )
    kinds = {c["prefix"]: c["kind"] for c in report["conflicts"]}
    assert kinds == {
        "95.181.182.181/32": "competing",
        "95.181.182.182/32": "external_direct",
    }
