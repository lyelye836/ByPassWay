from __future__ import annotations

import ipaddress
import socket
import struct

import pytest

from bypassway.network import (
    DnsQueryResult,
    InterfaceInfo,
    NetworkSnapshot,
    RouteEntry,
    analyze_snapshot,
    parse_dns_a_response,
    parse_dns_packet_with_question,
    probe_windows_route,
    read_windows_snapshot,
    reset_tcp_connections,
    resolve_domain_bundle,
    resolve_ipv4,
    resolve_ipv6,
)


def test_analyze_snapshot_selects_physical_gateway_and_detects_vpn() -> None:
    interfaces = [
        InterfaceInfo(
            index=8,
            luid=800,
            name="Беспроводная сеть",
            description="Intel(R) Wireless-AC 9560",
            if_type=71,
            is_hardware=True,
            is_filter=False,
            is_up=True,
            ipv4_addresses=("192.168.1.90",),
        ),
        InterfaceInfo(
            index=11,
            luid=1100,
            name="Подключение по локальной сети 2",
            description="TAP-Windows Adapter V9 #2",
            if_type=53,
            is_hardware=False,
            is_filter=False,
            is_up=True,
            ipv4_addresses=("10.119.134.186",),
        ),
        InterfaceInfo(
            index=22,
            luid=2200,
            name="Подключение по локальной сети",
            description="TAP-Windows Adapter V9",
            if_type=53,
            is_hardware=False,
            is_filter=False,
            is_up=False,
        ),
        InterfaceInfo(
            index=4,
            luid=400,
            name="Ethernet 2",
            description="VirtualBox Host-Only Ethernet Adapter",
            if_type=6,
            is_hardware=False,
            is_filter=False,
            is_up=True,
            ipv4_addresses=("192.168.56.1",),
        ),
        InterfaceInfo(
            index=34,
            luid=3400,
            name="Filter",
            description="WFP LightWeight Filter",
            if_type=71,
            is_hardware=False,
            is_filter=True,
            is_up=True,
        ),
    ]
    routes = [
        RouteEntry(interface_index=11, interface_luid=1100, prefix="0.0.0.0/1", next_hop="10.119.128.1", metric=0),
        RouteEntry(interface_index=11, interface_luid=1100, prefix="128.0.0.0/1", next_hop="10.119.128.1", metric=0),
        RouteEntry(interface_index=8, interface_luid=800, prefix="0.0.0.0/0", next_hop="192.168.1.1", metric=0),
    ]

    snap = analyze_snapshot(interfaces, routes)
    assert snap.gateway == "192.168.1.1"
    assert snap.interface_index == 8
    assert snap.adapter_name == "Беспроводная сеть"
    assert snap.local_ip == "192.168.1.90"
    assert snap.vpn_interfaces == ("TAP-Windows Adapter V9 #2",)
    assert snap.vpn_status == "Обнаружен (TAP-Windows Adapter V9 #2)"
    assert snap.error is None


def test_analyze_snapshot_prefers_hardware_over_vpn_default_route() -> None:
    interfaces = [
        InterfaceInfo(8, 800, "Ethernet", "Realtek PCIe", 6, True, False, True, ("192.168.0.10",)),
        InterfaceInfo(15, 1500, "WireGuard", "WireGuard Tunnel", 53, False, False, True, ("10.0.0.2",)),
    ]
    routes = [
        RouteEntry(15, 1500, "0.0.0.0/0", "10.0.0.1", metric=0),
        RouteEntry(8, 800, "0.0.0.0/0", "192.168.0.1", metric=25),
    ]

    snap = analyze_snapshot(interfaces, routes)
    assert snap.gateway == "192.168.0.1"
    assert snap.interface_index == 8
    assert snap.vpn_interfaces == ("WireGuard Tunnel",)


def test_analyze_snapshot_reports_missing_gateway() -> None:
    interfaces = [
        InterfaceInfo(8, 800, "Ethernet", "Realtek PCIe", 6, True, False, False),
    ]
    snap = analyze_snapshot(interfaces, [])
    assert snap.gateway is None
    assert snap.error is not None


def test_resolve_ipv4_filters_non_global_and_deduplicates() -> None:
    def fake_lookup(host, port, family, socktype):
        assert host == "example.com"
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.168.1.1", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("1.1.1.1", 0)),
        ]

    assert resolve_ipv4("example.com", lookup=fake_lookup) == ["1.1.1.1", "93.184.216.34"]


def test_resolve_ipv4_raises_when_empty_or_dns_fails() -> None:
    with pytest.raises(ValueError):
        resolve_ipv4(
            "internal.local",
            lookup=lambda *args: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("10.0.0.1", 0))],
        )

    def failing(*args):
        raise socket.gaierror("Name not resolved")

    with pytest.raises(ValueError):
        resolve_ipv4("bad.example", lookup=failing)


def test_read_windows_snapshot_live_readonly() -> None:
    snap = read_windows_snapshot()
    assert isinstance(snap, NetworkSnapshot)
    assert snap.vpn_status


def test_parse_dns_a_response_extracts_cname_ip_and_ttl() -> None:
    txid = 0x4321
    qname = b"\x03www\x07example\x03com\x00"
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 2, 0, 0)
    question = qname + struct.pack("!HH", 1, 1)
    # Answer 1: CNAME -> example.com (compressed pointer to offset 16 = 0xC010)
    ans1 = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 180, 2) + b"\xc0\x10"
    # Answer 2: A -> 93.184.216.34 with TTL 90
    ans2 = b"\xc0\x10" + struct.pack("!HHIH", 1, 1, 90, 4) + ipaddress.IPv4Address("93.184.216.34").packed

    parsed = parse_dns_a_response(header + question + ans1 + ans2, txid)
    assert parsed.ips == ("93.184.216.34",)
    assert parsed.cnames == ("example.com",)
    assert parsed.min_ttl == 90
    assert parsed.error is None


def test_resolve_ipv6_filters_non_global() -> None:
    def fake_lookup(host, port, family, socktype):
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("::1", 0, 0, 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("fe80::1", 0, 0, 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
        ]

    assert resolve_ipv6("example.com", lookup=fake_lookup) == ["2606:2800:220:1:248:1893:25c8:1946"]


def test_probe_windows_route_live_readonly() -> None:
    best_if, src_ip = probe_windows_route("1.1.1.1")
    assert best_if is None or isinstance(best_if, int)
    assert src_ip is None or isinstance(src_ip, str)


def test_parse_dns_packet_with_question_extracts_qname_and_ignores_queries() -> None:
    qname = b"\x03api\x06lamoda\x02ru\x00"
    question = qname + struct.pack("!HH", 1, 1)
    # Query packet (QR=0) must be ignored.
    query_pkt = struct.pack("!HHHHHH", 0x1122, 0x0100, 1, 0, 0, 0) + question
    assert parse_dns_packet_with_question(query_pkt) is None

    # Response packet (QR=1) returns qname and A records.
    resp_hdr = struct.pack("!HHHHHH", 0x1122, 0x8180, 1, 1, 0, 0)
    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 45, 4) + ipaddress.IPv4Address("155.212.235.28").packed
    parsed = parse_dns_packet_with_question(resp_hdr + question + ans)
    assert parsed is not None
    parsed_qname, res = parsed
    assert parsed_qname == "api.lamoda.ru"
    assert res.ips == ("155.212.235.28",)
    assert res.min_ttl == 45


def test_resolve_domain_bundle_merges_gateway_system_www_and_linked() -> None:
    def gw_lookup(host: str, server: str) -> DnsQueryResult:
        mapping = {
            "2ip.ru": DnsQueryResult(("188.40.167.81",), ("edge.2ip.io",), 120),
            "www.2ip.ru": DnsQueryResult((), (), None, "DNS вернул код ошибки 3"),
            "2ip.io": DnsQueryResult(("188.40.167.82",), (), 60),
        }
        return mapping.get(host, DnsQueryResult((), (), None, "not found"))

    def sys_lookup(host: str) -> list[str]:
        if host == "2ip.ru":
            return ["188.40.167.81", "188.40.167.83"]
        raise ValueError("NXDOMAIN")

    bundle = resolve_domain_bundle(
        "2ip.ru",
        gateway="192.168.1.1",
        include_subdomains=True,
        linked_domains=["2ip.io"],
        gateway_dns_lookup=gw_lookup,
        system_lookup=sys_lookup,
    )
    assert bundle.error is None
    assert bundle.ips == ("188.40.167.81", "188.40.167.82", "188.40.167.83")
    assert bundle.cnames == ("edge.2ip.io",)
    assert bundle.min_ttl == 60
    assert bundle.hosts == ("2ip.ru", "www.2ip.ru", "2ip.io", "www.2ip.io")
    assert bundle.host_errors == ()


def test_resolve_domain_bundle_records_only_linked_domain_failures() -> None:
    def gw_lookup(host: str, server: str) -> DnsQueryResult:
        if host == "2ip.ru":
            return DnsQueryResult(("188.40.167.81",), (), 120)
        return DnsQueryResult((), (), None, "not found")

    def sys_lookup(host: str) -> list[str]:
        if host == "2ip.ru":
            return ["188.40.167.81"]
        raise ValueError("NXDOMAIN")

    bundle = resolve_domain_bundle(
        "2ip.ru",
        gateway="192.168.1.1",
        include_subdomains=False,
        linked_domains=["2ip.io", "www.2ip.io"],
        gateway_dns_lookup=gw_lookup,
        system_lookup=sys_lookup,
    )
    assert bundle.error is None
    assert bundle.ips == ("188.40.167.81",)
    assert bundle.host_errors == (("2ip.io", "not found"), ("www.2ip.io", "not found"))

    # A resolved linked domain whose synthetic www host fails must not be reported.
    def gw_lookup_partial(host: str, server: str) -> DnsQueryResult:
        mapping = {
            "2ip.ru": DnsQueryResult(("188.40.167.81",), (), 120),
            "2ip.io": DnsQueryResult(("188.40.167.82",), (), 120),
        }
        return mapping.get(host, DnsQueryResult((), (), None, "not found"))

    partial = resolve_domain_bundle(
        "2ip.ru",
        gateway="192.168.1.1",
        include_subdomains=True,
        linked_domains=["2ip.io"],
        gateway_dns_lookup=gw_lookup_partial,
        system_lookup=lambda host: [],
    )
    assert partial.error is None
    assert "188.40.167.82" in partial.ips
    assert partial.host_errors == ()


def test_reset_tcp_connections_filters_by_ips_local_and_pid() -> None:
    from types import SimpleNamespace
    import psutil

    conns = [
        SimpleNamespace(
            status=psutil.CONN_ESTABLISHED,
            pid=10,
            family=socket.AF_INET,
            laddr=SimpleNamespace(ip="10.119.134.186", port=50001),
            raddr=SimpleNamespace(ip="188.40.167.81", port=443),
        ),
        SimpleNamespace(
            status=psutil.CONN_ESTABLISHED,
            pid=10,
            family=socket.AF_INET,
            laddr=SimpleNamespace(ip="192.168.1.90", port=50002),
            raddr=SimpleNamespace(ip="188.40.167.81", port=443),
        ),
        SimpleNamespace(
            status=psutil.CONN_ESTABLISHED,
            pid=20,
            family=socket.AF_INET,
            laddr=SimpleNamespace(ip="10.119.134.186", port=50003),
            raddr=SimpleNamespace(ip="127.0.0.1", port=8080),
        ),
    ]

    vpn_resets: list[tuple[str, int, str, int]] = []
    n_vpn = reset_tcp_connections(
        target_ips={"188.40.167.81"},
        exclude_local_ip="192.168.1.90",
        conn_provider=lambda kind="tcp": conns,
        tcp_resetter=lambda *args: vpn_resets.append(args) or True,
    )
    assert n_vpn == 1
    assert vpn_resets == [("10.119.134.186", 50001, "188.40.167.81", 443)]

    direct_resets: list[tuple[str, int, str, int]] = []
    n_direct = reset_tcp_connections(
        target_ips={"188.40.167.81"},
        match_local_ip="192.168.1.90",
        conn_provider=lambda kind="tcp": conns,
        tcp_resetter=lambda *args: direct_resets.append(args) or True,
    )
    assert n_direct == 1
    assert direct_resets == [("192.168.1.90", 50002, "188.40.167.81", 443)]


def test_query_dns_a_connects_to_target_server(monkeypatch) -> None:
    from bypassway import network

    connected: list[tuple[str, int]] = []
    sent: list[bytes] = []

    class _FakeUdpSock:
        def settimeout(self, t: float) -> None:
            pass

        def connect(self, addr: tuple[str, int]) -> None:
            connected.append(addr)

        def send(self, data: bytes) -> int:
            sent.append(data)
            return len(data)

        def recv(self, size: int) -> bytes:
            txid = struct.unpack("!H", sent[-1][:2])[0]
            qname = b"\x07example\x03com\x00"
            hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
            q = qname + struct.pack("!HH", 1, 1)
            ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ipaddress.IPv4Address("93.184.216.34").packed
            return hdr + q + ans

        def close(self) -> None:
            pass

    monkeypatch.setattr(network.socket, "socket", lambda *a, **kw: _FakeUdpSock())
    res = network.query_dns_a("example.com", "192.168.1.1")
    assert connected == [("192.168.1.1", 53)]
    assert res.ips == ("93.184.216.34",)


def test_read_dns_name_rejects_out_of_bounds_pointer_and_loop() -> None:
    import pytest
    from bypassway.network import _read_dns_name

    # Compression pointer pointing past end of packet (0xC0FF in a 16-byte packet).
    bad_oob = b"\x00" * 12 + b"\xc0\xff\x00\x00"
    with pytest.raises(ValueError):
        _read_dns_name(bad_oob, 12)

    # Self-referential pointer loop at offset 12 (0xC00C).
    bad_loop = b"\x00" * 12 + b"\xc0\x0c"
    with pytest.raises(ValueError):
        _read_dns_name(bad_loop, 12)
