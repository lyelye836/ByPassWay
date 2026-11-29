from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import struct
import socket

import psutil
import pydivert
from pydivert.consts import Direction, Protocol

from bypassway.config import ConfigStore
from bypassway.network import NetworkSnapshot
from bypassway.packet_engine import (
    PacketEngine,
    _build_ipv4_icmp_port_unreachable,
    _build_ipv6_tcp_rst,
    build_network_filter,
    build_site_assist_filter,
)


class _FakeHandle:
    def __init__(self, fail_open: Exception | None = None) -> None:
        self.fail_open = fail_open
        self.opened = False
        self.closed = False
        self.sent: list[tuple[pydivert.Packet, bool]] = []

    def open(self) -> None:
        if self.fail_open is not None:
            raise self.fail_open
        self.opened = True

    def close(self) -> None:
        self.closed = True
        self.opened = False

    def recv(self):
        raise OSError("closed")

    def send(self, packet: pydivert.Packet, recalculate_checksum: bool = True) -> int:
        self.sent.append((packet, recalculate_checksum))
        return len(packet.raw)


def _ipv4_tcp_packet(src: str, dst: str, sport: int, dport: int, direction: Direction = Direction.OUTBOUND) -> pydivert.Packet:
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        1,
        0,
        64,
        int(Protocol.TCP),
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    tcp_hdr = struct.pack("!HHIIHHHH", sport, dport, 100, 0, (5 << 12) | 0x02, 65535, 0, 0)
    return pydivert.Packet(ip_hdr + tcp_hdr, interface=(11, 0), direction=direction)


def _ipv4_udp_packet(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    payload: bytes = b"hello",
    *,
    direction: Direction = Direction.OUTBOUND,
    ident: int = 1,
    frag_off: int = 0,
    mf: bool = False,
) -> pydivert.Packet:
    flags_frag = ((1 if mf else 0) << 13) | (frag_off & 0x1FFF)
    udp_len = 8 + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + udp_len,
        ident,
        flags_frag,
        64,
        int(Protocol.UDP),
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0)
    return pydivert.Packet(ip_hdr + udp_hdr + payload, interface=(11, 0), direction=direction)


def _ipv6_syn_packet(src: str, dst: str, sport: int, dport: int) -> pydivert.Packet:
    ip6_hdr = struct.pack(
        "!IHBB16s16s",
        6 << 28,
        20,
        int(Protocol.TCP),
        64,
        socket.inet_pton(socket.AF_INET6, src),
        socket.inet_pton(socket.AF_INET6, dst),
    )
    tcp_hdr = struct.pack("!HHIIHHHH", sport, dport, 42, 0, (5 << 12) | 0x02, 65535, 0, 0)
    return pydivert.Packet(ip6_hdr + tcp_hdr, interface=(11, 0), direction=Direction.OUTBOUND)


def _snapshot(local_ip6: str | None = None) -> NetworkSnapshot:
    return NetworkSnapshot(
        gateway="192.168.1.1",
        interface_index=8,
        interface_luid=800,
        adapter_name="Wi-Fi",
        local_ip="192.168.1.90",
        local_ip6=local_ip6,
        vpn_interfaces=("TAP-Windows",),
        vpn_status="Обнаружен (TAP-Windows)",
        routes=(),
    )


def test_build_network_filter_validates_with_windivert() -> None:
    expr4 = build_network_filter("192.168.1.90")
    ok4, _, err4 = pydivert.WinDivert.check_filter(expr4)
    assert ok4, err4

    expr6 = build_network_filter("192.168.1.90", "2001:db8::1")
    ok6, _, err6 = pydivert.WinDivert.check_filter(expr6)
    assert ok6, err6


def test_packet_engine_translates_outbound_and_restores_inbound(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    handles: list[_FakeHandle] = []

    def factory(*args, **kwargs):
        h = _FakeHandle()
        handles.append(h)
        return h

    exe_path = r"C:\Apps\browser.exe"
    engine = PacketEngine(
        store,
        divert_factory=factory,
        conn_provider=lambda kind="inet": [],
        pid_exe_resolver=lambda pid: exe_path if pid == 101 else None,
    )
    engine.sync_apps(
        [{"name": "Browser", "executable": "browser.exe", "path": exe_path, "route": "direct", "enabled": True}],
        _snapshot(),
    )
    assert len(handles) == 2
    net_handle = handles[1]

    # Socket BIND/CONNECT records ownership of local port 55000.
    engine.handle_socket_event(4, 9001, 101, int(Protocol.TCP), 55000)

    out_pkt = _ipv4_tcp_packet("10.119.134.186", "93.184.216.34", 55000, 443, Direction.OUTBOUND)
    engine.process_network_packet(out_pkt, net_handle, now=10.0)

    sent_out, recalc_out = net_handle.sent[-1]
    assert recalc_out is True
    assert sent_out.src_addr == "192.168.1.90"
    assert sent_out.interface == (8, 0)

    # Matching inbound reply restores original VPN source IP.
    in_pkt = _ipv4_tcp_packet("93.184.216.34", "192.168.1.90", 443, 55000, Direction.INBOUND)
    engine.process_network_packet(in_pkt, net_handle, now=11.0)
    sent_in, recalc_in = net_handle.sent[-1]
    assert recalc_in is True
    assert sent_in.dst_addr == "10.119.134.186"

    # Non-target process traffic passes unchanged without checksum recalculation.
    other_pkt = _ipv4_tcp_packet("10.119.134.186", "93.184.216.34", 55001, 443, Direction.OUTBOUND)
    engine.process_network_packet(other_pkt, net_handle, now=12.0)
    sent_other, recalc_other = net_handle.sent[-1]
    assert recalc_other is False
    assert sent_other.src_addr == "10.119.134.186"

    # Socket close removes owner after endpoint finishes.
    engine.handle_socket_event(7, 9001, 101, int(Protocol.TCP), 55000)
    engine.stop()


def test_packet_engine_sends_ipv6_rst_when_no_physical_ipv6(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    handles: list[_FakeHandle] = []

    def factory(*args, **kwargs):
        h = _FakeHandle()
        handles.append(h)
        return h

    exe_path = r"C:\Apps\browser.exe"
    engine = PacketEngine(
        store,
        divert_factory=factory,
        conn_provider=lambda kind="inet": [],
        pid_exe_resolver=lambda pid: exe_path if pid == 101 else None,
    )
    engine.sync_apps(
        [{"name": "Browser", "executable": "browser.exe", "path": exe_path, "route": "direct", "enabled": True}],
        _snapshot(local_ip6=None),
    )
    net_handle = handles[1]
    engine.handle_socket_event(4, 77, 101, int(Protocol.TCP), 61000)

    syn6 = _ipv6_syn_packet("fd00::2", "2606:2800:220:1:248:1893:25c8:1946", 61000, 443)
    engine.process_network_packet(syn6, net_handle, now=5.0)
    assert len(net_handle.sent) == 1
    rst_pkt, recalc = net_handle.sent[0]
    assert recalc is True
    assert rst_pkt.direction == Direction.INBOUND
    assert rst_pkt.tcp is not None
    assert rst_pkt.tcp.rst is True and rst_pkt.tcp.ack is True
    assert rst_pkt.tcp.ack_num == 43
    engine.stop()


def test_packet_engine_resets_existing_vpn_tcp_and_handles_no_admin(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    exe_path = r"C:\Apps\tg.exe"
    resets: list[tuple[str, int, str, int]] = []

    fake_conns = [
        SimpleNamespace(
            status=psutil.CONN_ESTABLISHED,
            pid=500,
            family=socket.AF_INET,
            type=socket.SOCK_STREAM,
            laddr=SimpleNamespace(ip="10.119.134.186", port=52000),
            raddr=SimpleNamespace(ip="149.154.167.50", port=443),
        ),
        SimpleNamespace(
            status=psutil.CONN_ESTABLISHED,
            pid=500,
            family=socket.AF_INET,
            type=socket.SOCK_STREAM,
            laddr=SimpleNamespace(ip="192.168.1.90", port=52001),
            raddr=SimpleNamespace(ip="149.154.167.50", port=443),
        ),
        SimpleNamespace(
            status=psutil.CONN_ESTABLISHED,
            pid=500,
            family=socket.AF_INET,
            type=socket.SOCK_STREAM,
            laddr=SimpleNamespace(ip="10.119.134.186", port=52002),
            raddr=SimpleNamespace(ip="127.0.0.1", port=8080),
        ),
    ]

    engine = PacketEngine(
        store,
        divert_factory=lambda *a, **kw: _FakeHandle(),
        conn_provider=lambda kind="inet": fake_conns,
        tcp_resetter=lambda lip, lport, rip, rport: resets.append((lip, lport, rip, rport)) or True,
        pid_exe_resolver=lambda pid: exe_path if pid == 500 else None,
    )
    app_entry = {"name": "Tg", "executable": "tg.exe", "path": exe_path, "route": "direct", "enabled": True}
    engine.sync_apps([app_entry], _snapshot())
    assert resets == [("10.119.134.186", 52000, "149.154.167.50", 443)]
    assert engine.app_statuses()[exe_path.lower()]["state"] == "active"
    engine.stop()

    # Verify graceful handling when WinDivert denies access (non-admin).
    denied_engine = PacketEngine(
        store,
        divert_factory=lambda *a, **kw: _FakeHandle(fail_open=PermissionError("Access denied")),
        conn_provider=lambda kind="inet": [],
    )
    denied_engine.sync_apps([app_entry], _snapshot())
    status = denied_engine.app_statuses()[exe_path.lower()]
    assert status["state"] == "warn"
    assert "администратора" in status["text"]


def test_site_assist_filter_validates_with_windivert() -> None:
    expr = build_site_assist_filter({"155.212.235.28", "188.40.167.82"})
    assert "ip.DstAddr == 155.212.235.28" in expr
    ok, _, err = pydivert.WinDivert.check_filter(expr)
    assert ok, err


def test_packet_engine_dns_sniff_quic_fallback_pid_reuse_and_counters(tmp_path: Path) -> None:
    import ipaddress
    import time
    from pydivert.consts import Flag

    store = ConfigStore(data_dir=tmp_path)
    handles: list[tuple[tuple, dict, _FakeHandle]] = []

    def factory(*args, **kwargs):
        h = _FakeHandle()
        handles.append((args, kwargs, h))
        return h

    discovered: list[tuple[str, tuple[str, ...], int | None]] = []
    ctime_state = [10.0]
    exe_state = [r"C:\Apps\old.exe"]

    engine = PacketEngine(
        store,
        divert_factory=factory,
        conn_provider=lambda kind="inet": [],
        pid_exe_resolver=lambda pid: exe_state[0] if pid == 777 else None,
        pid_ctime_resolver=lambda pid: ctime_state[0] if pid == 777 else None,
        on_dns_discovered=lambda q, ips, ttl: discovered.append((q, ips, ttl)),
    )

    # Site-only mode opens QUIC intercept handle (exact IP filter) + non-blocking Flag.SNIFF DNS handle.
    engine.sync_site_assist(direct_site_ips={"155.212.235.28"}, dns_sniff=True, quic_fallback=True)
    assert len(handles) == 2
    net_args, net_kwargs, net_handle = handles[0]
    dns_args, dns_kwargs, _ = handles[1]
    assert "ip.DstAddr == 155.212.235.28" in net_args[0]
    assert dns_kwargs["flags"] == (Flag.SNIFF | Flag.RECV_ONLY)

    # Sniffed inbound DNS response dispatches asynchronously without holding or re-injecting DNS packets.
    qname = b"\x03api\x06lamoda\x02ru\x00"
    dns_payload = (
        struct.pack("!HHHHHH", 0x9999, 0x8180, 1, 1, 0, 0)
        + qname
        + struct.pack("!HH", 1, 1)
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, 75, 4)
        + ipaddress.IPv4Address("155.212.235.28").packed
    )
    dns_pkt = _ipv4_udp_packet("1.1.1.1", "10.119.134.186", 53, 55111, dns_payload, direction=Direction.INBOUND)
    engine.process_dns_sniff_packet(dns_pkt)
    deadline = time.monotonic() + 2.0
    while not discovered and time.monotonic() < deadline:
        time.sleep(0.01)
    assert discovered == [("api.lamoda.ru", ("155.212.235.28",), 75)]
    assert net_handle.sent == []

    # Outbound QUIC UDP:443 to direct site IP must inject ICMP Port Unreachable and drop original packet.
    quic_pkt = _ipv4_udp_packet("192.168.1.90", "155.212.235.28", 56000, 443, b"quic-init", direction=Direction.OUTBOUND)
    engine.process_network_packet(quic_pkt, net_handle, now=2.0)
    assert len(net_handle.sent) == 1
    icmp_pkt, recalc = net_handle.sent[0]
    assert recalc is True
    assert icmp_pkt.direction == Direction.INBOUND
    assert icmp_pkt.icmpv4 is not None
    assert icmp_pkt.icmpv4.type == 3 and icmp_pkt.icmpv4.code == 3
    assert icmp_pkt.src_addr == "155.212.235.28"
    assert icmp_pkt.dst_addr == "192.168.1.90"

    # PID reuse with changed create_time invalidates cached exe and tracks routed packets.
    assert engine._resolve_pid_exe(777) == r"c:\apps\old.exe"
    ctime_state[0] = 25.0
    exe_state[0] = r"C:\Apps\new.exe"
    assert engine._resolve_pid_exe(777) == r"c:\apps\new.exe"

    engine.sync_apps(
        [{"name": "New", "executable": "new.exe", "path": exe_state[0], "route": "direct", "enabled": True}],
        _snapshot(),
    )
    app_net_handle = handles[-1][2]
    engine.handle_socket_event(4, 1, 777, int(Protocol.TCP), 58000)
    tcp_out = _ipv4_tcp_packet("10.119.134.186", "93.184.216.34", 58000, 443, Direction.OUTBOUND)
    engine.process_network_packet(tcp_out, app_net_handle, now=3.0)
    assert engine.app_statuses()[r"c:\apps\new.exe"]["packets"] == 1
    engine.stop()


def test_packet_engine_tracks_ipv4_fragments(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    handles: list[_FakeHandle] = []

    def factory(*args, **kwargs):
        h = _FakeHandle()
        handles.append(h)
        return h

    exe_path = r"C:\Apps\game.exe"
    engine = PacketEngine(
        store,
        divert_factory=factory,
        conn_provider=lambda kind="inet": [],
        pid_exe_resolver=lambda pid: exe_path if pid == 202 else None,
    )
    engine.sync_apps(
        [{"name": "Game", "executable": "game.exe", "path": exe_path, "route": "direct", "enabled": True}],
        _snapshot(),
    )
    net_handle = handles[-1]
    engine.handle_socket_event(4, 5, 202, int(Protocol.UDP), 59000)

    # First fragment has UDP header + MF=1.
    frag1 = _ipv4_udp_packet(
        "10.119.134.186",
        "93.184.216.34",
        59000,
        27015,
        b"A" * 16,
        direction=Direction.OUTBOUND,
        ident=0x2222,
        frag_off=0,
        mf=True,
    )
    engine.process_network_packet(frag1, net_handle, now=5.0)
    assert net_handle.sent[-1][0].src_addr == "192.168.1.90"

    # Trailing fragment has frag_off > 0 and no UDP header, yet must still translate via ident.
    trailing_ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        28,
        0x2222,
        2,
        64,
        int(Protocol.UDP),
        0,
        socket.inet_aton("10.119.134.186"),
        socket.inet_aton("93.184.216.34"),
    )
    frag2 = pydivert.Packet(trailing_ip_hdr + b"12345678", interface=(11, 0), direction=Direction.OUTBOUND)
    engine.process_network_packet(frag2, net_handle, now=5.1)

    sent_frag2, recalc2 = net_handle.sent[-1]
    assert recalc2 is True
    assert sent_frag2.src_addr == "192.168.1.90"
    assert sent_frag2.interface == (8, 0)
    assert engine.app_statuses()[exe_path.lower()]["packets"] == 2
    engine.stop()


def test_packet_engine_adds_and_cleans_up_app_host_routes(tmp_path: Path) -> None:
    from bypassway.network import BYPASSWAY_APP_METRIC

    class _FakeRouteBackend:
        def __init__(self) -> None:
            self.added: list[tuple[int, int, str, str, int]] = []
            self.deleted: list[tuple[int, int, str, str, int]] = []

        def snapshot(self):
            return _snapshot()

        def add_host_route(self, luid: int, if_idx: int, ip: str, gw: str, metric: int = BYPASSWAY_APP_METRIC) -> None:
            if ip == "188.40.167.82":
                raise FileExistsError("already exists")
            self.added.append((luid, if_idx, ip, gw, metric))

        def delete_host_route(self, luid: int, if_idx: int, ip: str, gw: str, metric: int = BYPASSWAY_APP_METRIC) -> None:
            self.deleted.append((luid, if_idx, ip, gw, metric))

    store = ConfigStore(data_dir=tmp_path)
    backend = _FakeRouteBackend()
    handles: list[_FakeHandle] = []

    def factory(*args, **kwargs):
        h = _FakeHandle()
        handles.append(h)
        return h

    exe_path = r"C:\Apps\chrome.exe"
    engine = PacketEngine(
        store,
        divert_factory=factory,
        conn_provider=lambda kind="inet": [],
        pid_exe_resolver=lambda pid: exe_path if pid == 303 else None,
        route_backend=backend,
        route_prober=lambda ip, port: (8, "192.168.1.90") if ip == "188.40.167.82" else (11, "10.119.134.186"),
    )
    app_entry = {"name": "Chrome", "executable": "chrome.exe", "path": exe_path, "route": "direct", "enabled": True}
    engine.sync_apps([app_entry], _snapshot())
    net_handle = handles[-1]
    engine.handle_socket_event(4, 10, 303, int(Protocol.TCP), 60000)

    # New IP creates a metric-56 host route and rewrites src_addr before sending.
    pkt1 = _ipv4_tcp_packet("10.119.134.186", "34.160.111.145", 60000, 443, Direction.OUTBOUND)
    engine.process_network_packet(pkt1, net_handle, now=1.0)
    assert backend.added == [(800, 8, "34.160.111.145", "192.168.1.1", BYPASSWAY_APP_METRIC)]
    assert net_handle.sent[-1][0].src_addr == "192.168.1.90"

    # Existing direct route is reused without claiming ownership for deletion.
    pkt2 = _ipv4_tcp_packet("10.119.134.186", "188.40.167.82", 60000, 443, Direction.OUTBOUND)
    engine.process_network_packet(pkt2, net_handle, now=2.0)
    assert len(backend.added) == 1

    # Disabling app removes only engine-owned metric-56 routes.
    engine.sync_apps([{**app_entry, "enabled": False}], _snapshot())
    assert backend.deleted == [(800, 8, "34.160.111.145", "192.168.1.1", BYPASSWAY_APP_METRIC)]
    engine.stop()
