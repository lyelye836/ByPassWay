from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import struct
import socket
import threading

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
        self._closed_event = threading.Event()

    def open(self) -> None:
        if self.fail_open is not None:
            raise self.fail_open
        self.opened = True
        self._closed_event.clear()

    def close(self) -> None:
        self.closed = True
        self.opened = False
        self._closed_event.set()

    def recv(self):
        # Block like a real WinDivert handle; close() unblocks the recv loop.
        self._closed_event.wait(timeout=5.0)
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

    # Outbound DNS query followed by matching inbound DNS response dispatches asynchronously.
    qname = b"\x03api\x06lamoda\x02ru\x00"
    dns_query = struct.pack("!HHHHHH", 0x9999, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    dns_query_pkt = _ipv4_udp_packet("10.119.134.186", "1.1.1.1", 55111, 53, dns_query, direction=Direction.OUTBOUND)
    engine.process_dns_sniff_packet(dns_query_pkt)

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


def test_packet_engine_stop_prevents_reopening_handles(tmp_path: Path) -> None:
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
        pid_exe_resolver=lambda pid: exe_path if pid == 101 else None,
    )
    app_entry = {"name": "Game", "executable": "game.exe", "path": exe_path, "route": "direct", "enabled": True}
    engine.sync_apps([app_entry], _snapshot())
    count_before_stop = len(handles)
    assert count_before_stop >= 2

    engine.stop()
    engine.sync_apps([app_entry], _snapshot())
    engine.sync_site_assist(direct_site_ips={"93.184.216.34"}, dns_sniff=True, quic_fallback=True)
    assert len(handles) == count_before_stop


def test_packet_engine_counts_send_and_dns_failures(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)

    class _SendFailHandle(_FakeHandle):
        def send(self, packet, recalculate_checksum: bool = True) -> int:
            raise OSError("send failed")

    engine = PacketEngine(store, divert_factory=lambda *a, **kw: _SendFailHandle())
    packet = _ipv4_udp_packet("192.168.1.90", "93.184.216.34", 50000, 443)
    engine._safe_send(_SendFailHandle(), packet, recalculate_checksum=False)
    assert engine.packet_stats()["send_failures"] == 1

    def boom(*args) -> None:
        raise RuntimeError("callback failed")

    engine.set_dns_callback(boom)
    engine.sync_site_assist(direct_site_ips=set(), dns_sniff=True, quic_fallback=False)
    engine._dns_queue.put(("a.example", ("1.1.1.1",), 60))
    for _ in range(100):
        if engine.packet_stats()["dns_callback_errors"] >= 1:
            break
        import time

        time.sleep(0.01)
    assert engine.packet_stats()["dns_callback_errors"] == 1
    engine.stop()


def test_packet_engine_endpoint_eviction_cleans_port_owner(tmp_path: Path, monkeypatch) -> None:
    import bypassway.packet_engine as pe

    monkeypatch.setattr(pe, "_MAX_ENDPOINT_PORTS", 2)
    engine = PacketEngine(
        ConfigStore(data_dir=tmp_path),
        divert_factory=lambda *a, **kw: _FakeHandle(),
        pid_exe_resolver=lambda pid: f"proc{pid}.exe",
    )
    for i in range(3):
        engine.handle_socket_event(4, i + 1, 100 + i, int(Protocol.TCP), 50000 + i)

    assert len(engine._endpoint_ports) == 2
    assert (int(Protocol.TCP), 50000) not in engine._port_owners
    assert (int(Protocol.TCP), 50001) in engine._port_owners
    assert (int(Protocol.TCP), 50002) in engine._port_owners
    engine.stop()


def test_worker_loop_exits_when_generation_changed(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)

    class _RecvCounter(_FakeHandle):
        def __init__(self) -> None:
            super().__init__()
            self.recv_calls = 0

        def recv(self):
            self.recv_calls += 1
            raise OSError("unexpected recv")

    engine = PacketEngine(store, divert_factory=lambda *a, **kw: _RecvCounter())
    handle = _RecvCounter()
    engine._network_handle = handle
    engine._running = True
    other = threading.Thread(target=lambda: None)
    other.start()
    engine._network_thread = other  # a different generation

    engine._network_loop()

    assert handle.recv_calls == 0
    engine.stop()
    other.join(timeout=1.0)


def test_packet_engine_restarts_after_worker_failure(tmp_path: Path, monkeypatch) -> None:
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
        pid_exe_resolver=lambda pid: exe_path if pid == 101 else None,
    )
    app_entry = {"name": "Game", "executable": "game.exe", "path": exe_path, "route": "direct", "enabled": True}
    engine.sync_apps([app_entry], _snapshot())
    assert engine._running

    # Avoid a real timer in the test; exercise the failure and restart path directly.
    monkeypatch.setattr(engine, "_schedule_net_restart", lambda delay: None)
    engine._on_net_worker_failure(OSError("boom"), source="network")

    assert engine._running is False
    assert next(iter(engine.app_statuses().values()))["state"] == "error"
    assert engine._worker_failures == 1

    handles_before_restart = len(handles)
    engine._restart_net()

    assert engine._running is True
    assert len(handles) > handles_before_restart
    assert next(iter(engine.app_statuses().values()))["state"] == "active"
    engine.stop()


def test_packet_engine_stop_unblocks_full_dns_queue_without_callback(tmp_path: Path) -> None:
    import queue
    import threading

    store = ConfigStore(data_dir=tmp_path)
    discovered: list[tuple[str, tuple[str, ...], int | None]] = []
    block_first = threading.Event()
    entered_first = threading.Event()

    def on_dns(qname: str, ips: tuple[str, ...], ttl: int | None) -> None:
        discovered.append((qname, ips, ttl))
        if len(discovered) == 1:
            entered_first.set()
            block_first.wait(timeout=2.0)

    def factory(*args, **kwargs):
        return _FakeHandle()

    engine = PacketEngine(store, divert_factory=factory, on_dns_discovered=on_dns)
    engine.sync_site_assist(direct_site_ips=set(), dns_sniff=True, quic_fallback=False)

    # First item enters callback and blocks; fill the rest of the queue.
    engine._dns_queue.put(("first.example.com", ("1.1.1.1",), 60))
    assert entered_first.wait(timeout=1.0)
    for i in range(engine._dns_queue.maxsize):
        try:
            engine._dns_queue.put_nowait((f"sub{i}.example.com", ("1.1.1.2",), 60))
        except queue.Full:
            break

    # Stop while queue is full, then unblock the first callback.
    stop_thread = threading.Thread(target=engine.stop)
    stop_thread.start()
    block_first.set()
    stop_thread.join(timeout=2.0)

    assert not stop_thread.is_alive()
    assert len(discovered) == 1


def test_packet_engine_does_not_hold_lock_during_send(tmp_path: Path) -> None:
    import threading

    store = ConfigStore(data_dir=tmp_path)
    lock_free_in_send: list[bool] = []
    engine_ref: list[PacketEngine] = []

    class _LockCheckingHandle(_FakeHandle):
        def send(self, packet, recalculate_checksum: bool = True) -> None:
            eng = engine_ref[0]
            acquired = [False]

            def probe() -> None:
                got = eng._lock.acquire(blocking=False)
                if got:
                    acquired[0] = True
                    eng._lock.release()

            t = threading.Thread(target=probe)
            t.start()
            t.join(timeout=1.0)
            lock_free_in_send.append(acquired[0])
            super().send(packet, recalculate_checksum=recalculate_checksum)

    def factory(*args, **kwargs):
        return _LockCheckingHandle()

    exe_path = r"C:\Apps\game.exe"
    engine = PacketEngine(
        store,
        divert_factory=factory,
        conn_provider=lambda kind="inet": [],
        pid_exe_resolver=lambda pid: exe_path if pid == 101 else None,
    )
    engine_ref.append(engine)
    engine.sync_apps(
        [{"name": "Game", "executable": "game.exe", "path": exe_path, "route": "direct", "enabled": True}],
        _snapshot(),
    )
    net_handle = engine._network_handle
    engine.handle_socket_event(4, 1, 101, int(Protocol.TCP), 50000)

    # 1) Unmapped inbound packet
    in_pkt = _ipv4_tcp_packet("93.184.216.34", "192.168.1.90", 443, 50000, Direction.INBOUND)
    engine.process_network_packet(in_pkt, net_handle, now=1.0)

    # 2) Non-target outbound packet
    other_pkt = _ipv4_tcp_packet("10.119.134.186", "93.184.216.34", 51111, 443, Direction.OUTBOUND)
    engine.process_network_packet(other_pkt, net_handle, now=1.1)

    assert lock_free_in_send == [True, True]
    engine.stop()


def test_packet_engine_rejects_unsolicited_dns_sniff_response(tmp_path: Path) -> None:
    import ipaddress
    import time

    store = ConfigStore(data_dir=tmp_path)
    discovered: list[tuple[str, tuple[str, ...], int | None]] = []

    engine = PacketEngine(store, divert_factory=lambda *a, **kw: _FakeHandle(), on_dns_discovered=lambda *x: discovered.append(x))
    engine.sync_site_assist(direct_site_ips=set(), dns_sniff=True, quic_fallback=False)

    qname = b"\x03api\x06lamoda\x02ru\x00"
    spoofed_payload = (
        struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        + qname
        + struct.pack("!HH", 1, 1)
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, 75, 4)
        + ipaddress.IPv4Address("155.212.235.28").packed
    )
    spoofed_pkt = _ipv4_udp_packet("1.1.1.1", "10.119.134.186", 53, 55111, spoofed_payload, direction=Direction.INBOUND)
    engine.process_dns_sniff_packet(spoofed_pkt)
    time.sleep(0.05)
    assert discovered == []
    engine.stop()


def test_packet_engine_enforces_table_and_route_caps(tmp_path: Path) -> None:
    from bypassway import packet_engine as pe_mod

    store = ConfigStore(data_dir=tmp_path)
    engine = PacketEngine(store, divert_factory=lambda *a, **kw: _FakeHandle())
    for i in range(pe_mod._MAX_NAT_ENTRIES + 50):
        engine._record_nat_entry(("k", i), ("10.0.0.1", float(i)))
    assert len(engine._nat) <= pe_mod._MAX_NAT_ENTRIES


def test_packet_engine_syn_replaces_stale_nat_orig_src(tmp_path: Path) -> None:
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
        pid_exe_resolver=lambda pid: exe_path if pid == 101 else None,
    )
    engine.sync_apps(
        [{"name": "Game", "executable": "game.exe", "path": exe_path, "route": "direct", "enabled": True}],
        _snapshot(),
    )
    net_handle = handles[-1]
    engine.handle_socket_event(4, 1, 101, int(Protocol.TCP), 55000)

    # First connection from 10.119.134.186
    pkt1 = _ipv4_tcp_packet("10.119.134.186", "93.184.216.34", 55000, 443, Direction.OUTBOUND)
    engine.process_network_packet(pkt1, net_handle, now=1.0)

    # Same 4-tuple reused on a new TCP SYN from a new VPN/local IP 10.200.0.5
    pkt2 = _ipv4_tcp_packet("10.200.0.5", "93.184.216.34", 55000, 443, Direction.OUTBOUND)
    engine.process_network_packet(pkt2, net_handle, now=2.0)

    rev_key = (socket.AF_INET, int(Protocol.TCP), "93.184.216.34", 443, 55000)
    assert engine._reverse[rev_key][0] == "10.200.0.5"
    engine.stop()


def test_packet_engine_refresh_socket_table_prunes_closed_ports(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    engine = PacketEngine(
        store,
        divert_factory=lambda *a, **kw: _FakeHandle(),
        conn_provider=lambda kind="inet": [],
    )
    engine._port_owners[(int(Protocol.TCP), 44444)] = r"c:\apps\old.exe"
    engine._refresh_socket_table(force=True, now=10.0)
    assert (int(Protocol.TCP), 44444) not in engine._port_owners


def test_packet_engine_tracks_inbound_ipv4_fragments(tmp_path: Path) -> None:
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

    # Establish NAT mapping via outbound packet first.
    out_pkt = _ipv4_udp_packet("10.119.134.186", "93.184.216.34", 59000, 27015, b"ping", direction=Direction.OUTBOUND)
    engine.process_network_packet(out_pkt, net_handle, now=1.0)

    # Inbound first fragment (UDP header + MF=1)
    in_frag1 = _ipv4_udp_packet(
        "93.184.216.34",
        "192.168.1.90",
        27015,
        59000,
        b"B" * 16,
        direction=Direction.INBOUND,
        ident=0x3333,
        frag_off=0,
        mf=True,
    )
    engine.process_network_packet(in_frag1, net_handle, now=1.1)
    assert net_handle.sent[-1][0].dst_addr == "10.119.134.186"

    # Inbound trailing fragment (frag_off > 0, no UDP header)
    trailing_ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        28,
        0x3333,
        2,
        64,
        int(Protocol.UDP),
        0,
        socket.inet_aton("93.184.216.34"),
        socket.inet_aton("192.168.1.90"),
    )
    in_frag2 = pydivert.Packet(trailing_ip_hdr + b"12345678", interface=(8, 0), direction=Direction.INBOUND)
    engine.process_network_packet(in_frag2, net_handle, now=1.2)
    assert net_handle.sent[-1][0].dst_addr == "10.119.134.186"
    engine.stop()


def test_stale_worker_failure_does_not_kill_new_generation(tmp_path: Path, monkeypatch) -> None:
    store = ConfigStore(data_dir=tmp_path)
    engine = PacketEngine(
        store,
        divert_factory=lambda *a, **kw: _FakeHandle(),
        conn_provider=lambda kind="inet": [],
    )
    app_entry = {"name": "Game", "executable": "game.exe", "path": r"C:\Apps\game.exe", "route": "direct", "enabled": True}
    engine.sync_apps([app_entry], _snapshot())
    assert engine._running is True
    old_gen = engine._net_gen - 1

    monkeypatch.setattr(engine, "_schedule_net_restart", lambda delay: None)
    engine._on_net_worker_failure(OSError("stale error"), source="network", gen=old_gen)

    assert engine._running is True
    assert next(iter(engine.app_statuses().values()))["state"] == "active"
    assert engine.packet_stats()["worker_failures"] == 0
    engine.stop()


def test_concurrent_restart_and_stop_never_leaks_handles(tmp_path: Path) -> None:
    for _ in range(15):
        handles: list[_FakeHandle] = []

        def factory(*args, **kwargs):
            h = _FakeHandle()
            handles.append(h)
            return h

        store = ConfigStore(data_dir=tmp_path)
        engine = PacketEngine(store, divert_factory=factory, conn_provider=lambda kind="inet": [])
        app_entry = {"name": "Game", "executable": "game.exe", "path": r"C:\Apps\game.exe", "route": "direct", "enabled": True}
        engine.sync_apps([app_entry], _snapshot())

        t1 = threading.Thread(target=engine._restart_net)
        t2 = threading.Thread(target=engine.stop)
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)

        assert all(h.closed for h in handles), "Every opened handle must be closed after stop()"


def test_nat_lru_eviction_and_reverse_consistency(tmp_path: Path, monkeypatch) -> None:
    import bypassway.packet_engine as pe

    monkeypatch.setattr(pe, "_MAX_NAT_ENTRIES", 2)
    store = ConfigStore(data_dir=tmp_path)
    engine = PacketEngine(store, divert_factory=lambda *a, **kw: _FakeHandle(), conn_provider=lambda kind="inet": [])

    k1 = (socket.AF_INET, int(Protocol.TCP), 50001, "1.1.1.1", 443)
    r1 = (socket.AF_INET, int(Protocol.TCP), "1.1.1.1", 443, 50001)
    k2 = (socket.AF_INET, int(Protocol.TCP), 50002, "2.2.2.2", 443)
    r2 = (socket.AF_INET, int(Protocol.TCP), "2.2.2.2", 443, 50002)
    k3 = (socket.AF_INET, int(Protocol.TCP), 50003, "3.3.3.3", 443)
    r3 = (socket.AF_INET, int(Protocol.TCP), "3.3.3.3", 443, 50003)

    engine._record_nat_pair(k1, r1, "10.0.0.2", 1.0)
    engine._record_nat_pair(k2, r2, "10.0.0.2", 2.0)
    # Refresh k1 so k2 becomes the least-recently-used entry.
    engine._record_nat_pair(k1, r1, "10.0.0.2", 3.0)
    engine._record_nat_pair(k3, r3, "10.0.0.2", 4.0)

    # k2/r2 must be evicted together; k1/r1 and k3/r3 must stay intact.
    assert k2 not in engine._nat and r2 not in engine._reverse
    assert k1 in engine._nat and r1 in engine._reverse
    assert k3 in engine._nat and r3 in engine._reverse

    # TCP entry survives 200s (>120s UDP TTL, <300s TCP TTL); UDP entry expires at 200s.
    ku = (socket.AF_INET, int(Protocol.UDP), 50004, "4.4.4.4", 53)
    ru = (socket.AF_INET, int(Protocol.UDP), "4.4.4.4", 53, 50004)
    monkeypatch.setattr(pe, "_MAX_NAT_ENTRIES", 10)
    engine._record_nat_pair(ku, ru, "10.0.0.2", 4.0)
    engine._last_prune = 0.0
    engine._maybe_prune_locked(200.0)
    assert k1 in engine._nat and r1 in engine._reverse
    assert ku not in engine._nat and ru not in engine._reverse
    engine.stop()


def test_refresh_socket_table_does_not_hold_lock_during_psutil(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    lock_free: list[bool] = []
    engine_ref: list[PacketEngine] = []

    def slow_conn_provider(kind: str = "inet"):
        eng = engine_ref[0]
        got_lock = [False]

        def probe() -> None:
            if eng._lock.acquire(blocking=False):
                got_lock[0] = True
                eng._lock.release()

        t = threading.Thread(target=probe)
        t.start()
        t.join(timeout=1.0)
        lock_free.append(got_lock[0])
        return []

    engine = PacketEngine(store, divert_factory=lambda *a, **kw: _FakeHandle(), conn_provider=slow_conn_provider)
    engine_ref.append(engine)
    engine._refresh_socket_table(force=True, now=10.0)
    assert lock_free == [True]
    engine.stop()


def test_packet_engine_paused_blocks_handles_and_restart(tmp_path: Path) -> None:
    handles: list[_FakeHandle] = []

    def factory(*args, **kwargs):
        h = _FakeHandle()
        handles.append(h)
        return h

    store = ConfigStore(data_dir=tmp_path)
    engine = PacketEngine(store, divert_factory=factory, conn_provider=lambda kind="inet": [])
    app_entry = {"name": "Game", "executable": "game.exe", "path": r"C:\Apps\game.exe", "route": "direct", "enabled": True}
    engine.sync_apps([app_entry], _snapshot())
    assert engine._running is True

    res = engine.sync_apps([app_entry], _snapshot(), paused=True)
    assert res["remaining"] == 0
    assert engine._running is False
    assert all(h.closed for h in handles)
    assert next(iter(engine.app_statuses().values()))["state"] == "paused"

    count_paused = len(handles)
    engine._restart_net()
    engine._restart_dns()
    assert len(handles) == count_paused
    engine.stop()


def test_process_network_packet_does_not_block_on_cold_psutil_refresh(tmp_path: Path) -> None:
    import time

    store = ConfigStore(data_dir=tmp_path)
    exe_path = r"C:\Apps\browser.exe"
    refresh_done = threading.Event()

    def slow_conns(kind: str = "inet"):
        time.sleep(0.08)
        refresh_done.set()
        return [
            SimpleNamespace(
                pid=707,
                status=psutil.CONN_LISTEN,
                type=socket.SOCK_STREAM,
                laddr=SimpleNamespace(ip="10.0.0.2", port=54321),
                raddr=(),
            )
        ]

    handles: list[_FakeHandle] = []
    engine = PacketEngine(
        store,
        divert_factory=lambda *a, **kw: handles.append(_FakeHandle()) or handles[-1],
        conn_provider=slow_conns,
        pid_exe_resolver=lambda pid: exe_path if pid == 707 else None,
    )
    app_entry = {"name": "Browser", "executable": "browser.exe", "path": exe_path, "route": "direct", "enabled": True}
    engine.sync_apps([app_entry], _snapshot())
    net_handle = handles[-1]
    engine._port_owners.clear()
    engine._last_table_refresh = 0.0

    pkt = _ipv4_tcp_packet("10.119.134.186", "93.184.216.34", 54321, 443, Direction.OUTBOUND)
    t0 = time.perf_counter()
    engine.process_network_packet(pkt, net_handle, now=100.0)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    # Packet pipeline must NOT wait for the 80 ms slow psutil scan.
    assert elapsed_ms < 25.0, f"process_network_packet stalled for {elapsed_ms:.1f} ms"
    assert refresh_done.wait(timeout=2.0)
    # Wait briefly for atomic cache swap after slow_conns returns.
    for _ in range(50):
        if (int(Protocol.TCP), 54321) in engine._port_owners:
            break
        time.sleep(0.01)
    assert engine._port_owners.get((int(Protocol.TCP), 54321)) == exe_path.lower()
    engine.stop()


def test_worker_failure_during_stop_does_not_deadlock_join(tmp_path: Path, monkeypatch) -> None:
    import time

    store = ConfigStore(data_dir=tmp_path)
    engine = PacketEngine(
        store,
        divert_factory=lambda *a, **kw: _FakeHandle(),
        conn_provider=lambda kind="inet": [],
    )
    app_entry = {"name": "Game", "executable": "game.exe", "path": r"C:\Apps\game.exe", "route": "direct", "enabled": True}
    engine.sync_apps([app_entry], _snapshot())
    monkeypatch.setattr(engine, "_schedule_net_restart", lambda delay: None)

    # Simulate a worker thread failing right as stop() acquires _lifecycle_lock and joins it.
    entered_failure = threading.Event()
    cur_gen = engine._net_gen

    def racing_worker() -> None:
        entered_failure.set()
        engine._on_net_worker_failure(OSError("race"), source="network", gen=cur_gen)

    # Replace _network_thread with our racing worker while holding _lifecycle_lock as stop() would.
    t = threading.Thread(target=racing_worker, daemon=True)
    with engine._lifecycle_lock:
        engine._network_thread = t
        t.start()
        assert entered_failure.wait(timeout=1.0)
        time.sleep(0.02)
        t0 = time.perf_counter()
        engine.stop()
        stop_elapsed = time.perf_counter() - t0

    # Must complete far faster than the 1.5s join timeout (no deadlock).
    assert stop_elapsed < 0.5
    assert not t.is_alive()
