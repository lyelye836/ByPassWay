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
from bypassway.packet_engine import PacketEngine, _build_ipv6_tcp_rst, build_network_filter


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
