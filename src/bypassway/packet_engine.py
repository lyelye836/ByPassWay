from __future__ import annotations

import ctypes
from ctypes import wintypes
import ipaddress
import os
from pathlib import Path
import socket
import struct
import threading
import time
from typing import Any, Callable

import psutil
import pydivert
from pydivert.consts import Direction, Flag, Layer, Protocol

from bypassway.config import ConfigStore
from bypassway.network import NetworkSnapshot

_PROTO_TCP = int(Protocol.TCP)
_PROTO_UDP = int(Protocol.UDP)

_SOCKET_BIND = 3
_SOCKET_CONNECT = 4
_SOCKET_LISTEN = 5
_SOCKET_ACCEPT = 6
_SOCKET_CLOSE = 7
_SOCKET_ACTIVE_EVENTS = {_SOCKET_BIND, _SOCKET_CONNECT, _SOCKET_LISTEN, _SOCKET_ACCEPT}

_MIB_TCP_STATE_DELETE_TCB = 12
_NAT_TTL_SECONDS = 120.0
_PRUNE_INTERVAL_SECONDS = 30.0
_TABLE_REFRESH_COOLDOWN = 0.5
_ERROR_ACCESS_DENIED = 5


class _MIB_TCPROW(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
    ]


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


def _delete_ipv4_tcp_connection(local_ip: str, local_port: int, remote_ip: str, remote_port: int) -> bool:
    try:
        dll = ctypes.WinDLL("iphlpapi")
    except OSError:
        return False
    row = _MIB_TCPROW(
        dwState=_MIB_TCP_STATE_DELETE_TCB,
        dwLocalAddr=int.from_bytes(ipaddress.IPv4Address(local_ip).packed, "little"),
        dwLocalPort=socket.htons(local_port),
        dwRemoteAddr=int.from_bytes(ipaddress.IPv4Address(remote_ip).packed, "little"),
        dwRemotePort=socket.htons(remote_port),
    )
    return dll.SetTcpEntry(ctypes.byref(row)) == 0


class PacketEngine:
    """In-process application split-tunneling engine backed by WinDivert."""

    def __init__(
        self,
        store: ConfigStore,
        *,
        divert_factory: Callable[..., Any] = pydivert.WinDivert,
        conn_provider: Callable[..., list] = psutil.net_connections,
        tcp_resetter: Callable[[str, int, str, int], bool] = _delete_ipv4_tcp_connection,
        pid_exe_resolver: Callable[[int], str | None] | None = None,
    ) -> None:
        self._store = store
        self._divert_factory = divert_factory
        self._conn_provider = conn_provider
        self._tcp_resetter = tcp_resetter
        self._pid_exe_resolver = pid_exe_resolver or self._default_pid_exe

        self._lock = threading.RLock()
        self._target_paths: set[str] = set()
        self._interface_index: int | None = None
        self._local_ip: str | None = None
        self._local_ip6: str | None = None

        self._pid_exe: dict[int, str] = {}
        self._port_owners: dict[tuple[int, int], str] = {}
        self._endpoint_ports: dict[int, tuple[int, int, str]] = {}
        self._nat: dict[tuple, tuple[str, float]] = {}
        self._reverse: dict[tuple, tuple[str, float]] = {}
        self._last_prune = 0.0
        self._last_table_refresh = 0.0

        self._socket_handle: Any = None
        self._network_handle: Any = None
        self._running = False
        self._socket_thread: threading.Thread | None = None
        self._network_thread: threading.Thread | None = None

        self._app_statuses: dict[str, dict[str, str]] = {}
        self._logged_issues: dict[str, str] = {}

    @staticmethod
    def _default_pid_exe(pid: int) -> str | None:
        try:
            exe = psutil.Process(pid).exe()
            return os.path.normcase(str(Path(exe).resolve(strict=False))) if exe else None
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return None

    def app_statuses(self) -> dict[str, dict[str, str]]:
        with self._lock:
            return {k: dict(v) for k, v in self._app_statuses.items()}

    def sync_apps(self, apps: list[dict], snap: NetworkSnapshot, *, reconnect: bool = False) -> None:
        with self._lock:
            prev_paths = set(self._target_paths)
            target_paths: set[str] = set()

            for app in apps:
                key = os.path.normcase(str(app.get("path") or app.get("executable") or ""))
                if not app.get("enabled"):
                    self._app_statuses[key] = {"state": "disabled", "text": "Отключено"}
                elif app.get("route") != "direct":
                    self._app_statuses[key] = {"state": "vpn", "text": "Через VPN"}
                else:
                    target_paths.add(key)

            for stale in list(self._app_statuses):
                if stale not in {
                    os.path.normcase(str(a.get("path") or a.get("executable") or "")) for a in apps
                }:
                    self._app_statuses.pop(stale, None)

            if not target_paths:
                self._target_paths = set()
                self._logged_issues.clear()
                self.stop()
                return

            if snap.interface_index is None or snap.local_ip is None:
                self._target_paths = set()
                self.stop()
                msg = snap.error or "Физический адаптер не найден"
                for key in target_paths:
                    self._app_statuses[key] = {"state": "error", "text": msg}
                self._log_once("adapter", "warn", f"Приложения: {msg}")
                return

            self._logged_issues.pop("adapter", None)
            adapter_changed = (
                snap.interface_index != self._interface_index
                or snap.local_ip != self._local_ip
                or snap.local_ip6 != self._local_ip6
            )
            if adapter_changed and self._running:
                self.stop()

            self._target_paths = target_paths
            self._interface_index = int(snap.interface_index)
            self._local_ip = snap.local_ip
            self._local_ip6 = snap.local_ip6
            if adapter_changed or target_paths != prev_paths:
                self._nat.clear()
                self._reverse.clear()

            newly_added = target_paths - prev_paths
            if not self._running:
                if not self._start_handles():
                    return
                self._refresh_socket_table(force=True)
                self._reset_existing_tcp(target_paths)
            elif newly_added or reconnect:
                self._refresh_socket_table(force=True)
                self._reset_existing_tcp(target_paths if reconnect else newly_added)

            self._logged_issues.pop("driver", None)
            for key in target_paths:
                self._app_statuses[key] = {"state": "active", "text": "Активно (WinDivert)"}

    def _start_handles(self) -> bool:
        try:
            sock_handle = self._divert_factory("tcp or udp", layer=Layer.SOCKET, flags=Flag.SNIFF | Flag.RECV_ONLY)
            sock_handle.open()
        except OSError as exc:
            self._handle_driver_error(exc)
            return False

        try:
            net_filter = build_network_filter(self._local_ip, self._local_ip6)
            net_handle = self._divert_factory(net_filter, layer=Layer.NETWORK)
            net_handle.open()
        except OSError as exc:
            try:
                sock_handle.close()
            except OSError:
                pass
            self._handle_driver_error(exc)
            return False

        self._socket_handle = sock_handle
        self._network_handle = net_handle
        self._running = True
        self._socket_thread = threading.Thread(
            target=self._socket_loop,
            name="BypassWaySocketMonitor",
            daemon=True,
        )
        self._network_thread = threading.Thread(
            target=self._network_loop,
            name="BypassWayPacketRouter",
            daemon=True,
        )
        self._socket_thread.start()
        self._network_thread.start()
        return True

    def _handle_driver_error(self, exc: OSError) -> None:
        winerror = getattr(exc, "winerror", None)
        if isinstance(exc, PermissionError) or winerror == _ERROR_ACCESS_DENIED:
            text = "Нужны права администратора"
            log_msg = "Приложения: требуются права администратора для запуска WinDivert"
            level = "warn"
            state = "warn"
        else:
            text = "Ошибка WinDivert"
            log_msg = f"Приложения: ошибка WinDivert ({exc})"
            level = "error"
            state = "error"

        for key in self._target_paths:
            self._app_statuses[key] = {"state": state, "text": text}
        self._log_once("driver", level, log_msg)

    def stop(self) -> None:
        with self._lock:
            self._running = False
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
            self._port_owners.clear()
            self._endpoint_ports.clear()

        for handle in (net, sock):
            if handle is not None:
                try:
                    handle.close()
                except (OSError, RuntimeError):
                    pass

        for thread in (net_thread, sock_thread):
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=2.0)

    def _socket_loop(self) -> None:
        while self._running:
            handle = self._socket_handle
            if handle is None:
                return
            try:
                pkt = handle.recv()
            except (OSError, RuntimeError):
                return
            sock_data = pkt.socket
            if sock_data is None:
                continue
            self.handle_socket_event(
                int(pkt.event),
                int(sock_data.EndpointId),
                int(sock_data.ProcessId),
                int(sock_data.Protocol),
                int(sock_data.LocalPort),
            )

    def _network_loop(self) -> None:
        while self._running:
            handle = self._network_handle
            if handle is None:
                return
            try:
                pkt = handle.recv()
            except (OSError, RuntimeError):
                return
            self.process_network_packet(pkt, handle)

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
                    self._endpoint_ports[endpoint_id] = (protocol, local_port, exe)

    def process_network_packet(self, packet: Any, handle: Any, *, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        proto, _ = packet.protocol
        family = packet.address_family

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
            with self._lock:
                self._maybe_prune_locked(ts)
                rev_key = (family, proto, packet.src_addr, int(packet.src_port), int(packet.dst_port))
                mapped = self._reverse.get(rev_key)
                if mapped is None:
                    self._safe_send(handle, packet, recalculate_checksum=False)
                    return
                orig_src, _ = mapped
                self._reverse[rev_key] = (orig_src, ts)
                nat_key = (family, proto, int(packet.dst_port), packet.src_addr, int(packet.src_port))
                if nat_key in self._nat:
                    self._nat[nat_key] = (orig_src, ts)

            packet.dst_addr = orig_src
            self._safe_send(handle, packet, recalculate_checksum=True)
            return

        if not _is_global_ip(packet.dst_addr):
            self._safe_send(handle, packet, recalculate_checksum=False)
            return

        with self._lock:
            self._maybe_prune_locked(ts)
            if not self._target_paths or self._interface_index is None or self._local_ip is None:
                self._safe_send(handle, packet, recalculate_checksum=False)
                return

            exe = self._resolve_port_owner_locked(proto, int(packet.src_port), ts)
            if exe not in self._target_paths:
                self._safe_send(handle, packet, recalculate_checksum=False)
                return

            if family == socket.AF_INET6 and self._local_ip6 is None:
                rst = _build_ipv6_tcp_rst(packet)
                if rst is not None:
                    self._safe_send(handle, rst, recalculate_checksum=True)
                return

            target_ip = self._local_ip if family == socket.AF_INET else self._local_ip6
            target_if = self._interface_index

            if target_ip and packet.src_addr != target_ip:
                nat_key = (family, proto, int(packet.src_port), packet.dst_addr, int(packet.dst_port))
                existing = self._nat.get(nat_key)
                orig_src = existing[0] if existing is not None else packet.src_addr
                self._nat[nat_key] = (orig_src, ts)
                rev_key = (family, proto, packet.dst_addr, int(packet.dst_port), int(packet.src_port))
                self._reverse[rev_key] = (orig_src, ts)
                packet.src_addr = target_ip

            packet.interface = (target_if, 0)

        self._safe_send(handle, packet, recalculate_checksum=True)

    @staticmethod
    def _safe_send(handle: Any, packet: Any, *, recalculate_checksum: bool) -> None:
        try:
            handle.send(packet, recalculate_checksum=recalculate_checksum)
        except (OSError, RuntimeError):
            pass

    def _resolve_pid_exe(self, pid: int) -> str | None:
        if pid <= 0:
            return None
        cached = self._pid_exe.get(pid)
        if cached is not None:
            return cached
        resolved = self._pid_exe_resolver(pid)
        if resolved:
            norm = os.path.normcase(resolved)
            self._pid_exe[pid] = norm
            if len(self._pid_exe) > 4096:
                self._pid_exe.clear()
            return norm
        return None

    def _resolve_port_owner_locked(self, proto: int, local_port: int, now: float) -> str | None:
        owner = self._port_owners.get((proto, local_port))
        if owner is not None:
            return owner
        if now - self._last_table_refresh >= _TABLE_REFRESH_COOLDOWN:
            self._refresh_socket_table(force=False, now=now)
            return self._port_owners.get((proto, local_port))
        return None

    def _refresh_socket_table(self, *, force: bool = False, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        if not force and ts - self._last_table_refresh < _TABLE_REFRESH_COOLDOWN:
            return
        self._last_table_refresh = ts
        try:
            conns = self._conn_provider(kind="inet")
        except (psutil.AccessDenied, OSError):
            return

        for conn in conns:
            if not conn.pid or not conn.laddr:
                continue
            proto = _PROTO_TCP if conn.type == socket.SOCK_STREAM else _PROTO_UDP if conn.type == socket.SOCK_DGRAM else 0
            if not proto:
                continue
            exe = self._resolve_pid_exe(int(conn.pid))
            if exe:
                self._port_owners[(proto, int(conn.laddr.port))] = exe

    def _reset_existing_tcp(self, paths: set[str]) -> None:
        if not paths or not self._local_ip:
            return
        try:
            conns = self._conn_provider(kind="tcp")
        except (psutil.AccessDenied, OSError):
            return

        reset_count = 0
        for conn in conns:
            if conn.status != psutil.CONN_ESTABLISHED or not conn.pid or not conn.laddr or not conn.raddr:
                continue
            if conn.family != socket.AF_INET:
                continue
            exe = self._resolve_pid_exe(int(conn.pid))
            if exe not in paths:
                continue
            if conn.laddr.ip == self._local_ip or not _is_global_ip(conn.raddr.ip):
                continue
            if self._tcp_resetter(conn.laddr.ip, int(conn.laddr.port), conn.raddr.ip, int(conn.raddr.port)):
                reset_count += 1

        if reset_count:
            self._store.append_log("action", f"Сброшено существующих TCP-соединений через VPN: {reset_count}")

    def _maybe_prune_locked(self, now: float) -> None:
        if now - self._last_prune < _PRUNE_INTERVAL_SECONDS:
            return
        self._last_prune = now
        cutoff = now - _NAT_TTL_SECONDS
        for key in [k for k, (_, ts) in self._nat.items() if ts < cutoff]:
            self._nat.pop(key, None)
        for key in [k for k, (_, ts) in self._reverse.items() if ts < cutoff]:
            self._reverse.pop(key, None)

    def _log_once(self, key: str, level: str, message: str) -> None:
        if self._logged_issues.get(key) == message:
            return
        self._logged_issues[key] = message
        self._store.append_log(level, message)
