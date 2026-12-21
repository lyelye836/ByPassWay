from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import ipaddress
import os
import socket
import struct
from typing import Callable, Iterable, Protocol

import psutil

_IF_TYPE_LOOPBACK = 24
_IF_TYPE_PPP = 23
_IF_TYPE_PROP_VIRTUAL = 53
_IF_TYPE_TUNNEL = 131
_OPER_STATUS_UP = 1
_DAD_STATE_PREFERRED = 4

_FLAG_HARDWARE = 0x01
_FLAG_FILTER = 0x02

_IGNORED_ADAPTER_TOKENS = (
    "virtualbox",
    "vmware",
    "hyper-v",
    "default switch",
    "wsl",
    "wan miniport",
    "wi-fi direct",
    "teredo",
    "6to4",
    "iphttps",
    "kernel debug",
    "npcap",
    "loopback",
)

_VPN_ADAPTER_TOKENS = (
    "tap",
    "tun",
    "wintun",
    "wireguard",
    "openvpn",
    "vpn",
    "proton",
    "amnezia",
    "outline",
    "nord",
    "hidemy",
    "cisco",
    "anyconnect",
    "fortinet",
    "tailscale",
    "zerotier",
    "sing-box",
    "clash",
    "v2ray",
    "nekoray",
    "mullvad",
    "surfshark",
    "expressvpn",
)


class _SOCKADDR_IN(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_ushort),
        ("sin_port", ctypes.c_ushort),
        ("sin_addr", ctypes.c_ubyte * 4),
        ("sin_zero", ctypes.c_ubyte * 8),
    ]


class _SOCKADDR_IN6(ctypes.Structure):
    _fields_ = [
        ("sin6_family", ctypes.c_ushort),
        ("sin6_port", ctypes.c_ushort),
        ("sin6_flowinfo", ctypes.c_ulong),
        ("sin6_addr", ctypes.c_ubyte * 16),
        ("sin6_scope_id", ctypes.c_ulong),
    ]


class _SOCKADDR_INET(ctypes.Union):
    _fields_ = [
        ("Ipv4", _SOCKADDR_IN),
        ("Ipv6", _SOCKADDR_IN6),
        ("si_family", ctypes.c_ushort),
    ]


class _IP_ADDRESS_PREFIX(ctypes.Structure):
    _fields_ = [
        ("Prefix", _SOCKADDR_INET),
        ("PrefixLength", ctypes.c_ubyte),
    ]


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class MIB_IPFORWARD_ROW2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", wintypes.DWORD),
        ("DestinationPrefix", _IP_ADDRESS_PREFIX),
        ("NextHop", _SOCKADDR_INET),
        ("SitePrefixLength", ctypes.c_ubyte),
        ("ValidLifetime", wintypes.DWORD),
        ("PreferredLifetime", wintypes.DWORD),
        ("Metric", wintypes.DWORD),
        ("Protocol", ctypes.c_int),
        ("Loopback", wintypes.BOOLEAN),
        ("AutoconfigureAddress", wintypes.BOOLEAN),
        ("Publish", wintypes.BOOLEAN),
        ("Immortal", wintypes.BOOLEAN),
        ("Age", wintypes.DWORD),
        ("Origin", ctypes.c_int),
    ]


class _MIB_IF_ROW2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", wintypes.DWORD),
        ("InterfaceGuid", _GUID),
        ("Alias", wintypes.WCHAR * 257),
        ("Description", wintypes.WCHAR * 257),
        ("PhysicalAddressLength", wintypes.ULONG),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
        ("Mtu", wintypes.ULONG),
        ("Type", wintypes.ULONG),
        ("TunnelType", ctypes.c_int),
        ("MediaType", ctypes.c_int),
        ("PhysicalMediumType", ctypes.c_int),
        ("AccessType", ctypes.c_int),
        ("DirectionType", ctypes.c_int),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", ctypes.c_int),
        ("AdminStatus", ctypes.c_int),
        ("MediaConnectState", ctypes.c_int),
        ("NetworkGuid", _GUID),
        ("ConnectionType", ctypes.c_int),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("InOctets", ctypes.c_uint64),
        ("InUcastPkts", ctypes.c_uint64),
        ("InNUcastPkts", ctypes.c_uint64),
        ("InDiscards", ctypes.c_uint64),
        ("InErrors", ctypes.c_uint64),
        ("InUnknownProtos", ctypes.c_uint64),
        ("InUcastOctets", ctypes.c_uint64),
        ("InMulticastOctets", ctypes.c_uint64),
        ("InBroadcastOctets", ctypes.c_uint64),
        ("OutOctets", ctypes.c_uint64),
        ("OutUcastPkts", ctypes.c_uint64),
        ("OutNUcastPkts", ctypes.c_uint64),
        ("OutDiscards", ctypes.c_uint64),
        ("OutErrors", ctypes.c_uint64),
        ("OutUcastOctets", ctypes.c_uint64),
        ("OutMulticastOctets", ctypes.c_uint64),
        ("OutBroadcastOctets", ctypes.c_uint64),
        ("OutQLen", ctypes.c_uint64),
    ]


class _MIB_UNICASTIPADDRESS_ROW(ctypes.Structure):
    _fields_ = [
        ("Address", _SOCKADDR_INET),
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", wintypes.DWORD),
        ("PrefixOrigin", ctypes.c_int),
        ("SuffixOrigin", ctypes.c_int),
        ("ValidLifetime", wintypes.ULONG),
        ("PreferredLifetime", wintypes.ULONG),
        ("OnLinkPrefixLength", ctypes.c_ubyte),
        ("SkipAsSource", ctypes.c_ubyte),
        ("DadState", ctypes.c_int),
        ("ScopeId", wintypes.ULONG),
        ("CreationTimeStamp", ctypes.c_int64),
    ]


@dataclass(frozen=True)
class InterfaceInfo:
    index: int
    luid: int
    name: str
    description: str
    if_type: int
    is_hardware: bool
    is_filter: bool
    is_up: bool
    ipv4_addresses: tuple[str, ...] = ()
    ipv6_addresses: tuple[str, ...] = ()


@dataclass(frozen=True)
class RouteEntry:
    interface_index: int
    interface_luid: int
    prefix: str
    next_hop: str
    metric: int
    protocol: int = 0


@dataclass(frozen=True)
class NetworkSnapshot:
    gateway: str | None
    interface_index: int | None
    interface_luid: int | None
    adapter_name: str | None
    local_ip: str | None
    local_ip6: str | None
    vpn_interfaces: tuple[str, ...]
    vpn_status: str
    routes: tuple[RouteEntry, ...]
    error: str | None = None
    interfaces: tuple[InterfaceInfo, ...] = ()


def _is_vpn_interface(iface: InterfaceInfo, tunnel_indices: set[int]) -> bool:
    if not iface.is_up or iface.is_filter or iface.is_hardware or iface.if_type == _IF_TYPE_LOOPBACK:
        return False
    text = f"{iface.name} {iface.description}".lower()
    if any(token in text for token in _IGNORED_ADAPTER_TOKENS):
        return False
    if iface.index in tunnel_indices:
        return True
    if iface.if_type in (_IF_TYPE_PPP, _IF_TYPE_PROP_VIRTUAL, _IF_TYPE_TUNNEL):
        return any(token in text for token in _VPN_ADAPTER_TOKENS)
    return False


def _pick_local_ipv4(addresses: Iterable[str]) -> str | None:
    for addr in addresses:
        try:
            ip = ipaddress.IPv4Address(addr)
        except ValueError:
            continue
        if not ip.is_link_local and not ip.is_loopback and not ip.is_unspecified:
            return str(ip)
    return None


def _pick_local_ipv6(addresses: Iterable[str]) -> str | None:
    for addr in addresses:
        try:
            ip = ipaddress.IPv6Address(addr)
        except ValueError:
            continue
        if not ip.is_link_local and not ip.is_loopback and not ip.is_unspecified:
            return str(ip)
    return None


def analyze_snapshot(
    interfaces: Iterable[InterfaceInfo],
    routes: Iterable[RouteEntry],
) -> NetworkSnapshot:
    iface_list = list(interfaces)
    route_list = tuple(routes)
    by_index = {iface.index: iface for iface in iface_list if not iface.is_filter}

    hardware_up = {
        iface.index: iface
        for iface in iface_list
        if iface.is_up and not iface.is_filter and iface.is_hardware
    }
    tunnel_prefixes = {"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"}
    tunnel_indices = {
        r.interface_index
        for r in route_list
        if r.prefix in tunnel_prefixes and r.interface_index not in hardware_up
    }

    vpn_names = tuple(
        dict.fromkeys(
            iface.description or iface.name
            for iface in iface_list
            if _is_vpn_interface(iface, tunnel_indices)
        )
    )
    if vpn_names:
        vpn_status = f"Обнаружен ({vpn_names[0]})" if len(vpn_names) == 1 else f"Обнаружено: {len(vpn_names)}"
    else:
        vpn_status = "Не обнаружен"

    default_routes = sorted(
        (
            r
            for r in route_list
            if r.prefix == "0.0.0.0/0"
            and r.next_hop != "0.0.0.0"
            and r.interface_index in hardware_up
        ),
        key=lambda r: (r.metric, r.interface_index),
    )
    if not default_routes:
        return NetworkSnapshot(
            gateway=None,
            interface_index=None,
            interface_luid=None,
            adapter_name=None,
            local_ip=None,
            local_ip6=None,
            vpn_interfaces=vpn_names,
            vpn_status=vpn_status,
            routes=route_list,
            error="Активный физический шлюз не найден",
            interfaces=tuple(iface for iface in iface_list if not iface.is_filter),
        )

    chosen = default_routes[0]
    adapter = by_index[chosen.interface_index]
    local_ip = _pick_local_ipv4(adapter.ipv4_addresses)
    local_ip6 = _pick_local_ipv6(adapter.ipv6_addresses)

    return NetworkSnapshot(
        gateway=chosen.next_hop,
        interface_index=adapter.index,
        interface_luid=adapter.luid,
        adapter_name=adapter.name or adapter.description,
        local_ip=local_ip,
        local_ip6=local_ip6,
        vpn_interfaces=vpn_names,
        vpn_status=vpn_status,
        routes=route_list,
        error=None if local_ip else "У физического адаптера отсутствует IPv4-адрес",
        interfaces=tuple(iface for iface in iface_list if not iface.is_filter),
    )


@dataclass(frozen=True)
class DnsQueryResult:
    ips: tuple[str, ...]
    cnames: tuple[str, ...]
    min_ttl: int | None
    error: str | None = None


@dataclass(frozen=True)
class ResolvedDomain:
    ips: tuple[str, ...]
    min_ttl: int | None
    cnames: tuple[str, ...]
    hosts: tuple[str, ...]
    error: str | None = None
    host_errors: tuple[tuple[str, str], ...] = ()


def _encode_dns_name(ascii_host: str) -> bytes:
    parts = [part.encode("ascii") for part in ascii_host.strip(".").split(".") if part]
    if not parts or any(len(part) > 63 for part in parts):
        raise ValueError(f"Некорректный домен для DNS-запроса: {ascii_host}")
    return b"".join(bytes([len(part)]) + part for part in parts) + b"\x00"


def _read_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    pos = offset
    end_offset: int | None = None
    jumps = 0

    while pos < len(packet):
        length = packet[pos]
        if length == 0:
            if end_offset is None:
                end_offset = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                raise ValueError("Некорректный указатель DNS")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if ptr >= len(packet):
                raise ValueError("Указатель DNS вне границ пакета")
            if end_offset is None:
                end_offset = pos + 2
            pos = ptr
            jumps += 1
            if jumps > 16:
                raise ValueError("Зацикливание указателей DNS")
            continue
        if length > 63 or pos + 1 + length > len(packet):
            raise ValueError("Некорректная метка DNS")
        labels.append(packet[pos + 1 : pos + 1 + length].decode("ascii", errors="replace"))
        pos += 1 + length

    return ".".join(labels).lower(), (end_offset if end_offset is not None else pos)


def _parse_dns_packet(
    packet: bytes,
    *,
    expected_txid: int | None,
) -> tuple[str, DnsQueryResult] | None:
    if len(packet) < 12:
        if expected_txid is not None:
            return "", DnsQueryResult((), (), None, "Короткий ответ DNS")
        return None
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if expected_txid is not None and txid != expected_txid:
        return "", DnsQueryResult((), (), None, "Несовпадение ID ответа DNS")
    if expected_txid is None and (flags & 0x8000) == 0:
        return None
    rcode = flags & 0x0F
    if rcode != 0:
        if expected_txid is not None:
            return "", DnsQueryResult((), (), None, f"DNS вернул код ошибки {rcode}")
        return None

    offset = 12
    qname_first = ""
    try:
        for idx in range(qdcount):
            qname, offset = _read_dns_name(packet, offset)
            offset += 4
            if offset > len(packet):
                if expected_txid is not None:
                    return "", DnsQueryResult((), (), None, "Неполная секция вопросов DNS")
                return None
            if idx == 0:
                qname_first = qname

        ips: set[str] = set()
        cnames: list[str] = []
        min_ttl: int | None = None

        for _ in range(ancount):
            if offset >= len(packet):
                break
            _, offset = _read_dns_name(packet, offset)
            if offset + 10 > len(packet):
                break
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", packet[offset : offset + 10])
            offset += 10
            if offset + rdlen > len(packet):
                break
            rdata = packet[offset : offset + rdlen]
            if rclass == 1 and rtype == 1 and rdlen == 4:
                ip = ipaddress.IPv4Address(rdata)
                if ip.is_global:
                    ips.add(str(ip))
                    min_ttl = ttl if min_ttl is None else min(min_ttl, ttl)
            elif rclass == 1 and rtype == 5:
                cname, _ = _read_dns_name(packet, offset)
                if cname and cname not in cnames:
                    cnames.append(cname)
                    min_ttl = ttl if min_ttl is None else min(min_ttl, ttl)
            offset += rdlen
    except ValueError as exc:
        if expected_txid is not None:
            return "", DnsQueryResult((), (), None, str(exc))
        return None

    if expected_txid is None and not qname_first:
        return None

    return qname_first, DnsQueryResult(
        ips=tuple(sorted(ips, key=ipaddress.IPv4Address)),
        cnames=tuple(cnames),
        min_ttl=min_ttl,
        error=None if ips else "Публичные IPv4-адреса не найдены",
    )


def parse_dns_a_response(packet: bytes, expected_txid: int) -> DnsQueryResult:
    parsed = _parse_dns_packet(packet, expected_txid=expected_txid)
    assert parsed is not None
    return parsed[1]


def parse_dns_packet_with_question(packet: bytes) -> tuple[str, DnsQueryResult] | None:
    """Parse an inbound DNS UDP response packet into (qname, DnsQueryResult)."""
    return _parse_dns_packet(packet, expected_txid=None)


def parse_dns_query_packet(packet: bytes) -> tuple[int, str] | None:
    """Parse an outbound DNS UDP query packet into (txid, lowercase_qname)."""
    if len(packet) < 12:
        return None
    txid, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if (flags & 0x8000) != 0 or qdcount < 1:
        return None
    try:
        qname, _ = _read_dns_name(packet, 12)
    except ValueError:
        return None
    host = qname.strip().lower().rstrip(".")
    return (txid, host) if host else None


def query_dns_a(domain: str, server: str, *, timeout: float = 1.5) -> DnsQueryResult:
    try:
        ascii_host = domain.encode("idna").decode("ascii")
        qname = _encode_dns_name(ascii_host)
    except (UnicodeError, ValueError) as exc:
        return DnsQueryResult((), (), None, str(exc))

    txid = int.from_bytes(os.urandom(2), "big")
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    query = header + qname + struct.pack("!HH", 1, 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.connect((server, 53))
        sock.send(query)
        resp = sock.recv(4096)
        return parse_dns_a_response(resp, txid)
    except OSError as exc:
        return DnsQueryResult((), (), None, str(exc))
    finally:
        sock.close()


def resolve_ipv4(
    domain: str,
    *,
    lookup: Callable[..., list[tuple]] = socket.getaddrinfo,
) -> list[str]:
    try:
        ascii_host = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Некорректный домен: {domain}") from exc

    try:
        records = lookup(ascii_host, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Ошибка DNS для {domain}: {exc}") from exc

    addresses: set[str] = set()
    for record in records:
        raw_ip = record[4][0]
        try:
            ip = ipaddress.IPv4Address(raw_ip)
        except ValueError:
            continue
        if ip.is_global:
            addresses.add(str(ip))

    if not addresses:
        raise ValueError(f"DNS не вернул публичных IPv4-адресов для {domain}")
    return sorted(addresses, key=ipaddress.IPv4Address)


def resolve_domain_bundle(
    domain: str,
    *,
    gateway: str | None = None,
    include_subdomains: bool = True,
    linked_domains: Iterable[str] = (),
    gateway_dns_lookup: Callable[[str, str], DnsQueryResult] = query_dns_a,
    system_lookup: Callable[[str], list[str]] = resolve_ipv4,
) -> ResolvedDomain:
    """Resolve primary domain, optional www subdomain, and linked domains via gateway + system DNS."""
    hosts: list[str] = [domain]
    linked_hosts: set[str] = set()
    if include_subdomains and not domain.startswith("www."):
        hosts.append(f"www.{domain}")
    for extra in linked_domains:
        cleaned = str(extra).strip().lower().rstrip(".")
        if cleaned and cleaned not in hosts:
            hosts.append(cleaned)
            linked_hosts.add(cleaned)
            if include_subdomains and not cleaned.startswith("www.") and cleaned.count(".") == 1:
                www_extra = f"www.{cleaned}"
                if www_extra not in hosts:
                    hosts.append(www_extra)

    ips: set[str] = set()
    cnames: list[str] = []
    min_ttl: int | None = None
    primary_errors: list[str] = []
    host_errors: list[tuple[str, str]] = []

    for idx, host in enumerate(hosts):
        host_ips: set[str] = set()
        host_error: str | None = None
        if gateway:
            gw_res = gateway_dns_lookup(host, gateway)
            host_ips.update(gw_res.ips)
            for cname in gw_res.cnames:
                if cname and cname not in cnames:
                    cnames.append(cname)
            if gw_res.min_ttl is not None and (gw_res.ips or gw_res.cnames):
                min_ttl = gw_res.min_ttl if min_ttl is None else min(min_ttl, gw_res.min_ttl)
            elif gw_res.error:
                host_error = gw_res.error
                if idx == 0:
                    primary_errors.append(gw_res.error)

        try:
            host_ips.update(system_lookup(host))
        except (ValueError, KeyError) as exc:
            if idx == 0:
                primary_errors.append(str(exc))
            elif host_error is None:
                host_error = str(exc)

        # Only report failures for explicitly linked domains (not their synthetic www alias).
        if host in linked_hosts and not host_ips and host_error:
            host_errors.append((host, host_error))
        ips.update(host_ips)

    if not ips:
        msg = primary_errors[-1] if primary_errors else f"DNS не вернул публичных IPv4-адресов для {domain}"
        return ResolvedDomain((), min_ttl, tuple(cnames), tuple(hosts), error=msg, host_errors=tuple(host_errors))

    return ResolvedDomain(
        ips=tuple(sorted(ips, key=ipaddress.IPv4Address)),
        min_ttl=min_ttl,
        cnames=tuple(cnames),
        hosts=tuple(hosts),
        error=None,
        host_errors=tuple(host_errors),
    )


def resolve_ipv6(
    domain: str,
    *,
    lookup: Callable[..., list[tuple]] = socket.getaddrinfo,
) -> list[str]:
    try:
        ascii_host = domain.encode("idna").decode("ascii")
        records = lookup(ascii_host, None, socket.AF_INET6, socket.SOCK_STREAM)
    except (UnicodeError, OSError):
        return []

    addresses: set[str] = set()
    for record in records:
        raw_ip = record[4][0]
        try:
            ip = ipaddress.IPv6Address(raw_ip)
        except ValueError:
            continue
        if ip.is_global:
            addresses.add(str(ip))
    return sorted(addresses, key=ipaddress.IPv6Address)


def probe_windows_route(ip_str: str, port: int = 443) -> tuple[int | None, str | None]:
    """Return (best_interface_index, selected_source_ip) chosen by Windows for ip_str."""
    ip_obj = ipaddress.ip_address(ip_str)
    family = socket.AF_INET if ip_obj.version == 4 else socket.AF_INET6

    best_if: int | None = None
    try:
        dll = _iphlpapi()
        sa = _SOCKADDR_INET()
        if family == socket.AF_INET:
            sa.Ipv4.sin_family = socket.AF_INET
            sa.Ipv4.sin_port = socket.htons(port)
            sa.Ipv4.sin_addr[:] = ip_obj.packed
        else:
            sa.Ipv6.sin6_family = socket.AF_INET6
            sa.Ipv6.sin6_port = socket.htons(port)
            sa.Ipv6.sin6_addr[:] = ip_obj.packed
        if_idx = wintypes.DWORD()
        if dll.GetBestInterfaceEx(ctypes.byref(sa), ctypes.byref(if_idx)) == 0:
            best_if = int(if_idx.value)
    except (AttributeError, OSError):
        pass

    source_ip: str | None = None
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.connect((str(ip_obj), port))
        source_ip = sock.getsockname()[0]
    except OSError:
        source_ip = None
    finally:
        sock.close()

    return best_if, source_ip


_IPHLPAPI_DLL: ctypes.WinDLL | None = None


def _iphlpapi() -> ctypes.WinDLL:
    global _IPHLPAPI_DLL
    if _IPHLPAPI_DLL is not None:
        return _IPHLPAPI_DLL
    dll = ctypes.WinDLL("iphlpapi")
    dll.GetUnicastIpAddressTable.argtypes = [ctypes.c_ushort, ctypes.POINTER(ctypes.c_void_p)]
    dll.GetUnicastIpAddressTable.restype = wintypes.ULONG
    dll.GetIfTable2.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    dll.GetIfTable2.restype = wintypes.ULONG
    dll.GetIpForwardTable2.argtypes = [ctypes.c_ushort, ctypes.POINTER(ctypes.c_void_p)]
    dll.GetIpForwardTable2.restype = wintypes.ULONG
    dll.FreeMibTable.argtypes = [ctypes.c_void_p]
    dll.FreeMibTable.restype = None
    dll.InitializeIpForwardEntry.argtypes = [ctypes.c_void_p]
    dll.InitializeIpForwardEntry.restype = None
    dll.CreateIpForwardEntry2.argtypes = [ctypes.c_void_p]
    dll.CreateIpForwardEntry2.restype = wintypes.ULONG
    dll.DeleteIpForwardEntry2.argtypes = [ctypes.c_void_p]
    dll.DeleteIpForwardEntry2.restype = wintypes.ULONG
    dll.GetBestInterfaceEx.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
    dll.GetBestInterfaceEx.restype = wintypes.DWORD
    dll.SetTcpEntry.argtypes = [ctypes.c_void_p]
    dll.SetTcpEntry.restype = wintypes.DWORD
    _IPHLPAPI_DLL = dll
    return dll


_MIB_TCP_STATE_DELETE_TCB = 12


class _MIB_TCPROW(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
    ]


def delete_ipv4_tcp_connection(local_ip: str, local_port: int, remote_ip: str, remote_port: int) -> bool:
    """Terminate an active IPv4 TCP socket via SetTcpEntry."""
    try:
        dll = _iphlpapi()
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


def reset_tcp_connections(
    *,
    target_ips: set[str] | None = None,
    match_local_ip: str | None = None,
    exclude_local_ip: str | None = None,
    pid_filter: Callable[[int], bool] | None = None,
    conn_provider: Callable[..., list] = psutil.net_connections,
    tcp_resetter: Callable[[str, int, str, int], bool] = delete_ipv4_tcp_connection,
) -> int:
    """Reset matching ESTABLISHED public IPv4 TCP sockets."""
    if target_ips is not None and not target_ips:
        return 0
    try:
        conns = conn_provider(kind="tcp")
    except (psutil.AccessDenied, OSError):
        return 0

    reset_count = 0
    reset_states = (psutil.CONN_ESTABLISHED, getattr(psutil, "CONN_SYN_SENT", "SYN_SENT"))
    for conn in conns:
        if conn.status not in reset_states or not conn.laddr or not conn.raddr:
            continue
        if getattr(conn, "family", socket.AF_INET) != socket.AF_INET:
            continue
        remote_ip = str(conn.raddr.ip)
        try:
            if not ipaddress.IPv4Address(remote_ip).is_global:
                continue
        except ValueError:
            continue
        if target_ips is not None and remote_ip not in target_ips:
            continue
        local_ip = str(conn.laddr.ip)
        if match_local_ip is not None and local_ip != match_local_ip:
            continue
        if exclude_local_ip is not None and local_ip == exclude_local_ip:
            continue
        if pid_filter is not None:
            pid = int(conn.pid) if conn.pid else 0
            if not pid or not pid_filter(pid):
                continue
        if tcp_resetter(local_ip, int(conn.laddr.port), remote_ip, int(conn.raddr.port)):
            reset_count += 1
    return reset_count


BYPASSWAY_METRIC = 55
BYPASSWAY_APP_METRIC = 56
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


def _fill_ipv4_route_row(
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
        dll = _iphlpapi()
        row = MIB_IPFORWARD_ROW2()
        dll.InitializeIpForwardEntry(ctypes.byref(row))
        _fill_ipv4_route_row(row, interface_luid, interface_index, ip, gateway, metric)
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
        dll = _iphlpapi()
        row = MIB_IPFORWARD_ROW2()
        dll.InitializeIpForwardEntry(ctypes.byref(row))
        _fill_ipv4_route_row(row, interface_luid, interface_index, ip, gateway, metric)
        rc = dll.DeleteIpForwardEntry2(ctypes.byref(row))
        if rc in (0, _ERROR_NOT_FOUND):
            return
        if rc == _ERROR_ACCESS_DENIED:
            raise PermissionError("Требуются права администратора для удаления маршрута")
        raise OSError(rc, ctypes.FormatError(rc))


def _read_table(call_fn: Callable[[ctypes.c_void_p], int], row_type: type[ctypes.Structure]) -> list:
    dll = _iphlpapi()
    table_ptr = ctypes.c_void_p()
    rc = call_fn(ctypes.byref(table_ptr))
    if rc != 0:
        raise OSError(rc, ctypes.FormatError(rc))
    if not table_ptr.value:
        return []
    try:
        count = wintypes.ULONG.from_address(table_ptr.value).value
        # MIB_*_TABLE2 starts with ULONG NumEntries followed by 4 bytes of alignment padding on x64.
        base = table_ptr.value + 8
        stride = ctypes.sizeof(row_type)
        return [row_type.from_buffer_copy(row_type.from_address(base + idx * stride)) for idx in range(count)]
    finally:
        dll.FreeMibTable(table_ptr)


def read_windows_snapshot() -> NetworkSnapshot:
    dll = _iphlpapi()

    ip_rows = _read_table(
        lambda ptr: dll.GetUnicastIpAddressTable(socket.AF_UNSPEC, ptr),
        _MIB_UNICASTIPADDRESS_ROW,
    )
    ipv4_by_if: dict[int, list[tuple[int, str]]] = {}
    ipv6_by_if: dict[int, list[tuple[int, str]]] = {}
    for row in ip_rows:
        if row.DadState != _DAD_STATE_PREFERRED:
            continue
        fam = row.Address.si_family
        if fam == socket.AF_INET:
            addr = str(ipaddress.IPv4Address(bytes(row.Address.Ipv4.sin_addr)))
            ipv4_by_if.setdefault(row.InterfaceIndex, []).append((row.SkipAsSource, addr))
        elif fam == socket.AF_INET6:
            addr = str(ipaddress.IPv6Address(bytes(row.Address.Ipv6.sin6_addr)))
            ipv6_by_if.setdefault(row.InterfaceIndex, []).append((row.SkipAsSource, addr))

    if_rows = _read_table(dll.GetIfTable2, _MIB_IF_ROW2)
    interfaces: list[InterfaceInfo] = []
    for row in if_rows:
        idx = int(row.InterfaceIndex)
        v4 = tuple(addr for _, addr in sorted(ipv4_by_if.get(idx, []), key=lambda item: item[0]))
        v6 = tuple(addr for _, addr in sorted(ipv6_by_if.get(idx, []), key=lambda item: item[0]))
        interfaces.append(
            InterfaceInfo(
                index=idx,
                luid=int(row.InterfaceLuid),
                name=row.Alias.strip(),
                description=row.Description.strip(),
                if_type=int(row.Type),
                is_hardware=bool(row.InterfaceAndOperStatusFlags & _FLAG_HARDWARE),
                is_filter=bool(row.InterfaceAndOperStatusFlags & _FLAG_FILTER),
                is_up=row.OperStatus == _OPER_STATUS_UP,
                ipv4_addresses=v4,
                ipv6_addresses=v6,
            )
        )

    route_rows = _read_table(
        lambda ptr: dll.GetIpForwardTable2(socket.AF_INET, ptr),
        MIB_IPFORWARD_ROW2,
    )
    routes = [
        RouteEntry(
            interface_index=int(row.InterfaceIndex),
            interface_luid=int(row.InterfaceLuid),
            prefix=f"{ipaddress.IPv4Address(bytes(row.DestinationPrefix.Prefix.Ipv4.sin_addr))}/{row.DestinationPrefix.PrefixLength}",
            next_hop=str(ipaddress.IPv4Address(bytes(row.NextHop.Ipv4.sin_addr))),
            metric=int(row.Metric),
            protocol=int(row.Protocol),
        )
        for row in route_rows
    ]
    return analyze_snapshot(interfaces, routes)
