from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import ipaddress
import socket
from typing import Callable, Iterable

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
    )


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


def _iphlpapi() -> ctypes.WinDLL:
    return ctypes.WinDLL("iphlpapi")


def _read_table(call_fn: Callable[[ctypes.c_void_p], int], row_type: type[ctypes.Structure]) -> list:
    dll = _iphlpapi()
    table_ptr = ctypes.c_void_p()
    rc = call_fn(ctypes.byref(table_ptr))
    if rc != 0:
        raise OSError(rc, ctypes.FormatError(rc))
    try:
        count = wintypes.ULONG.from_address(table_ptr.value).value
        # MIB_*_TABLE2 starts with ULONG NumEntries followed by 4 bytes of alignment padding on x64.
        base = table_ptr.value + 8
        stride = ctypes.sizeof(row_type)
        return [row_type.from_address(base + idx * stride) for idx in range(count)]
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
