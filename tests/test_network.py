from __future__ import annotations

import socket

import pytest

from bypassway.network import (
    InterfaceInfo,
    NetworkSnapshot,
    RouteEntry,
    analyze_snapshot,
    read_windows_snapshot,
    resolve_ipv4,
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
