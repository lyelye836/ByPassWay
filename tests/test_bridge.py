from __future__ import annotations

from pathlib import Path

from bypassway.bridge import Bridge
from bypassway.config import ConfigStore
from bypassway.network import NetworkSnapshot
from bypassway.routes import BYPASSWAY_METRIC, RouteManager


class _FakeBackend:
    def __init__(self, snapshot: NetworkSnapshot) -> None:
        self._snapshot = snapshot

    def snapshot(self) -> NetworkSnapshot:
        return self._snapshot

    def add_host_route(
        self,
        interface_luid: int,
        interface_index: int,
        ip: str,
        gateway: str,
        metric: int = BYPASSWAY_METRIC,
    ) -> None:
        return None

    def delete_host_route(
        self,
        interface_luid: int,
        interface_index: int,
        ip: str,
        gateway: str,
        metric: int = BYPASSWAY_METRIC,
    ) -> None:
        return None


def _make_bridge(tmp_path: Path) -> Bridge:
    store = ConfigStore(data_dir=tmp_path)
    snap = NetworkSnapshot(
        gateway="192.168.1.1",
        interface_index=8,
        interface_luid=800,
        adapter_name="Wi-Fi",
        local_ip="192.168.1.90",
        local_ip6=None,
        vpn_interfaces=("TAP-Windows",),
        vpn_status="Обнаружен (TAP-Windows)",
        routes=(),
    )
    routes = RouteManager(store, backend=_FakeBackend(snap), resolver=lambda d: ["93.184.216.34"])
    return Bridge(store, routes=routes)


def test_bridge_site_and_theme_roundtrip(tmp_path: Path) -> None:
    bridge = _make_bridge(tmp_path)

    initial = bridge.get_state()
    assert initial["ok"] is True
    assert initial["state"]["theme"] == "light"
    assert initial["state"]["sites"] == []
    assert initial["state"]["network"]["gateway"] == "192.168.1.1"
    assert initial["state"]["network"]["adapter"] == "Wi-Fi"

    res = bridge.add_site("https://www.yandex.ru/", "direct")
    assert res["ok"] is True
    assert res["added"] == 1
    assert res["state"]["sites"][0]["domain"] == "yandex.ru"
    assert res["state"]["sites"][0]["status"]["state"] == "active"

    dup = bridge.add_site("yandex.ru", "direct")
    assert dup["ok"] is False

    dns_res = bridge.refresh_dns_now()
    assert dns_res["ok"] is True
    assert "DNS проверен" in dns_res["message"]

    net_res = bridge.refresh_network()
    assert net_res["ok"] is True
    assert net_res["state"]["network"]["local_ip"] == "192.168.1.90"

    themed = bridge.set_theme("dark")
    assert themed["ok"] is True
    assert themed["state"]["theme"] == "dark"


def test_bridge_app_lifecycle(tmp_path: Path) -> None:
    exe = tmp_path / "sample.exe"
    exe.write_bytes(b"MZ")
    bridge = _make_bridge(tmp_path)

    res = bridge.add_app(str(exe), "direct")
    assert res["ok"] is True
    assert len(res["state"]["apps"]) == 1

    res = bridge.set_app_route(str(exe), "vpn")
    assert res["ok"] is True
    assert res["state"]["apps"][0]["route"] == "vpn"

    res = bridge.toggle_app(str(exe))
    assert res["ok"] is True
    assert res["state"]["apps"][0]["enabled"] is False

    res = bridge.remove_app(str(exe))
    assert res["ok"] is True
    assert res["state"]["apps"] == []
