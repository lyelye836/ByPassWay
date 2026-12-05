from __future__ import annotations

from pathlib import Path

from bypassway.bridge import Bridge
from bypassway.config import ConfigStore
from bypassway.network import NetworkSnapshot
from bypassway.packet_engine import PacketEngine
from bypassway.processes import RunningProgram
from bypassway.routes import BYPASSWAY_METRIC, RouteManager


class _FakeRouteBackend:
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


class _FakeDivert:
    def open(self) -> None:
        return None

    def close(self) -> None:
        return None

    def recv(self):
        raise OSError("closed")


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
    routes = RouteManager(store, backend=_FakeRouteBackend(snap), resolver=lambda d: ["93.184.216.34"])
    packet_engine = PacketEngine(
        store,
        divert_factory=lambda *a, **kw: _FakeDivert(),
        conn_provider=lambda kind="inet": [],
    )
    sample_procs = [
        RunningProgram(
            name="Sample",
            executable="sample.exe",
            path=r"C:\Apps\sample.exe",
            window_title="Sample Window",
            pid_count=2,
            has_window=True,
        )
    ]
    return Bridge(
        store,
        routes=routes,
        packet_engine=packet_engine,
        process_lister=lambda: sample_procs,
        autostart_setter=lambda enabled: None,
        autostart_checker=lambda: store.snapshot()["autostart"],
        domain_diagnoser=lambda domain, r: {
            "domain": domain,
            "verdict": {"state": "active", "text": "OK"},
            "dns": {"system_ipv4": ["93.184.216.34"], "gateway_ipv4": ["93.184.216.34"], "system_ipv6": []},
            "probes": [],
            "conflicts": [],
            "active_connections": [],
            "warnings": [],
        },
    )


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

    diag_res = bridge.diagnose_site("https://www.yandex.ru/")
    assert diag_res["ok"] is True
    assert diag_res["report"]["domain"] == "yandex.ru"

    ext_res = bridge.list_external_routes()
    assert ext_res["ok"] is True
    assert ext_res["routes"] == []

    themed = bridge.set_theme("dark")
    assert themed["ok"] is True
    assert themed["state"]["theme"] == "dark"


def test_bridge_app_lifecycle(tmp_path: Path) -> None:
    exe = tmp_path / "sample.exe"
    exe.write_bytes(b"MZ")
    bridge = _make_bridge(tmp_path)

    procs = bridge.list_running_processes()
    assert procs["ok"] is True
    assert procs["processes"][0]["executable"] == "sample.exe"
    assert procs["processes"][0]["pid_count"] == 2

    res = bridge.add_app(str(exe), "direct")
    assert res["ok"] is True
    assert len(res["state"]["apps"]) == 1
    assert res["state"]["apps"][0]["status"]["state"] == "active"

    res = bridge.set_app_route(str(exe), "vpn")
    assert res["ok"] is True
    assert res["state"]["apps"][0]["route"] == "vpn"
    assert res["state"]["apps"][0]["status"]["state"] == "vpn"

    res = bridge.toggle_app(str(exe))
    assert res["ok"] is True
    assert res["state"]["apps"][0]["enabled"] is False

    res = bridge.remove_app(str(exe))
    assert res["ok"] is True
    assert res["state"]["apps"] == []
    bridge.shutdown()


def test_bridge_autostart_failure_preserves_config(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    snap = NetworkSnapshot(
        gateway="192.168.1.1",
        interface_index=8,
        interface_luid=800,
        adapter_name="Wi-Fi",
        local_ip="192.168.1.90",
        local_ip6=None,
        vpn_interfaces=(),
        vpn_status="Не обнаружен",
        routes=(),
    )
    routes = RouteManager(store, backend=_FakeRouteBackend(snap))

    def fail_autostart(enabled: bool) -> None:
        raise PermissionError("Требуются права администратора")

    bridge = Bridge(
        store,
        routes=routes,
        packet_engine=PacketEngine(store, divert_factory=lambda *a, **kw: _FakeDivert()),
        autostart_setter=fail_autostart,
        autostart_checker=lambda: False,
    )
    res = bridge.set_autostart(True)
    assert res["ok"] is False
    assert "администратора" in res["error"]
    assert store.snapshot()["autostart"] is False


def test_bridge_subdomains_discovery_quic_and_reconnect(tmp_path: Path) -> None:
    from bypassway.discovery import DiscoveryResult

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
    routes = RouteManager(store, backend=_FakeRouteBackend(snap), resolver=lambda d: ["188.40.167.81"])
    engine = PacketEngine(
        store,
        divert_factory=lambda *a, **kw: _FakeDivert(),
        conn_provider=lambda kind="inet": [],
    )
    bridge = Bridge(
        store,
        routes=routes,
        packet_engine=engine,
        autostart_checker=lambda: False,
        domain_discoverer=lambda dom, **kw: DiscoveryResult(
            domain=dom,
            candidates=({"domain": "2ip.io", "source": "переадресация"},),
            errors=(),
        ),
    )

    add_res = bridge.add_site("2ip.ru", "direct", False)
    assert add_res["ok"] is True
    assert add_res["state"]["sites"][0]["include_subdomains"] is False

    sub_res = bridge.set_site_subdomains("2ip.ru", True)
    assert sub_res["ok"] is True
    assert sub_res["state"]["sites"][0]["include_subdomains"] is True

    disc_res = bridge.discover_related_domains("2ip.ru")
    assert disc_res["ok"] is True
    assert disc_res["candidates"] == [{"domain": "2ip.io", "source": "переадресация"}]

    link_res = bridge.set_site_linked_domains("2ip.ru", ["2ip.io"])
    assert link_res["ok"] is True
    assert link_res["state"]["sites"][0]["linked_domains"] == ["2ip.io"]

    quic_res = bridge.set_quic_fallback(False)
    assert quic_res["ok"] is True
    assert quic_res["state"]["quic_fallback"] is False

    rec_res = bridge.reconnect_apps()
    assert rec_res["ok"] is True
    bridge.shutdown()


def test_bridge_titlebar_mode_and_window_actions(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    routes = RouteManager(
        store,
        backend=_FakeRouteBackend(
            NetworkSnapshot(
                gateway="192.168.1.1",
                interface_index=1,
                interface_luid=100,
                adapter_name="Eth",
                local_ip="192.168.1.2",
                local_ip6=None,
                vpn_interfaces=(),
                vpn_status="Не обнаружен",
                routes=(),
            )
        ),
        resolver=lambda _d: ["93.184.216.34"],
    )
    bridge = Bridge(
        store,
        routes=routes,
        packet_engine=PacketEngine(store, divert_factory=lambda *a, **kw: _FakeDivert(), conn_provider=lambda kind="inet": []),
        autostart_checker=lambda: False,
        titlebar_mode="custom",
    )
    events: list[tuple[str, int | None]] = []

    def on_win(action: str, hit: int | None) -> dict[str, object]:
        events.append((action, hit))
        return {"maximized": action == "toggle_maximize"}

    bridge.attach_callbacks(on_window_action=on_win)
    assert bridge.get_state()["state"]["titlebar_mode"] == "custom"
    assert bridge.window_minimize()["ok"] is True
    assert bridge.window_toggle_maximize() == {"ok": True, "maximized": True}
    assert bridge.window_hit_drag(2)["ok"] is True
    assert bridge.window_close()["ok"] is True
    assert events == [("minimize", None), ("toggle_maximize", None), ("hit_drag", 2), ("close", None)]
    bridge.shutdown()


def test_bridge_shutdown_is_idempotent(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    calls: list[str] = []

    class _SpyRoutes:
        def cleanup(self) -> int:
            calls.append("routes.cleanup")
            return 0

    class _SpyEngine:
        def set_dns_callback(self, cb) -> None:
            pass

        def stop(self) -> None:
            calls.append("engine.stop")

    class _SpyDnsWorker:
        def set_on_routes_updated(self, cb) -> None:
            pass

        def stop(self) -> None:
            calls.append("dns.stop")

    bridge = Bridge(
        store,
        routes=_SpyRoutes(),  # type: ignore[arg-type]
        dns_worker=_SpyDnsWorker(),  # type: ignore[arg-type]
        packet_engine=_SpyEngine(),  # type: ignore[arg-type]
    )
    bridge.shutdown()
    bridge.shutdown()
    assert calls == ["dns.stop", "engine.stop", "routes.cleanup"]


def test_bridge_refresh_dns_now_distinguishes_dns_failure_from_no_sites(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    store.add_sites(["example.com"], "direct", auto_link_companions=False)
    routes = RouteManager(
        store,
        backend=_FakeRouteBackend(
            NetworkSnapshot(
                gateway="192.168.1.1",
                interface_index=1,
                interface_luid=100,
                adapter_name="Eth",
                local_ip="192.168.1.2",
                local_ip6=None,
                vpn_interfaces=(),
                vpn_status="Не обнаружен",
                routes=(),
            )
        ),
        resolver=lambda _d: [],
    )
    bridge = Bridge(
        store,
        routes=routes,
        packet_engine=PacketEngine(store, divert_factory=lambda *a, **kw: _FakeDivert(), conn_provider=lambda kind="inet": []),
        autostart_checker=lambda: False,
    )
    res = bridge.refresh_dns_now()
    assert res["ok"] is True
    assert "Нет активных прямых сайтов" not in res["message"]
    bridge.shutdown()
