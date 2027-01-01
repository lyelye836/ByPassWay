from __future__ import annotations

from pathlib import Path
import subprocess
import threading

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
    def __init__(self) -> None:
        self._closed = threading.Event()

    def open(self) -> None:
        self._closed.clear()

    def close(self) -> None:
        self._closed.set()

    def recv(self):
        self._closed.wait(timeout=5.0)
        raise OSError("closed")


def _make_bridge(tmp_path: Path, **kwargs) -> Bridge:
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
        **kwargs,
    )


def test_bridge_site_and_theme_roundtrip(tmp_path: Path) -> None:
    bridge = _make_bridge(tmp_path)

    initial = bridge.get_state()
    assert initial["ok"] is True
    assert initial["state"]["theme"] == "dark"
    assert initial["state"]["sites"] == []
    assert initial["state"]["network"]["gateway"] == "192.168.1.1"
    assert initial["state"]["network"]["adapter"] == "Wi-Fi"
    assert initial["state"]["recommended"]
    assert initial["state"]["recommended_catalog_version"]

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

    themed = bridge.set_theme("light")
    assert themed["ok"] is True
    assert themed["state"]["theme"] == "light"
    back = bridge.set_theme("dark")
    assert back["ok"] is True
    assert back["state"]["theme"] == "dark"


def test_bridge_resolve_route_conflicts(tmp_path: Path) -> None:
    from dataclasses import replace
    from bypassway.network import RouteEntry

    class _MutatingBackend:
        def __init__(self, snapshot: NetworkSnapshot) -> None:
            self.snapshot_state = snapshot
            self.deleted: list[tuple[str, str]] = []

        def snapshot(self) -> NetworkSnapshot:
            return self.snapshot_state

        def add_host_route(self, interface_luid, interface_index, ip, gateway, metric=BYPASSWAY_METRIC) -> None:
            self.snapshot_state = replace(
                self.snapshot_state,
                routes=self.snapshot_state.routes
                + (RouteEntry(interface_index, interface_luid, f"{ip}/32", gateway, metric),),
            )

        def delete_host_route(self, interface_luid, interface_index, ip, gateway, metric=BYPASSWAY_METRIC) -> None:
            self.deleted.append((ip, gateway))
            self.snapshot_state = replace(
                self.snapshot_state,
                routes=tuple(r for r in self.snapshot_state.routes if r.prefix != f"{ip}/32"),
            )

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
        routes=(RouteEntry(11, 1100, "93.184.216.34/32", "10.0.0.1", metric=0),),
    )
    backend = _MutatingBackend(snap)
    routes = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: ["93.184.216.34"],
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *args: False,
    )
    engine = PacketEngine(
        store,
        divert_factory=lambda *a, **kw: _FakeDivert(),
        conn_provider=lambda kind="inet": [],
    )
    bridge = Bridge(store, routes=routes, packet_engine=engine, autostart_checker=lambda: False)

    added = bridge.add_site("example.com", "direct")
    assert added["ok"] is True
    site = added["state"]["sites"][0]
    assert site["status"]["conflict"] is True

    # Backend refuses malformed, unknown, and non-direct targets before touching routes.
    assert bridge.resolve_route_conflicts(123)["ok"] is False
    assert bridge.resolve_route_conflicts("unknown.example")["ok"] is False
    vpn = bridge.set_site_route("example.com", "vpn")
    assert vpn["ok"] is True
    blocked = bridge.resolve_route_conflicts("example.com")
    assert blocked["ok"] is False
    assert backend.deleted == []
    direct_again = bridge.set_site_route("example.com", "direct")
    assert direct_again["state"]["sites"][0]["status"]["conflict"] is True

    fixed = bridge.resolve_route_conflicts("")
    assert fixed["ok"] is True
    assert fixed["removed"] == 1
    assert fixed["remaining"] == 0
    assert "исправлены" in fixed["message"]
    site = fixed["state"]["sites"][0]
    assert site["status"]["state"] == "active"
    assert not site["status"].get("conflict")
    assert backend.deleted == [("93.184.216.34", "10.0.0.1")]

    # A healthy site has nothing to fix and must not delete anything.
    noop = bridge.resolve_route_conflicts("example.com")
    assert noop["ok"] is True
    assert noop["removed"] == 0
    assert noop["message"] == "Конфликтов маршрутов нет"
    assert backend.deleted == [("93.184.216.34", "10.0.0.1")]

    again = bridge.resolve_route_conflicts("")
    assert again["ok"] is True
    assert again["message"] == "Конфликтов маршрутов нет"

    missing = bridge.resolve_route_conflicts("unknown.example")
    assert missing["ok"] is False


def test_bridge_resolve_route_conflicts_syncs_after_partial_permission_error(tmp_path: Path) -> None:
    from dataclasses import replace
    from bypassway.network import RouteEntry

    class _PartialDenyBackend:
        def __init__(self, snapshot: NetworkSnapshot) -> None:
            self.snapshot_state = snapshot
            self.deleted: list[tuple[str, str]] = []
            self.added: list[tuple[str, str]] = []
            self.delete_calls = 0

        def snapshot(self) -> NetworkSnapshot:
            return self.snapshot_state

        def add_host_route(self, interface_luid, interface_index, ip, gateway, metric=BYPASSWAY_METRIC) -> None:
            self.added.append((ip, gateway))
            self.snapshot_state = replace(
                self.snapshot_state,
                routes=self.snapshot_state.routes
                + (RouteEntry(interface_index, interface_luid, f"{ip}/32", gateway, metric),),
            )

        def delete_host_route(self, interface_luid, interface_index, ip, gateway, metric=BYPASSWAY_METRIC) -> None:
            self.delete_calls += 1
            if self.delete_calls > 1:
                raise PermissionError("Требуются права администратора")
            self.deleted.append((ip, gateway))
            self.snapshot_state = replace(
                self.snapshot_state,
                routes=tuple(r for r in self.snapshot_state.routes if r.prefix != f"{ip}/32"),
            )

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
        routes=(
            RouteEntry(11, 1100, "93.184.216.34/32", "10.0.0.1", metric=0),
            RouteEntry(11, 1100, "93.184.216.35/32", "10.0.0.1", metric=0),
        ),
    )
    backend = _PartialDenyBackend(snap)
    routes = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: ["93.184.216.34", "93.184.216.35"],
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *args: False,
    )
    engine = PacketEngine(
        store,
        divert_factory=lambda *a, **kw: _FakeDivert(),
        conn_provider=lambda kind="inet": [],
    )
    bridge = Bridge(store, routes=routes, packet_engine=engine, autostart_checker=lambda: False)
    assert bridge.add_site("example.com", "direct")["ok"] is True

    fixed = bridge.resolve_route_conflicts("example.com")

    assert fixed["ok"] is True
    assert fixed["removed"] == 1
    assert fixed["failed"] == 1
    assert fixed["remaining"] == 1
    assert "права администратора" in fixed["message"]
    # The deleted route was recreated by the resync that must run before returning.
    assert ("93.184.216.34", "192.168.1.1") in backend.added
    site = fixed["state"]["sites"][0]
    assert site["status"]["conflict"] is True


def test_bridge_logs_copy_and_export(tmp_path: Path) -> None:
    copied: list[str] = []
    bridge = _make_bridge(tmp_path, clipboard_writer=copied.append)
    bridge._store.append_log("error", "boom")
    bridge._store.append_log("warn", "dns warning")

    res = bridge.copy_logs("warn")
    assert res == {"ok": True, "copied": True, "count": 1}
    assert len(copied) == 1
    assert copied[0].endswith("\twarn\tdns warning")
    assert "\terror\t" not in copied[0]

    # No entries for this tab: do not touch the clipboard.
    empty_res = bridge.copy_logs("action")
    assert empty_res == {"ok": True, "copied": False, "count": 0, "empty": True}
    assert len(copied) == 1

    class _FakeSaveWindow:
        def __init__(self, result):
            self.result = result
            self.calls: list[dict] = []

        def create_file_dialog(self, dialog_type, **kwargs):
            self.calls.append(kwargs)
            return self.result

    chosen = tmp_path / "saved-log"  # no suffix: must get .txt
    window = _FakeSaveWindow([str(chosen)])
    bridge.attach_window(window)
    exp = bridge.export_logs("error")
    assert exp["ok"] is True and exp["saved"] is True and exp["count"] == 1
    assert window.calls[0]["save_filename"] == "bypassway-log-error.txt"
    written = Path(exp["path"])
    assert written == tmp_path / "saved-log.txt"
    assert written.read_text(encoding="utf-8").endswith("\terror\tboom")
    assert "\twarn\t" not in written.read_text(encoding="utf-8")

    # Cancel returns saved=False; invalid level fails closed.
    window.result = None
    assert bridge.export_logs() == {"ok": True, "saved": False}
    assert bridge.copy_logs("bogus")["ok"] is False
    assert bridge.export_logs("bogus")["ok"] is False

    # Empty log: neither copy nor export opens a dialog.
    empty_dir = tmp_path / "empty_logs"
    empty_dir.mkdir()
    empty_bridge = _make_bridge(empty_dir, clipboard_writer=copied.append)
    empty_bridge.attach_window(_FakeSaveWindow([str(tmp_path / "never.txt")]))
    assert empty_bridge.copy_logs() == {"ok": True, "copied": False, "count": 0, "empty": True}
    assert empty_bridge.export_logs() == {"ok": True, "saved": False, "empty": True}
    assert len(copied) == 1


def test_bridge_onboarding_completion_persists(tmp_path: Path) -> None:
    bridge = _make_bridge(tmp_path)
    state = bridge.get_state()["state"]
    assert state["onboarding_completed"] is False

    res = bridge.complete_onboarding()
    assert res["ok"] is True
    assert res["state"]["onboarding_completed"] is True
    assert ConfigStore(data_dir=tmp_path).snapshot()["onboarding_completed"] is True


def test_bridge_recommended_batch_dedupes_subdomains(tmp_path: Path) -> None:
    bridge = _make_bridge(tmp_path)

    res = bridge.add_recommended_sites(["yandex.ru", "market.yandex.ru", "ozon.ru"])

    assert res["ok"] is True
    assert res["added"] == 2
    domains = [site["domain"] for site in res["state"]["sites"]]
    assert "yandex.ru" in domains
    assert "ozon.ru" in domains
    assert "market.yandex.ru" not in domains


def test_bridge_app_lifecycle(tmp_path: Path) -> None:
    exe = tmp_path / "sample.exe"
    exe.write_bytes(b"MZ")
    bridge = _make_bridge(tmp_path)

    procs = bridge.list_running_processes()
    assert procs["ok"] is True
    assert procs["processes"][0]["executable"] == "sample.exe"
    assert procs["processes"][0]["pid_count"] == 2
    assert "icon" in procs["processes"][0]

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


def test_bridge_rejects_coerced_values(tmp_path: Path) -> None:
    bridge = _make_bridge(tmp_path)

    assert bridge.set_dns_settings(True, 5.9)["ok"] is False  # type: ignore[arg-type]
    assert bridge.set_dns_settings(True, True)["ok"] is False  # type: ignore[arg-type]
    assert bridge.set_quic_fallback("false")["ok"] is False  # type: ignore[arg-type]
    assert bridge.add_site("bad.example", "direct", "yes")["ok"] is False  # type: ignore[arg-type]
    assert bridge.add_site(123)["ok"] is False  # type: ignore[arg-type]
    assert bridge.set_autostart("false")["ok"] is False  # type: ignore[arg-type]
    bridge.shutdown()


def test_bridge_caches_autostart_and_survives_timeout(tmp_path: Path) -> None:
    bridge = _make_bridge(tmp_path)
    calls: list[int] = []
    fail = [False]

    def checker() -> bool:
        calls.append(1)
        if fail[0]:
            raise subprocess.TimeoutExpired(["schtasks"], 10)
        return True

    bridge._autostart_checker = checker
    bridge._autostart_cache = None

    first = bridge.get_state()
    assert first["ok"] is True
    assert first["state"]["autostart"] is True

    # A second state build must reuse the cached result instead of spawning schtasks again.
    bridge.get_state()
    assert len(calls) == 1

    # A timeout must not break the state payload; the persisted value is shown.
    fail[0] = True
    bridge._autostart_cache = None
    third = bridge.get_state()
    assert third["ok"] is True
    assert third["state"]["autostart"] is False

    calls_after_timeout = len(calls)
    bridge.get_state()
    assert len(calls) == calls_after_timeout

    def fail_setter(_: bool) -> None:
        raise subprocess.TimeoutExpired(["schtasks"], 15)

    bridge._autostart_setter = fail_setter
    result = bridge.set_autostart(True)
    assert result["ok"] is False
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


def test_bridge_global_pause_and_resume_preserves_rules(tmp_path: Path) -> None:
    from bypassway.routes import NetworkMonitor

    exe = tmp_path / "game.exe"
    exe.write_bytes(b"MZ")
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
    routes = RouteManager(store, backend=_FakeRouteBackend(snap), resolver=lambda _d: ["93.184.216.34"])
    engine = PacketEngine(store, divert_factory=lambda *a, **kw: _FakeDivert(), conn_provider=lambda kind="inet": [])
    monitor = NetworkMonitor(lambda: snap, debounce_sec=0.0)
    bridge = Bridge(
        store,
        routes=routes,
        packet_engine=engine,
        net_monitor=monitor,
        autostart_checker=lambda: False,
    )

    bridge.add_site("example.com", "direct")
    bridge.add_app(str(exe), "direct")
    assert routes.owned_ips() == {"93.184.216.34"}
    assert engine._running is True

    # Pause clears routes & handles, preserves user rules, and is idempotent.
    p1 = bridge.set_paused(True)
    assert p1["ok"] is True and p1["paused"] is True and p1["partial"] is False
    assert routes.owned_ips() == set()
    assert engine._running is False
    assert p1["state"]["sites"][0]["enabled"] is True
    assert p1["state"]["sites"][0]["route"] == "direct"
    assert p1["state"]["apps"][0]["enabled"] is True

    # Repeated pause is safe.
    p2 = bridge.set_paused(True)
    assert p2["ok"] is True and p2["paused"] is True

    # DNS refresh and network change during pause must NOT create routes.
    dns_res = bridge.refresh_dns_now()
    assert dns_res["ok"] is True and "паузе" in dns_res["message"]
    bridge._on_network_changed(snap)
    assert routes.owned_ips() == set()
    assert engine._running is False

    # Resume restores site and app routing cleanly.
    r1 = bridge.set_paused(False)
    assert r1["ok"] is True and r1["paused"] is False
    assert routes.owned_ips() == {"93.184.216.34"}
    assert engine._running is True
    assert r1["state"]["sites"][0]["status"]["state"] == "active"
    assert r1["state"]["apps"][0]["status"]["state"] == "active"
    bridge.shutdown()


def test_bridge_pause_partial_cleanup_reports_warning_and_allows_retry(tmp_path: Path) -> None:
    class _FailDeleteBackend(_FakeRouteBackend):
        def __init__(self, snapshot: NetworkSnapshot) -> None:
            super().__init__(snapshot)
            self.fail_delete = False

        def delete_host_route(self, interface_luid, interface_index, ip, gateway, metric=BYPASSWAY_METRIC) -> None:
            if self.fail_delete:
                raise PermissionError("Нужны права администратора")
            super().delete_host_route(interface_luid, interface_index, ip, gateway, metric)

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
    backend = _FailDeleteBackend(snap)
    routes = RouteManager(store, backend=backend, resolver=lambda _d: ["93.184.216.34"])
    engine = PacketEngine(store, divert_factory=lambda *a, **kw: _FakeDivert(), conn_provider=lambda kind="inet": [])
    bridge = Bridge(store, routes=routes, packet_engine=engine, autostart_checker=lambda: False)

    bridge.add_site("example.com", "direct")
    assert routes.owned_ips() == {"93.184.216.34"}

    # Simulate partial cleanup failure during pause.
    backend.fail_delete = True
    res = bridge.set_paused(True)
    assert res["ok"] is True
    assert res["partial"] is True
    assert res["remaining_routes"] == 1
    assert res["state"]["pause_warning"]
    assert res["state"]["sites"][0]["status"]["state"] == "warn"

    # Retrying pause after permissions recover clears the remaining route and warning.
    backend.fail_delete = False
    retry = bridge.set_paused(True)
    assert retry["ok"] is True
    assert retry["partial"] is False
    assert retry["remaining_routes"] == 0
    assert retry["state"]["pause_warning"] is None
    assert retry["state"]["sites"][0]["status"]["state"] == "paused"
    bridge.shutdown()


def _sample_update_info():
    from bypassway.updater import UpdateInfo

    return UpdateInfo(
        current_version="0.1.4",
        latest_version="0.1.5",
        tag="v0.1.5",
        available=True,
        install_mode="installed",
        release_url="https://github.com/lyelye836/ByPassWay/releases/tag/v0.1.5",
        asset_name="BypassWay-v0.1.5-windows-setup.exe",
        asset_url="https://github.com/lyelye836/ByPassWay/releases/download/v0.1.5/BypassWay-v0.1.5-windows-setup.exe",
        asset_sha256="a" * 64,
        can_auto_install=True,
    )


def test_bridge_update_progress_stays_monotonic(tmp_path: Path) -> None:
    info = _sample_update_info()
    done = threading.Event()
    emitted: list[int] = []

    def fake_download(_info, *, progress_cb=None, data_dir=None):
        for pct in (10, 30, 20, 45, 41, 60, 100):
            progress_cb(pct)
        path = tmp_path / "setup.exe"
        path.write_bytes(b"MZ")
        return path

    bridge = _make_bridge(
        tmp_path,
        update_checker=lambda _cur: info,
        update_downloader=fake_download,
        update_launcher=lambda path, mode: done.set(),
    )
    bridge.attach_callbacks(
        on_apply_update=lambda fn: fn(),
        on_state_changed=lambda state: emitted.append(int(state["update"]["progress"])),
    )
    bridge.check_updates()
    res = bridge.install_update()
    assert res["ok"] is True
    assert res["state"]["update"]["progress"] == 0
    assert done.wait(timeout=2.0)

    assert emitted
    assert all(b >= a for a, b in zip(emitted, emitted[1:])), emitted
    assert 20 not in emitted and 41 not in emitted
    assert emitted[-1] == 100


def test_bridge_check_updates_during_download_keeps_state(tmp_path: Path) -> None:
    info = _sample_update_info()
    release = threading.Event()
    started = threading.Event()
    done = threading.Event()
    checker_calls: list[int] = []

    def checker(_cur):
        checker_calls.append(1)
        return info

    def blocking_download(_info, *, progress_cb=None, data_dir=None):
        progress_cb(15)
        started.set()
        assert release.wait(timeout=3.0)
        progress_cb(50)
        path = tmp_path / "setup.exe"
        path.write_bytes(b"MZ")
        return path

    bridge = _make_bridge(
        tmp_path,
        update_checker=checker,
        update_downloader=blocking_download,
        update_launcher=lambda path, mode: done.set(),
    )
    bridge.attach_callbacks(on_apply_update=lambda fn: fn())
    bridge.check_updates()
    assert len(checker_calls) == 1

    res = bridge.install_update()
    assert res["ok"] is True
    assert res["state"]["update"]["state"] == "downloading"
    assert started.wait(timeout=2.0)

    again = bridge.check_updates()
    assert again["ok"] is True
    assert len(checker_calls) == 1
    upd = bridge.get_state()["state"]["update"]
    assert upd["state"] == "downloading"
    assert upd["progress"] >= 15

    release.set()
    assert done.wait(timeout=3.0)


def test_bridge_concurrent_check_updates_is_guarded(tmp_path: Path) -> None:
    info = _sample_update_info()
    entered = threading.Event()
    release = threading.Event()
    calls: list[int] = []
    results: dict[str, dict] = {}

    def slow_checker(_cur):
        calls.append(1)
        entered.set()
        assert release.wait(timeout=3.0)
        return info

    bridge = _make_bridge(tmp_path, update_checker=slow_checker)
    thread = threading.Thread(
        target=lambda: results.setdefault("first", bridge.check_updates()),
        daemon=True,
    )
    thread.start()
    assert entered.wait(timeout=2.0)

    second = bridge.check_updates()
    assert second["ok"] is True
    assert second.get("message") == "Проверка обновлений уже выполняется"
    assert len(calls) == 1

    release.set()
    thread.join(timeout=3.0)
    assert not thread.is_alive()
    assert results["first"]["ok"] is True
    assert results["first"]["state"]["update"]["state"] == "available"


def test_bridge_inflight_check_does_not_overwrite_started_download(tmp_path: Path) -> None:
    info = _sample_update_info()
    check_entered = threading.Event()
    release_check = threading.Event()
    download_started = threading.Event()
    release_download = threading.Event()
    done = threading.Event()
    checker_calls: list[int] = []
    check_results: dict[str, dict] = {}

    def checker(_cur):
        checker_calls.append(1)
        if len(checker_calls) == 1:
            return info
        check_entered.set()
        assert release_check.wait(timeout=3.0)
        return info

    def blocking_download(_info, *, progress_cb=None, data_dir=None):
        progress_cb(15)
        download_started.set()
        assert release_download.wait(timeout=3.0)
        path = tmp_path / "setup.exe"
        path.write_bytes(b"MZ")
        return path

    bridge = _make_bridge(
        tmp_path,
        update_checker=checker,
        update_downloader=blocking_download,
        update_launcher=lambda path, mode: done.set(),
    )
    bridge.attach_callbacks(on_apply_update=lambda fn: fn())
    first = bridge.check_updates()
    assert first["state"]["update"]["state"] == "available"

    stale_thread = threading.Thread(
        target=lambda: check_results.setdefault("stale", bridge.check_updates()),
        daemon=True,
    )
    stale_thread.start()
    assert check_entered.wait(timeout=2.0)

    # A download may start while a manual/background check is still in flight.
    res = bridge.install_update()
    assert res["ok"] is True
    assert res["state"]["update"]["state"] == "downloading"
    assert download_started.wait(timeout=2.0)

    release_check.set()
    stale_thread.join(timeout=3.0)
    assert not stale_thread.is_alive()
    assert check_results["stale"]["ok"] is True
    upd = bridge.get_state()["state"]["update"]
    assert upd["state"] == "downloading"
    assert upd["progress"] >= 15

    release_download.set()
    assert done.wait(timeout=3.0)


def test_bridge_check_updates_clears_flag_when_state_build_fails(
    tmp_path: Path, monkeypatch
) -> None:
    info = _sample_update_info()
    bridge = _make_bridge(tmp_path, update_checker=lambda _cur: info)
    original = bridge._state_payload
    calls = {"count": 0}

    def flaky(*args, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            raise OSError("state build failed")
        return original(*args, **kwargs)

    monkeypatch.setattr(bridge, "_state_payload", flaky)
    first = bridge.check_updates()
    assert first["ok"] is False
    assert "state build failed" in first["error"]
    assert bridge._update_checking is False
    assert bridge._update_snapshot()["state"] == "idle"

    second = bridge.check_updates()
    assert second["ok"] is True
    assert second["state"]["update"]["state"] == "available"


def test_bridge_install_update_rolls_back_when_initial_state_fails(
    tmp_path: Path, monkeypatch
) -> None:
    info = _sample_update_info()
    launched = threading.Event()
    downloads: list[int] = []

    def fake_download(_info, *, progress_cb=None, data_dir=None):
        downloads.append(1)
        path = tmp_path / "setup.exe"
        path.write_bytes(b"MZ")
        return path

    bridge = _make_bridge(
        tmp_path,
        update_checker=lambda _cur: info,
        update_downloader=fake_download,
        update_launcher=lambda path, mode: launched.set(),
    )
    bridge.attach_callbacks(on_apply_update=lambda fn: fn())
    bridge.check_updates()
    assert bridge._update_snapshot()["state"] == "available"

    original = bridge._state_payload
    fail_next = {"fail": True}

    def flaky(*args, **kwargs):
        if fail_next["fail"]:
            fail_next["fail"] = False
            raise OSError("state build failed")
        return original(*args, **kwargs)

    monkeypatch.setattr(bridge, "_state_payload", flaky)
    res = bridge.install_update()
    assert res["ok"] is False
    assert "state build failed" in res["error"]
    upd = bridge._update_snapshot()
    assert upd["state"] == "available"
    assert upd["progress"] == 0
    assert downloads == []

    retry = bridge.install_update()
    assert retry["ok"] is True
    assert retry["state"]["update"]["state"] == "downloading"
    assert launched.wait(timeout=2.0)
    assert downloads == [1]


def test_bridge_update_check_settings_and_auto_install(tmp_path: Path) -> None:
    import time
    from bypassway.updater import UpdateInfo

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
    routes = RouteManager(store, backend=_FakeRouteBackend(snap), resolver=lambda _d: ["93.184.216.34"])
    engine = PacketEngine(store, divert_factory=lambda *a, **kw: _FakeDivert(), conn_provider=lambda kind="inet": [])
    sample_info = UpdateInfo(
        current_version="0.1.3",
        latest_version="0.1.4",
        tag="v0.1.4",
        available=True,
        install_mode="installed",
        release_url="https://github.com/lyelye836/ByPassWay/releases/tag/v0.1.4",
        asset_name="BypassWay-v0.1.4-windows-setup.exe",
        asset_url="https://github.com/lyelye836/ByPassWay/releases/download/v0.1.4/BypassWay-v0.1.4-windows-setup.exe",
        asset_sha256="a" * 64,
        can_auto_install=True,
    )
    applied = threading.Event()
    launched: list[tuple[Path, str]] = []

    def fake_download(info, *, progress_cb=None, data_dir=None):
        if progress_cb:
            progress_cb(50)
            progress_cb(100)
        p = tmp_path / "setup.exe"
        p.write_bytes(b"MZ")
        return p

    def fake_launch(path, mode):
        launched.append((path, mode))
        applied.set()

    bridge = Bridge(
        store,
        routes=routes,
        packet_engine=engine,
        autostart_checker=lambda: False,
        update_checker=lambda _cur: sample_info,
        update_downloader=fake_download,
        update_launcher=fake_launch,
    )
    bridge.attach_callbacks(on_apply_update=lambda fn: fn())

    # Update settings validation & roundtrip.
    bad = bridge.set_update_settings("yes", False)  # type: ignore[arg-type]
    assert bad["ok"] is False
    ok_cfg = bridge.set_update_settings(True, False)
    assert ok_cfg["ok"] is True
    assert ok_cfg["state"]["updates"] == {"auto_check": True, "auto_install": False}

    # Manual check discovers v0.1.4 without auto-installing.
    chk = bridge.check_updates()
    assert chk["ok"] is True
    assert chk["state"]["update"]["state"] == "available"
    assert chk["state"]["update"]["latest_version"] == "0.1.4"
    assert not applied.is_set()

    # Manual install downloads, verifies, and triggers launcher.
    inst = bridge.install_update()
    assert inst["ok"] is True
    assert applied.wait(timeout=2.0)
    assert launched and launched[0][1] == "installed"
    bridge.shutdown()


def test_bridge_install_update_surfaces_launcher_failure(tmp_path: Path) -> None:
    import time
    from bypassway.updater import UpdateInfo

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
    routes = RouteManager(store, backend=_FakeRouteBackend(snap), resolver=lambda _d: ["93.184.216.34"])
    engine = PacketEngine(store, divert_factory=lambda *a, **kw: _FakeDivert(), conn_provider=lambda kind="inet": [])
    sample_info = UpdateInfo(
        current_version="0.1.3",
        latest_version="0.1.4",
        tag="v0.1.4",
        available=True,
        install_mode="installed",
        release_url="https://github.com/lyelye836/ByPassWay/releases/tag/v0.1.4",
        asset_name="BypassWay-v0.1.4-windows-setup.exe",
        asset_url="https://github.com/lyelye836/ByPassWay/releases/download/v0.1.4/BypassWay-v0.1.4-windows-setup.exe",
        asset_sha256="a" * 64,
        can_auto_install=True,
    )
    attempted = threading.Event()

    def fake_download(info, *, progress_cb=None, data_dir=None):
        p = tmp_path / "setup.exe"
        p.write_bytes(b"MZ")
        return p

    def failing_launch(path, mode):
        attempted.set()
        raise OSError("Не удалось запустить установщик обновления")

    bridge = Bridge(
        store,
        routes=routes,
        packet_engine=engine,
        autostart_checker=lambda: False,
        update_checker=lambda _cur: sample_info,
        update_downloader=fake_download,
        update_launcher=failing_launch,
    )
    bridge.attach_callbacks(on_apply_update=lambda fn: fn())

    bridge.check_updates()
    inst = bridge.install_update()
    assert inst["ok"] is True
    assert attempted.wait(timeout=2.0)

    deadline = time.monotonic() + 2.0
    upd_state: dict = {}
    while time.monotonic() < deadline:
        upd_state = bridge.get_state()["state"]["update"]
        if upd_state.get("state") == "error":
            break
        time.sleep(0.01)
    assert upd_state.get("state") == "error"
    assert "установщик" in (upd_state.get("error") or "")
    bridge.shutdown()


def test_bridge_restart_in_paused_state_creates_no_routes_or_handles(tmp_path: Path) -> None:
    exe = tmp_path / "game.exe"
    exe.write_bytes(b"MZ")
    store1 = ConfigStore(data_dir=tmp_path)
    store1.add_sites(["example.com"], "direct", auto_link_companions=False)
    store1.add_app(str(exe), "direct")
    store1.set_paused(True)

    # Simulate fresh process restart loading paused=True from config.json.
    store2 = ConfigStore(data_dir=tmp_path)
    assert store2.snapshot()["paused"] is True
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
    opened_handles: list[_FakeDivert] = []
    routes = RouteManager(store2, backend=_FakeRouteBackend(snap), resolver=lambda _d: ["93.184.216.34"])
    engine = PacketEngine(
        store2,
        divert_factory=lambda *a, **kw: opened_handles.append(_FakeDivert()) or opened_handles[-1],
        conn_provider=lambda kind="inet": [],
    )
    bridge = Bridge(store2, routes=routes, packet_engine=engine, autostart_checker=lambda: False)

    bridge.sync_all(force_resolve=True)
    assert routes.owned_ips() == set()
    assert opened_handles == []
    assert bridge.reconnect_apps()["message"].startswith("Правила на паузе")
    assert opened_handles == []

    # Resuming after restart restores routes and WinDivert handles.
    res = bridge.set_paused(False)
    assert res["ok"] is True and res["paused"] is False
    assert routes.owned_ips() == {"93.184.216.34"}
    assert len(opened_handles) >= 2
    bridge.shutdown()
