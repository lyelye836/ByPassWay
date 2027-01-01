from __future__ import annotations

from pathlib import Path

from bypassway.config import ConfigStore
from bypassway.network import NetworkSnapshot, RouteEntry
from bypassway.routes import BYPASSWAY_METRIC, RouteManager


class FakeRouteBackend:
    def __init__(
        self,
        snapshot: NetworkSnapshot,
        *,
        deny_writes: bool = False,
    ) -> None:
        self._snapshot = snapshot
        self.deny_writes = deny_writes
        self.added: list[tuple[int, int, str, str, int]] = []
        self.deleted: list[tuple[int, int, str, str, int]] = []

    def snapshot(self) -> NetworkSnapshot:
        return self._snapshot

    def set_snapshot(self, snapshot: NetworkSnapshot) -> None:
        self._snapshot = snapshot

    def add_host_route(
        self,
        interface_luid: int,
        interface_index: int,
        ip: str,
        gateway: str,
        metric: int = BYPASSWAY_METRIC,
    ) -> None:
        if self.deny_writes:
            raise PermissionError("Требуются права администратора")
        self.added.append((interface_luid, interface_index, ip, gateway, metric))
        new_route = RouteEntry(interface_index, interface_luid, f"{ip}/32", gateway, metric)
        self._snapshot = NetworkSnapshot(
            gateway=self._snapshot.gateway,
            interface_index=self._snapshot.interface_index,
            interface_luid=self._snapshot.interface_luid,
            adapter_name=self._snapshot.adapter_name,
            local_ip=self._snapshot.local_ip,
            local_ip6=self._snapshot.local_ip6,
            vpn_interfaces=self._snapshot.vpn_interfaces,
            vpn_status=self._snapshot.vpn_status,
            routes=self._snapshot.routes + (new_route,),
        )

    def delete_host_route(
        self,
        interface_luid: int,
        interface_index: int,
        ip: str,
        gateway: str,
        metric: int = BYPASSWAY_METRIC,
    ) -> None:
        if self.deny_writes:
            raise PermissionError("Требуются права администратора")
        self.deleted.append((interface_luid, interface_index, ip, gateway, metric))
        self._snapshot = NetworkSnapshot(
            gateway=self._snapshot.gateway,
            interface_index=self._snapshot.interface_index,
            interface_luid=self._snapshot.interface_luid,
            adapter_name=self._snapshot.adapter_name,
            local_ip=self._snapshot.local_ip,
            local_ip6=self._snapshot.local_ip6,
            vpn_interfaces=self._snapshot.vpn_interfaces,
            vpn_status=self._snapshot.vpn_status,
            routes=tuple(r for r in self._snapshot.routes if r.prefix != f"{ip}/32"),
        )


def _base_snapshot(extra_routes: tuple[RouteEntry, ...] = ()) -> NetworkSnapshot:
    return NetworkSnapshot(
        gateway="192.168.1.1",
        interface_index=8,
        interface_luid=800,
        adapter_name="Wi-Fi",
        local_ip="192.168.1.90",
        local_ip6=None,
        vpn_interfaces=("TAP-Windows",),
        vpn_status="Обнаружен (TAP-Windows)",
        routes=extra_routes,
    )


def test_route_manager_shared_ips_and_cleanup(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    dns_map = {
        "a.example": ["1.1.1.1", "2.2.2.2"],
        "b.example": ["2.2.2.2", "3.3.3.3"],
    }
    manager = RouteManager(store, backend=backend, resolver=lambda d: dns_map[d])

    store.add_sites(["a.example", "b.example"], "direct")
    summary = manager.sync_sites(store.snapshot()["sites"])
    assert summary["added"] == 3
    assert [row[2] for row in backend.added] == ["1.1.1.1", "2.2.2.2", "3.3.3.3"]
    assert manager.site_statuses()["a.example"]["state"] == "active"

    # Disabling a.example should remove 1.1.1.1 but retain 2.2.2.2 needed by b.example.
    store.toggle_site("a.example")
    summary = manager.sync_sites(store.snapshot()["sites"])
    assert summary["removed"] == 1
    assert [row[2] for row in backend.deleted] == ["1.1.1.1"]

    # Cleanup removes remaining routes created by BypassWay.
    cleaned = manager.cleanup()
    assert cleaned == 2
    assert {row[2] for row in backend.deleted} == {"1.1.1.1", "2.2.2.2", "3.3.3.3"}


def test_route_manager_preserves_existing_direct_and_detects_conflicts(tmp_path: Path) -> None:
    preexisting = (
        RouteEntry(8, 800, "4.4.4.4/32", "192.168.1.1", metric=42),
        RouteEntry(11, 1100, "5.5.5.5/32", "10.0.0.1", metric=0),
    )
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot(preexisting))
    manager = RouteManager(store, backend=backend, resolver=lambda _: ["4.4.4.4", "5.5.5.5"])

    store.add_sites(["mixed.example"], "direct")
    manager.sync_sites(store.snapshot()["sites"])

    assert backend.added == []
    status = manager.site_statuses()["mixed.example"]
    assert status["state"] == "warn"
    assert "конфликт" in str(status["text"])

    # Cleanup must not touch pre-existing routes.
    assert manager.cleanup() == 0
    assert backend.deleted == []


def test_route_manager_keeps_metric_55_route_as_conflict_until_explicit_resolve(tmp_path: Path) -> None:
    # A route that looks like ours (same interface and metric) but points to an old
    # gateway is NOT auto-deleted during sync: sync must not touch routes it cannot
    # prove it owns. The user resolves it explicitly from the UI.
    stale = RouteEntry(8, 800, "6.6.6.6/32", "192.168.0.1", metric=BYPASSWAY_METRIC)
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot((stale,)))
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda _: ["6.6.6.6"],
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *args: False,
    )
    store.add_sites(["stale.example"], "direct", auto_link_companions=False)

    manager.sync_sites(store.snapshot()["sites"])

    assert backend.deleted == []
    assert backend.added == []
    status = manager.site_statuses()["stale.example"]
    assert status["state"] == "warn"
    assert status["conflict"] is True

    result = manager.resolve_conflicts(["stale.example"])

    assert result["removed"] == 1
    assert backend.deleted == [(800, 8, "6.6.6.6", "192.168.0.1", BYPASSWAY_METRIC)]
    manager.sync_sites(store.snapshot()["sites"])
    assert backend.added == [(800, 8, "6.6.6.6", "192.168.1.1", BYPASSWAY_METRIC)]
    status = manager.site_statuses()["stale.example"]
    assert status["state"] == "active"
    assert not status.get("conflict")


def test_route_manager_resolve_conflicts_removes_only_competing_routes(tmp_path: Path) -> None:
    preexisting = (
        RouteEntry(11, 1100, "4.4.4.4/32", "10.0.0.1", metric=0),
        RouteEntry(8, 800, "4.4.4.4/32", "192.168.0.1", metric=42),
        RouteEntry(8, 800, "5.5.5.5/32", "192.168.1.1", metric=42),
        RouteEntry(11, 1100, "7.7.7.7/32", "10.0.0.1", metric=0),
    )
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot(preexisting))
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda _: ["4.4.4.4"],
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *args: False,
    )
    store.add_sites(["conflict.example"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"])
    status = manager.site_statuses()["conflict.example"]
    assert status["conflict"] is True
    assert manager.conflicted_domains() == ["conflict.example"]

    result = manager.resolve_conflicts(["conflict.example"])

    assert result["removed"] == 2
    assert result["permission_denied"] is False
    assert {(row[2], row[3]) for row in backend.deleted} == {
        ("4.4.4.4", "10.0.0.1"),
        ("4.4.4.4", "192.168.0.1"),
    }

    manager.sync_sites(store.snapshot()["sites"])
    assert ("4.4.4.4", "192.168.1.1") in {(row[2], row[3]) for row in backend.added}
    status = manager.site_statuses()["conflict.example"]
    assert status["state"] == "active"
    assert not status.get("conflict")


def test_route_manager_resolve_conflicts_reports_permission_denied(tmp_path: Path) -> None:
    preexisting = (RouteEntry(11, 1100, "4.4.4.4/32", "10.0.0.1", metric=0),)
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot(preexisting), deny_writes=True)
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda _: ["4.4.4.4"],
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *args: False,
    )
    store.add_sites(["conflict.example"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"])

    result = manager.resolve_conflicts(["conflict.example"])

    assert result["removed"] == 0
    assert result["permission_denied"] is True
    assert backend.deleted == []


def test_route_manager_reports_non_admin_without_log_spam(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot(), deny_writes=True)
    manager = RouteManager(store, backend=backend, resolver=lambda _: ["8.8.8.8"])

    store.add_sites(["example.com"], "direct")
    manager.sync_sites(store.snapshot()["sites"])
    manager.sync_sites(store.snapshot()["sites"], force_resolve=True)

    status = manager.site_statuses()["example.com"]
    assert status["state"] == "warn"
    assert "администратора" in str(status["text"])
    warn_logs = [entry for entry in store.snapshot()["logs"] if entry["level"] == "warn"]
    assert len(warn_logs) == 1


def test_route_manager_updates_changed_dns_ips(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    current = ["9.9.9.9"]
    manager = RouteManager(store, backend=backend, resolver=lambda _: list(current))

    store.add_sites(["cdn.example"], "direct")
    manager.sync_sites(store.snapshot()["sites"])
    assert [row[2] for row in backend.added] == ["9.9.9.9"]

    current[:] = ["9.9.9.10"]
    summary = manager.sync_sites(store.snapshot()["sites"], force_resolve=True)
    assert summary["added"] == 1
    assert summary["removed"] == 1
    assert backend.deleted[-1][2] == "9.9.9.9"
    assert backend.added[-1][2] == "9.9.9.10"


def test_route_manager_resets_vpn_tcp_on_add_and_physical_tcp_on_rollback(tmp_path: Path) -> None:
    from types import SimpleNamespace
    import socket
    import psutil
    from bypassway.network import DnsQueryResult

    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    conns: list = [
        SimpleNamespace(
            status=psutil.CONN_ESTABLISHED,
            pid=101,
            family=socket.AF_INET,
            laddr=SimpleNamespace(ip="10.119.134.186", port=51000),
            raddr=SimpleNamespace(ip="188.40.167.81", port=443),
        )
    ]
    resets: list[tuple[str, int, str, int]] = []
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: ["188.40.167.81"],
        gateway_dns_lookup=lambda h, g: DnsQueryResult(("188.40.167.81",), (), 60),
        conn_provider=lambda kind="tcp": conns,
        tcp_resetter=lambda *args: resets.append(args) or True,
    )

    store.add_sites(["2ip.ru"], "direct")
    manager.sync_sites(store.snapshot()["sites"])
    assert resets == [("10.119.134.186", 51000, "188.40.167.81", 443)]

    # Simulate reopened direct socket; toggling site off must remove route and reset direct TCP socket.
    resets.clear()
    conns[:] = [
        SimpleNamespace(
            status=psutil.CONN_ESTABLISHED,
            pid=101,
            family=socket.AF_INET,
            laddr=SimpleNamespace(ip="192.168.1.90", port=51001),
            raddr=SimpleNamespace(ip="188.40.167.81", port=443),
        )
    ]
    store.toggle_site("2ip.ru")
    summary = manager.sync_sites(store.snapshot()["sites"])
    assert summary["removed"] == 1
    assert resets == [("192.168.1.90", 51001, "188.40.167.81", 443)]


def test_route_manager_ttl_refresh_and_passive_subdomain_discovery(tmp_path: Path) -> None:
    from bypassway.network import DnsQueryResult

    now = [1000.0]
    gw_calls: list[str] = []
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())

    def gw_lookup(host: str, gw: str) -> DnsQueryResult:
        gw_calls.append(host)
        if host == "short.example":
            return DnsQueryResult(("1.2.3.4",), (), 40)
        if host == "long.example":
            return DnsQueryResult(("5.6.7.8",), (), 600)
        return DnsQueryResult((), (), None, "not found")

    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: (_ for _ in ()).throw(ValueError("use gateway")),
        gateway_dns_lookup=gw_lookup,
        conn_provider=lambda kind="tcp": [],
        clock=lambda: now[0],
    )
    store.add_sites(["short.example", "long.example"], "direct")
    manager.sync_sites(store.snapshot()["sites"])
    gw_calls.clear()

    # Soonest TTL is 40s (clamped [30, 300]).
    assert manager.next_refresh_delay(300) == 40.0

    # At t + 45s only short.example has expired; long.example must stay cached.
    now[0] = 1045.0
    manager.refresh_due_sites(store.snapshot()["sites"], max_interval_sec=300)
    assert gw_calls == ["short.example", "www.short.example"]

    # Passive DNS sniffer discovers subdomain IP for active site.
    found = manager.register_discovered_ips("api.short.example", ("9.8.7.6", "1.2.3.4"), ttl=120)
    assert found is not None
    assert found["site"] == "short.example"
    assert found["ips"] == ["9.8.7.6"]
    assert "9.8.7.6" in manager.routed_site_ips()
    assert "9.8.7.6" in manager.site_statuses()["short.example"]["ips"]


def test_route_manager_does_not_hold_lock_during_dns_resolution(tmp_path: Path) -> None:
    import threading

    entered_dns = threading.Event()
    release_dns = threading.Event()
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())

    def slow_resolver(domain: str) -> list[str]:
        entered_dns.set()
        assert release_dns.wait(timeout=3.0)
        return ["8.8.4.4"]

    manager = RouteManager(
        store,
        backend=backend,
        resolver=slow_resolver,
        conn_provider=lambda kind="tcp": [],
    )
    store.add_sites(["slow.example"], "direct")
    t = threading.Thread(target=lambda: manager.sync_sites(store.snapshot()["sites"]))
    t.start()
    assert entered_dns.wait(timeout=2.0)

    # Reads and snapshot refreshes must complete immediately while DNS is in-flight.
    snap = manager.refresh_snapshot()
    assert snap.gateway == "192.168.1.1"
    assert isinstance(manager.site_statuses(), dict)

    release_dns.set()
    t.join(timeout=3.0)
    assert manager.site_statuses()["slow.example"]["state"] == "active"


def test_route_manager_resets_vpn_tcp_even_with_preexisting_direct_route(tmp_path: Path) -> None:
    from types import SimpleNamespace
    import socket
    import psutil
    from bypassway.network import DnsQueryResult

    store = ConfigStore(data_dir=tmp_path)
    preexisting = (RouteEntry(8, 800, "188.40.167.82/32", "192.168.1.1", metric=42),)
    backend = FakeRouteBackend(_base_snapshot(preexisting))
    conns = [
        SimpleNamespace(
            status=psutil.CONN_ESTABLISHED,
            pid=99,
            family=socket.AF_INET,
            laddr=SimpleNamespace(ip="10.119.134.186", port=53333),
            raddr=SimpleNamespace(ip="188.40.167.82", port=443),
        )
    ]
    resets: list[tuple[str, int, str, int]] = []
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: ["188.40.167.82"],
        gateway_dns_lookup=lambda h, g: DnsQueryResult(("188.40.167.82",), (), 60),
        conn_provider=lambda kind="tcp": conns,
        tcp_resetter=lambda *args: resets.append(args) or True,
    )
    store.add_sites(["2ip.ru"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"])
    assert backend.added == []
    assert resets == [("10.119.134.186", 53333, "188.40.167.82", 443)]


def test_route_manager_concurrent_sync_sites_does_not_drop_new_site(tmp_path: Path) -> None:
    import threading

    entered_slow = threading.Event()
    release_slow = threading.Event()
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())

    def resolver(domain: str) -> list[str]:
        if domain == "slow.example":
            entered_slow.set()
            assert release_slow.wait(timeout=3.0)
            return ["8.8.4.4"]
        return ["1.1.1.1"]

    manager = RouteManager(
        store,
        backend=backend,
        resolver=resolver,
        conn_provider=lambda kind="tcp": [],
    )
    store.add_sites(["slow.example"], "direct", auto_link_companions=False)
    t1 = threading.Thread(target=lambda: manager.sync_sites(store.snapshot()["sites"]))
    t1.start()
    assert entered_slow.wait(timeout=2.0)

    # While Thread 1 is resolving slow.example, Thread 2 adds fast.example and syncs.
    store.add_sites(["fast.example"], "direct", auto_link_companions=False)
    t2 = threading.Thread(target=lambda: manager.sync_sites(store.snapshot()["sites"]))
    t2.start()

    # Wait briefly to let an unsynchronized t2 race ahead, then release t1.
    threading.Event().wait(0.05)
    release_slow.set()
    t1.join(timeout=3.0)
    t2.join(timeout=3.0)

    assert "1.1.1.1" in manager.owned_ips()
    assert "8.8.4.4" in manager.owned_ips()


def test_route_manager_cleanup_prevents_subsequent_route_additions(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: ["8.8.4.4"],
        conn_provider=lambda kind="tcp": [],
    )
    store.add_sites(["example.com"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"])
    assert "8.8.4.4" in manager.owned_ips()

    manager.cleanup()
    assert manager.owned_ips() == set()

    # Post-cleanup calls must be no-ops and must not add routes.
    assert manager.register_discovered_ips("api.example.com", ("9.8.7.6",), ttl=60) is None
    manager.sync_sites(store.snapshot()["sites"])
    assert manager.owned_ips() == set()


def test_route_manager_caps_discovered_ips_per_site(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: ["8.8.4.4"],
        conn_provider=lambda kind="tcp": [],
    )
    store.add_sites(["example.com"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"])

    flood_ips = [f"8.8.1.{i}" for i in range(1, 81)]
    manager.register_discovered_ips("cdn.example.com", flood_ips, ttl=120)
    assert len(manager._discovered_ips["example.com"]) <= 64


def test_dns_refresh_worker_start_notify_and_stop(tmp_path: Path) -> None:
    from bypassway.routes import DnsRefreshWorker

    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    manager = RouteManager(store, backend=backend, resolver=lambda d: ["8.8.4.4"], conn_provider=lambda kind="tcp": [])
    worker = DnsRefreshWorker(store, manager)
    worker.start()
    worker.notify_settings_changed()
    worker.stop()
    assert worker._thread is None


def test_gateway_change_reapplies_all_direct_sites(tmp_path: Path) -> None:
    from dataclasses import replace

    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    dns_map = {"a.example": ["1.1.1.1"], "b.example": ["2.2.2.2"]}
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: list(dns_map[d]),
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *args: False,
    )
    store.add_sites(["a.example", "b.example"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"])
    assert {row[2] for row in backend.added} == {"1.1.1.1", "2.2.2.2"}

    # Gateway/interface changes, but the old /32 routes are still in the snapshot.
    old_routes = tuple(backend.snapshot().routes)
    backend.added.clear()
    backend.deleted.clear()
    backend.set_snapshot(
        replace(
            backend.snapshot(),
            gateway="192.168.2.1",
            interface_index=9,
            interface_luid=900,
            local_ip="192.168.2.90",
            routes=old_routes,
        )
    )

    manager.sync_sites(store.snapshot()["sites"])

    assert {row[2] for row in backend.added} == {"1.1.1.1", "2.2.2.2"}
    assert manager.site_statuses()["a.example"]["state"] == "active"
    assert manager.site_statuses()["b.example"]["state"] == "active"


def test_passive_discovery_after_gateway_change_reapplies_all_sites(tmp_path: Path) -> None:
    from dataclasses import replace

    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    dns_map = {"a.example": ["1.1.1.1"], "b.example": ["2.2.2.2"]}
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: list(dns_map[d]),
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *args: False,
    )
    store.add_sites(["a.example", "b.example"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"])

    old_routes = tuple(backend.snapshot().routes)
    backend.added.clear()
    backend.deleted.clear()
    backend.set_snapshot(
        replace(
            backend.snapshot(),
            gateway="192.168.2.1",
            interface_index=9,
            interface_luid=900,
            local_ip="192.168.2.90",
            routes=old_routes,
        )
    )

    result = manager.register_discovered_ips("sub.a.example", ("3.3.3.3",), ttl=120)

    assert result is not None
    assert {row[2] for row in backend.added} == {"1.1.1.1", "2.2.2.2", "3.3.3.3"}
    assert manager.site_statuses()["b.example"]["state"] == "active"


def test_route_manager_readds_externally_deleted_route(tmp_path: Path) -> None:
    from dataclasses import replace

    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: ["1.1.1.1"],
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *args: False,
    )
    store.add_sites(["a.example"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"])

    # Someone removes the /32 outside the app while the site stays active.
    backend.set_snapshot(replace(backend.snapshot(), routes=()))
    backend.added.clear()
    manager.sync_sites(store.snapshot()["sites"])

    assert [row[2] for row in backend.added] == ["1.1.1.1"]


def test_route_manager_keeps_ownership_when_add_fails_with_exists(tmp_path: Path) -> None:
    class _ExistsBackend(FakeRouteBackend):
        def add_host_route(self, interface_luid, interface_index, ip, gateway, metric=BYPASSWAY_METRIC) -> None:
            raise FileExistsError("concurrent route")

    store = ConfigStore(data_dir=tmp_path)
    backend = _ExistsBackend(_base_snapshot())
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: ["1.1.1.1"],
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *args: False,
    )
    manager._owned_routes["1.1.1.1"] = (800, 8, "192.168.1.1")

    _ok, conflict, _no_admin, _err, _added = manager._apply_ips_for_domain(
        ["1.1.1.1"], backend.snapshot(), {}
    )

    assert conflict == 1
    assert manager.owned_ips() == {"1.1.1.1"}
    assert manager.cleanup() == 1


def test_dns_failure_clears_stale_route_and_quic_state(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    fail = [False]

    def resolver(_: str) -> list[str]:
        if fail[0]:
            raise ValueError("DNS down")
        return ["1.1.1.1"]

    manager = RouteManager(
        store,
        backend=backend,
        resolver=resolver,
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *args: False,
    )
    store.add_sites(["a.example"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"])
    assert manager.routed_site_ips() == {"1.1.1.1"}

    fail[0] = True
    summary = manager.sync_sites(store.snapshot()["sites"], force_resolve=True)

    assert summary["removed"] == 1
    assert manager.routed_site_ips() == set()
    assert manager.site_statuses()["a.example"]["state"] == "error"
    assert "a.example" not in manager._domain_ttl_info


def test_sync_sites_concurrent_with_passive_discovery_no_false_conflict(tmp_path: Path) -> None:
    import threading

    class _StrictBackend(FakeRouteBackend):
        def add_host_route(self, interface_luid, interface_index, ip, gateway, metric=BYPASSWAY_METRIC) -> None:
            for r in self._snapshot.routes:
                if r.prefix == f"{ip}/32" and r.interface_index == interface_index and r.next_hop == gateway:
                    raise FileExistsError(f"Route {ip}/32 exists")
            super().add_host_route(interface_luid, interface_index, ip, gateway, metric)

    store = ConfigStore(data_dir=tmp_path)
    store.add_sites(["a.example"], "direct", auto_link_companions=False)
    backend = _StrictBackend(_base_snapshot())
    in_dns = threading.Event()
    go_dns = threading.Event()
    gate_armed = [False]

    def resolver(_: str) -> list[str]:
        if gate_armed[0]:
            in_dns.set()
            assert go_dns.wait(timeout=3.0)
        return ["1.1.1.1"]

    manager = RouteManager(
        store,
        backend=backend,
        resolver=resolver,
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *a: False,
    )
    manager.sync_sites(store.snapshot()["sites"])
    gate_armed[0] = True

    t = threading.Thread(target=lambda: manager.sync_sites(store.snapshot()["sites"], force_resolve=True))
    t.start()
    assert in_dns.wait(timeout=2.0)

    disc_t = threading.Thread(target=lambda: manager.register_discovered_ips("sub.a.example", ("2.2.2.2",), ttl=120))
    disc_t.start()
    go_dns.set()
    t.join(timeout=3.0)
    disc_t.join(timeout=3.0)

    status = manager.site_statuses()["a.example"]
    assert status["state"] == "active"
    assert "1.1.1.1" in status["ips"]
    assert "2.2.2.2" in status["ips"]


def test_invalidate_changed_gateway_keeps_ownership_on_delete_error(tmp_path: Path) -> None:
    from dataclasses import replace

    class _FailDeleteBackend(FakeRouteBackend):
        def __init__(self, snap: NetworkSnapshot) -> None:
            super().__init__(snap)
            self.fail_delete = False

        def delete_host_route(self, interface_luid, interface_index, ip, gateway, metric=BYPASSWAY_METRIC) -> None:
            if self.fail_delete:
                raise OSError("transient delete error")
            super().delete_host_route(interface_luid, interface_index, ip, gateway, metric)

    store = ConfigStore(data_dir=tmp_path)
    backend = _FailDeleteBackend(_base_snapshot())
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda _: ["1.1.1.1"],
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *a: False,
    )
    store.add_sites(["a.example"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"])
    assert "1.1.1.1" in manager.owned_ips()

    backend.fail_delete = True
    new_snap = replace(backend.snapshot(), gateway="192.168.2.1", interface_index=9, interface_luid=900)
    removed = manager._invalidate_changed_gateway_routes(new_snap)
    assert removed == set()
    assert "1.1.1.1" in manager.owned_ips()


def test_dns_refresh_worker_survives_transient_exception(tmp_path: Path) -> None:
    import threading
    from bypassway.routes import DnsRefreshWorker

    store = ConfigStore(data_dir=tmp_path)
    store.add_sites(["a.example"], "direct", auto_link_companions=False)
    calls = [0]
    recovered = threading.Event()

    class _FlakyRoutes:
        def next_refresh_delay(self, _max_sec: int) -> float:
            return 0.01

        def refresh_due_sites(self, _sites: list[dict], *, max_interval_sec: int) -> dict[str, object]:
            calls[0] += 1
            if calls[0] == 1:
                raise OSError("transient snapshot failure")
            recovered.set()
            return {"added": 0, "removed": 0}

    worker = DnsRefreshWorker(store, _FlakyRoutes())  # type: ignore[arg-type]
    # Patch backoff constant via monkeypatch-free short wakeup: wakeup after 1st error triggers retry.
    worker.start()
    try:
        for _ in range(40):
            if calls[0] >= 1:
                worker.notify_settings_changed()
                break
            threading.Event().wait(0.02)
        assert recovered.wait(timeout=2.0)
        assert worker._thread is not None and worker._thread.is_alive()
    finally:
        worker.stop()


def test_network_monitor_debounces_and_fires_on_adapter_change() -> None:
    from dataclasses import replace
    from bypassway.routes import NetworkMonitor

    now = [100.0]
    current_snap = [_base_snapshot()]
    fired: list[NetworkSnapshot] = []

    mon = NetworkMonitor(
        lambda: current_snap[0],
        on_network_changed=lambda s: fired.append(s),
        debounce_sec=1.5,
        clock=lambda: now[0],
    )
    # Initial baseline establishes signature without firing.
    assert mon.check_once() is False
    assert fired == []

    # Intermediate DHCP state (no gateway) starts debounce window.
    now[0] = 105.0
    current_snap[0] = replace(_base_snapshot(), gateway=None, local_ip=None)
    assert mon.check_once() is False
    assert fired == []

    # Adapter settles on new IP/gateway before debounce expires -> timer resets.
    now[0] = 105.8
    settled = replace(_base_snapshot(), interface_index=9, interface_luid=900, gateway="192.168.2.1", local_ip="192.168.2.50")
    current_snap[0] = settled
    assert mon.check_once() is False
    assert fired == []

    # Still within 1.5s of settled state.
    now[0] = 106.8
    assert mon.check_once() is False

    # Past debounce window -> fires exactly once with settled snapshot.
    now[0] = 107.5
    assert mon.check_once() is True
    assert len(fired) == 1
    assert fired[0].gateway == "192.168.2.1"
    # Subsequent identical polls do not re-fire.
    now[0] = 112.0
    assert mon.check_once() is False


def test_route_manager_pause_clears_routes_and_blocks_discovery(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda _: ["1.1.1.1"],
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *a: False,
    )
    store.add_sites(["a.example"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"])
    assert manager.owned_ips() == {"1.1.1.1"}

    # Pausing removes all owned routes and blocks passive DNS additions.
    summary = manager.sync_sites(store.snapshot()["sites"], paused=True)
    assert summary["removed"] == 1
    assert summary["remaining"] == 0
    assert manager.owned_ips() == set()
    assert manager.site_statuses()["a.example"]["state"] == "paused"
    assert manager.register_discovered_ips("sub.a.example", ("2.2.2.2",), ttl=120) is None
    assert manager.owned_ips() == set()

    # Resuming restores the route without modifying user site rules.
    resumed = manager.sync_sites(store.snapshot()["sites"], paused=False)
    assert resumed["added"] == 1
    assert manager.owned_ips() == {"1.1.1.1"}
    assert manager.site_statuses()["a.example"]["state"] == "active"


def test_refresh_due_sites_does_not_unpause_route_manager(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda _: ["1.1.1.1"],
        conn_provider=lambda kind="tcp": [],
        tcp_resetter=lambda *a: False,
    )
    store.add_sites(["a.example"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"], paused=True)
    assert manager.owned_ips() == set()

    # Even if DnsRefreshWorker races and calls refresh_due_sites, paused state must hold.
    res = manager.refresh_due_sites(store.snapshot()["sites"], max_interval_sec=60)
    assert res["added"] == 0
    assert manager.owned_ips() == set()


def test_network_monitor_stop_prevents_callbacks_and_supports_restart() -> None:
    from dataclasses import replace
    from bypassway.routes import NetworkMonitor

    calls = [0]
    fired: list[NetworkSnapshot] = []
    snaps = [_base_snapshot(), replace(_base_snapshot(), gateway="192.168.9.1")]
    idx = [0]

    def provider() -> NetworkSnapshot:
        calls[0] += 1
        if calls[0] == 2:
            raise OSError("transient snapshot error")
        return snaps[idx[0]]

    mon = NetworkMonitor(provider, on_network_changed=lambda s: fired.append(s), poll_interval=0.05, debounce_sec=0.0)
    mon.start()
    try:
        # Repeat start is idempotent.
        t1 = mon._thread
        mon.start()
        assert mon._thread is t1
        assert t1 is not None and t1.is_alive()
    finally:
        mon.stop()
    assert mon._thread is None

    # After stop(), check_once must never fire callbacks even if network changed.
    idx[0] = 1
    assert mon.check_once() is False
    assert fired == []

    # Monitor can be started and stopped cleanly again.
    mon.start()
    assert mon._thread is not None and mon._thread.is_alive()
    mon.stop()
    assert mon._thread is None


def test_next_refresh_delay_honors_discovered_ip_ttl_and_prunes_expired(tmp_path: Path) -> None:
    from bypassway.network import DnsQueryResult

    now = [1000.0]
    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())

    def gw_lookup(host: str, gw: str) -> DnsQueryResult:
        if host in {"site.example", "www.site.example"}:
            return DnsQueryResult(("93.184.216.34",), (), 300)
        return DnsQueryResult((), (), None, "not found")

    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: (_ for _ in ()).throw(ValueError("use gateway")),
        gateway_dns_lookup=gw_lookup,
        conn_provider=lambda kind="tcp": [],
        clock=lambda: now[0],
    )
    store.add_sites(["site.example"], "direct", auto_link_companions=False)
    manager.sync_sites(store.snapshot()["sites"])
    assert manager.next_refresh_delay(300) == 300.0

    found = manager.register_discovered_ips("cdn.site.example", ("151.101.1.69",), ttl=60)
    assert found is not None and found["added"] == 1
    assert manager.next_refresh_delay(300) == 60.0

    now[0] = 1061.0
    manager.refresh_due_sites(store.snapshot()["sites"], max_interval_sec=300)
    assert "151.101.1.69" not in manager.routed_site_ips()
    assert "151.101.1.69" not in manager.site_statuses()["site.example"]["ips"]


def test_linked_domain_dns_failure_is_logged_once_and_cleared(tmp_path: Path) -> None:
    from bypassway.network import DnsQueryResult

    store = ConfigStore(data_dir=tmp_path)
    backend = FakeRouteBackend(_base_snapshot())
    broken = [True]

    def gw_lookup(host: str, gw: str) -> DnsQueryResult:
        if host in {"site.example", "www.site.example"}:
            return DnsQueryResult(("93.184.216.34",), (), 300)
        if host == "cdn.example.net" and not broken[0]:
            return DnsQueryResult(("151.101.1.69",), (), 300)
        return DnsQueryResult((), (), None, "DNS вернул код ошибки 3")

    manager = RouteManager(
        store,
        backend=backend,
        resolver=lambda d: (_ for _ in ()).throw(ValueError("NXDOMAIN")),
        gateway_dns_lookup=gw_lookup,
        conn_provider=lambda kind="tcp": [],
        clock=lambda: 1000.0,
    )
    store.add_sites(["site.example"], "direct", auto_link_companions=False)
    store.set_site_linked_domains("site.example", ["cdn.example.net"])

    def linked_warnings() -> list[str]:
        return [
            entry["message"]
            for entry in store.snapshot()["logs"]
            if entry["level"] == "warn" and "cdn.example.net" in entry["message"]
        ]

    manager.sync_sites(store.snapshot()["sites"])
    first = linked_warnings()
    assert len(first) == 1
    assert "site.example" in first[0]

    # The same failure must not spam the log.
    manager.sync_sites(store.snapshot()["sites"], force_resolve=True)
    assert len(linked_warnings()) == 1

    # Once the linked domain resolves, routes appear and the warning state clears.
    broken[0] = False
    manager.sync_sites(store.snapshot()["sites"], force_resolve=True)
    assert "151.101.1.69" in manager.routed_site_ips()

    # A later failure is reported again because the state was cleared.
    broken[0] = True
    manager.sync_sites(store.snapshot()["sites"], force_resolve=True)
    assert len(linked_warnings()) == 2
