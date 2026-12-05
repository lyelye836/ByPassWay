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
