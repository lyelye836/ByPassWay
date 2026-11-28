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
