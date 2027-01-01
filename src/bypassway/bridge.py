from __future__ import annotations

import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Any, Callable
import webbrowser

from bypassway import __version__
from bypassway.config import COMPANION_DOMAINS, RECOMMENDED_CATALOG_VERSION, RECOMMENDED_SITES, ConfigStore, normalize_domain
from bypassway.diagnostics import diagnose_domain, find_external_host_routes
from bypassway.discovery import DiscoveryResult, discover_related_domains
from bypassway.icons import icon_data_url
from bypassway.packet_engine import PacketEngine
from bypassway.processes import RunningProgram, list_running_programs
from bypassway.routes import DnsRefreshWorker, NetworkMonitor, RouteManager
from bypassway.system import is_admin, is_autostart_enabled, set_autostart, set_clipboard_text
from bypassway.updater import (
    RELEASES_LATEST_URL,
    UpdateCheckerWorker,
    UpdateInfo,
    check_for_update,
    detect_install_mode,
    download_and_verify,
    launch_update,
    validate_update_url,
)


def _drop_covered_subdomains(domains: list[str]) -> list[str]:
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in domains:
        domain = normalize_domain(raw)
        if domain in seen:
            continue
        seen.add(domain)
        normalized.append(domain)
    selected = set(normalized)
    companions = {item for parent in selected for item in COMPANION_DOMAINS.get(parent, ())}
    return [
        domain
        for domain in normalized
        if domain not in companions
        and not any(domain != parent and domain.endswith("." + parent) for parent in selected)
    ]


class Bridge:
    """JavaScript API bridge exposed to pywebview."""

    def __init__(
        self,
        store: ConfigStore,
        routes: RouteManager | None = None,
        dns_worker: DnsRefreshWorker | None = None,
        packet_engine: PacketEngine | None = None,
        net_monitor: NetworkMonitor | None = None,
        update_worker: UpdateCheckerWorker | None = None,
        update_checker: Callable[[str], UpdateInfo] | None = None,
        update_downloader: Callable[..., Path] | None = None,
        update_launcher: Callable[..., None] | None = None,
        process_lister: Callable[[], list[RunningProgram]] | None = None,
        autostart_setter: Callable[[bool], None] | None = None,
        autostart_checker: Callable[[], bool] | None = None,
        domain_diagnoser: Callable[[str, RouteManager], dict[str, Any]] | None = None,
        domain_discoverer: Callable[..., DiscoveryResult] | None = None,
        clipboard_writer: Callable[[str], None] | None = None,
        titlebar_mode: str = "custom",
    ) -> None:
        self._store = store
        self._routes = routes or RouteManager(store)
        self._dns_worker = dns_worker
        self._packet_engine = packet_engine or PacketEngine(store)
        self._net_monitor = net_monitor
        self._update_worker = update_worker
        self._update_checker = update_checker or check_for_update
        self._update_downloader = update_downloader or download_and_verify
        self._update_launcher = update_launcher or launch_update
        self._process_lister = process_lister or list_running_programs
        self._autostart_setter = autostart_setter or set_autostart
        self._autostart_checker = autostart_checker or is_autostart_enabled
        self._domain_diagnoser = domain_diagnoser or diagnose_domain
        self._domain_discoverer = domain_discoverer or discover_related_domains
        self._clipboard_writer = clipboard_writer or set_clipboard_text
        self._titlebar_mode = titlebar_mode if titlebar_mode in {"native", "custom"} else "custom"

        self._packet_engine.set_dns_callback(self._on_dns_discovered)
        if self._dns_worker is not None:
            self._dns_worker.set_on_routes_updated(self._sync_site_assist_now)
        if self._net_monitor is not None:
            self._net_monitor.set_on_network_changed(self._on_network_changed)

        self._window: Any = None
        self._on_show_main: Callable[[], None] | None = None
        self._on_hide_main: Callable[[], None] | None = None
        self._on_hide_tray: Callable[[], None] | None = None
        self._on_quit: Callable[[], None] | None = None
        self._on_relaunch_admin: Callable[[], bool] | None = None
        self._on_state_changed: Callable[[dict[str, Any]], None] | None = None
        self._on_window_action: Callable[[str, int | None], dict[str, Any]] | None = None
        self._on_apply_update: Callable[[Callable[[], None]], None] | None = None
        self._shutdown_lock = threading.Lock()
        self._shut_down = False
        self._pause_warning: str | None = None
        self._update_lock = threading.RLock()
        self._update_checking = False
        self._update_info: UpdateInfo | None = None
        self._update_state: dict[str, Any] = {
            "state": "idle",
            "latest_version": None,
            "progress": 0,
            "notes": "",
            "release_url": RELEASES_LATEST_URL,
            "error": None,
            "can_auto_install": False,
            "install_mode": detect_install_mode(),
        }
        self._autostart_cache: tuple[float, bool] | None = None
        self._autostart_cache_lock = threading.Lock()
        self._autostart_cache_ttl = 15.0

    def attach_window(self, window: Any) -> None:
        self._window = window

    def attach_callbacks(
        self,
        *,
        on_show_main: Callable[[], None] | None = None,
        on_hide_main: Callable[[], None] | None = None,
        on_hide_tray: Callable[[], None] | None = None,
        on_quit: Callable[[], None] | None = None,
        on_relaunch_admin: Callable[[], bool] | None = None,
        on_state_changed: Callable[[dict[str, Any]], None] | None = None,
        on_window_action: Callable[[str, int | None], dict[str, Any]] | None = None,
        on_apply_update: Callable[[Callable[[], None]], None] | None = None,
    ) -> None:
        self._on_show_main = on_show_main
        self._on_hide_main = on_hide_main
        self._on_hide_tray = on_hide_tray
        self._on_quit = on_quit
        self._on_relaunch_admin = on_relaunch_admin
        self._on_state_changed = on_state_changed
        self._on_window_action = on_window_action
        self._on_apply_update = on_apply_update

    def _update_snapshot(self) -> dict[str, Any]:
        with self._update_lock:
            return dict(self._update_state)

    def _state_payload(self, *, refresh_network: bool = False) -> dict[str, Any]:
        state = self._store.snapshot()
        snap = self._routes.refresh_snapshot() if refresh_network else self._routes.last_snapshot()

        site_statuses = self._routes.site_statuses()
        for site in state["sites"]:
            st = site_statuses.get(site["domain"])
            if st is not None:
                site["status"] = st

        app_statuses = self._packet_engine.app_statuses()
        for app in state["apps"]:
            key = os.path.normcase(str(app.get("path") or app.get("executable") or ""))
            st = app_statuses.get(key)
            if st is not None:
                app["status"] = st

        try:
            state["autostart"] = self._autostart_state()
        except (OSError, subprocess.SubprocessError):
            # Keep the persisted value if the external query fails or times out.
            pass

        state["version"] = __version__
        state["titlebar_mode"] = self._titlebar_mode
        state["packet_stats"] = self._packet_engine.packet_stats()
        state["pause_warning"] = self._pause_warning
        state["update"] = self._update_snapshot()
        state["data_dir"] = str(self._store.data_dir)
        state["recommended"] = RECOMMENDED_SITES
        state["recommended_catalog_version"] = RECOMMENDED_CATALOG_VERSION
        owned_all = self._routes.owned_ips() | self._packet_engine.owned_app_ips()
        state["network"] = {
            "gateway": snap.gateway or (snap.error or "Не найден"),
            "adapter": snap.adapter_name or "—",
            "local_ip": snap.local_ip or "—",
            "local_ip6": snap.local_ip6 or "Отсутствует",
            "vpn": snap.vpn_status,
            "is_admin": is_admin(),
            "external_routes_count": len(find_external_host_routes(snap, owned_all)),
        }
        return state

    def _autostart_state(self) -> bool:
        now = time.monotonic()
        with self._autostart_cache_lock:
            cached = self._autostart_cache
            if cached is not None and (now - cached[0]) < self._autostart_cache_ttl:
                return cached[1]
        try:
            value = bool(self._autostart_checker())
        except (OSError, subprocess.SubprocessError):
            # Negative cache: a wedged schtasks must not block every state build.
            value = bool(self._store.snapshot()["autostart"])
        with self._autostart_cache_lock:
            self._autostart_cache = (time.monotonic(), value)
        return value

    def _remember_autostart_state(self, enabled: bool) -> None:
        with self._autostart_cache_lock:
            self._autostart_cache = (time.monotonic(), enabled)

    def _emit_state_changed(self, state: dict[str, Any]) -> None:
        if self._on_state_changed is not None:
            self._on_state_changed(state)

    def _handle(self, action: Callable[[], dict[str, Any]], *, notify: bool = False) -> dict[str, Any]:
        try:
            payload = action()
            if notify and "state" in payload:
                self._emit_state_changed(payload["state"])
            return {"ok": True, **payload}
        except (ValueError, KeyError, PermissionError, OSError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
            return {"ok": False, "error": str(exc)}

    def _sync_sites_now(self, *, force_resolve: bool = False) -> dict[str, object]:
        state = self._store.snapshot()
        paused = bool(state.get("paused", False))
        summary = self._routes.sync_sites(state["sites"], force_resolve=force_resolve, paused=paused)
        self._sync_site_assist_now()
        if self._dns_worker is not None:
            self._dns_worker.notify_settings_changed()
        return summary

    def _sync_site_assist_now(self) -> None:
        state = self._store.snapshot()
        paused = bool(state.get("paused", False))
        if paused:
            self._packet_engine.sync_site_assist(
                direct_site_ips=set(),
                dns_sniff=False,
                quic_fallback=False,
                paused=True,
            )
            return
        has_direct = any(s.get("enabled") and s.get("route") == "direct" for s in state["sites"])
        has_sub_direct = any(
            s.get("enabled")
            and s.get("route") == "direct"
            and (s.get("include_subdomains", True) or s.get("linked_domains"))
            for s in state["sites"]
        )
        self._packet_engine.sync_site_assist(
            direct_site_ips=self._routes.routed_site_ips() if has_direct else set(),
            dns_sniff=has_sub_direct,
            quic_fallback=bool(state.get("quic_fallback", True)) and has_direct,
            paused=False,
        )

    def _on_dns_discovered(self, qname: str, ips: tuple[str, ...], ttl: int | None) -> None:
        if self._store.snapshot().get("paused"):
            return
        result = self._routes.register_discovered_ips(qname, ips, ttl)
        if result is None:
            return
        self._sync_site_assist_now()
        self._emit_state_changed(self._state_payload())

    def _sync_apps_now(self, *, reconnect: bool = False, refresh_snapshot: bool = False) -> dict[str, int]:
        state = self._store.snapshot()
        paused = bool(state.get("paused", False))
        snap = self._routes.refresh_snapshot() if refresh_snapshot else self._routes.last_snapshot()
        return self._packet_engine.sync_apps(state["apps"], snap, reconnect=reconnect, paused=paused)

    def _on_network_changed(self, _snap: Any = None) -> None:
        if self._shut_down:
            return
        self._store.append_log("action", "Обнаружено изменение сетевого подключения; пересинхронизация")
        self.sync_all(force_resolve=False)
        self._emit_state_changed(self._state_payload(refresh_network=False))

    def sync_all(self, *, force_resolve: bool = True) -> None:
        self._sync_sites_now(force_resolve=force_resolve)
        self._sync_apps_now(reconnect=False, refresh_snapshot=False)

    def get_state(self) -> dict[str, Any]:
        return self._handle(lambda: {"state": self._state_payload(refresh_network=True)})

    def refresh_network(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._sync_sites_now(force_resolve=False)
            self._sync_apps_now(reconnect=False)
            return {"state": self._state_payload(refresh_network=False)}

        return self._handle(action, notify=True)

    def list_external_routes(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            snap = self._routes.refresh_snapshot()
            owned_all = self._routes.owned_ips() | self._packet_engine.owned_app_ips()
            return {"routes": find_external_host_routes(snap, owned_all)}

        return self._handle(action)

    def diagnose_site(self, domain: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            normalized = normalize_domain(domain)
            report = self._domain_diagnoser(normalized, self._routes)
            return {"report": report}

        return self._handle(action)

    def resolve_route_conflicts(self, domain: str = "") -> dict[str, Any]:
        def action() -> dict[str, Any]:
            if not isinstance(domain, str):
                raise ValueError("Некорректный домен")
            if domain:
                normalized = normalize_domain(domain)
                site = next(
                    (item for item in self._store.snapshot()["sites"] if item["domain"] == normalized),
                    None,
                )
                if site is None:
                    raise ValueError("Сайт не найден в списке")
                if not site.get("enabled") or site.get("route") != "direct":
                    raise ValueError("Сайт не направлен напрямую — исправлять нечего")
                conflict = bool((self._routes.site_statuses().get(normalized) or {}).get("conflict"))
                if not conflict:
                    # Re-check after syncing in case the conflict appeared after the last sync.
                    self._sync_sites_now(force_resolve=False)
                    conflict = bool((self._routes.site_statuses().get(normalized) or {}).get("conflict"))
                targets = [normalized] if conflict else []
            else:
                targets = self._routes.conflicted_domains()
            if not targets:
                return {
                    "state": self._state_payload(),
                    "removed": 0,
                    "failed": 0,
                    "remaining": 0,
                    "message": "Конфликтов маршрутов нет",
                }

            result = self._routes.resolve_conflicts(targets)
            if result.get("error"):
                raise OSError(str(result["error"]))
            permission_denied = bool(result.get("permission_denied"))
            removed = int(result.get("removed") or 0)
            failed = int(result.get("failed") or 0)
            if permission_denied and not removed:
                raise PermissionError("Требуются права администратора для удаления конфликтующих маршрутов")
            # Always resync after partial deletions so the state we return reflects reality.
            self._sync_sites_now(force_resolve=False)

            statuses = self._routes.site_statuses()
            still = [target for target in targets if (statuses.get(target) or {}).get("conflict")]
            if permission_denied:
                message = (
                    f"Удалено маршрутов: {removed}, не удалось удалить: {failed}"
                    " — нужны права администратора."
                )
            elif still:
                message = (
                    f"Удалено маршрутов: {removed}, но конфликт остался у {len(still)}"
                    " — маршруты, скорее всего, пересоздаёт VPN или другое приложение."
                )
            elif removed:
                message = f"Конфликты исправлены: удалено маршрутов {removed}"
                if failed:
                    message += f" (не удалось удалить: {failed})"
            else:
                message = "Прямые маршруты обновлены"
            self._store.append_log("action", f"Маршруты: {message}")
            return {
                "state": self._state_payload(),
                "removed": removed,
                "failed": failed,
                "remaining": len(still),
                "message": message,
            }

        return self._handle(action, notify=True)

    def complete_onboarding(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_onboarding_completed()
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def set_theme(self, theme: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_theme(theme)
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def add_site(
        self,
        domain: str,
        route: str = "direct",
        include_subdomains: bool = True,
    ) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            _, added = self._store.add_sites([domain], route, include_subdomains=include_subdomains)
            if not added:
                raise ValueError("Этот сайт уже есть в списке")
            self._sync_sites_now(force_resolve=False)
            return {"state": self._state_payload(), "added": added}

        return self._handle(action, notify=True)

    def set_site_subdomains(self, domain: str, enabled: bool) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_site_subdomains(domain, enabled)
            self._sync_sites_now(force_resolve=False)
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def set_site_linked_domains(self, domain: str, linked_domains: list[str]) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_site_linked_domains(domain, list(linked_domains))
            self._sync_sites_now(force_resolve=False)
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def discover_related_domains(self, domain: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            normalized = normalize_domain(domain)
            site = next((s for s in self._store.snapshot()["sites"] if s["domain"] == normalized), None)
            inc_sub = bool(site.get("include_subdomains", True)) if site else True
            linked = list(site.get("linked_domains") or ()) if site else []
            gw = self._routes.last_snapshot().gateway
            res = self._domain_discoverer(
                normalized,
                gateway=gw,
                include_subdomains=inc_sub,
                already_linked=linked,
            )
            return {
                "domain": res.domain,
                "candidates": list(res.candidates),
                "errors": list(res.errors),
            }

        return self._handle(action)

    def add_recommended_sites(self, domains: list[str]) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            _, added = self._store.add_sites(_drop_covered_subdomains(domains), "direct")
            if added:
                self._sync_sites_now(force_resolve=False)
            return {"state": self._state_payload(), "added": added}

        return self._handle(action, notify=True)

    def toggle_site(self, domain: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.toggle_site(domain)
            self._sync_sites_now(force_resolve=False)
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def set_site_route(self, domain: str, route: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_site_route(domain, route)
            self._sync_sites_now(force_resolve=False)
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def remove_site(self, domain: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.remove_site(domain)
            self._sync_sites_now(force_resolve=False)
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def pick_executable(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            if self._window is None:
                raise OSError("Окно приложения не инициализировано")
            import webview

            dialog_kind = webview.FileDialog.OPEN if hasattr(webview, "FileDialog") else webview.OPEN_DIALOG
            selected = self._window.create_file_dialog(
                dialog_kind,
                allow_multiple=False,
                file_types=("Программы (*.exe)",),
            )
            if not selected:
                return {"cancelled": True}
            chosen = selected[0] if isinstance(selected, (list, tuple)) else selected
            return {"path": str(chosen)}

        return self._handle(action)

    def add_app(self, path: str, route: str = "direct") -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.add_app(path, route, must_exist=True)
            self._sync_apps_now(reconnect=False)
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def add_apps_batch(self, paths: list[str]) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            added = 0
            for raw_path in paths:
                try:
                    self._store.add_app(raw_path, "direct", must_exist=True)
                    added += 1
                except ValueError:
                    continue
            if added:
                self._sync_apps_now(reconnect=False)
            return {"state": self._state_payload(), "added": added}

        return self._handle(action, notify=True)

    def toggle_app(self, app_path: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.toggle_app(app_path)
            self._sync_apps_now(reconnect=False)
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def set_app_route(self, app_path: str, route: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_app_route(app_path, route)
            self._sync_apps_now(reconnect=(route == "direct"))
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def reconnect_apps(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            if self._store.snapshot().get("paused"):
                return {"state": self._state_payload(), "message": "Правила на паузе — переподключение пропущено"}
            self._sync_apps_now(reconnect=True)
            return {"state": self._state_payload(), "message": "Соединения приложений переподключены"}

        return self._handle(action, notify=True)

    def remove_app(self, app_path: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.remove_app(app_path)
            self._sync_apps_now(reconnect=False)
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def list_running_processes(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            programs = self._process_lister()
            return {
                "processes": [
                    {
                        "name": p.name,
                        "executable": p.executable,
                        "path": p.path,
                        "window_title": p.window_title,
                        "pid_count": p.pid_count,
                        "has_window": p.has_window,
                        "icon": icon_data_url(p.path),
                    }
                    for p in programs
                ]
            }

        return self._handle(action)

    def set_dns_settings(self, enabled: bool, interval_minutes: int) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_dns_settings(enabled, interval_minutes)
            if self._dns_worker is not None:
                self._dns_worker.notify_settings_changed()
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def set_quic_fallback(self, enabled: bool) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_quic_fallback(enabled)
            self._sync_site_assist_now()
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def refresh_dns_now(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            if self._store.snapshot().get("paused"):
                msg = "Правила на паузе — обновление DNS пропущено"
                return {"state": self._state_payload(), "message": msg}
            summary = self._sync_sites_now(force_resolve=True)
            resolved = summary["resolved"]
            added = summary["added"]
            removed = summary["removed"]
            has_active_direct = any(
                s.get("enabled") and s.get("route") == "direct"
                for s in self._store.snapshot()["sites"]
            )
            if not has_active_direct and resolved == 0 and removed == 0:
                msg = "Нет активных прямых сайтов для обновления"
            elif has_active_direct and resolved == 0 and removed == 0:
                msg = "Не удалось обновить DNS для активных сайтов"
                self._store.append_log("warn", msg)
            else:
                msg = f"DNS проверен (сайтов: {resolved}, +маршрутов: {added}, -маршрутов: {removed})"
                self._store.append_log("action", msg)
            return {"state": self._state_payload(), "message": msg}

        return self._handle(action, notify=True)

    def set_paused(self, enabled: bool) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            if not isinstance(enabled, bool):
                raise ValueError("paused: ожидается true или false")
            was_paused = bool(self._store.snapshot().get("paused", False))
            self._store.set_paused(enabled)
            if enabled:
                site_res = self._sync_sites_now(force_resolve=False)
                app_res = self._sync_apps_now(reconnect=False, refresh_snapshot=False)
                remaining = int(site_res.get("remaining", 0)) + int(app_res.get("remaining", 0))
                if remaining > 0:
                    warn_msg = (
                        f"Пауза применена частично: осталось {remaining} прямых маршрутов. "
                        "Проверьте права администратора и повторите попытку."
                    )
                    self._pause_warning = warn_msg
                    self._store.append_log("warn", warn_msg)
                    return {
                        "state": self._state_payload(refresh_network=False),
                        "paused": True,
                        "partial": True,
                        "remaining_routes": remaining,
                        "message": warn_msg,
                    }
                self._pause_warning = None
                if not was_paused:
                    self._store.append_log("action", "Все правила поставлены на паузу")
                return {
                    "state": self._state_payload(refresh_network=False),
                    "paused": True,
                    "partial": False,
                    "remaining_routes": 0,
                    "message": "Все правила на паузе",
                }

            self._pause_warning = None
            self._sync_sites_now(force_resolve=False)
            self._sync_apps_now(reconnect=False, refresh_snapshot=False)
            if was_paused:
                self._store.append_log("action", "Правила возобновлены")
            return {
                "state": self._state_payload(refresh_network=False),
                "paused": False,
                "partial": False,
                "remaining_routes": 0,
                "message": "Правила возобновлены",
            }

        return self._handle(action, notify=True)

    def toggle_pause(self) -> dict[str, Any]:
        paused_now = bool(self._store.snapshot().get("paused", False))
        # If paused with partial cleanup warning, let user either resume or retry; toggle flips state.
        return self.set_paused(not paused_now)

    def set_update_settings(self, auto_check: bool, auto_install: bool) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_update_settings(auto_check, auto_install)
            return {"state": self._state_payload(refresh_network=False)}

        return self._handle(action, notify=True)

    def check_updates(self, *, background: bool = False) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            with self._update_lock:
                if self._update_state["state"] in {"downloading", "installing"}:
                    return {
                        "state": self._state_payload(refresh_network=False),
                        "update": dict(self._update_state),
                    }
                if self._update_checking:
                    return {
                        "state": self._state_payload(refresh_network=False),
                        "update": dict(self._update_state),
                        "message": "Проверка обновлений уже выполняется",
                    }
                self._update_checking = True
                self._update_state["state"] = "checking"
                self._update_state["error"] = None
            if not background:
                try:
                    self._emit_state_changed(self._state_payload(refresh_network=False))
                except Exception:
                    with self._update_lock:
                        self._update_checking = False
                        if self._update_state["state"] == "checking":
                            self._update_state["state"] = "idle"
                    raise

            try:
                info = self._update_checker(__version__)
            except Exception as exc:
                err_text = str(exc) or "Не удалось проверить обновления"
                with self._update_lock:
                    self._update_checking = False
                    if self._update_state["state"] not in {"downloading", "installing"}:
                        self._update_state["state"] = "error" if not background else "idle"
                        self._update_state["error"] = err_text if not background else None
                if not background:
                    self._store.append_log("warn", f"Проверка обновлений: {err_text}")
                return {
                    "state": self._state_payload(refresh_network=False),
                    "update": self._update_snapshot(),
                    "message": err_text,
                }

            with self._update_lock:
                self._update_checking = False
                # A download/install may have started while the check was in flight.
                # Never overwrite that live state with a stale "available" snapshot.
                install_in_progress = self._update_state["state"] in {"downloading", "installing"}
                if not install_in_progress:
                    self._update_info = info if info.available else None
                    self._update_state = {
                        "state": "available" if info.available else "up_to_date",
                        "latest_version": info.latest_version,
                        "progress": 0,
                        "notes": info.notes,
                        "release_url": info.release_url,
                        "error": None,
                        "can_auto_install": info.can_auto_install,
                        "install_mode": info.install_mode,
                    }
                snapshot_upd = dict(self._update_state)

            if not install_in_progress and info.available:
                self._store.append_log("action", f"Доступно обновление BypassWay v{info.latest_version}")
                auto_install = bool(self._store.snapshot().get("updates", {}).get("auto_install", False))
                if background and auto_install and info.can_auto_install and not self._shut_down:
                    self.install_update()
            if install_in_progress:
                message = "Установка обновления уже выполняется"
            elif info.available:
                message = f"Доступна версия {info.latest_version}"
            else:
                message = f"Установлена актуальная версия ({info.current_version})"
            return {
                "state": self._state_payload(refresh_network=False),
                "update": snapshot_upd,
                "message": message,
            }

        return self._handle(action, notify=True)

    def install_update(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            with self._update_lock:
                info = self._update_info
                cur_state = self._update_state["state"]
                if cur_state in {"downloading", "installing"}:
                    return {
                        "state": self._state_payload(refresh_network=False),
                        "message": "Загрузка обновления уже выполняется",
                    }
                if info is None or not info.available:
                    raise ValueError("Нет доступного обновления для установки")
                if not info.can_auto_install:
                    url = validate_update_url(info.release_url)
                    webbrowser.open(url)
                    return {
                        "state": self._state_payload(refresh_network=False),
                        "opened_browser": True,
                        "message": "Открыта страница релиза на GitHub",
                    }
                self._update_state["state"] = "downloading"
                self._update_state["progress"] = 0
                self._update_state["error"] = None

            def _rollback_start() -> None:
                with self._update_lock:
                    if self._update_state["state"] == "downloading":
                        self._update_state["state"] = "available" if info.available else "idle"
                        self._update_state["progress"] = 0

            # Snapshot and emit the initial state BEFORE the worker can push progress,
            # so the UI never receives an older progress value after a newer one.
            try:
                initial_state = self._state_payload(refresh_network=False)
                self._emit_state_changed(initial_state)
            except Exception:
                _rollback_start()
                raise

            def _worker() -> None:
                try:
                    def on_progress(pct: int) -> None:
                        bounded = max(0, min(100, int(pct)))
                        with self._update_lock:
                            if self._update_state["state"] != "downloading":
                                return
                            if bounded <= int(self._update_state.get("progress", 0)):
                                return
                            self._update_state["progress"] = bounded
                        self._emit_state_changed(self._state_payload(refresh_network=False))

                    artifact = self._update_downloader(
                        info,
                        progress_cb=on_progress,
                        data_dir=self._store.data_dir,
                    )
                    if self._shut_down:
                        return
                    with self._update_lock:
                        self._update_state["state"] = "installing"
                        self._update_state["progress"] = 100
                    self._store.append_log("action", f"Установка обновления BypassWay v{info.latest_version}")
                    self._emit_state_changed(self._state_payload(refresh_network=False))

                    def _run_installer() -> None:
                        self._update_launcher(artifact, info.install_mode)

                    if self._on_apply_update is not None:
                        self._on_apply_update(_run_installer)
                    else:
                        self.shutdown()
                        _run_installer()
                except Exception as exc:
                    err_text = str(exc) or "Ошибка установки обновления"
                    with self._update_lock:
                        self._update_state["state"] = "error"
                        self._update_state["error"] = err_text
                    self._store.append_log("error", f"Обновление: {err_text}")
                    self._emit_state_changed(self._state_payload(refresh_network=False))

            try:
                threading.Thread(target=_worker, name="BypassWayUpdateInstall", daemon=True).start()
            except Exception:
                _rollback_start()
                raise
            return {
                "state": initial_state,
                "message": f"Загрузка BypassWay v{info.latest_version}…",
            }

        return self._handle(action, notify=False)

    def open_release_page(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            url = str(self._update_snapshot().get("release_url") or RELEASES_LATEST_URL)
            webbrowser.open(validate_update_url(url))
            return {}

        return self._handle(action)

    def set_close_action(self, action_name: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_close_action(action_name)
            return {"state": self._state_payload()}

        return self._handle(action)

    def set_autostart(self, enabled: bool) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            if not isinstance(enabled, bool):
                raise ValueError("enabled: ожидается true или false")
            self._autostart_setter(enabled)
            self._store.set_autostart(enabled)
            self._remember_autostart_state(enabled)
            label = "включён" if enabled else "отключён"
            self._store.append_log("action", f"Автозапуск с Windows {label}")
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def clear_logs(self, level: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.clear_logs(level)
            return {"state": self._state_payload()}

        return self._handle(action)

    def copy_logs(self, level: str | None = None) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            text, count = self._store.format_logs_text_and_count(level)
            if count == 0:
                return {"copied": False, "count": 0, "empty": True}
            self._clipboard_writer(text)
            return {"copied": True, "count": count}

        return self._handle(action)

    def export_logs(self, level: str | None = None) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            text, count = self._store.format_logs_text_and_count(level)
            if count == 0:
                return {"saved": False, "empty": True}
            if self._window is None:
                raise OSError("Окно приложения не инициализировано")
            import webview

            dialog_kind = webview.FileDialog.SAVE if hasattr(webview, "FileDialog") else webview.SAVE_DIALOG
            default_name = "bypassway-log.txt" if level is None else f"bypassway-log-{level}.txt"
            target = self._window.create_file_dialog(
                dialog_kind,
                save_filename=default_name,
                file_types=("Текстовые файлы (*.txt)",),
            )
            if not target:
                return {"saved": False}
            chosen = target[0] if isinstance(target, (list, tuple)) else target
            path = Path(chosen)
            if not path.suffix:
                path = path.with_suffix(".txt")
            try:
                path.write_text(text, encoding="utf-8")
            except OSError as exc:
                raise OSError(f"Не удалось сохранить журнал: {exc}") from exc
            return {"saved": True, "path": str(path), "count": count}

        return self._handle(action)

    def open_data_folder(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.data_dir.mkdir(parents=True, exist_ok=True)
            os.startfile(self._store.data_dir)
            return {}

        return self._handle(action)

    def show_main_window(self) -> dict[str, Any]:
        if self._on_hide_tray is not None:
            self._on_hide_tray()
        if self._on_show_main is not None:
            self._on_show_main()
        elif self._window is not None:
            self._window.show()
        return {"ok": True}

    def hide_to_tray(self) -> dict[str, Any]:
        if self._on_hide_main is not None:
            self._on_hide_main()
        elif self._window is not None:
            self._window.hide()
        return {"ok": True}

    def hide_tray_popup(self) -> dict[str, Any]:
        if self._on_hide_tray is not None:
            self._on_hide_tray()
        return {"ok": True}

    def relaunch_as_admin(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            if self._on_relaunch_admin is None:
                raise OSError("Перезапуск с правами администратора недоступен")
            if not self._on_relaunch_admin():
                raise PermissionError("Запуск от имени администратора отменён")
            return {}

        return self._handle(action)

    def shutdown(self) -> None:
        with self._shutdown_lock:
            if self._shut_down:
                return
            self._shut_down = True
        if self._update_worker is not None:
            self._update_worker.stop()
        if self._net_monitor is not None:
            self._net_monitor.stop()
        if self._dns_worker is not None:
            self._dns_worker.stop()
        self._packet_engine.stop()
        self._routes.cleanup()

    def request_quit(self) -> dict[str, Any]:
        if self._on_quit is not None:
            self._on_quit()
            return {"ok": True}
        self.shutdown()
        if self._window is not None:
            self._window.destroy()
        return {"ok": True}

    def window_minimize(self) -> dict[str, Any]:
        if self._on_window_action is not None:
            return {"ok": True, **self._on_window_action("minimize", None)}
        if self._window is not None:
            self._window.minimize()
        return {"ok": True}

    def window_toggle_maximize(self) -> dict[str, Any]:
        if self._on_window_action is not None:
            return {"ok": True, **self._on_window_action("toggle_maximize", None)}
        return {"ok": True, "maximized": False}

    def window_close(self) -> dict[str, Any]:
        if self._on_window_action is not None:
            return {"ok": True, **self._on_window_action("close", None)}
        if self._window is not None:
            self._window.destroy()
        return {"ok": True}

    def window_hit_drag(self, hit_code: int) -> dict[str, Any]:
        if self._on_window_action is not None:
            return {"ok": True, **self._on_window_action("hit_drag", int(hit_code))}
        return {"ok": True}
