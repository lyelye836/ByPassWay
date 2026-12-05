from __future__ import annotations

import os
from pathlib import Path
import threading
from typing import Any, Callable

from bypassway import __version__
from bypassway.config import RECOMMENDED_SITES, ConfigStore, normalize_domain
from bypassway.diagnostics import diagnose_domain, find_external_host_routes
from bypassway.discovery import DiscoveryResult, discover_related_domains
from bypassway.packet_engine import PacketEngine
from bypassway.processes import RunningProgram, list_running_programs
from bypassway.routes import DnsRefreshWorker, RouteManager
from bypassway.system import is_admin, is_autostart_enabled, set_autostart


class Bridge:
    """JavaScript API bridge exposed to pywebview."""

    def __init__(
        self,
        store: ConfigStore,
        routes: RouteManager | None = None,
        dns_worker: DnsRefreshWorker | None = None,
        packet_engine: PacketEngine | None = None,
        process_lister: Callable[[], list[RunningProgram]] | None = None,
        autostart_setter: Callable[[bool], None] | None = None,
        autostart_checker: Callable[[], bool] | None = None,
        domain_diagnoser: Callable[[str, RouteManager], dict[str, Any]] | None = None,
        domain_discoverer: Callable[..., DiscoveryResult] | None = None,
        titlebar_mode: str = "custom",
    ) -> None:
        self._store = store
        self._routes = routes or RouteManager(store)
        self._dns_worker = dns_worker
        self._packet_engine = packet_engine or PacketEngine(store)
        self._process_lister = process_lister or list_running_programs
        self._autostart_setter = autostart_setter or set_autostart
        self._autostart_checker = autostart_checker or is_autostart_enabled
        self._domain_diagnoser = domain_diagnoser or diagnose_domain
        self._domain_discoverer = domain_discoverer or discover_related_domains
        self._titlebar_mode = titlebar_mode if titlebar_mode in {"native", "custom"} else "custom"

        self._packet_engine.set_dns_callback(self._on_dns_discovered)
        if self._dns_worker is not None:
            self._dns_worker.set_on_routes_updated(self._sync_site_assist_now)

        self._window: Any = None
        self._on_show_main: Callable[[], None] | None = None
        self._on_hide_main: Callable[[], None] | None = None
        self._on_hide_tray: Callable[[], None] | None = None
        self._on_quit: Callable[[], None] | None = None
        self._on_relaunch_admin: Callable[[], bool] | None = None
        self._on_state_changed: Callable[[dict[str, Any]], None] | None = None
        self._on_window_action: Callable[[str, int | None], dict[str, Any]] | None = None
        self._shutdown_lock = threading.Lock()
        self._shut_down = False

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
    ) -> None:
        self._on_show_main = on_show_main
        self._on_hide_main = on_hide_main
        self._on_hide_tray = on_hide_tray
        self._on_quit = on_quit
        self._on_relaunch_admin = on_relaunch_admin
        self._on_state_changed = on_state_changed
        self._on_window_action = on_window_action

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
            state["autostart"] = bool(self._autostart_checker())
        except OSError:
            pass

        state["version"] = __version__
        state["titlebar_mode"] = self._titlebar_mode
        state["data_dir"] = str(self._store.data_dir)
        state["recommended"] = RECOMMENDED_SITES
        state["network"] = {
            "gateway": snap.gateway or (snap.error or "Не найден"),
            "adapter": snap.adapter_name or "—",
            "local_ip": snap.local_ip or "—",
            "local_ip6": snap.local_ip6 or "Отсутствует",
            "vpn": snap.vpn_status,
            "is_admin": is_admin(),
            "external_routes_count": len(find_external_host_routes(snap, self._routes.owned_ips())),
        }
        return state

    def _emit_state_changed(self, state: dict[str, Any]) -> None:
        if self._on_state_changed is not None:
            self._on_state_changed(state)

    def _handle(self, action: Callable[[], dict[str, Any]], *, notify: bool = False) -> dict[str, Any]:
        try:
            payload = action()
            if notify and "state" in payload:
                self._emit_state_changed(payload["state"])
            return {"ok": True, **payload}
        except (ValueError, KeyError, PermissionError, OSError) as exc:
            return {"ok": False, "error": str(exc)}

    def _sync_sites_now(self, *, force_resolve: bool = False) -> dict[str, object]:
        summary = self._routes.sync_sites(self._store.snapshot()["sites"], force_resolve=force_resolve)
        self._sync_site_assist_now()
        if self._dns_worker is not None:
            self._dns_worker.notify_settings_changed()
        return summary

    def _sync_site_assist_now(self) -> None:
        state = self._store.snapshot()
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
        )

    def _on_dns_discovered(self, qname: str, ips: tuple[str, ...], ttl: int | None) -> None:
        result = self._routes.register_discovered_ips(qname, ips, ttl)
        if result is None:
            return
        self._sync_site_assist_now()
        self._emit_state_changed(self._state_payload())

    def _sync_apps_now(self, *, reconnect: bool = False) -> None:
        snap = self._routes.last_snapshot()
        self._packet_engine.sync_apps(self._store.snapshot()["apps"], snap, reconnect=reconnect)

    def sync_all(self, *, force_resolve: bool = True) -> None:
        self._sync_sites_now(force_resolve=force_resolve)
        self._sync_apps_now(reconnect=False)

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
            return {"routes": find_external_host_routes(snap, self._routes.owned_ips())}

        return self._handle(action)

    def diagnose_site(self, domain: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            normalized = normalize_domain(domain)
            report = self._domain_diagnoser(normalized, self._routes)
            return {"report": report}

        return self._handle(action)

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
            _, added = self._store.add_sites([domain], route, include_subdomains=bool(include_subdomains))
            if not added:
                raise ValueError("Этот сайт уже есть в списке")
            self._sync_sites_now(force_resolve=False)
            return {"state": self._state_payload(), "added": added}

        return self._handle(action, notify=True)

    def set_site_subdomains(self, domain: str, enabled: bool) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_site_subdomains(domain, bool(enabled))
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
            _, added = self._store.add_sites(domains, "direct")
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
                    }
                    for p in programs
                ]
            }

        return self._handle(action)

    def set_dns_settings(self, enabled: bool, interval_minutes: int) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_dns_settings(enabled, int(interval_minutes))
            if self._dns_worker is not None:
                self._dns_worker.notify_settings_changed()
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def set_quic_fallback(self, enabled: bool) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_quic_fallback(bool(enabled))
            self._sync_site_assist_now()
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def refresh_dns_now(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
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

    def set_close_action(self, action_name: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_close_action(action_name)
            return {"state": self._state_payload()}

        return self._handle(action)

    def set_autostart(self, enabled: bool) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._autostart_setter(bool(enabled))
            self._store.set_autostart(bool(enabled))
            label = "включён" if enabled else "отключён"
            self._store.append_log("action", f"Автозапуск с Windows {label}")
            return {"state": self._state_payload()}

        return self._handle(action, notify=True)

    def clear_logs(self, level: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.clear_logs(level)
            return {"state": self._state_payload()}

        return self._handle(action)

    def export_logs(self) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            if self._window is None:
                raise OSError("Окно приложения не инициализировано")
            import webview

            dialog_kind = webview.FileDialog.SAVE if hasattr(webview, "FileDialog") else webview.SAVE_DIALOG
            target = self._window.create_file_dialog(
                dialog_kind,
                save_filename="bypassway-log.txt",
                file_types=("Текстовые файлы (*.txt)",),
            )
            if not target:
                return {"saved": False}
            chosen = target[0] if isinstance(target, (list, tuple)) else target
            Path(chosen).write_text(self._store.format_logs_text(), encoding="utf-8")
            return {"saved": True, "path": str(chosen)}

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
