from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Callable

from bypassway import __version__
from bypassway.config import RECOMMENDED_SITES, ConfigStore


class Bridge:
    """JavaScript API bridge exposed to pywebview."""

    def __init__(self, store: ConfigStore) -> None:
        self._store = store
        self._window: Any = None

    def attach_window(self, window: Any) -> None:
        self._window = window

    def _state_payload(self) -> dict[str, Any]:
        state = self._store.snapshot()
        state["version"] = __version__
        state["data_dir"] = str(self._store.data_dir)
        state["recommended"] = RECOMMENDED_SITES
        state["network"] = {
            "gateway": "—",
            "adapter": "—",
            "local_ip": "—",
            "vpn": "—",
        }
        return state

    def _handle(self, action: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        try:
            payload = action()
            return {"ok": True, **payload}
        except (ValueError, KeyError, OSError) as exc:
            return {"ok": False, "error": str(exc)}

    def get_state(self) -> dict[str, Any]:
        return self._handle(lambda: {"state": self._state_payload()})

    def set_theme(self, theme: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_theme(theme)
            return {"state": self._state_payload()}

        return self._handle(action)

    def add_site(self, domain: str, route: str = "direct") -> dict[str, Any]:
        def action() -> dict[str, Any]:
            _, added = self._store.add_sites([domain], route)
            if not added:
                raise ValueError("Этот сайт уже есть в списке")
            return {"state": self._state_payload(), "added": added}

        return self._handle(action)

    def add_recommended_sites(self, domains: list[str]) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            _, added = self._store.add_sites(domains, "direct")
            return {"state": self._state_payload(), "added": added}

        return self._handle(action)

    def toggle_site(self, domain: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.toggle_site(domain)
            return {"state": self._state_payload()}

        return self._handle(action)

    def set_site_route(self, domain: str, route: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_site_route(domain, route)
            return {"state": self._state_payload()}

        return self._handle(action)

    def remove_site(self, domain: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.remove_site(domain)
            return {"state": self._state_payload()}

        return self._handle(action)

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
            return {"state": self._state_payload()}

        return self._handle(action)

    def add_apps_batch(self, paths: list[str]) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            added = 0
            for raw_path in paths:
                try:
                    self._store.add_app(raw_path, "direct", must_exist=True)
                    added += 1
                except ValueError:
                    continue
            return {"state": self._state_payload(), "added": added}

        return self._handle(action)

    def toggle_app(self, app_path: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.toggle_app(app_path)
            return {"state": self._state_payload()}

        return self._handle(action)

    def set_app_route(self, app_path: str, route: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_app_route(app_path, route)
            return {"state": self._state_payload()}

        return self._handle(action)

    def remove_app(self, app_path: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.remove_app(app_path)
            return {"state": self._state_payload()}

        return self._handle(action)

    def list_running_processes(self) -> dict[str, Any]:
        return {"ok": True, "processes": []}

    def set_dns_settings(self, enabled: bool, interval_minutes: int) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_dns_settings(enabled, int(interval_minutes))
            return {"state": self._state_payload()}

        return self._handle(action)

    def refresh_dns_now(self) -> dict[str, Any]:
        return {
            "ok": True,
            "state": self._state_payload(),
            "message": "Обновление DNS будет доступно на следующем этапе",
        }

    def set_close_action(self, action_name: str) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_close_action(action_name)
            return {"state": self._state_payload()}

        return self._handle(action)

    def set_autostart(self, enabled: bool) -> dict[str, Any]:
        def action() -> dict[str, Any]:
            self._store.set_autostart(enabled)
            return {"state": self._state_payload()}

        return self._handle(action)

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

    def request_quit(self) -> dict[str, Any]:
        if self._window is not None:
            self._window.destroy()
        return {"ok": True}
