from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import threading
from typing import Any, Callable

import webview

from bypassway.bridge import Bridge
from bypassway.config import ConfigStore
from bypassway.packet_engine import PacketEngine
from bypassway.routes import DnsRefreshWorker, RouteManager
from bypassway.system import SingleInstanceGuard, is_admin, relaunch_as_admin
from bypassway.tray import TrayController


def _icon_path() -> Path | None:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
    candidate = base / "assets" / "bypassway.ico"
    return candidate if candidate.is_file() else None


def _ui_dir() -> Path:
    return Path(__file__).resolve().parent / "ui"


def _format_tooltip(state: dict[str, Any]) -> str:
    sites = sum(1 for s in state.get("sites", []) if s.get("enabled") and s.get("route") == "direct")
    apps = sum(1 for a in state.get("apps", []) if a.get("enabled") and a.get("route") == "direct")
    return f"BypassWay · сайтов: {sites}, приложений: {apps}"


def run(
    on_ready: Callable[[webview.Window], None] | None = None,
    *,
    sync_on_start: bool = True,
    elevate: bool = True,
    single_instance: bool = True,
    enable_tray: bool = True,
    start_minimized: bool = False,
) -> None:
    if elevate and os.environ.get("BYPASSWAY_NO_ELEVATE") != "1" and not is_admin():
        if relaunch_as_admin(["--elevated", *(["--minimized"] if start_minimized else [])]):
            return

    guard = SingleInstanceGuard() if single_instance else None
    if guard is not None and not guard.acquire():
        return

    store = ConfigStore()
    routes = RouteManager(store)
    packet_engine = PacketEngine(store)
    dns_worker = DnsRefreshWorker(store, routes)
    bridge = Bridge(store, routes=routes, dns_worker=dns_worker, packet_engine=packet_engine)

    theme = store.snapshot()["theme"]
    bg_color = "#1f2023" if theme == "dark" else "#f3f4f6"
    ui_dir = _ui_dir()
    icon = _icon_path()

    main_window = webview.create_window(
        "BypassWay",
        url=str(ui_dir / "index.html"),
        js_api=bridge,
        width=960,
        height=640,
        min_size=(460, 420),
        hidden=start_minimized,
        background_color=bg_color,
    )
    bridge.attach_window(main_window)

    tray_window = None
    tray: TrayController | None = None
    if enable_tray:
        tray_window = webview.create_window(
            "BypassWay Tray",
            url=str(ui_dir / "tray.html"),
            js_api=bridge,
            width=276,
            height=308,
            frameless=True,
            on_top=True,
            hidden=True,
            resizable=False,
            background_color=bg_color,
        )

    force_quit = False
    shutting_down = False

    def refresh_tray_async() -> None:
        if tray_window is not None:
            threading.Thread(
                target=lambda: _safe_eval(tray_window, "window.refreshTray && window.refreshTray()"),
                daemon=True,
            ).start()

    def refresh_main_async() -> None:
        threading.Thread(
            target=lambda: _safe_eval(main_window, "window.syncFromBackend && window.syncFromBackend()"),
            daemon=True,
        ).start()

    def on_state_changed(state: dict[str, Any]) -> None:
        if tray is not None:
            tray.update_tooltip(_format_tooltip(state))
        refresh_tray_async()
        refresh_main_async()

    def quit_app() -> None:
        nonlocal force_quit, shutting_down
        if shutting_down:
            return
        shutting_down = True
        force_quit = True
        bridge.shutdown()
        if tray is not None:
            tray.dispose()
        if tray_window is not None:
            try:
                tray_window.destroy()
            except Exception:
                pass
        try:
            main_window.destroy()
        except Exception:
            pass

    def relaunch_elevated() -> bool:
        if guard is not None:
            guard.release()
        launched = relaunch_as_admin(["--elevated"])
        if launched:
            quit_app()
            return True
        if guard is not None:
            guard.acquire()
            if tray is not None:
                guard.listen_for_activate(tray.show_main)
        return False

    if tray_window is not None:
        tray = TrayController(
            main_window,
            tray_window,
            icon,
            on_before_popup=refresh_tray_async,
        )
        bridge.attach_callbacks(
            on_show_main=tray.show_main,
            on_hide_main=tray.hide_main,
            on_hide_tray=tray.hide_popup,
            on_quit=quit_app,
            on_relaunch_admin=relaunch_elevated,
            on_state_changed=on_state_changed,
        )
    else:
        bridge.attach_callbacks(
            on_quit=quit_app,
            on_relaunch_admin=relaunch_elevated,
            on_state_changed=on_state_changed,
        )

    def on_main_closing() -> bool | None:
        if force_quit:
            return None
        action = store.snapshot()["close_action"]
        if enable_tray and tray is not None:
            if action == "tray":
                tray.hide_main()
                return False
            if action == "ask":
                threading.Thread(
                    target=lambda: _safe_eval(
                        main_window, "window.onWindowCloseRequested && window.onWindowCloseRequested()"
                    ),
                    daemon=True,
                ).start()
                return False
        quit_app()
        return False

    main_window.events.closing += on_main_closing

    def initial_sync() -> None:
        snapshot = store.snapshot()
        routes.sync_sites(snapshot["sites"], force_resolve=True)
        packet_engine.sync_apps(snapshot["apps"], routes.last_snapshot())
        if tray is not None:
            tray.update_tooltip(_format_tooltip(snapshot))
        refresh_main_async()
        refresh_tray_async()

    def startup(win: webview.Window) -> None:
        if tray is not None:
            tray.setup()
        if guard is not None and tray is not None:
            guard.listen_for_activate(tray.show_main)
        if sync_on_start:
            threading.Thread(
                target=initial_sync,
                name="BypassWayInitialSync",
                daemon=True,
            ).start()
            dns_worker.start()
        if on_ready is not None:
            on_ready(win)

    start_kwargs: dict[str, object] = {
        "func": startup,
        "args": (main_window,),
    }
    if icon is not None:
        start_kwargs["icon"] = str(icon)

    try:
        webview.start(**start_kwargs)
    finally:
        force_quit = True
        bridge.shutdown()
        if tray is not None:
            tray.dispose()
        if guard is not None:
            guard.release()


def _safe_eval(window: Any, script: str) -> None:
    try:
        window.evaluate_js(script)
    except Exception:
        pass


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="bypassway", add_help=True)
    parser.add_argument("--no-elevate", action="store_true", help="Do not request administrator elevation on start")
    parser.add_argument("--elevated", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--minimized", action="store_true", help="Start hidden in the system tray")
    args = parser.parse_args(argv)

    should_elevate = not args.no_elevate and not args.elevated
    run(elevate=should_elevate, start_minimized=args.minimized)


if __name__ == "__main__":
    main()
