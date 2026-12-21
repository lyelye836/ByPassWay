from __future__ import annotations

import argparse
import atexit
import ctypes
from datetime import datetime
import json
import logging
import os
from pathlib import Path
import shutil
import sys
import threading
import traceback
from typing import Any, Callable

import webview

from bypassway import __version__
from bypassway.bridge import Bridge
from bypassway.config import ConfigStore
from bypassway.packet_engine import PacketEngine
from bypassway.routes import DnsRefreshWorker, NetworkMonitor, RouteManager
from bypassway.system import SingleInstanceGuard, is_admin, relaunch_as_admin
from bypassway.tray import TrayController
from bypassway.updater import UpdateCheckerWorker


_DWMWA_USE_IMMERSIVE_DARK_MODE = 20
_DWMWA_WINDOW_CORNER_PREFERENCE = 33
_DWMWA_CAPTION_COLOR = 35
_DWMWA_TEXT_COLOR = 36
_DWMWCP_DONOTROUND = 1
_DWMWCP_ROUND = 2
_WM_NCLBUTTONDOWN = 0x00A1
_ALLOWED_HIT_CODES = frozenset({2, 10, 11, 12, 13, 14, 15, 16, 17})

# COLORREF uses 0x00BBGGRR byte order matching --bg and --tx in ui/style.css.
_NATIVE_TITLEBAR_PALETTE: dict[str, tuple[int, int, int]] = {
    "dark": (0x0023201F, 0x00ECECEC, 1),
    "light": (0x00F6F4F3, 0x00242120, 0),
}


def _icon_path() -> Path | None:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
    candidate = base / "assets" / "bypassway.ico"
    return candidate if candidate.is_file() else None


def _ui_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS")) / "bypassway" / "ui"
    return Path(__file__).resolve().parent / "ui"


def _webview_storage_dir(data_dir: Path) -> Path:
    """Keep WebView2 caches isolated per app version so upgrades never reuse old JS/CSS."""
    return data_dir / f"webview2-{__version__}"


def _cleanup_webview_profiles(data_dir: Path, keep: Path) -> None:
    candidates = list(data_dir.glob("webview2*"))
    legacy = data_dir / "EBWebView"
    if legacy.is_dir():
        candidates.append(legacy)
    for path in candidates:
        if path == keep:
            continue
        try:
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)
        except OSError:
            continue


def _default_titlebar_mode() -> str:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
    marker = base / "assets" / "titlebar_mode.txt"
    if marker.is_file():
        val = marker.read_text(encoding="utf-8-sig").strip().lower()
        if val in {"custom", "native"}:
            return val
    return "custom"


def _set_dwm_attr(hwnd: int, attr: int, value: int) -> None:
    try:
        val = ctypes.c_int(value)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            ctypes.c_void_p(hwnd),
            ctypes.c_uint(attr),
            ctypes.byref(val),
            ctypes.sizeof(val),
        )
    except (AttributeError, OSError):
        pass


def _sync_maximized_bounds(form: Any) -> None:
    try:
        from System.Drawing import Rectangle
        from System.Windows.Forms import Screen

        scr = Screen.FromControl(form)
        wa = scr.WorkingArea
        sb = scr.Bounds
        form.MaximizedBounds = Rectangle(wa.X - sb.X, wa.Y - sb.Y, wa.Width, wa.Height)
    except Exception:
        pass


def _apply_window_chrome(window: Any, theme: str, titlebar_mode: str) -> None:
    form = getattr(window, "native", None)
    if form is None:
        return

    def apply_on_ui() -> None:
        if getattr(form, "IsDisposed", False) or getattr(form, "Disposing", False):
            return
        try:
            from System.Drawing import ColorTranslator
            from System.Windows.Forms import FormWindowState

            form.BackColor = ColorTranslator.FromHtml("#1f2023" if theme == "dark" else "#f3f4f6")
            hwnd = int(form.Handle.ToInt64())
            is_max = form.WindowState == FormWindowState.Maximized
            if titlebar_mode == "custom":
                _sync_maximized_bounds(form)
                _set_dwm_attr(
                    hwnd,
                    _DWMWA_WINDOW_CORNER_PREFERENCE,
                    _DWMWCP_DONOTROUND if is_max else _DWMWCP_ROUND,
                )
            else:
                caption_bgr, text_bgr, dark_flag = _NATIVE_TITLEBAR_PALETTE["light" if theme == "light" else "dark"]
                _set_dwm_attr(hwnd, _DWMWA_USE_IMMERSIVE_DARK_MODE, dark_flag)
                _set_dwm_attr(hwnd, _DWMWA_CAPTION_COLOR, caption_bgr)
                _set_dwm_attr(hwnd, _DWMWA_TEXT_COLOR, text_bgr)
        except Exception:
            pass

    try:
        if getattr(form, "InvokeRequired", False):
            from System import Action

            form.BeginInvoke(Action(apply_on_ui))
        else:
            apply_on_ui()
    except Exception:
        pass


def run(
    on_ready: Callable[[webview.Window], None] | None = None,
    *,
    sync_on_start: bool = True,
    elevate: bool = True,
    single_instance: bool = True,
    enable_tray: bool = True,
    start_minimized: bool = False,
    titlebar_mode: str | None = None,
) -> None:
    mode = titlebar_mode if titlebar_mode in {"native", "custom"} else _default_titlebar_mode()

    if elevate and os.environ.get("BYPASSWAY_NO_ELEVATE") != "1" and not is_admin():
        relaunch_args = ["--elevated"]
        if start_minimized:
            relaunch_args.append("--minimized")
        if titlebar_mode in {"native", "custom"}:
            relaunch_args.extend(["--titlebar", mode])
        if relaunch_as_admin(relaunch_args):
            return

    guard = SingleInstanceGuard() if single_instance else None
    if guard is not None and not guard.acquire():
        return

    store = ConfigStore()
    _install_crash_handlers(store.data_dir)
    webview_storage = _webview_storage_dir(store.data_dir)
    _cleanup_webview_profiles(store.data_dir, webview_storage)
    routes = RouteManager(store)
    packet_engine = PacketEngine(store)
    dns_worker = DnsRefreshWorker(store, routes)
    net_monitor = NetworkMonitor(routes.refresh_snapshot)
    bridge_holder: list[Bridge] = []
    update_worker = UpdateCheckerWorker(
        lambda: bool(store.snapshot().get("updates", {}).get("auto_check", True)),
        lambda: bridge_holder[0].check_updates(background=True) if bridge_holder else None,
    )
    bridge = Bridge(
        store,
        routes=routes,
        dns_worker=dns_worker,
        packet_engine=packet_engine,
        net_monitor=net_monitor,
        update_worker=update_worker,
        titlebar_mode=mode,
    )
    bridge_holder.append(bridge)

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
        frameless=(mode == "custom"),
        easy_drag=False,
        background_color=bg_color,
    )
    bridge.attach_window(main_window)

    tray: TrayController | None = None

    force_quit = False
    shutting_down = False
    quit_lock = threading.Lock()
    eval_lock = threading.Lock()
    pending_script: list[str | None] = [None]
    eval_running = [False]

    def _drain_eval_queue() -> None:
        while True:
            with eval_lock:
                script = pending_script[0]
                pending_script[0] = None
                if script is None or shutting_down:
                    eval_running[0] = False
                    return
            _safe_eval(main_window, script)

    def refresh_main_async(state: dict[str, Any] | None = None) -> None:
        if shutting_down:
            return
        if tray is not None and tray.is_hidden():
            return
        script = (
            f"window.applyExternalState && window.applyExternalState({json.dumps(state, ensure_ascii=False)})"
            if state is not None
            else "window.syncFromBackend && window.syncFromBackend()"
        )
        with eval_lock:
            pending_script[0] = script
            if eval_running[0]:
                return
            eval_running[0] = True
        threading.Thread(
            target=_drain_eval_queue,
            name="BypassWayUiPush",
            daemon=True,
        ).start()

    def on_state_changed(state: dict[str, Any]) -> None:
        _apply_window_chrome(main_window, str(state.get("theme") or "dark"), mode)
        if tray is not None:
            tray.update_state(state)
        refresh_main_async(state)

    def handle_window_action(action: str, hit_code: int | None) -> dict[str, Any]:
        form = getattr(main_window, "native", None)
        if form is None:
            return {}
        done = threading.Event()
        result: dict[str, Any] = {}

        def run_action() -> None:
            try:
                from System.Windows.Forms import Cursor, FormWindowState

                if action == "minimize":
                    form.WindowState = FormWindowState.Minimized
                elif action == "toggle_maximize":
                    if form.WindowState == FormWindowState.Maximized:
                        form.WindowState = FormWindowState.Normal
                        result["maximized"] = False
                    else:
                        _sync_maximized_bounds(form)
                        form.WindowState = FormWindowState.Maximized
                        result["maximized"] = True
                    _apply_window_chrome(main_window, store.snapshot()["theme"], mode)
                elif action == "close":
                    form.Close()
                elif action == "hit_drag" and hit_code in _ALLOWED_HIT_CODES:
                    hwnd = int(form.Handle.ToInt64())
                    pos = Cursor.Position
                    lparam = ((int(pos.Y) & 0xFFFF) << 16) | (int(pos.X) & 0xFFFF)
                    ctypes.windll.user32.ReleaseCapture()
                    ctypes.windll.user32.SendMessageW(hwnd, _WM_NCLBUTTONDOWN, int(hit_code), lparam)
            except Exception:
                pass
            finally:
                done.set()

        try:
            if getattr(form, "InvokeRequired", False):
                from System import Action

                if action == "hit_drag":
                    form.BeginInvoke(Action(run_action))
                    return {}
                form.Invoke(Action(run_action))
                done.wait(2.0)
            else:
                run_action()
        except Exception:
            pass
        return result

    def _finish_quit() -> None:
        bridge.shutdown()
        if tray is not None:
            tray.dispose()
        try:
            main_window.destroy()
        except Exception:
            pass

    def quit_app(*, from_ui_thread: bool = False) -> None:
        nonlocal force_quit, shutting_down
        with quit_lock:
            if shutting_down:
                return
            shutting_down = True
            force_quit = True

        if tray is not None:
            tray.hide_popup()
        if from_ui_thread and getattr(main_window, "native", None) is not None:
            try:
                main_window.native.ShowInTaskbar = False
                main_window.native.Hide()
            except Exception:
                pass
        elif tray is not None:
            tray.hide_main()
        else:
            try:
                main_window.hide()
            except Exception:
                pass

        if from_ui_thread:
            threading.Thread(target=_finish_quit, name="BypassWayShutdown", daemon=False).start()
        else:
            _finish_quit()

    def apply_update(launch_fn: Callable[[], None]) -> None:
        nonlocal force_quit, shutting_down
        with quit_lock:
            if shutting_down:
                return
            shutting_down = True
            force_quit = True
        try:
            # Launch first: update helpers wait for this PID to exit before touching
            # files, and a failed launch must leave the running app/UI intact.
            launch_fn()
        except Exception:
            with quit_lock:
                shutting_down = False
                force_quit = False
            raise
        if tray is not None:
            tray.hide_popup()
            tray.hide_main()
        bridge.shutdown()
        if tray is not None:
            tray.dispose()
        if guard is not None:
            guard.release()
        try:
            main_window.destroy()
        except Exception:
            pass

    def relaunch_elevated() -> bool:
        if guard is not None:
            guard.release()
        args = ["--elevated"]
        if titlebar_mode in {"native", "custom"}:
            args.extend(["--titlebar", mode])
        launched = relaunch_as_admin(args)
        if launched:
            quit_app()
            return True
        if guard is not None:
            guard.acquire()
            if tray is not None:
                guard.listen_for_activate(tray.show_main)
        return False

    if enable_tray:
        tray = TrayController(
            main_window,
            icon,
            on_toggle_pause=lambda: bridge.toggle_pause(),
            on_refresh_dns=lambda: bridge.refresh_dns_now(),
            on_quit=lambda: quit_app(from_ui_thread=True),
            on_restored=lambda: refresh_main_async(),
            initial_state=store.snapshot(),
            initially_hidden=start_minimized,
        )
        bridge.attach_callbacks(
            on_show_main=tray.show_main,
            on_hide_main=tray.hide_main,
            on_hide_tray=tray.hide_popup,
            on_quit=quit_app,
            on_relaunch_admin=relaunch_elevated,
            on_state_changed=on_state_changed,
            on_window_action=handle_window_action,
            on_apply_update=apply_update,
        )
    else:
        bridge.attach_callbacks(
            on_quit=quit_app,
            on_relaunch_admin=relaunch_elevated,
            on_state_changed=on_state_changed,
            on_window_action=handle_window_action,
            on_apply_update=apply_update,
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
        quit_app(from_ui_thread=True)
        return False

    main_window.events.closing += on_main_closing

    def initial_sync() -> None:
        bridge.sync_all(force_resolve=True)
        snapshot = store.snapshot()
        if tray is not None:
            tray.update_state(snapshot)
        refresh_main_async()

    def on_main_shown() -> None:
        _apply_window_chrome(main_window, store.snapshot()["theme"], mode)

    def on_main_maximized() -> None:
        _apply_window_chrome(main_window, store.snapshot()["theme"], mode)
        if mode == "custom":
            threading.Thread(
                target=lambda: _safe_eval(main_window, "window.setMaximizedState && window.setMaximizedState(true)"),
                daemon=True,
            ).start()

    def on_main_restored() -> None:
        _apply_window_chrome(main_window, store.snapshot()["theme"], mode)
        if mode == "custom":
            threading.Thread(
                target=lambda: _safe_eval(main_window, "window.setMaximizedState && window.setMaximizedState(false)"),
                daemon=True,
            ).start()

    def on_main_loaded() -> None:
        _apply_window_chrome(main_window, store.snapshot()["theme"], mode)
        if tray is not None and start_minimized:
            tray.suspend_if_hidden()
            timer = threading.Timer(0.8, tray.suspend_if_hidden)
            timer.daemon = True
            timer.start()

    main_window.events.shown += on_main_shown
    main_window.events.maximized += on_main_maximized
    main_window.events.restored += on_main_restored
    main_window.events.loaded += on_main_loaded

    def startup(win: webview.Window) -> None:
        win.events.shown.wait(10)
        if shutting_down:
            return
        _apply_window_chrome(win, store.snapshot()["theme"], mode)
        if tray is not None:
            tray.setup()
        if guard is not None and tray is not None:
            guard.listen_for_activate(tray.show_main)
        if sync_on_start and not shutting_down:
            threading.Thread(
                target=initial_sync,
                name="BypassWayInitialSync",
                daemon=True,
            ).start()
            dns_worker.start()
            net_monitor.start()
            update_worker.start()
        if on_ready is not None and not shutting_down:
            on_ready(win)

    start_kwargs: dict[str, object] = {
        "func": startup,
        "args": (main_window,),
        "storage_path": str(webview_storage),
        "private_mode": False,
    }
    if icon is not None:
        start_kwargs["icon"] = str(icon)

    def _atexit_cleanup() -> None:
        bridge.shutdown()
        if tray is not None:
            tray.dispose()
        if guard is not None:
            guard.release()

    atexit.register(_atexit_cleanup)

    try:
        webview.start(**start_kwargs)
    finally:
        force_quit = True
        _atexit_cleanup()


def _write_crash_log(data_dir: Path, source: str, exc_type: Any, exc_value: Any, exc_tb: Any) -> None:
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        body = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        with (data_dir / "crash.log").open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] ({source})\n{body}\n")
    except Exception:
        pass


def _install_crash_handlers(data_dir: Path) -> None:
    orig_sys = sys.excepthook
    orig_thread = threading.excepthook

    def handle_sys(exc_type: Any, exc_value: Any, exc_tb: Any) -> None:
        _write_crash_log(data_dir, "sys.excepthook", exc_type, exc_value, exc_tb)
        if orig_sys is not None:
            try:
                orig_sys(exc_type, exc_value, exc_tb)
            except Exception:
                pass

    def handle_thread(args: threading.ExceptHookArgs) -> None:
        name = getattr(args.thread, "name", "thread")
        _write_crash_log(data_dir, f"thread:{name}", args.exc_type, args.exc_value, args.exc_traceback)
        if orig_thread is not None:
            try:
                orig_thread(args)
            except Exception:
                pass

    sys.excepthook = handle_sys
    threading.excepthook = handle_thread

    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        pw_logger = logging.getLogger("pywebview")
        pw_logger.setLevel(logging.WARNING)
        if not any(isinstance(h, logging.FileHandler) for h in pw_logger.handlers):
            fh = logging.FileHandler(data_dir / "crash.log", encoding="utf-8")
            fh.setFormatter(logging.Formatter("[%(asctime)s] (%(name)s %(levelname)s) %(message)s"))
            pw_logger.addHandler(fh)
    except Exception:
        pass

    try:
        from System.Windows.Forms import Application, UnhandledExceptionMode

        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException)

        def on_ui_exception(_sender: Any, event_args: Any) -> None:
            exc = getattr(event_args, "Exception", None)
            if exc is not None:
                _write_crash_log(data_dir, "winforms.ui", type(exc), exc, None)

        Application.ThreadException += on_ui_exception
    except Exception:
        pass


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
    parser.add_argument(
        "--titlebar",
        choices=("native", "custom"),
        default=None,
        help="Window titlebar style: native (themed Windows titlebar) or custom (frameless)",
    )
    args = parser.parse_args(argv)

    should_elevate = not args.no_elevate and not args.elevated
    run(elevate=should_elevate, start_minimized=args.minimized, titlebar_mode=args.titlebar)


if __name__ == "__main__":
    main()
