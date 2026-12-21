from __future__ import annotations

import ctypes
from pathlib import Path
import sys
import threading
import time
from typing import Any, Callable


_DWMWA_WINDOW_CORNER_PREFERENCE = 33
_DWMWCP_ROUND = 2

_PALETTES: dict[str, dict[str, tuple[int, int, int]]] = {
    "light": {
        "pane": (255, 255, 255),
        "line": (229, 231, 235),
        "tx": (32, 33, 36),
        "tx2": (107, 114, 128),
        "hover": (243, 244, 246),
        "err": (194, 69, 61),
        "logo_bg": (32, 33, 36),
        "logo_fg": (243, 244, 246),
    },
    "dark": {
        "pane": (39, 40, 41),
        "line": (56, 57, 60),
        "tx": (236, 236, 236),
        "tx2": (154, 156, 161),
        "hover": (54, 55, 57),
        "err": (224, 122, 114),
        "logo_bg": (236, 236, 236),
        "logo_fg": (31, 32, 35),
    },
}


def _focus_window(hwnd: int) -> None:
    try:
        ctypes.windll.user32.SetForegroundWindow(hwnd)
    except (AttributeError, OSError):
        pass


def _apply_dwm_rounded_corners(hwnd: int) -> None:
    try:
        pref = ctypes.c_int(_DWMWCP_ROUND)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            ctypes.c_void_p(hwnd),
            ctypes.c_uint(_DWMWA_WINDOW_CORNER_PREFERENCE),
            ctypes.byref(pref),
            ctypes.sizeof(pref),
        )
    except (AttributeError, OSError):
        pass


def _trim_process_memory() -> None:
    """Ask Windows to trim unused working-set pages while running idle in tray."""
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetCurrentProcess()
        kernel32.SetProcessWorkingSetSizeEx(handle, ctypes.c_size_t(-1), ctypes.c_size_t(-1), 0)
    except (AttributeError, OSError):
        pass


def summarize_tray_state(state: dict[str, Any] | None) -> dict[str, Any]:
    """Compute theme and active rule counts for the tray tooltip and popup."""
    data = state or {}
    sites = data.get("sites") or []
    apps = data.get("apps") or []
    active_sites = sum(1 for s in sites if s.get("enabled") and s.get("route") == "direct")
    active_apps = sum(1 for a in apps if a.get("enabled") and a.get("route") == "direct")
    theme = "light" if data.get("theme") == "light" else "dark"
    return {
        "theme": theme,
        "active_sites": active_sites,
        "active_apps": active_apps,
    }


def format_tray_tooltip(state: dict[str, Any] | None) -> str:
    data = state or {}
    if data.get("paused"):
        if data.get("pause_warning"):
            return "BypassWay · пауза (не все маршруты удалены)"
        return "BypassWay · на паузе"
    upd = data.get("update") or {}
    if upd.get("state") == "available" and upd.get("latest_version"):
        return f"BypassWay · доступно v{upd['latest_version']}"
    summary = summarize_tray_state(state)
    return f"BypassWay · сайтов: {summary['active_sites']}, прилож.: {summary['active_apps']}"


def _rgb(rgb: tuple[int, int, int]) -> Any:
    from System.Drawing import Color

    return Color.FromArgb(255, rgb[0], rgb[1], rgb[2])


def _rounded_path(x: float, y: float, w: float, h: float, r: float) -> Any:
    from System.Drawing.Drawing2D import GraphicsPath

    path = GraphicsPath()
    d = max(2.0, min(r * 2.0, w, h))
    path.AddArc(float(x), float(y), d, d, 180.0, 90.0)
    path.AddArc(float(x + w - d), float(y), d, d, 270.0, 90.0)
    path.AddArc(float(x + w - d), float(y + h - d), d, d, 0.0, 90.0)
    path.AddArc(float(x), float(y + h - d), d, d, 90.0, 90.0)
    path.CloseFigure()
    return path


def _draw_logo(g: Any, x: float, y: float, size: float, pal: dict[str, tuple[int, int, int]]) -> None:
    """Render the exact BypassWay vector mark matching LOGO_SVG in app.js."""
    from System.Drawing import Pen, SolidBrush
    from System.Drawing.Drawing2D import GraphicsPath, LineCap

    u = size / 32.0
    bg_brush = SolidBrush(_rgb(pal["logo_bg"]))
    fg_brush = SolidBrush(_rgb(pal["logo_fg"]))
    slash_pen = Pen(_rgb(pal["logo_bg"]), 2.6 * u)
    slash_pen.StartCap = LineCap.Round
    slash_pen.EndCap = LineCap.Round

    bg_path = _rounded_path(x, y, size, size, 7.0 * u)
    b_path = GraphicsPath()
    # Upper bowl: M10 7h7a4.5 4.5 0 0 1 0 9h-7z
    b_path.StartFigure()
    b_path.AddLine(x + 10.0 * u, y + 7.0 * u, x + 17.0 * u, y + 7.0 * u)
    b_path.AddArc(x + 12.5 * u, y + 7.0 * u, 9.0 * u, 9.0 * u, -90.0, 180.0)
    b_path.AddLine(x + 17.0 * u, y + 16.0 * u, x + 10.0 * u, y + 16.0 * u)
    b_path.CloseFigure()
    # Lower bowl: M10 16h8a4.5 4.5 0 0 1 0 9h-8z
    b_path.StartFigure()
    b_path.AddLine(x + 10.0 * u, y + 16.0 * u, x + 18.0 * u, y + 16.0 * u)
    b_path.AddArc(x + 13.5 * u, y + 16.0 * u, 9.0 * u, 9.0 * u, -90.0, 180.0)
    b_path.AddLine(x + 18.0 * u, y + 25.0 * u, x + 10.0 * u, y + 25.0 * u)
    b_path.CloseFigure()

    try:
        g.FillPath(bg_brush, bg_path)
        g.FillPath(fg_brush, b_path)
        g.DrawLine(slash_pen, x + 6.0 * u, y + 27.0 * u, x + 26.0 * u, y + 5.0 * u)
    finally:
        b_path.Dispose()
        bg_path.Dispose()
        slash_pen.Dispose()
        fg_brush.Dispose()
        bg_brush.Dispose()


def _draw_action_icon(g: Any, kind: str, x: float, y: float, size: float, color: Any) -> None:
    from System.Drawing import Pen
    from System.Drawing.Drawing2D import LineCap, LineJoin

    pen = Pen(color, max(1.3, size * 0.095))
    pen.StartCap = LineCap.Round
    pen.EndCap = LineCap.Round
    pen.LineJoin = LineJoin.Round
    u = size / 16.0
    try:
        if kind == "open":
            path = _rounded_path(x + 2.0 * u, y + 3.0 * u, 12.0 * u, 10.0 * u, 2.0 * u)
            try:
                g.DrawPath(pen, path)
            finally:
                path.Dispose()
            g.DrawLine(pen, x + 2.0 * u, y + 6.5 * u, x + 14.0 * u, y + 6.5 * u)
        elif kind == "dns":
            g.DrawEllipse(pen, x + 2.0 * u, y + 2.0 * u, 12.0 * u, 12.0 * u)
            g.DrawLine(pen, x + 2.0 * u, y + 8.0 * u, x + 14.0 * u, y + 8.0 * u)
            g.DrawEllipse(pen, x + 5.2 * u, y + 2.0 * u, 5.6 * u, 12.0 * u)
        elif kind == "pause":
            g.DrawLine(pen, x + 5.5 * u, y + 3.0 * u, x + 5.5 * u, y + 13.0 * u)
            g.DrawLine(pen, x + 10.5 * u, y + 3.0 * u, x + 10.5 * u, y + 13.0 * u)
        elif kind == "resume":
            g.DrawLine(pen, x + 4.5 * u, y + 3.0 * u, x + 13.0 * u, y + 8.0 * u)
            g.DrawLine(pen, x + 13.0 * u, y + 8.0 * u, x + 4.5 * u, y + 13.0 * u)
            g.DrawLine(pen, x + 4.5 * u, y + 13.0 * u, x + 4.5 * u, y + 3.0 * u)
        elif kind == "exit":
            g.DrawLine(pen, x + 6.0 * u, y + 2.5 * u, x + 3.5 * u, y + 2.5 * u)
            g.DrawLine(pen, x + 3.5 * u, y + 2.5 * u, x + 3.5 * u, y + 13.5 * u)
            g.DrawLine(pen, x + 3.5 * u, y + 13.5 * u, x + 6.0 * u, y + 13.5 * u)
            g.DrawLine(pen, x + 6.5 * u, y + 8.0 * u, x + 13.2 * u, y + 8.0 * u)
            g.DrawLine(pen, x + 10.4 * u, y + 5.2 * u, x + 13.2 * u, y + 8.0 * u)
            g.DrawLine(pen, x + 10.4 * u, y + 10.8 * u, x + 13.2 * u, y + 8.0 * u)
    finally:
        pen.Dispose()


class _TrayPopupController:
    """Native minimalist WinForms card matching BypassWay main UI styling."""

    def __init__(
        self,
        *,
        get_state: Callable[[], dict[str, Any] | None],
        on_open: Callable[[], None],
        on_toggle_pause: Callable[[], None],
        on_refresh_dns: Callable[[], None],
        on_quit: Callable[[], None],
    ) -> None:
        from System.Windows.Forms import CloseReason, ControlStyles, Form, FormBorderStyle, FormStartPosition, Keys

        self._get_state = get_state
        self._on_open = on_open
        self._on_toggle_pause = on_toggle_pause
        self._on_refresh_dns = on_refresh_dns
        self._on_quit = on_quit
        self._hover_action: str | None = None
        self._hit_rects: list[tuple[str, Any]] = []
        self._last_hidden_at: float = 0.0
        self._allow_close = False

        class _BufferedCardForm(Form):
            def __init__(self) -> None:
                super().__init__()
                self.SetStyle(
                    ControlStyles.AllPaintingInWmPaint
                    | ControlStyles.UserPaint
                    | ControlStyles.OptimizedDoubleBuffer
                    | ControlStyles.ResizeRedraw,
                    True,
                )
                self.UpdateStyles()

        form = _BufferedCardForm()
        form.FormBorderStyle = getattr(FormBorderStyle, "None")
        form.ShowInTaskbar = False
        form.TopMost = True
        form.StartPosition = FormStartPosition.Manual
        form.KeyPreview = True
        form.Text = "BypassWay Tray"

        def on_handle_created(_s: Any, _e: Any) -> None:
            _apply_dwm_rounded_corners(int(form.Handle.ToInt64()))

        def on_paint(_s: Any, e: Any) -> None:
            self._paint(e.Graphics)

        def on_mouse_move(_s: Any, e: Any) -> None:
            hovered = None
            for action_id, rect in self._hit_rects:
                if rect.Contains(float(e.X), float(e.Y)):
                    hovered = action_id
                    break
            if hovered != self._hover_action:
                self._hover_action = hovered
                from System.Windows.Forms import Cursors

                form.Cursor = Cursors.Hand if hovered else Cursors.Default
                form.Invalidate()

        def on_mouse_leave(_s: Any, _e: Any) -> None:
            if self._hover_action is not None:
                self._hover_action = None
                from System.Windows.Forms import Cursors

                form.Cursor = Cursors.Default
                form.Invalidate()

        def on_mouse_up(_s: Any, e: Any) -> None:
            from System.Windows.Forms import MouseButtons

            if e.Button != MouseButtons.Left:
                return
            for action_id, rect in self._hit_rects:
                if rect.Contains(float(e.X), float(e.Y)):
                    self._dispatch(action_id)
                    return

        def on_key_down(_s: Any, e: Any) -> None:
            if e.KeyCode == Keys.Escape:
                e.Handled = True
                self.hide()

        def on_deactivate(_s: Any, _e: Any) -> None:
            self.hide()

        def on_closing(_s: Any, e: Any) -> None:
            if not self._allow_close and e.CloseReason == CloseReason.UserClosing:
                e.Cancel = True
                self.hide()

        form.HandleCreated += on_handle_created
        form.Paint += on_paint
        form.MouseMove += on_mouse_move
        form.MouseLeave += on_mouse_leave
        form.MouseUp += on_mouse_up
        form.KeyDown += on_key_down
        form.Deactivate += on_deactivate
        form.FormClosing += on_closing

        self.form = form
        self._sync_size()

    def _scale(self) -> float:
        try:
            dpi = float(getattr(self.form, "DeviceDpi", 96) or 96)
        except Exception:
            dpi = 96.0
        return max(1.0, dpi / 96.0)

    def _sync_size(self) -> None:
        from System.Drawing import Size

        s = self._scale()
        w = int(round(276 * s))
        h = int(round(208 * s))
        self.form.ClientSize = Size(w, h)

    def _dispatch(self, action_id: str) -> None:
        if action_id == "open":
            self.hide()
            self._on_open()
        elif action_id == "pause":
            self._on_toggle_pause()
            self.hide()
        elif action_id == "dns":
            self._on_refresh_dns()
            self.hide()
        elif action_id == "quit":
            self.hide()
            self._on_quit()

    def _paint(self, g: Any) -> None:
        from System.Drawing import (
            Font,
            FontStyle,
            Pen,
            RectangleF,
            SolidBrush,
            StringAlignment,
            StringFormat,
            StringTrimming,
        )
        from System.Drawing.Drawing2D import SmoothingMode
        from System.Drawing.Text import TextRenderingHint

        summary = summarize_tray_state(self._get_state())
        pal = _PALETTES[summary["theme"]]
        s = self._scale()
        w = float(self.form.ClientSize.Width)
        h = float(self.form.ClientSize.Height)

        g.SmoothingMode = SmoothingMode.AntiAlias
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit
        g.Clear(_rgb(pal["pane"]))

        pad = 12.0 * s
        inner_w = w - pad * 2.0

        border_pen = Pen(_rgb(pal["line"]), max(1.0, 1.0 * s))
        border_path = _rounded_path(0.5 * s, 0.5 * s, w - 1.0 * s, h - 1.0 * s, 9.5 * s)
        try:
            g.DrawPath(border_pen, border_path)
        finally:
            border_path.Dispose()
            border_pen.Dispose()

        tx_brush = SolidBrush(_rgb(pal["tx"]))
        hover_brush = SolidBrush(_rgb(pal["hover"]))
        err_brush = SolidBrush(_rgb(pal["err"]))

        font_title = Font("Segoe UI", 10.5, FontStyle.Bold)
        font_item = Font("Segoe UI", 9.5, FontStyle.Regular)

        fmt_left = StringFormat(StringFormat.GenericTypographic)
        fmt_left.Alignment = StringAlignment.Near
        fmt_left.LineAlignment = StringAlignment.Center
        fmt_left.Trimming = StringTrimming.EllipsisCharacter

        sep_pen = Pen(_rgb(pal["line"]), max(1.0, 1.0 * s))
        try:
            # Align header mark center and button icons on the exact same X axis,
            # and start every label (header + buttons) on a single vertical baseline.
            logo_size = 21.0 * s
            logo_x = pad + 7.0 * s
            icon_size = 15.0 * s
            icon_x = pad + 10.0 * s
            text_x = pad + 36.0 * s

            y = pad + 2.0 * s
            _draw_logo(g, logo_x, y, logo_size, pal)
            g.DrawString(
                "BypassWay",
                font_title,
                tx_brush,
                RectangleF(text_x, y, inner_w - (text_x - pad) - 2.0 * s, logo_size),
                fmt_left,
            )

            # Action buttons.
            y += 30.0 * s
            cur_state = self._get_state() or {}
            is_paused = bool(cur_state.get("paused", False))
            pause_label = "Возобновить правила" if is_paused else "Пауза для всех сайтов и приложений"
            pause_icon = "resume" if is_paused else "pause"
            actions = (
                ("open", "open", "Открыть BypassWay", False),
                ("pause", pause_icon, pause_label, False),
                ("dns", "dns", "Обновить DNS", False),
                ("sep", "", "", False),
                ("quit", "exit", "Выйти", True),
            )
            hit_rects: list[tuple[str, Any]] = []
            btn_h = 34.0 * s
            gap = 2.0 * s
            for act_id, icon_kind, label, is_danger in actions:
                if act_id == "sep":
                    sy = y + 4.0 * s
                    g.DrawLine(sep_pen, pad + 2.0 * s, sy, w - pad - 2.0 * s, sy)
                    y += 9.0 * s
                    continue

                rect = RectangleF(pad, y, inner_w, btn_h)
                hit_rects.append((act_id, rect))
                is_hovered = self._hover_action == act_id
                if is_hovered:
                    btn_path = _rounded_path(rect.X, rect.Y, rect.Width, rect.Height, 8.0 * s)
                    try:
                        g.FillPath(hover_brush, btn_path)
                    finally:
                        btn_path.Dispose()

                text_brush = err_brush if (is_danger and is_hovered) else tx_brush
                icon_color = _rgb(pal["err"]) if (is_danger and is_hovered) else _rgb(pal["tx2"])
                _draw_action_icon(g, icon_kind, icon_x, y + (btn_h - icon_size) / 2.0, icon_size, icon_color)
                g.DrawString(
                    label,
                    font_item,
                    text_brush,
                    RectangleF(text_x, y, inner_w - (text_x - pad) - 6.0 * s, btn_h),
                    fmt_left,
                )
                y += btn_h + gap

            self._hit_rects = hit_rects
        finally:
            sep_pen.Dispose()
            fmt_left.Dispose()
            font_item.Dispose()
            font_title.Dispose()
            err_brush.Dispose()
            hover_brush.Dispose()
            tx_brush.Dispose()

    def show_at_cursor(self) -> None:
        from System.Windows.Forms import Cursor, Screen

        self._sync_size()
        pos = Cursor.Position
        area = Screen.FromPoint(pos).WorkingArea
        s = self._scale()
        margin = int(round(10 * s))
        w = int(self.form.Width)
        h = int(self.form.Height)

        x = min(max(area.Left + margin, pos.X - w // 2), area.Right - w - margin)
        y = pos.Y - h - int(round(12 * s))
        if y < area.Top + margin:
            y = min(pos.Y + int(round(12 * s)), area.Bottom - h - margin)

        self._hover_action = None
        self.form.SetBounds(int(x), int(y), w, h)
        if not self.form.Visible:
            self.form.Show()
        self.form.Invalidate()
        _focus_window(int(self.form.Handle.ToInt64()))
        self.form.Activate()

    def toggle_at_cursor(self) -> None:
        if self.form.Visible:
            self.hide()
            return
        if time.monotonic() - self._last_hidden_at < 0.25:
            return
        self.show_at_cursor()

    def hide(self) -> None:
        if self.form.Visible:
            self._last_hidden_at = time.monotonic()
            self._hover_action = None
            self.form.Hide()

    def refresh(self) -> None:
        if self.form.Visible:
            self.form.Invalidate()

    def dispose(self) -> None:
        self._allow_close = True
        try:
            self.form.Close()
            self.form.Dispose()
        except Exception:
            pass


class TrayController:
    """Lightweight Windows notification area icon with themed card popup and WebView2 suspend."""

    def __init__(
        self,
        main_window: Any,
        icon_path: Path | None,
        *,
        on_toggle_pause: Callable[[], None] | None = None,
        on_refresh_dns: Callable[[], None] | None = None,
        on_quit: Callable[[], None] | None = None,
        on_restored: Callable[[], None] | None = None,
        initial_state: dict[str, Any] | None = None,
        initially_hidden: bool = False,
    ) -> None:
        self._main = main_window
        self._icon_path = icon_path
        self._on_toggle_pause = on_toggle_pause
        self._on_refresh_dns = on_refresh_dns
        self._on_quit = on_quit
        self._on_restored = on_restored
        self._state: dict[str, Any] | None = initial_state
        self._hidden = bool(initially_hidden)
        self._notify_icon: Any = None
        self._popup: _TrayPopupController | None = None
        self._disposed = False

    def is_hidden(self) -> bool:
        return self._hidden

    def _run_ui(self, fn: Callable[[], None], *, block: bool = False) -> None:
        form = getattr(self._main, "native", None)
        if form is None:
            return
        try:
            if getattr(form, "IsDisposed", False) or getattr(form, "Disposing", False):
                return
            if not getattr(form, "IsHandleCreated", False):
                _ = form.Handle
            if getattr(form, "InvokeRequired", False):
                from System import Action

                if block:
                    form.Invoke(Action(fn))
                else:
                    form.BeginInvoke(Action(fn))
            else:
                fn()
        except Exception:
            pass

    def _webview_control(self) -> Any:
        try:
            view = self._main.gui.BrowserView.instances.get(self._main.uid)
            if view is None or getattr(view, "browser", None) is None:
                return None
            return view.browser.webview
        except Exception:
            return None

    def _core_webview(self) -> Any:
        wv = self._webview_control()
        if wv is None:
            return None
        try:
            return getattr(wv, "CoreWebView2", None)
        except Exception:
            return None

    def _suspend_webview_on_ui_thread(self) -> None:
        if not self._hidden or self._disposed:
            return
        form = getattr(self._main, "native", None)
        if form is not None:
            try:
                if form.ShowInTaskbar:
                    form.ShowInTaskbar = False
                if form.Visible:
                    form.Hide()
            except Exception:
                pass
        wv = self._webview_control()
        if wv is not None:
            try:
                if wv.Visible:
                    wv.Visible = False
            except Exception:
                pass
            core = getattr(wv, "CoreWebView2", None)
            if core is not None:
                try:
                    from Microsoft.Web.WebView2.Core import CoreWebView2MemoryUsageTargetLevel

                    core.MemoryUsageTargetLevel = CoreWebView2MemoryUsageTargetLevel.Low
                except Exception:
                    pass
                try:
                    if not getattr(core, "IsSuspended", False):
                        core.TrySuspendAsync()
                except Exception:
                    pass
        _trim_process_memory()

    def _resume_webview_on_ui_thread(self) -> None:
        core = self._core_webview()
        if core is not None:
            try:
                core.Resume()
            except Exception:
                pass
            try:
                from Microsoft.Web.WebView2.Core import CoreWebView2MemoryUsageTargetLevel

                core.MemoryUsageTargetLevel = CoreWebView2MemoryUsageTargetLevel.Normal
            except Exception:
                pass

    def setup(self) -> None:
        if getattr(self._main, "native", None) is None:
            return
        self._run_ui(self._setup_on_ui_thread, block=True)

    def suspend_if_hidden(self) -> None:
        if self._hidden and not self._disposed:
            self._run_ui(self._suspend_webview_on_ui_thread)

    def _resolve_tray_icon(self) -> Any:
        from System.Drawing import Icon, SystemIcons

        if self._icon_path is not None and self._icon_path.is_file():
            try:
                return Icon(str(self._icon_path))
            except Exception:
                pass
        try:
            extracted = Icon.ExtractAssociatedIcon(sys.executable)
            if extracted is not None:
                return extracted
        except Exception:
            pass
        return SystemIcons.Application

    def _setup_on_ui_thread(self) -> None:
        from System.Windows.Forms import MouseEventHandler, NotifyIcon

        form = self._main.native
        if self._hidden and self._core_webview() is not None:
            form.ShowInTaskbar = False
            if form.Visible:
                form.Hide()

        popup = _TrayPopupController(
            get_state=lambda: self._state,
            on_open=self.show_main,
            on_toggle_pause=self._trigger_toggle_pause,
            on_refresh_dns=self._trigger_refresh_dns,
            on_quit=self._trigger_quit,
        )

        ni = NotifyIcon()
        ni.Icon = self._resolve_tray_icon()
        ni.Text = format_tray_tooltip(self._state)[:63]
        ni.MouseUp += MouseEventHandler(self._on_icon_mouse_up)
        ni.MouseDoubleClick += MouseEventHandler(self._on_icon_double_click)
        ni.Visible = True

        self._popup = popup
        self._notify_icon = ni

    def _trigger_toggle_pause(self) -> None:
        if self._on_toggle_pause is not None and not self._disposed:
            threading.Thread(target=self._on_toggle_pause, name="BypassWayTrayPause", daemon=True).start()

    def _trigger_refresh_dns(self) -> None:
        if self._on_refresh_dns is not None and not self._disposed:
            threading.Thread(target=self._on_refresh_dns, name="BypassWayTrayDns", daemon=True).start()

    def _trigger_quit(self) -> None:
        if self._on_quit is not None and not self._disposed:
            self._on_quit()

    def _on_icon_mouse_up(self, _sender: Any, args: Any) -> None:
        from System.Windows.Forms import MouseButtons

        if args.Button in (MouseButtons.Left, MouseButtons.Right):
            self.toggle_popup()

    def _on_icon_double_click(self, _sender: Any, args: Any) -> None:
        from System.Windows.Forms import MouseButtons

        if args.Button == MouseButtons.Left:
            self.hide_popup()
            self.show_main()

    def toggle_popup(self) -> None:
        if self._disposed or self._popup is None:
            return
        self._run_ui(self._popup.toggle_at_cursor)

    def show_main(self) -> None:
        if self._disposed or getattr(self._main, "native", None) is None:
            return
        self._hidden = False
        self.hide_popup()

        def restore() -> None:
            wv = self._webview_control()
            if wv is not None:
                try:
                    if not wv.Visible:
                        wv.Visible = True
                except Exception:
                    pass
            self._resume_webview_on_ui_thread()
            form = self._main.native
            form.ShowInTaskbar = True
            if not form.Visible:
                form.Show()
            try:
                from System.Windows.Forms import FormWindowState

                if form.WindowState == FormWindowState.Minimized:
                    form.WindowState = FormWindowState.Normal
            except Exception:
                pass
            hwnd = int(form.Handle.ToInt64())
            _focus_window(hwnd)
            form.Activate()
            if self._on_restored is not None:
                self._on_restored()

        self._run_ui(restore)

    def hide_main(self) -> None:
        if self._disposed or getattr(self._main, "native", None) is None:
            return
        self._hidden = True
        self.hide_popup()

        def hide() -> None:
            wv = self._webview_control()
            if wv is not None:
                try:
                    if wv.Visible:
                        wv.Visible = False
                except Exception:
                    pass
            form = self._main.native
            form.ShowInTaskbar = False
            if form.Visible:
                form.Hide()
            self._suspend_webview_on_ui_thread()

        self._run_ui(hide)
        timer = threading.Timer(0.35, self.suspend_if_hidden)
        timer.daemon = True
        timer.start()

    def hide_popup(self) -> None:
        popup = self._popup
        if self._disposed or popup is None:
            return
        self._run_ui(popup.hide)

    def update_state(self, state: dict[str, Any]) -> None:
        self._state = state
        self.update_tooltip(format_tray_tooltip(state))
        popup = self._popup
        if not self._disposed and popup is not None:
            self._run_ui(popup.refresh)

    def update_tooltip(self, text: str) -> None:
        ni = self._notify_icon
        if self._disposed or ni is None:
            return
        # WinForms NotifyIcon.Text enforces a 63-character limit.
        short = text[:63]

        def apply_tooltip() -> None:
            if self._disposed:
                return
            ni.Text = short

        self._run_ui(apply_tooltip)

    def dispose(self) -> None:
        if self._disposed:
            return
        self._disposed = True
        ni = self._notify_icon
        popup = self._popup
        self._notify_icon = None
        self._popup = None
        if ni is not None or popup is not None:
            def cleanup() -> None:
                if ni is not None:
                    ni.Visible = False
                    ni.Dispose()
                if popup is not None:
                    popup.dispose()

            self._run_ui(cleanup, block=True)
