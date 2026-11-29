from __future__ import annotations

import ctypes
from pathlib import Path
from typing import Any, Callable


def _apply_dwm_rounded_corners(hwnd: int) -> None:
    try:
        pref = ctypes.c_int(2)  # DWMWCP_ROUND
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 33, ctypes.byref(pref), ctypes.sizeof(pref))
    except (AttributeError, OSError):
        pass


def _focus_window(hwnd: int) -> None:
    try:
        ctypes.windll.user32.SetForegroundWindow(hwnd)
    except (AttributeError, OSError):
        pass


class TrayController:
    """Windows notification area icon with a minimalist WebView2 flyout menu."""

    def __init__(
        self,
        main_window: Any,
        tray_window: Any,
        icon_path: Path | None,
        on_before_popup: Callable[[], None] | None = None,
    ) -> None:
        self._main = main_window
        self._tray = tray_window
        self._icon_path = icon_path
        self._on_before_popup = on_before_popup
        self._notify_icon: Any = None
        self._disposed = False

    def _run_ui(self, control: Any, fn: Callable[[], None]) -> None:
        if control is None:
            return
        if getattr(control, "InvokeRequired", False):
            from System import Action

            control.Invoke(Action(fn))
        else:
            fn()

    def setup(self) -> None:
        if self._tray.native is None:
            return
        self._run_ui(self._tray.native, self._setup_on_ui_thread)

    def _setup_on_ui_thread(self) -> None:
        from System import EventHandler
        from System.Drawing import Icon
        from System.Windows.Forms import MouseEventHandler, NotifyIcon

        tray_form = self._tray.native
        tray_form.ShowInTaskbar = False
        tray_form.Deactivate += EventHandler(self._on_tray_deactivate)

        ni = NotifyIcon()
        if self._icon_path is not None and self._icon_path.is_file():
            ni.Icon = Icon(str(self._icon_path))
        ni.Text = "BypassWay"
        ni.MouseUp += MouseEventHandler(self._on_icon_mouse_up)
        ni.Visible = True
        self._notify_icon = ni

    def _on_tray_deactivate(self, _sender: Any, _args: Any) -> None:
        if not self._disposed:
            self.hide_popup()

    def _on_icon_mouse_up(self, _sender: Any, args: Any) -> None:
        from System.Windows.Forms import MouseButtons

        if args.Button == MouseButtons.Left:
            self.hide_popup()
            self.show_main()
        elif args.Button == MouseButtons.Right:
            self.toggle_popup()

    def show_main(self) -> None:
        if self._disposed or self._main.native is None:
            return

        def restore() -> None:
            from System.Windows.Forms import FormWindowState

            form = self._main.native
            if not form.Visible:
                form.Show()
            if form.WindowState == FormWindowState.Minimized:
                form.WindowState = FormWindowState.Normal
            hwnd = int(form.Handle.ToInt64())
            _focus_window(hwnd)
            form.Activate()

        self._run_ui(self._main.native, restore)

    def hide_main(self) -> None:
        if self._disposed or self._main.native is None:
            return
        self._run_ui(self._main.native, lambda: self._main.native.Hide())

    def hide_popup(self) -> None:
        if self._disposed or self._tray.native is None:
            return

        def hide() -> None:
            if self._tray.native.Visible:
                self._tray.native.Hide()

        self._run_ui(self._tray.native, hide)

    def toggle_popup(self) -> None:
        if self._disposed or self._tray.native is None:
            return

        def toggle() -> None:
            from System.Drawing import Point
            from System.Windows.Forms import Cursor, Screen

            form = self._tray.native
            if form.Visible:
                form.Hide()
                return

            wa = Screen.FromPoint(Cursor.Position).WorkingArea
            pos = Cursor.Position
            x = max(wa.Left + 8, min(pos.X - form.Width // 2, wa.Right - form.Width - 8))
            y = max(wa.Top + 8, min(wa.Bottom - form.Height - 8, pos.Y - form.Height - 8))
            form.Location = Point(x, y)
            hwnd = int(form.Handle.ToInt64())
            _apply_dwm_rounded_corners(hwnd)
            form.Show()
            _focus_window(hwnd)
            form.Activate()

        self._run_ui(self._tray.native, toggle)
        if self._on_before_popup is not None:
            self._on_before_popup()

    def update_tooltip(self, text: str) -> None:
        if self._disposed or self._notify_icon is None or self._tray.native is None:
            return
        # WinForms NotifyIcon.Text enforces a 63-character limit.
        short = text[:63]
        self._run_ui(self._tray.native, lambda: setattr(self._notify_icon, "Text", short))

    def dispose(self) -> None:
        if self._disposed:
            return
        self._disposed = True
        ni = self._notify_icon
        self._notify_icon = None
        if ni is not None and self._tray.native is not None:
            def cleanup() -> None:
                ni.Visible = False
                ni.Dispose()

            try:
                self._run_ui(self._tray.native, cleanup)
            except Exception:
                pass
