from __future__ import annotations

from types import SimpleNamespace

from bypassway.tray import TrayController, format_tray_tooltip, summarize_tray_state


class _FakeForm:
    def __init__(self, *, visible: bool = True) -> None:
        self.Visible = visible
        self.ShowInTaskbar = visible
        self.IsDisposed = False
        self.Disposing = False
        self.IsHandleCreated = True
        self.InvokeRequired = False
        self.WindowState = 0
        self.Handle = SimpleNamespace(ToInt64=lambda: 0)
        self.activated = False

    def Show(self) -> None:
        self.Visible = True

    def Hide(self) -> None:
        self.Visible = False

    def Activate(self) -> None:
        self.activated = True


def test_tray_controller_state_and_tooltip_truncation() -> None:
    fake_form = _FakeForm(visible=True)
    fake_win = SimpleNamespace(native=fake_form, uid="master", gui=None)
    restored_calls: list[bool] = []

    controller = TrayController(
        fake_win,
        icon_path=None,
        on_restored=lambda: restored_calls.append(True),
        initially_hidden=False,
    )
    fake_ni = SimpleNamespace(Text="", Visible=True, disposed=False)
    fake_ni.Dispose = lambda: setattr(fake_ni, "disposed", True)
    controller._notify_icon = fake_ni

    controller.update_tooltip("A" * 100)
    assert len(fake_ni.Text) == 63

    controller.hide_main()
    assert controller.is_hidden() is True
    assert fake_form.Visible is False
    assert fake_form.ShowInTaskbar is False

    controller.show_main()
    assert controller.is_hidden() is False
    assert fake_form.Visible is True
    assert fake_form.ShowInTaskbar is True
    assert restored_calls == [True]

    controller.dispose()
    assert fake_ni.Visible is False
    assert fake_ni.disposed is True


def test_tray_tooltip_reflects_paused_and_warning_state() -> None:
    assert format_tray_tooltip({"paused": True, "sites": [{"enabled": True, "route": "direct"}]}) == (
        "BypassWay · на паузе"
    )
    assert format_tray_tooltip({"paused": True, "pause_warning": "Остался 1 маршрут"}) == (
        "BypassWay · пауза (не все маршруты удалены)"
    )
    assert format_tray_tooltip({"update": {"state": "available", "latest_version": "0.1.4"}}) == (
        "BypassWay · доступно v0.1.4"
    )


def test_summarize_tray_state_and_tooltip() -> None:
    idle = summarize_tray_state(
        {
            "theme": "dark",
            "sites": [{"enabled": False, "route": "direct"}],
            "apps": [],
        }
    )
    assert idle == {
        "theme": "dark",
        "active_sites": 0,
        "active_apps": 0,
    }

    active = summarize_tray_state(
        {
            "theme": "light",
            "sites": [
                {"enabled": True, "route": "direct"},
                {"enabled": True, "route": "vpn"},
            ],
            "apps": [{"enabled": True, "route": "direct"}],
        }
    )
    assert active == {
        "theme": "light",
        "active_sites": 1,
        "active_apps": 1,
    }
    assert summarize_tray_state({})["theme"] == "dark"
    assert format_tray_tooltip({"sites": [{"enabled": True, "route": "direct"}], "apps": []}) == (
        "BypassWay · сайтов: 1, прилож.: 0"
    )


def test_tray_update_tooltip_after_dispose_is_safe_and_dispose_blocks() -> None:
    fake_form = _FakeForm(visible=True)
    fake_win = SimpleNamespace(native=fake_form, uid="master", gui=None)
    controller = TrayController(fake_win, icon_path=None, initially_hidden=False)
    fake_ni = SimpleNamespace(Text="", Visible=True, disposed=False)
    fake_ni.Dispose = lambda: setattr(fake_ni, "disposed", True)
    controller._notify_icon = fake_ni

    queued: list[tuple[object, bool]] = []
    controller._run_ui = lambda fn, *, block=False: queued.append((fn, block))  # type: ignore[method-assign]

    controller.update_tooltip("Tooltip")
    controller.dispose()

    # Queued tooltip lambda runs after dispose() nulled _notify_icon -> must not raise AttributeError.
    tooltip_fn, tooltip_block = queued[0]
    assert tooltip_block is False
    tooltip_fn()  # type: ignore[misc]

    # dispose() must use block=True so NotifyIcon is cleaned up before main_window.destroy().
    dispose_fn, dispose_block = queued[1]
    assert dispose_block is True
    dispose_fn()  # type: ignore[misc]
    assert fake_ni.disposed is True


def test_tray_tooltip_reflects_paused_and_warning_state() -> None:
    assert format_tray_tooltip({"paused": True, "sites": [{"enabled": True, "route": "direct"}]}) == (
        "BypassWay · на паузе"
    )
    assert format_tray_tooltip({"paused": True, "pause_warning": "Остался 1 маршрут"}) == (
        "BypassWay · пауза (не все маршруты удалены)"
    )
    assert format_tray_tooltip({"update": {"state": "available", "latest_version": "0.1.4"}}) == (
        "BypassWay · доступно v0.1.4"
    )

