from __future__ import annotations

from pathlib import Path
import sys
from typing import Callable

import webview

from bypassway.bridge import Bridge
from bypassway.config import ConfigStore


def _icon_path() -> Path | None:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
    candidate = base / "assets" / "bypassway.ico"
    return candidate if candidate.is_file() else None


def _ui_index_path() -> Path:
    return Path(__file__).resolve().parent / "ui" / "index.html"


def run(on_ready: Callable[[webview.Window], None] | None = None) -> None:
    store = ConfigStore()
    bridge = Bridge(store)
    theme = store.snapshot()["theme"]
    bg_color = "#1f2023" if theme == "dark" else "#f3f4f6"

    window = webview.create_window(
        "BypassWay",
        url=str(_ui_index_path()),
        js_api=bridge,
        width=960,
        height=640,
        min_size=(460, 420),
        background_color=bg_color,
    )
    bridge.attach_window(window)

    icon = _icon_path()
    start_kwargs: dict[str, object] = {}
    if icon is not None:
        start_kwargs["icon"] = str(icon)
    if on_ready is not None:
        start_kwargs["func"] = on_ready
        start_kwargs["args"] = (window,)

    webview.start(**start_kwargs)


def main() -> None:
    run()


if __name__ == "__main__":
    main()
