from __future__ import annotations

from pathlib import Path
import sys
import threading
from typing import Callable

import webview

from bypassway.bridge import Bridge
from bypassway.config import ConfigStore
from bypassway.packet_engine import PacketEngine
from bypassway.routes import DnsRefreshWorker, RouteManager


def _icon_path() -> Path | None:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
    candidate = base / "assets" / "bypassway.ico"
    return candidate if candidate.is_file() else None


def _ui_index_path() -> Path:
    return Path(__file__).resolve().parent / "ui" / "index.html"


def run(
    on_ready: Callable[[webview.Window], None] | None = None,
    *,
    sync_on_start: bool = True,
) -> None:
    store = ConfigStore()
    routes = RouteManager(store)
    packet_engine = PacketEngine(store)
    dns_worker = DnsRefreshWorker(store, routes)
    bridge = Bridge(store, routes=routes, dns_worker=dns_worker, packet_engine=packet_engine)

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

    def initial_sync() -> None:
        snapshot = store.snapshot()
        routes.sync_sites(snapshot["sites"], force_resolve=True)
        packet_engine.sync_apps(snapshot["apps"], routes.last_snapshot())

    def startup(win: webview.Window) -> None:
        if sync_on_start:
            threading.Thread(
                target=initial_sync,
                name="BypassWayInitialSync",
                daemon=True,
            ).start()
            dns_worker.start()
        if on_ready is not None:
            on_ready(win)

    icon = _icon_path()
    start_kwargs: dict[str, object] = {
        "func": startup,
        "args": (window,),
    }
    if icon is not None:
        start_kwargs["icon"] = str(icon)

    try:
        webview.start(**start_kwargs)
    finally:
        bridge.shutdown()


def main() -> None:
    run()


if __name__ == "__main__":
    main()
