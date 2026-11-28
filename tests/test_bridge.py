from __future__ import annotations

from pathlib import Path

from bypassway.bridge import Bridge
from bypassway.config import ConfigStore


def test_bridge_site_and_theme_roundtrip(tmp_path: Path) -> None:
    bridge = Bridge(ConfigStore(data_dir=tmp_path))

    initial = bridge.get_state()
    assert initial["ok"] is True
    assert initial["state"]["theme"] == "light"
    assert initial["state"]["sites"] == []

    res = bridge.add_site("https://www.yandex.ru/", "direct")
    assert res["ok"] is True
    assert res["added"] == 1
    assert res["state"]["sites"][0]["domain"] == "yandex.ru"

    dup = bridge.add_site("yandex.ru", "direct")
    assert dup["ok"] is False

    themed = bridge.set_theme("dark")
    assert themed["ok"] is True
    assert themed["state"]["theme"] == "dark"


def test_bridge_app_lifecycle(tmp_path: Path) -> None:
    exe = tmp_path / "sample.exe"
    exe.write_bytes(b"MZ")
    bridge = Bridge(ConfigStore(data_dir=tmp_path))

    res = bridge.add_app(str(exe), "direct")
    assert res["ok"] is True
    assert len(res["state"]["apps"]) == 1

    res = bridge.set_app_route(str(exe), "vpn")
    assert res["ok"] is True
    assert res["state"]["apps"][0]["route"] == "vpn"

    res = bridge.toggle_app(str(exe))
    assert res["ok"] is True
    assert res["state"]["apps"][0]["enabled"] is False

    res = bridge.remove_app(str(exe))
    assert res["ok"] is True
    assert res["state"]["apps"] == []
