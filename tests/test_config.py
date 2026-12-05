from __future__ import annotations

from pathlib import Path
import pytest

from bypassway.config import ConfigStore, normalize_app_path, normalize_domain


def test_normalize_domain_variants() -> None:
    assert normalize_domain("  HTTPS://www.YouTube.com/watch?v=1#t=5 ") == "youtube.com"
    assert normalize_domain("Example.COM.") == "example.com"
    assert normalize_domain("sub.domain.ru") == "sub.domain.ru"
    assert normalize_domain("почта.рф") == "почта.рф"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "localhost",
        "192.168.1.1",
        "user@example.com",
        "example.com:8080",
        "-bad.com",
        "bad-.com",
        "https://",
    ],
)
def test_normalize_domain_rejects_invalid(raw: str) -> None:
    with pytest.raises(ValueError):
        normalize_domain(raw)


def test_normalize_app_path(tmp_path: Path) -> None:
    exe = tmp_path / "demo.exe"
    exe.write_bytes(b"MZ")

    assert normalize_app_path(f'"{exe}"') == exe.resolve()
    with pytest.raises(ValueError):
        normalize_app_path(str(tmp_path / "missing.exe"))
    with pytest.raises(ValueError):
        normalize_app_path(str(tmp_path / "readme.txt"), must_exist=False)


def test_config_persists_sites_apps_and_settings(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    state, added = store.add_sites(["https://www.youtube.com/", "youtube.com", "ya.ru"], "direct")
    assert added == 2
    assert [s["domain"] for s in state["sites"]] == ["youtube.com", "ya.ru"]

    store.set_site_route("youtube.com", "vpn")
    store.toggle_site("ya.ru")
    store.set_theme("dark")
    store.set_dns_settings(False, 15)
    store.set_close_action("quit")
    store.set_autostart(True)

    exe = tmp_path / "firefox.exe"
    exe.write_bytes(b"MZ")
    store.add_app(str(exe), "direct")
    with pytest.raises(ValueError):
        store.add_app(str(exe), "direct")
    store.set_app_route(str(exe), "vpn")
    store.toggle_app(str(exe))

    reloaded = ConfigStore(data_dir=tmp_path).snapshot()
    assert reloaded["theme"] == "dark"
    assert reloaded["dns"] == {"enabled": False, "interval_minutes": 15}
    assert reloaded["close_action"] == "quit"
    assert reloaded["autostart"] is True
    assert reloaded["sites"] == [
        {
            "domain": "youtube.com",
            "route": "vpn",
            "enabled": True,
            "include_subdomains": True,
            "linked_domains": [],
        },
        {
            "domain": "ya.ru",
            "route": "direct",
            "enabled": False,
            "include_subdomains": True,
            "linked_domains": ["yastatic.net", "yandex.net"],
        },
    ]
    assert reloaded["apps"] == [
        {
            "name": "Firefox",
            "executable": "firefox.exe",
            "path": str(exe.resolve()),
            "route": "vpn",
            "enabled": False,
        }
    ]
    assert len(reloaded["logs"]) > 0


def test_config_handles_corrupted_json(tmp_path: Path) -> None:
    (tmp_path / "config.json").write_text("{broken json", encoding="utf-8")
    store = ConfigStore(data_dir=tmp_path)
    assert store.snapshot()["sites"] == []
    assert store.snapshot()["theme"] == "light"


def test_clear_logs_by_level(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    store.append_log("action", "ok")
    store.append_log("warn", "warning")
    store.append_log("error", "failure")

    state = store.clear_logs("warn")
    assert [entry["level"] for entry in state["logs"]] == ["error", "action"]


def test_site_subdomains_linked_domains_and_quic_fallback(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    store.add_sites(["2ip.ru"], "direct", include_subdomains=False)
    store.set_site_subdomains("2ip.ru", True)
    store.set_site_linked_domains("2ip.ru", ["https://2ip.io/", "2ip.ru", "2IP.IO", "invalid"])
    store.set_quic_fallback(False)

    reloaded = ConfigStore(data_dir=tmp_path).snapshot()
    assert reloaded["quic_fallback"] is False
    assert reloaded["sites"] == [
        {
            "domain": "2ip.ru",
            "route": "direct",
            "enabled": True,
            "include_subdomains": True,
            "linked_domains": ["2ip.io"],
        }
    ]


def test_config_rejects_bool_dns_interval(tmp_path: Path) -> None:
    import json

    (tmp_path / "config.json").write_text(json.dumps({"dns": {"enabled": True, "interval_minutes": True}}), encoding="utf-8")
    store = ConfigStore(data_dir=tmp_path)
    assert store.snapshot()["dns"]["interval_minutes"] == 5

    with pytest.raises(ValueError):
        store.set_dns_settings(True, True)  # type: ignore[arg-type]
