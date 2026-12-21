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
    assert store.snapshot()["theme"] == "dark"

    backups = list(tmp_path.glob("config.corrupt-*.json"))
    assert len(backups) == 1
    assert backups[0].read_text(encoding="utf-8") == "{broken json"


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


def test_config_sanitizes_invalid_types_fail_closed(tmp_path: Path) -> None:
    import json

    payload = {
        "sites": [
            {
                "domain": "a.example",
                "route": "strange",
                "enabled": "false",
                "include_subdomains": "yes",
            }
        ],
        "apps": [
            {
                "name": "A",
                "executable": "a.exe",
                "path": r"C:\Apps\a.exe",
                "route": "weird",
                "enabled": "false",
            }
        ],
    }
    (tmp_path / "config.json").write_text(json.dumps(payload), encoding="utf-8")

    state = ConfigStore(data_dir=tmp_path).snapshot()

    assert state["sites"][0]["route"] == "vpn"
    assert state["sites"][0]["enabled"] is False
    assert state["sites"][0]["include_subdomains"] is False
    assert state["apps"][0]["route"] == "vpn"
    assert state["apps"][0]["enabled"] is False
    assert any("Конфигурация исправлена" in entry["message"] for entry in state["logs"])


def test_config_rejects_non_bool_flags(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    store.add_sites(["a.example"], "direct")

    with pytest.raises(ValueError):
        store.set_site_subdomains("a.example", "yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        store.set_quic_fallback(1)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        store.set_autostart("false")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        store.add_sites(["b.example"], "direct", include_subdomains="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        store.set_dns_settings("true", 5)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        store.set_paused("true")  # type: ignore[arg-type]


def test_config_handles_invalid_utf8_empty_and_non_dict_json(tmp_path: Path) -> None:
    # 1. Invalid UTF-8 bytes must not crash ConfigStore; file is quarantined.
    d1 = tmp_path / "utf8"
    d1.mkdir()
    (d1 / "config.json").write_bytes(b"\xff\xfe\x00\x01")
    st1 = ConfigStore(data_dir=d1).snapshot()
    assert st1["sites"] == []
    assert list(d1.glob("config.corrupt-*.json"))
    assert any("повреждён" in entry["message"] for entry in st1["logs"])

    # 2. Valid non-object JSON ([]) must be quarantined with a warning.
    d2 = tmp_path / "nondict"
    d2.mkdir()
    (d2 / "config.json").write_text("[]", encoding="utf-8")
    st2 = ConfigStore(data_dir=d2).snapshot()
    assert st2["sites"] == []
    assert list(d2.glob("config.corrupt-*.json"))
    assert any("JSON-объект" in entry["message"] for entry in st2["logs"])

    # 3. Empty file must be quarantined cleanly.
    d3 = tmp_path / "empty"
    d3.mkdir()
    (d3 / "config.json").write_text("", encoding="utf-8")
    st3 = ConfigStore(data_dir=d3).snapshot()
    assert st3["paused"] is False
    assert list(d3.glob("config.corrupt-*.json"))


def test_format_logs_text_and_count_filter_by_level(tmp_path: Path) -> None:
    store = ConfigStore(data_dir=tmp_path)
    store.append_log("error", "failure")
    store.append_log("warn", "warning")
    store.append_log("action", "ok")

    all_text = store.format_logs_text()
    assert len(all_text.splitlines()) == 3
    assert store.count_logs() == 3

    warn_lines = store.format_logs_text("warn").splitlines()
    assert len(warn_lines) == 1
    assert warn_lines[0].endswith("\twarn\twarning")
    snapshot_text, snapshot_count = store.format_logs_text_and_count("warn")
    assert snapshot_count == 1
    assert snapshot_text == warn_lines[0]
    assert store.count_logs("warn") == 1
    assert store.count_logs("error") == 1
    assert store.format_logs_text("action").endswith("\taction\tok")

    with pytest.raises(ValueError):
        store.format_logs_text("unknown")
    with pytest.raises(ValueError):
        store.count_logs("unknown")


def test_onboarding_state_default_sanitize_and_persist(tmp_path: Path) -> None:
    import json

    store = ConfigStore(data_dir=tmp_path)
    assert store.snapshot()["onboarding_completed"] is False
    updated = store.set_onboarding_completed()
    assert updated["onboarding_completed"] is True
    assert ConfigStore(data_dir=tmp_path).snapshot()["onboarding_completed"] is True

    cases = [
        ("empty_legacy", {}, False),
        ("with_site", {"sites": [{"domain": "example.com", "route": "direct", "enabled": True}]}, True),
        (
            "explicit_false",
            {"onboarding_completed": False, "sites": [{"domain": "example.com", "route": "direct", "enabled": True}]},
            False,
        ),
        ("invalid", {"onboarding_completed": "yes"}, False),
    ]
    for name, payload, expected in cases:
        d = tmp_path / name
        d.mkdir()
        (d / "config.json").write_text(json.dumps(payload), encoding="utf-8")
        assert ConfigStore(data_dir=d).snapshot()["onboarding_completed"] is expected, name

    invalid_logs = ConfigStore(data_dir=tmp_path / "invalid").snapshot()["logs"]
    assert any("onboarding_completed" in entry["message"] for entry in invalid_logs)


def test_config_persists_and_sanitizes_paused_flag(tmp_path: Path) -> None:
    import json

    store = ConfigStore(data_dir=tmp_path)
    assert store.snapshot()["paused"] is False
    store.set_paused(True)
    reloaded = ConfigStore(data_dir=tmp_path)
    assert reloaded.snapshot()["paused"] is True

    # Malformed paused value must fail closed to False with repair log.
    (tmp_path / "config.json").write_text(json.dumps({"paused": "yes"}), encoding="utf-8")
    repaired = ConfigStore(data_dir=tmp_path).snapshot()
    assert repaired["paused"] is False
    assert any("paused" in entry["message"] for entry in repaired["logs"])
