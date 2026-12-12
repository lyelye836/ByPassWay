from __future__ import annotations

import os
from pathlib import Path
import re
import sys

from bypassway import __version__
from bypassway.main import _cleanup_webview_profiles, _default_titlebar_mode, _icon_path, _ui_dir, _webview_storage_dir


def test_version_matches_pyproject_and_changelog() -> None:
    root = Path(__file__).resolve().parents[1]
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.MULTILINE)
    assert match is not None
    assert match.group(1) == __version__

    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    assert __version__ in changelog


def test_required_ui_assets_and_licenses_exist() -> None:
    root = Path(__file__).resolve().parents[1]
    ui = _ui_dir()
    for name in ("index.html", "style.css", "app.js"):
        assert (ui / name).is_file()
    assert (ui / "icons" / "sites" / "gosuslugi_ru.png").is_file()

    assert _icon_path() is not None
    assert (root / "assets" / "bypassway.png").is_file()
    for doc in ("LICENSE", "THIRD_PARTY_NOTICES.md", "LICENSE-LGPL-3.0.txt", "LICENSE-PSUTIL-BSD-3.txt"):
        assert (root / doc).is_file()


def test_ui_assets_are_cache_busted() -> None:
    html = (_ui_dir() / "index.html").read_text(encoding="utf-8")
    assert f"style.css?v={__version__}" in html
    assert f"app.js?v={__version__}" in html


def test_webview_storage_is_versioned_and_cleans_old_profiles(tmp_path: Path) -> None:
    old = tmp_path / "webview2"
    old.mkdir()
    (old / "Cache").mkdir()
    legacy = tmp_path / "EBWebView"
    legacy.mkdir()
    keep = _webview_storage_dir(tmp_path)
    keep.mkdir()

    _cleanup_webview_profiles(tmp_path, keep)

    assert not old.exists()
    assert not legacy.exists()
    assert keep.is_dir()
    assert keep.name == f"webview2-{__version__}"


def test_frozen_resource_paths_use_meipass(monkeypatch, tmp_path: Path) -> None:
    ui_dir = tmp_path / "bypassway" / "ui"
    assets_dir = tmp_path / "assets"
    ui_dir.mkdir(parents=True)
    assets_dir.mkdir(parents=True)
    (assets_dir / "bypassway.ico").write_bytes(b"ICO")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)

    assert _ui_dir() == ui_dir
    assert _icon_path() == assets_dir / "bypassway.ico"
    assert os.fspath(_icon_path()).endswith("bypassway.ico")


def test_settings_and_about_fields() -> None:
    ui = _ui_dir()
    index_html = (ui / "index.html").read_text(encoding="utf-8")
    app_js = (ui / "app.js").read_text(encoding="utf-8")
    assert 'id="folder"' not in index_html
    assert 'id="titlebar"' in index_html
    assert 'id="resizeEdges"' in index_html
    assert "Открыть папку" not in app_js
    assert "Права администратора" not in app_js
    assert "Сторонние /32 маршруты" not in app_js
    assert "Сторонние библиотеки" not in app_js
    assert '["Разработчик", "lyelye836"]' in app_js


def test_default_titlebar_mode_reads_frozen_marker(monkeypatch, tmp_path: Path) -> None:
    assets_dir = tmp_path / "assets"
    assets_dir.mkdir(parents=True)
    (assets_dir / "titlebar_mode.txt").write_bytes(b"\xef\xbb\xbfcustom")
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    assert _default_titlebar_mode() == "custom"

    (assets_dir / "titlebar_mode.txt").write_text("invalid", encoding="utf-8")
    assert _default_titlebar_mode() == "custom"


def test_build_script_installer_and_release_workflow_configured() -> None:
    root = Path(__file__).resolve().parents[1]
    build_ps1 = (root / "scripts" / "build.ps1").read_text(encoding="utf-8")
    assert "--version-file" in build_ps1
    assert "SHA256SUMS.txt" in build_ps1
    assert "'Installer'" in build_ps1

    iss_path = root / "scripts" / "installer.iss"
    assert iss_path.is_file()
    iss_text = iss_path.read_text(encoding="utf-8")
    assert "CloseApplications=force" in iss_text
    assert "RestartApplications=no" in iss_text
    assert "restartreplace" in iss_text
    assert "taskkill.exe" in iss_text
    assert "sc.exe" in iss_text
    assert "[UninstallRun]" in iss_text
    system_text = (root / "src" / "bypassway" / "system.py").read_text(encoding="utf-8")
    assert "Local\\\\BypassWaySingleInstance" in system_text
    assert "PrivilegesRequired=admin" in iss_text

    wf_path = root / ".github" / "workflows" / "release.yml"
    assert wf_path.is_file()
    wf_text = wf_path.read_text(encoding="utf-8")
    assert "pytest" in wf_text
    assert "build.ps1" in wf_text
    assert "SHA256SUMS.txt" in wf_text


def test_ui_and_webview_startup_settings() -> None:
    root = Path(__file__).resolve().parents[1]
    index_html = (root / "src" / "bypassway" / "ui" / "index.html").read_text(encoding="utf-8")
    assert "Content-Security-Policy" not in index_html

    app_js = (root / "src" / "bypassway" / "ui" / "app.js").read_text(encoding="utf-8")
    assert "render();\nif (api())" in app_js or "render();\r\nif (api())" in app_js

    main_py = (root / "src" / "bypassway" / "main.py").read_text(encoding="utf-8")
    assert "storage_path" in main_py

    iss_text = (root / "scripts" / "installer.iss").read_text(encoding="utf-8")
    assert "runascurrentuser" not in iss_text

