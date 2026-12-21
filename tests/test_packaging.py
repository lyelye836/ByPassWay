from __future__ import annotations

import os
from pathlib import Path
import re
import sys

from bypassway import __version__
from bypassway.main import _cleanup_webview_profiles, _default_titlebar_mode, _icon_path, _ui_dir, _webview_storage_dir
from bypassway.config import RECOMMENDED_CATALOG_VERSION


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


def test_versioned_recommended_catalog_and_runtime_constraints() -> None:
    root = Path(__file__).resolve().parents[1]
    catalog = root / "src" / "bypassway" / "data" / "recommended_sites.json"
    assert catalog.is_file()
    assert RECOMMENDED_CATALOG_VERSION

    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    assert '"data/*.json"' in pyproject
    assert '"pywebview>=6.0,<7"' in pyproject
    requirements = (root / "requirements.txt").read_text(encoding="utf-8")
    assert "pywebview>=6.0,<7" in requirements

    build_ps1 = (root / "scripts" / "build.ps1").read_text(encoding="utf-8")
    assert "src\\bypassway\\data" in build_ps1
    assert "bypassway/data" in build_ps1
    assert "BYPASSWAY_ISCC" in build_ps1


def test_release_workflow_pins_node24_actions_and_inno_setup() -> None:
    root = Path(__file__).resolve().parents[1]
    wf = (root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    uses = re.findall(r"uses:\s+([^\s#]+)", wf)
    assert uses
    for ref in uses:
        assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref), ref
    assert "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1" in wf
    assert "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0" in wf
    assert "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8" in wf
    assert "softprops/action-gh-release@b8fc24e13ab96efed5a0dd7ec0e96411a26065e3" in wf
    assert "choco install innosetup" not in wf
    assert "innosetup-6.7.4.exe" in wf
    assert "A549929319F9120716677C685535CA4671E4B937B5FDC87E2585F32D8EB30E8C" in wf
    assert "Compiler engine version: Inno Setup" in wf
    assert "BYPASSWAY_ISCC" in wf


def test_update_progress_merge_guard_present() -> None:
    root = Path(__file__).resolve().parents[1]
    app_js = (root / "src" / "bypassway" / "ui" / "app.js").read_text(encoding="utf-8")
    assert "function mergeUpdateState" in app_js
    assert "Math.max(Number(n.progress)" in app_js
    assert "staleWhileBusy" in app_js
    assert f's.version || "{__version__}"' in app_js
    assert '"0.1.5.4"' not in app_js


def test_onboarding_ui_wired_to_first_run_state() -> None:
    root = Path(__file__).resolve().parents[1]
    app_js = (root / "src" / "bypassway" / "ui" / "app.js").read_text(encoding="utf-8")
    style_css = (root / "src" / "bypassway" / "ui" / "style.css").read_text(encoding="utf-8")
    for needle in ("showOnboarding", "onboarding_completed === false", "complete_onboarding", "data-onb", "onb-dots"):
        assert needle in app_js
    for needle in (".md.onb", ".onb-lane.direct", ".onb-dots i.on", ".onb-card"):
        assert needle in style_css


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

