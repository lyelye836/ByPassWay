from __future__ import annotations

import os
from pathlib import Path
import re
import sys

from bypassway import __version__
from bypassway.main import _default_titlebar_mode, _icon_path, _ui_dir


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

    assert _icon_path() is not None
    assert (root / "assets" / "bypassway.png").is_file()
    for doc in ("LICENSE", "THIRD_PARTY_NOTICES.md", "LICENSE-LGPL-3.0.txt", "LICENSE-PSUTIL-BSD-3.txt"):
        assert (root / doc).is_file()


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
    assert '["Разработчик", "lyelye625"]' in app_js


def test_default_titlebar_mode_reads_frozen_marker(monkeypatch, tmp_path: Path) -> None:
    assets_dir = tmp_path / "assets"
    assets_dir.mkdir(parents=True)
    (assets_dir / "titlebar_mode.txt").write_bytes(b"\xef\xbb\xbfcustom")
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    assert _default_titlebar_mode() == "custom"

    (assets_dir / "titlebar_mode.txt").write_text("invalid", encoding="utf-8")
    assert _default_titlebar_mode() == "custom"

