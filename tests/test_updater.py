from __future__ import annotations

import hashlib
import io
from pathlib import Path
import threading
import zipfile

import pytest

from bypassway import updater


def test_parse_version_and_comparison() -> None:
    assert updater.parse_version("0.1.3") == (0, 1, 3, 0)
    assert updater.parse_version("v1.2.10") == (1, 2, 10, 0)
    assert updater.parse_version("0.1.5.1") == (0, 1, 5, 1)
    assert updater.clean_version("v0.1.5.1") == "0.1.5.1"
    assert updater.is_newer_version("0.1.4", "0.1.3") is True
    assert updater.is_newer_version("0.1.5.1", "0.1.5") is True
    assert updater.is_newer_version("0.1.3", "0.1.3") is False
    assert updater.is_newer_version("0.1.2", "0.1.3") is False
    assert (
        updater._extract_tag_from_url(
            "https://github.com/lyelye836/ByPassWay/releases/tag/v0.1.5.1"
        )
        == "v0.1.5.1"
    )

    with pytest.raises(ValueError):
        updater.parse_version("0.1.3-beta")


def test_detect_install_mode_variants(tmp_path: Path) -> None:
    assert updater.detect_install_mode(frozen=False) == "source"

    inst_dir = tmp_path / "installed"
    inst_dir.mkdir()
    (inst_dir / "BypassWay.exe").write_bytes(b"MZ")
    (inst_dir / "unins000.exe").write_bytes(b"MZ")
    assert updater.detect_install_mode(frozen=True, executable=inst_dir / "BypassWay.exe") == "installed"

    port_dir = tmp_path / "portable"
    (port_dir / "_internal").mkdir(parents=True)
    (port_dir / "BypassWay.exe").write_bytes(b"MZ")
    assert updater.detect_install_mode(frozen=True, executable=port_dir / "BypassWay.exe") == "portable"

    sf_dir = tmp_path / "singlefile"
    sf_dir.mkdir()
    (sf_dir / "BypassWay.exe").write_bytes(b"MZ")
    assert updater.detect_install_mode(frozen=True, executable=sf_dir / "BypassWay.exe") == "singlefile"


def test_validate_update_url_allows_only_trusted_https_hosts() -> None:
    assert updater.validate_update_url("https://github.com/lyelye836/ByPassWay/releases/latest").startswith("https://")
    assert updater.validate_update_url("https://objects.githubusercontent.com/file.exe").startswith("https://")
    assert updater.validate_update_url("https://release-assets.githubusercontent.com/file.zip").startswith("https://")

    for bad in (
        "http://github.com/lyelye836/ByPassWay/releases/latest",
        "https://evil.example.com/setup.exe",
        "https://127.0.0.1/setup.exe",
        "file:///C:/Windows/System32/cmd.exe",
    ):
        with pytest.raises(ValueError):
            updater.validate_update_url(bad)


def test_check_for_update_parses_redirect_and_sha256sums() -> None:
    sha_setup = "a" * 64
    sha_port = "b" * 64
    sums = f"{sha_setup}  BypassWay-v0.1.4-windows-setup.exe\n{sha_port}  BypassWay-v0.1.4-windows-portable.zip\n"

    def fake_get(url: str, timeout: float) -> tuple[str, str]:
        if url.endswith("/releases/latest"):
            return "https://github.com/lyelye836/ByPassWay/releases/tag/v0.1.4", ""
        if url.endswith("SHA256SUMS.txt"):
            return url, sums
        if url.endswith("update.json"):
            return url, '{"notes": "Добавлено самообновление"}'
        raise AssertionError(f"Unexpected URL: {url}")

    info = updater.check_for_update("0.1.3", install_mode="installed", http_get=fake_get)
    assert info.available is True
    assert info.latest_version == "0.1.4"
    assert info.asset_name == "BypassWay-v0.1.4-windows-setup.exe"
    assert info.asset_sha256 == sha_setup
    assert info.can_auto_install is True
    assert info.notes == "Добавлено самообновление"

    # Same version returns available=False without fetching SHA256SUMS.
    up_to_date = updater.check_for_update("0.1.4", install_mode="installed", http_get=fake_get)
    assert up_to_date.available is False


def test_download_and_verify_checks_sha256_and_fails_closed(tmp_path: Path) -> None:
    payload = b"MZ-bypassway-installer-payload" * 100
    good_sha = hashlib.sha256(payload).hexdigest()

    class _FakeResp(io.BytesIO):
        def __init__(self, data: bytes, final_url: str) -> None:
            super().__init__(data)
            self._final_url = final_url
            self.headers = {"Content-Length": str(len(data))}

        def geturl(self) -> str:
            return self._final_url

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    class _FakeOpener:
        def __init__(self, data: bytes, final_url: str) -> None:
            self._data = data
            self._final_url = final_url

        def open(self, req, timeout: float = 30.0):
            return _FakeResp(self._data, self._final_url)

    info = updater.UpdateInfo(
        current_version="0.1.3",
        latest_version="0.1.4",
        tag="v0.1.4",
        available=True,
        install_mode="installed",
        release_url="https://github.com/lyelye836/ByPassWay/releases/tag/v0.1.4",
        asset_name="BypassWay-v0.1.4-windows-setup.exe",
        asset_url="https://github.com/lyelye836/ByPassWay/releases/download/v0.1.4/BypassWay-v0.1.4-windows-setup.exe",
        asset_sha256=good_sha,
        can_auto_install=True,
    )

    progress: list[int] = []
    downloaded = updater.download_and_verify(
        info,
        progress_cb=progress.append,
        staging_parent=tmp_path / "ok_stage",
        opener=_FakeOpener(payload, info.asset_url),  # type: ignore[arg-type]
    )
    assert downloaded.is_file()
    assert progress[-1] == 100

    # Tampered payload must fail closed and clean up staging dir.
    bad_stage = tmp_path / "bad_stage"
    with pytest.raises(ValueError, match="SHA-256"):
        updater.download_and_verify(
            info,
            staging_parent=bad_stage,
            opener=_FakeOpener(b"tampered", info.asset_url),  # type: ignore[arg-type]
        )
    assert list(bad_stage.glob("BypassWay-update-*")) == []


def test_launch_update_installed_and_portable_and_zipslip(tmp_path: Path) -> None:
    launched: list[list[str]] = []

    def fake_popen(cmd, **kwargs):
        launched.append(list(cmd))
        return object()

    setup_exe = tmp_path / "BypassWay-v0.1.5.1-windows-setup.exe"
    setup_exe.write_bytes(b"MZ")
    updater.launch_update(setup_exe, "installed", pid=99999, popen=fake_popen)
    assert launched
    assert Path(launched[0][0]).name.lower() == "powershell.exe"
    installer_script = tmp_path / "apply_installer.ps1"
    assert installer_script.is_file()
    installer_text = installer_script.read_text(encoding="utf-8-sig")
    assert "/SILENT" in installer_text
    assert str(setup_exe) in installer_text
    assert "$targetPid = 99999" in installer_text

    # Portable zip extraction + helper script generation.
    launched.clear()
    port_dir = tmp_path / "app_portable"
    port_dir.mkdir()
    cur_exe = port_dir / "BypassWay.exe"
    cur_exe.write_bytes(b"old")

    stage = tmp_path / "stage_port"
    stage.mkdir()
    zip_path = stage / "BypassWay-v0.1.4-windows-portable.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("BypassWay/BypassWay.exe", b"new-exe")
        zf.writestr("BypassWay/README.md", b"readme")

    updater.launch_update(zip_path, "portable", current_exe=cur_exe, pid=99999, popen=fake_popen)
    assert launched
    assert Path(launched[0][0]).name.lower() == "powershell.exe"
    assert (stage / "apply_update.ps1").is_file()

    # Zip-slip archive must be rejected.
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.exe", b"evil")
    with pytest.raises(ValueError, match="Небезопасный путь"):
        updater.launch_update(evil_zip, "portable", current_exe=cur_exe, pid=99999, popen=fake_popen)


def test_update_checker_worker_stops_cleanly() -> None:
    checked = threading.Event()
    worker = updater.UpdateCheckerWorker(
        lambda: True,
        lambda: checked.set(),
        initial_delay_sec=0.01,
        interval_sec=60.0,
    )
    worker.start()
    try:
        assert checked.wait(timeout=2.0)
    finally:
        worker.stop()
    assert worker._thread is None
