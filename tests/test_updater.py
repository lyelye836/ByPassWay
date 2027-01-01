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

    info = updater.check_for_update(
        "0.1.3", install_mode="installed", http_get=fake_get, admin_check=lambda: True
    )
    assert info.available is True
    assert info.latest_version == "0.1.4"
    assert info.asset_name == "BypassWay-v0.1.4-windows-setup.exe"
    assert info.asset_sha256 == sha_setup
    assert info.can_auto_install is True
    assert info.notes == "Добавлено самообновление"

    # Installed auto-install is disabled without elevation (user-writable staging).
    as_user = updater.check_for_update(
        "0.1.3", install_mode="installed", http_get=fake_get, admin_check=lambda: False
    )
    assert as_user.available is True
    assert as_user.asset_url.endswith("BypassWay-v0.1.4-windows-setup.exe")
    assert as_user.can_auto_install is False

    # Portable updates never elevate, so non-admin auto-install stays enabled.
    portable = updater.check_for_update(
        "0.1.3", install_mode="portable", http_get=fake_get, admin_check=lambda: False
    )
    assert portable.asset_name == "BypassWay-v0.1.4-windows-portable.zip"
    assert portable.can_auto_install is True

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


def test_launch_update_installed_runs_detached_helper_waiting_for_exit(tmp_path: Path) -> None:
    setup_exe = tmp_path / "BypassWay-v0.1.5.3-windows-setup.exe"
    setup_exe.write_bytes(b"MZ")
    launched: list[tuple[list[str], dict]] = []

    def fake_popen(cmd, **kwargs):
        launched.append((list(cmd), kwargs))
        return object()

    def unexpected_wmi(_script: str) -> None:
        raise AssertionError("WMI fallback must not be used when breakaway helper starts")

    updater.launch_update(
        setup_exe, "installed", pid=99999, popen=fake_popen,
        job_limit_flags=lambda: updater._JOB_NOT_IN_JOB, wmi_launcher=unexpected_wmi,
    )

    assert len(launched) == 1
    cmd, kwargs = launched[0]
    assert Path(cmd[0]).name.lower() == "powershell.exe"
    script_path = tmp_path / "apply_installer.ps1"
    assert cmd[-1] == str(script_path)
    text = script_path.read_text(encoding="utf-8-sig")
    assert "$targetPid = 99999" in text
    assert "/SILENT" in text
    assert str(setup_exe) in text
    assert "-Wait" in text
    assert kwargs["creationflags"] & 0x01000000
    # DETACHED_PROCESS makes powershell.exe exit without running -File scripts.
    assert not kwargs["creationflags"] & 0x00000008
    assert kwargs["creationflags"] & 0x08000000


def test_launch_update_helpers_avoid_detached_process(tmp_path: Path) -> None:
    calls: list[dict] = []

    def fake_popen(cmd, **kwargs):
        calls.append(kwargs)
        return object()

    def unexpected_wmi(_script: str) -> None:
        raise AssertionError("unexpected WMI")

    setup_exe = tmp_path / "BypassWay-v0.1.5.6-windows-setup.exe"
    setup_exe.write_bytes(b"MZ")
    updater.launch_update(
        setup_exe, "installed", pid=99999, popen=fake_popen,
        job_limit_flags=lambda: updater._JOB_NOT_IN_JOB, wmi_launcher=unexpected_wmi,
    )
    assert len(calls) == 1
    flags = calls[0]["creationflags"]
    assert not flags & 0x00000008  # DETACHED_PROCESS breaks powershell -File
    assert flags & 0x08000000  # CREATE_NO_WINDOW
    assert flags & 0x01000000  # CREATE_BREAKAWAY_FROM_JOB

    calls.clear()
    port_dir = tmp_path / "app_portable"
    port_dir.mkdir()
    cur_exe = port_dir / "BypassWay.exe"
    cur_exe.write_bytes(b"old")
    stage = tmp_path / "stage_port_for_flags"
    stage.mkdir()
    zip_path = stage / "BypassWay-v0.1.5.6-windows-portable.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("BypassWay/BypassWay.exe", b"new-exe")
    updater.launch_update(zip_path, "portable", current_exe=cur_exe, pid=99999, popen=fake_popen)
    assert len(calls) == 1
    flags = calls[0]["creationflags"]
    assert not flags & 0x00000008
    assert flags & 0x08000000
    assert flags & 0x01000000


def test_launch_update_installed_falls_back_to_shell(tmp_path: Path) -> None:
    setup_exe = tmp_path / "BypassWay-v0.1.5.3-windows-setup.exe"
    setup_exe.write_bytes(b"MZ")
    shell_calls: list[tuple[str, str, str]] = []
    popen_calls: list[list[str]] = []

    def fail_popen(cmd, **kwargs):
        popen_calls.append(list(cmd))
        raise OSError("launch failed")

    def fake_shell(path: str, parameters: str, workdir: str) -> int:
        shell_calls.append((path, parameters, workdir))
        return 42

    def fail_wmi(_script: str) -> None:
        raise OSError("wmi failed")

    updater.launch_update(
        setup_exe, "installed", popen=fail_popen, shell_execute=fake_shell,
        job_limit_flags=lambda: updater._JOB_NOT_IN_JOB, wmi_launcher=fail_wmi,
    )

    # Helper first, then WMI fallback, then direct installer; all failed before ShellExecute.
    assert len(popen_calls) == 2
    assert Path(popen_calls[0][0]).name.lower() == "powershell.exe"
    assert popen_calls[1][0] == str(setup_exe)
    assert "/SILENT" in popen_calls[1]
    assert shell_calls
    assert shell_calls[0][0] == str(setup_exe)
    assert "/SILENT" in shell_calls[0][1]


def test_launch_update_installed_visible_fallback(tmp_path: Path, monkeypatch) -> None:
    setup_exe = tmp_path / "BypassWay-v0.1.5.3-windows-setup.exe"
    setup_exe.write_bytes(b"MZ")
    started: list[str] = []
    monkeypatch.setattr(updater.os, "startfile", lambda path: started.append(path), raising=False)

    def fail_popen(*args, **kwargs):
        raise OSError("launch failed")

    def fail_wmi(_script: str) -> None:
        raise OSError("wmi failed")

    updater.launch_update(
        setup_exe, "installed", popen=fail_popen, shell_execute=lambda *args: 5,
        job_limit_flags=lambda: updater._JOB_NOT_IN_JOB, wmi_launcher=fail_wmi,
    )

    assert started == [str(setup_exe)]


def test_launch_update_installed_raises_when_all_launch_methods_fail(
    tmp_path: Path, monkeypatch
) -> None:
    setup_exe = tmp_path / "BypassWay-v0.1.5.3-windows-setup.exe"
    setup_exe.write_bytes(b"MZ")

    def fail_popen(*args, **kwargs):
        raise OSError("launch failed")

    def fail_startfile(path: str) -> None:
        raise OSError("startfile failed")

    monkeypatch.setattr(updater.os, "startfile", fail_startfile, raising=False)

    def fail_wmi(_script: str) -> None:
        raise OSError("wmi failed")

    with pytest.raises(OSError, match="Не удалось запустить установщик обновления"):
        updater.launch_update(
            setup_exe, "installed", popen=fail_popen, shell_execute=lambda *args: 5,
            job_limit_flags=lambda: updater._JOB_NOT_IN_JOB, wmi_launcher=fail_wmi,
        )


def test_launch_update_installed_and_portable_and_zipslip(tmp_path: Path) -> None:
    launched: list[list[str]] = []

    def fake_popen(cmd, **kwargs):
        launched.append(list(cmd))
        return object()

    shell_calls: list[tuple[str, str, str]] = []

    def fake_shell(path: str, parameters: str, workdir: str) -> int:
        shell_calls.append((path, parameters, workdir))
        return 42

    setup_exe = tmp_path / "BypassWay-v0.1.5.3-windows-setup.exe"
    setup_exe.write_bytes(b"MZ")
    updater.launch_update(
        setup_exe, "installed", pid=99999, popen=fake_popen, shell_execute=fake_shell,
        job_limit_flags=lambda: updater._JOB_NOT_IN_JOB,
        wmi_launcher=lambda _script: (_ for _ in ()).throw(AssertionError("unexpected WMI")),
    )
    assert launched
    assert Path(launched[0][0]).name.lower() == "powershell.exe"
    installer_script = tmp_path / "apply_installer.ps1"
    assert installer_script.is_file()
    installer_text = installer_script.read_text(encoding="utf-8-sig")
    assert "$targetPid = 99999" in installer_text
    assert "/SILENT" in installer_text
    assert str(setup_exe) in installer_text
    assert not shell_calls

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


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        (None, False),
        (updater._JOB_NOT_IN_JOB, True),
        (0x2000, False),
        (0x2800, True),
        (0x3000, True),
        (0x0800, True),
    ],
)
def test_job_flags_allow_breakaway(flags, expected) -> None:
    assert updater._job_flags_allow_breakaway(flags) is expected


def test_launch_update_unknown_job_status_fails_closed(
    tmp_path: Path, monkeypatch
) -> None:
    setup_exe = tmp_path / "BypassWay-v0.1.5.5-windows-setup.exe"
    setup_exe.write_bytes(b"MZ")
    popen_calls: list[tuple[list[str], dict]] = []
    shell_calls: list[tuple[str, str, str]] = []
    started: list[str] = []

    def failing_popen(cmd, **kwargs):
        popen_calls.append((list(cmd), kwargs))
        raise OSError("launch failed")

    def fail_wmi(_script: str) -> None:
        raise OSError("wmi failed")

    monkeypatch.setattr(updater.os, "startfile", lambda path: started.append(path), raising=False)
    with pytest.raises(OSError, match="задании Windows"):
        updater.launch_update(
            setup_exe,
            "installed",
            pid=99999,
            popen=failing_popen,
            shell_execute=lambda path, params, wd: shell_calls.append((path, params, wd)) or 42,
            job_limit_flags=lambda: None,  # unknown job status
            wmi_launcher=fail_wmi,
        )

    assert shell_calls == []
    assert started == []
    direct_calls = [call for call in popen_calls if call[0][0] == str(setup_exe)]
    assert len(direct_calls) == 1
    assert direct_calls[0][1]["creationflags"] & 0x01000000


def test_launch_update_in_job_fallback_direct_uses_breakaway(tmp_path: Path) -> None:
    setup_exe = tmp_path / "BypassWay-v0.1.5.5-windows-setup.exe"
    setup_exe.write_bytes(b"MZ")
    popen_calls: list[tuple[list[str], dict]] = []
    shell_calls: list[tuple[str, str, str]] = []

    def fake_popen(cmd, **kwargs):
        popen_calls.append((list(cmd), kwargs))
        if Path(cmd[0]).name.lower() == "powershell.exe":
            raise OSError("helper failed")
        return object()

    def fail_wmi(_script: str) -> None:
        raise OSError("wmi failed")

    updater.launch_update(
        setup_exe,
        "installed",
        pid=99999,
        popen=fake_popen,
        shell_execute=lambda path, params, wd: shell_calls.append((path, params, wd)) or 42,
        job_limit_flags=lambda: 0x3000,
        wmi_launcher=fail_wmi,
    )

    # Helper, then direct launch — both inside a job, so the direct fallback must ask for breakaway.
    assert len(popen_calls) == 2
    assert popen_calls[1][0][0] == str(setup_exe)
    assert popen_calls[1][1]["creationflags"] & 0x01000000
    assert shell_calls == []


def test_launch_update_in_job_never_uses_shell_or_startfile(
    tmp_path: Path, monkeypatch
) -> None:
    setup_exe = tmp_path / "BypassWay-v0.1.5.5-windows-setup.exe"
    setup_exe.write_bytes(b"MZ")
    popen_calls: list[tuple[list[str], dict]] = []
    shell_calls: list[tuple[str, str, str]] = []
    started: list[str] = []

    def failing_popen(cmd, **kwargs):
        popen_calls.append((list(cmd), kwargs))
        raise OSError("launch failed")

    def fail_wmi(_script: str) -> None:
        raise OSError("wmi failed")

    monkeypatch.setattr(updater.os, "startfile", lambda path: started.append(path), raising=False)
    with pytest.raises(OSError, match="задании Windows"):
        updater.launch_update(
            setup_exe,
            "installed",
            pid=99999,
            popen=failing_popen,
            shell_execute=lambda path, params, wd: shell_calls.append((path, params, wd)) or 42,
            job_limit_flags=lambda: 0x3000,
            wmi_launcher=fail_wmi,
        )

    # No shell/startfile fallbacks inside a job: they cannot request breakaway.
    assert shell_calls == []
    assert started == []
    direct_calls = [call for call in popen_calls if call[0][0] == str(setup_exe)]
    assert len(direct_calls) == 1
    assert direct_calls[0][1]["creationflags"] & 0x01000000


def test_launch_update_restricted_job_uses_wmi_not_child_processes(tmp_path: Path) -> None:
    setup_exe = tmp_path / "BypassWay-v0.1.5.4-windows-setup.exe"
    setup_exe.write_bytes(b"MZ")
    wmi_scripts: list[str] = []
    popen_calls: list[list[str]] = []
    shell_calls: list[tuple[str, str, str]] = []

    def forbidden_popen(cmd, **kwargs):
        popen_calls.append(list(cmd))
        return object()

    def fake_shell(path: str, parameters: str, workdir: str) -> int:
        shell_calls.append((path, parameters, workdir))
        return 42

    updater.launch_update(
        setup_exe,
        "installed",
        pid=99999,
        popen=forbidden_popen,
        shell_execute=fake_shell,
        job_limit_flags=lambda: 0x2000,
        wmi_launcher=lambda script: wmi_scripts.append(script),
    )

    assert len(wmi_scripts) == 1
    assert "$targetPid = 99999" in wmi_scripts[0]
    assert "/SILENT" in wmi_scripts[0]
    assert str(setup_exe) in wmi_scripts[0]
    assert popen_calls == []
    assert shell_calls == []


def test_launch_update_restricted_job_wmi_failure_raises_and_keeps_app(
    tmp_path: Path, monkeypatch
) -> None:
    setup_exe = tmp_path / "BypassWay-v0.1.5.4-windows-setup.exe"
    setup_exe.write_bytes(b"MZ")
    popen_calls: list[list[str]] = []
    shell_calls: list[tuple[str, str, str]] = []
    started: list[str] = []

    def fake_popen(cmd, **kwargs):
        popen_calls.append(list(cmd))
        return object()

    def fail_wmi(_script: str) -> None:
        raise OSError("wmi unavailable")

    monkeypatch.setattr(updater.os, "startfile", lambda path: started.append(path), raising=False)
    with pytest.raises(OSError, match="задании Windows"):
        updater.launch_update(
            setup_exe,
            "installed",
            popen=fake_popen,
            shell_execute=lambda path, params, wd: shell_calls.append((path, params, wd)) or 42,
            job_limit_flags=lambda: 0x2000,
            wmi_launcher=fail_wmi,
        )

    assert popen_calls == []
    assert shell_calls == []
    assert started == []


def test_launch_installed_helper_via_wmi_encodes_helper_and_reports_failure() -> None:
    from types import SimpleNamespace
    import base64

    commands: list[list[str]] = []

    class _Runner:
        def __init__(self, code: int, stderr: str = "") -> None:
            self.code = code
            self.stderr = stderr

        def __call__(self, cmd, **kwargs):
            commands.append(list(cmd))
            return SimpleNamespace(returncode=self.code, stdout="", stderr=self.stderr)

    ps_exe = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    script = "$targetPid = 123\nStart-Process -FilePath 'C:\\x\\setup.exe' -Wait"
    updater._launch_installed_helper_via_wmi(script, powershell_exe=ps_exe, runner=_Runner(0))
    assert len(commands) == 1
    cmd = commands[0]
    assert cmd[0] == ps_exe
    assert "-EncodedCommand" in cmd
    outer = base64.b64decode(cmd[-1]).decode("utf-16-le")
    assert "Invoke-CimMethod" in outer
    assert "Win32_Process" in outer
    match = __import__("re").search(r"-EncodedCommand ([A-Za-z0-9+/=]+)", outer)
    assert match is not None
    helper = base64.b64decode(match.group(1)).decode("utf-16-le")
    assert helper == script

    with pytest.raises(OSError, match="WMI launcher failed: boom"):
        updater._launch_installed_helper_via_wmi(
            script, powershell_exe=ps_exe, runner=_Runner(1, "boom")
        )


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
