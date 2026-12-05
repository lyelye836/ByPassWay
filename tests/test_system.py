from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import xml.etree.ElementTree as ET

import pytest

from bypassway import system


def test_build_launch_command_frozen_and_source(tmp_path: Path) -> None:
    exe, args, cwd = system.build_launch_command(
        extra_args=["--minimized"],
        frozen=True,
        executable=r"C:\Program Files\BypassWay\BypassWay.exe",
    )
    assert exe.endswith("BypassWay.exe")
    assert args == "--minimized"
    assert cwd.endswith("BypassWay")

    py_dir = tmp_path / "venv" / "Scripts"
    py_dir.mkdir(parents=True)
    py_exe = py_dir / "python.exe"
    pyw_exe = py_dir / "pythonw.exe"
    py_exe.write_bytes(b"")
    pyw_exe.write_bytes(b"")

    exe2, args2, cwd2 = system.build_launch_command(
        extra_args=["--minimized"],
        frozen=False,
        executable=str(py_exe),
        workdir=tmp_path,
        prefer_windowless=True,
    )
    assert Path(exe2).name.lower() == "pythonw.exe"
    assert args2 == "-m bypassway.main --minimized"
    assert cwd2 == str(tmp_path)


def test_build_autostart_task_xml_escapes_and_sets_highest_run_level() -> None:
    xml_text = system.build_autostart_task_xml(
        r"C:\Apps & Tools\BypassWay.exe",
        "--minimized",
        r"C:\Apps & Tools",
        user_id=r"PC\User",
    )
    body = xml_text.split("\n", 1)[1]
    root = ET.fromstring(body)
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    assert root.findtext(".//t:RunLevel", namespaces=ns) == "HighestAvailable"
    assert root.findtext(".//t:Command", namespaces=ns) == r"C:\Apps & Tools\BypassWay.exe"
    assert root.findtext(".//t:Arguments", namespaces=ns) == "--minimized"
    assert root.findtext(".//t:UserId", namespaces=ns) == r"PC\User"


def test_single_instance_guard_second_instance_signals_first() -> None:
    first = system.SingleInstanceGuard(
        mutex_name="Local\\BypassWayTestMutex_1",
        event_name="Local\\BypassWayTestEvent_1",
    )
    second = system.SingleInstanceGuard(
        mutex_name="Local\\BypassWayTestMutex_1",
        event_name="Local\\BypassWayTestEvent_1",
    )
    triggered = []
    assert first.acquire() is True
    try:
        first.listen_for_activate(lambda: triggered.append(True))
        assert second.acquire() is False
        import time

        for _ in range(20):
            if triggered:
                break
            time.sleep(0.05)
        assert triggered == [True]
    finally:
        second.release()
        first.release()


def test_set_autostart_handles_schtasks_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(system, "is_admin", lambda: False)
    monkeypatch.setattr(
        system.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="ERROR: Access is denied."),
    )
    with pytest.raises(PermissionError):
        system.set_autostart(True)

    # Disabling when task does not exist should succeed idempotently.
    monkeypatch.setattr(
        system.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=1, stdout="", stderr="ERROR: The system cannot find the file specified."
        ),
    )
    system.set_autostart(False)


def test_is_autostart_enabled_live_query_does_not_throw() -> None:
    assert isinstance(system.is_autostart_enabled("BypassWayNonExistentTask_Test"), bool)


def test_build_launch_command_non_frozen_ignores_untrusted_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    _exe, _args, cwd = system.build_launch_command(frozen=False)
    assert Path(cwd).resolve() == Path(system.__file__).resolve().parents[1]
    assert Path(cwd).resolve() != tmp_path.resolve()


def test_single_instance_guard_fails_closed_on_access_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeKernel32:
        def __init__(self) -> None:
            self.CreateMutexW = SimpleNamespace(argtypes=None, restype=None)
            self.CreateEventW = SimpleNamespace(argtypes=None, restype=None)
            self.OpenEventW = SimpleNamespace(argtypes=None, restype=None)
            self.SetEvent = SimpleNamespace(argtypes=None, restype=None)
            self.CloseHandle = SimpleNamespace(argtypes=None, restype=None)

    fake_k32 = _FakeKernel32()
    fake_k32.CreateMutexW = lambda *a: 0  # type: ignore[method-assign]
    fake_k32.OpenEventW = lambda *a: 0  # type: ignore[method-assign]

    monkeypatch.setattr(system.ctypes, "WinDLL", lambda *a, **kw: fake_k32)
    monkeypatch.setattr(system.ctypes, "get_last_error", lambda: 5)
    guard = system.SingleInstanceGuard(mutex_name="Local\\TestDenied", event_name="Local\\TestDeniedEv")
    assert guard.acquire() is False


def test_set_autostart_creates_xml_in_private_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    used_dirs: list[str | None] = []
    orig_mkstemp = system.tempfile.mkstemp

    def spy_mkstemp(*args, **kwargs):
        used_dirs.append(kwargs.get("dir"))
        return orig_mkstemp(*args, **kwargs)

    monkeypatch.setattr(system.tempfile, "mkstemp", spy_mkstemp)
    monkeypatch.setattr(
        system.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    system.set_autostart(True)
    assert used_dirs == [str(tmp_path / "BypassWay")]
