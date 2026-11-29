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
