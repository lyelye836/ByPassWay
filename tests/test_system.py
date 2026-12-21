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


def test_set_autostart_handles_schtasks_errors(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(system, "_autostart_staging_dir", lambda: tmp_path / "staging")
    monkeypatch.setattr(system, "_secure_staging_dir", lambda path: None)
    runs: list[tuple] = []

    def deny(*args, **kwargs):
        runs.append(args)
        return SimpleNamespace(returncode=1, stdout="", stderr="ERROR: Access is denied.")

    monkeypatch.setattr(system.subprocess, "run", deny)
    monkeypatch.setattr(system, "is_admin", lambda: True)
    with pytest.raises(PermissionError):
        system.set_autostart(True)
    assert runs  # schtasks was attempted

    runs.clear()
    monkeypatch.setattr(system, "is_admin", lambda: False)
    with pytest.raises(PermissionError):
        system.set_autostart(True)
    assert runs == []  # admin pre-check fires before staging/schtasks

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


def test_secure_staging_dir_uses_sid_acls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(args, **kwargs):
        calls.append(list(args))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(system.subprocess, "run", fake_run)
    system._secure_staging_dir(tmp_path)

    assert calls
    assert "*S-1-5-18:(OI)(CI)F" in calls[0]
    assert "*S-1-5-32-544:(OI)(CI)F" in calls[0]

    monkeypatch.setattr(
        system.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="denied"),
    )
    with pytest.raises(OSError):
        system._secure_staging_dir(tmp_path)


def test_set_autostart_creates_xml_in_secure_staging_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    staging = tmp_path / "ProgramData" / "BypassWay" / "autostart"
    monkeypatch.setattr(system, "_autostart_staging_dir", lambda: staging)
    monkeypatch.setattr(system, "_secure_staging_dir", lambda path: None)
    monkeypatch.setattr(system, "is_admin", lambda: True)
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
    assert len(used_dirs) == 1
    assert used_dirs[0] is not None
    assert Path(used_dirs[0]).parent == staging


def test_autostart_uses_absolute_system32_paths_and_di_staging(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(args, **kwargs):
        calls.append(list(args))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(system.subprocess, "run", fake_run)
    monkeypatch.setattr(system, "is_admin", lambda: True)
    staging = tmp_path / "di_staging"

    system.set_autostart(True, staging_dir=staging)

    assert len(calls) == 2
    icacls_exe = Path(calls[0][0])
    schtasks_exe = Path(calls[1][0])
    assert icacls_exe.is_absolute()
    assert icacls_exe.name.lower() == "icacls.exe"
    assert icacls_exe.parent.name.lower() == "system32"
    assert schtasks_exe.is_absolute()
    assert schtasks_exe.name.lower() == "schtasks.exe"
    assert schtasks_exe.parent.name.lower() == "system32"


def test_set_clipboard_text_writes_utf16_payload(monkeypatch) -> None:
    import ctypes

    calls: dict[str, object] = {"freed": 0, "data": []}

    def open_clipboard(_hwnd):
        return 1

    def empty_clipboard():
        return 1

    def set_clipboard_data(fmt, handle):
        calls["set"] = (fmt, handle)
        return handle

    def close_clipboard():
        return 1

    def global_alloc(_flags, size):
        calls["alloc_size"] = size
        return 4242

    def global_lock(_handle):
        return 0x1000

    def global_unlock(_handle):
        return 1

    def global_free(_handle):
        calls["freed"] = int(calls["freed"]) + 1

    def fake_memmove(dst, src, count):
        calls["data"].append((dst, bytes(src), count))

    user32 = SimpleNamespace(
        OpenClipboard=open_clipboard,
        EmptyClipboard=empty_clipboard,
        SetClipboardData=set_clipboard_data,
        CloseClipboard=close_clipboard,
    )
    kernel32 = SimpleNamespace(
        GlobalAlloc=global_alloc,
        GlobalLock=global_lock,
        GlobalUnlock=global_unlock,
        GlobalFree=global_free,
    )

    def fake_win_dll(name, **_kwargs):
        return user32 if name == "user32" else kernel32

    monkeypatch.setattr(ctypes, "WinDLL", fake_win_dll)
    monkeypatch.setattr(ctypes, "memmove", fake_memmove)

    system.set_clipboard_text("привет")

    expected = ("привет\x00").encode("utf-16-le")
    assert calls["alloc_size"] == len(expected)
    assert calls["data"] == [(0x1000, expected, len(expected))]
    assert calls["set"] == (13, 4242)
    assert calls["freed"] == 0  # ownership transferred to the clipboard


def test_set_clipboard_text_frees_memory_when_clipboard_is_busy(monkeypatch) -> None:
    import ctypes

    freed: list[int] = []

    user32 = SimpleNamespace(
        OpenClipboard=lambda _hwnd: 0,
        EmptyClipboard=lambda: 1,
        SetClipboardData=lambda fmt, handle: handle,
        CloseClipboard=lambda: 1,
    )
    kernel32 = SimpleNamespace(
        GlobalAlloc=lambda flags, size: 77,
        GlobalLock=lambda handle: 0x1000,
        GlobalUnlock=lambda handle: 1,
        GlobalFree=lambda handle: freed.append(handle),
    )

    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kw: user32 if name == "user32" else kernel32)
    monkeypatch.setattr(ctypes, "memmove", lambda dst, src, count: None)
    monkeypatch.setattr(system.time, "sleep", lambda seconds: None)

    with pytest.raises(OSError, match="Буфер обмена занят"):
        system.set_clipboard_text("x")
    assert freed == [77]
