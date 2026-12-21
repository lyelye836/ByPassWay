from __future__ import annotations

import ctypes
from ctypes import wintypes
import getpass
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable
import xml.etree.ElementTree as ET

TASK_NAME = "BypassWay"
_MUTEX_NAME = "Local\\BypassWaySingleInstance"
_SHOW_EVENT_NAME = "Local\\BypassWayShowWindow"
_ERROR_ALREADY_EXISTS = 183
_ERROR_ACCESS_DENIED = 5
_EVENT_MODIFY_STATE = 0x0002
_WAIT_OBJECT_0 = 0x00000000
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:
        return False


def set_clipboard_text(text: str) -> None:
    """Copy Unicode text to the Windows clipboard (CF_UNICODETEXT)."""
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except (AttributeError, OSError) as exc:
        raise OSError("Буфер обмена недоступен") from exc

    cf_unicodetext = 13
    gmem_moveable = 0x0002
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.CloseClipboard.restype = wintypes.BOOL
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalUnlock.restype = wintypes.BOOL
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.restype = wintypes.HGLOBAL

    payload = (text + "\x00").encode("utf-16-le")
    handle = kernel32.GlobalAlloc(gmem_moveable, len(payload))
    if not handle:
        raise OSError("Не удалось выделить память для буфера обмена")
    try:
        pointer = kernel32.GlobalLock(handle)
        if not pointer:
            raise OSError("Не удалось заблокировать память буфера обмена")
        try:
            ctypes.memmove(pointer, payload, len(payload))
        finally:
            kernel32.GlobalUnlock(handle)

        opened = False
        for _ in range(5):
            if user32.OpenClipboard(None):
                opened = True
                break
            time.sleep(0.03)
        if not opened:
            raise OSError("Буфер обмена занят другим приложением")
        try:
            if not user32.EmptyClipboard():
                raise OSError("Не удалось очистить буфер обмена")
            if not user32.SetClipboardData(cf_unicodetext, handle):
                raise OSError("Не удалось записать текст в буфер обмена")
            handle = None  # ownership transferred to the clipboard
        finally:
            user32.CloseClipboard()
    finally:
        if handle:
            kernel32.GlobalFree(handle)


def build_launch_command(
    *,
    extra_args: list[str] | None = None,
    frozen: bool | None = None,
    executable: str | None = None,
    workdir: Path | None = None,
    prefer_windowless: bool = False,
) -> tuple[str, str, str]:
    is_frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    exe_path = Path(executable or sys.executable).resolve()
    args = list(extra_args or [])

    if is_frozen:
        cwd = str(workdir or exe_path.parent)
        return str(exe_path), subprocess.list2cmdline(args), cwd

    if prefer_windowless and exe_path.name.lower() == "python.exe":
        candidate = exe_path.with_name("pythonw.exe")
        if candidate.is_file():
            exe_path = candidate

    cwd = str(workdir or Path(__file__).resolve().parents[1])
    full_args = ["-m", "bypassway.main", *args]
    return str(exe_path), subprocess.list2cmdline(full_args), cwd


def relaunch_as_admin(extra_args: list[str] | None = None) -> bool:
    exe, params, cwd = build_launch_command(extra_args=extra_args)
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, cwd, 1)
    except AttributeError:
        return False
    return int(rc) > 32


class SingleInstanceGuard:
    """Prevent duplicate BypassWay instances and wake the active window on relaunch."""

    def __init__(self, mutex_name: str = _MUTEX_NAME, event_name: str = _SHOW_EVENT_NAME) -> None:
        self._mutex_name = mutex_name
        self._event_name = event_name
        self._mutex: int | None = None
        self._event: int | None = None
        self._stop = False
        self._thread: threading.Thread | None = None

    def acquire(self) -> bool:
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        except (AttributeError, OSError):
            return True

        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.CreateMutexW.restype = wintypes.HANDLE
        kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.CreateEventW.restype = wintypes.HANDLE
        kernel32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.OpenEventW.restype = wintypes.HANDLE
        kernel32.SetEvent.argtypes = [wintypes.HANDLE]
        kernel32.SetEvent.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        ctypes.set_last_error(0)
        mutex = kernel32.CreateMutexW(None, False, self._mutex_name)
        err = ctypes.get_last_error()
        if not mutex:
            if err == _ERROR_ACCESS_DENIED:
                ev = kernel32.OpenEventW(_EVENT_MODIFY_STATE, False, self._event_name)
                if ev:
                    kernel32.SetEvent(ev)
                    kernel32.CloseHandle(ev)
                return False
            return True

        if err == _ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(mutex)
            ev = kernel32.OpenEventW(_EVENT_MODIFY_STATE, False, self._event_name)
            if ev:
                kernel32.SetEvent(ev)
                kernel32.CloseHandle(ev)
            return False

        self._mutex = int(mutex)
        ev = kernel32.CreateEventW(None, False, False, self._event_name)
        if ev:
            self._event = int(ev)
        return True

    def listen_for_activate(self, callback: Callable[[], None]) -> None:
        if not self._event:
            return
        self._stop = False

        def wait_loop() -> None:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            kernel32.WaitForSingleObject.restype = wintypes.DWORD
            while not self._stop and self._event:
                res = kernel32.WaitForSingleObject(self._event, 500)
                if self._stop:
                    return
                if res == _WAIT_OBJECT_0:
                    callback()

        self._thread = threading.Thread(target=wait_loop, name="BypassWayActivateListener", daemon=True)
        self._thread.start()

    def release(self) -> None:
        self._stop = True
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.SetEvent.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        except (AttributeError, OSError):
            return

        if self._event:
            kernel32.SetEvent(self._event)
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=1.5)
        self._thread = None

        if self._event:
            kernel32.CloseHandle(self._event)
            self._event = None
        if self._mutex:
            kernel32.CloseHandle(self._mutex)
            self._mutex = None


def build_autostart_task_xml(
    command: str,
    arguments: str,
    workdir: str,
    *,
    user_id: str | None = None,
) -> str:
    account = user_id or f"{os.environ.get('USERDOMAIN', '')}\\{getpass.getuser()}".lstrip("\\")
    ns = "http://schemas.microsoft.com/windows/2004/02/mit/task"
    ET.register_namespace("", ns)
    root = ET.Element(f"{{{ns}}}Task", version="1.2")

    reg = ET.SubElement(root, f"{{{ns}}}RegistrationInfo")
    ET.SubElement(reg, f"{{{ns}}}Description").text = "Start BypassWay on Windows sign-in"

    triggers = ET.SubElement(root, f"{{{ns}}}Triggers")
    logon = ET.SubElement(triggers, f"{{{ns}}}LogonTrigger")
    ET.SubElement(logon, f"{{{ns}}}Enabled").text = "true"
    ET.SubElement(logon, f"{{{ns}}}UserId").text = account

    principals = ET.SubElement(root, f"{{{ns}}}Principals")
    principal = ET.SubElement(principals, f"{{{ns}}}Principal", id="Author")
    ET.SubElement(principal, f"{{{ns}}}UserId").text = account
    ET.SubElement(principal, f"{{{ns}}}LogonType").text = "InteractiveToken"
    ET.SubElement(principal, f"{{{ns}}}RunLevel").text = "HighestAvailable"

    settings = ET.SubElement(root, f"{{{ns}}}Settings")
    ET.SubElement(settings, f"{{{ns}}}MultipleInstancesPolicy").text = "IgnoreNew"
    ET.SubElement(settings, f"{{{ns}}}DisallowStartIfOnBatteries").text = "false"
    ET.SubElement(settings, f"{{{ns}}}StopIfGoingOnBatteries").text = "false"
    ET.SubElement(settings, f"{{{ns}}}ExecutionTimeLimit").text = "PT0S"
    ET.SubElement(settings, f"{{{ns}}}Enabled").text = "true"

    actions = ET.SubElement(root, f"{{{ns}}}Actions", Context="Author")
    exec_el = ET.SubElement(actions, f"{{{ns}}}Exec")
    ET.SubElement(exec_el, f"{{{ns}}}Command").text = command
    if arguments:
        ET.SubElement(exec_el, f"{{{ns}}}Arguments").text = arguments
    if workdir:
        ET.SubElement(exec_el, f"{{{ns}}}WorkingDirectory").text = workdir

    xml_body = ET.tostring(root, encoding="unicode")
    return '<?xml version="1.0" encoding="UTF-16"?>\n' + xml_body


def _system32_exe(name: str) -> str:
    sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
    return str(Path(sys_root) / "System32" / name)


def _run_schtasks(args: list[str], *, timeout: int = 10) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [_system32_exe("schtasks.exe"), *args],
        capture_output=True,
        text=True,
        encoding="oem",
        errors="replace",
        creationflags=_CREATE_NO_WINDOW,
        timeout=timeout,
    )


def is_autostart_enabled(task_name: str = TASK_NAME) -> bool:
    result = _run_schtasks(["/Query", "/TN", task_name], timeout=10)
    return result.returncode == 0


def _autostart_staging_dir() -> Path:
    program_data = os.environ.get("ProgramData") or os.environ.get("ALLUSERSPROFILE")
    if not program_data:
        raise OSError("Не найден системный каталог ProgramData для задания автозапуска")
    return Path(program_data)


def _secure_staging_dir(path: Path) -> None:
    """Restrict the task-XML staging directory to SYSTEM and Administrators.

    The elevated process must not leave a file in a user-writable directory:
    another process of the same user could replace it before schtasks reads it.
    """
    try:
        result = subprocess.run(
            [
                _system32_exe("icacls.exe"),
                str(path),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "/grant:r",
                "*S-1-5-32-544:(OI)(CI)F",
            ],
            capture_output=True,
            text=True,
            encoding="oem",
            errors="replace",
            creationflags=_CREATE_NO_WINDOW,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise OSError(f"Не удалось защитить каталог автозапуска: {exc}") from exc
    if result.returncode != 0:
        err = (result.stderr or result.stdout or "").strip()
        raise OSError(f"Не удалось защитить каталог автозапуска: {err or result.returncode}")


def set_autostart(
    enabled: bool,
    task_name: str = TASK_NAME,
    *,
    staging_dir: Path | None = None,
) -> None:
    if enabled and not is_admin():
        raise PermissionError("Для настройки автозапуска требуются права администратора")
    if enabled:
        command, arguments, workdir = build_launch_command(
            extra_args=["--minimized"],
            prefer_windowless=True,
        )
        xml_text = build_autostart_task_xml(command, arguments, workdir)
        staging_parent = staging_dir if staging_dir is not None else _autostart_staging_dir()
        staging_parent.mkdir(parents=True, exist_ok=True)
        run_dir = Path(tempfile.mkdtemp(prefix="BypassWay-task-", dir=str(staging_parent)))
        tmp_path: Path | None = None
        try:
            _secure_staging_dir(run_dir)
            fd, tmp_name = tempfile.mkstemp(prefix="bypassway-task-", suffix=".xml", dir=str(run_dir))
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-16") as handle:
                handle.write(xml_text)
            result = _run_schtasks(["/Create", "/TN", task_name, "/XML", str(tmp_path), "/F"], timeout=15)
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
            shutil.rmtree(run_dir, ignore_errors=True)

        if result.returncode != 0:
            err = (result.stderr or result.stdout or "").strip()
            if "access is denied" in err.lower() or "отказано в доступе" in err.lower() or not is_admin():
                raise PermissionError("Для настройки автозапуска требуются права администратора")
            raise OSError(err or "Не удалось создать задачу автозапуска")
        return

    result = _run_schtasks(["/Delete", "/TN", task_name, "/F"], timeout=15)
    if result.returncode == 0:
        return
    err = (result.stderr or result.stdout or "").strip()
    lower = err.lower()
    if "cannot find" in lower or "не удается найти" in lower or "не существует" in lower:
        return
    if "access is denied" in lower or "отказано в доступе" in lower or not is_admin():
        raise PermissionError("Для отключения автозапуска требуются права администратора")
    raise OSError(err or "Не удалось удалить задачу автозапуска")
