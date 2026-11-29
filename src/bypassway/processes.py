from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import os
from pathlib import Path
import sys
from typing import Callable, Iterable

import psutil


@dataclass(frozen=True)
class RunningProgram:
    name: str
    executable: str
    path: str
    window_title: str
    pid_count: int
    has_window: bool


def _friendly_name(exe_path: Path) -> str:
    stem = exe_path.stem.strip()
    if not stem:
        return exe_path.name
    return stem[0].upper() + stem[1:] if stem.islower() else stem


def enum_visible_window_titles() -> dict[int, str]:
    """Return mapping of PID -> first non-empty visible top-level window title."""
    titles: dict[int, str] = {}
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
    except (AttributeError, OSError):
        return titles

    enum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [enum_proc, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.IsWindowVisible.restype = wintypes.BOOL
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.restype = ctypes.c_int
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD

    def callback(hwnd: int, _lparam: int) -> bool:
        if not user32.IsWindowVisible(hwnd):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value.strip()
        if not title:
            return True
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value and pid.value not in titles:
            titles[int(pid.value)] = title
        return True

    user32.EnumWindows(enum_proc(callback), 0)
    return titles


def group_processes(
    records: Iterable[tuple[int, str | None]],
    window_titles: dict[int, str],
    *,
    current_pid: int | None = None,
) -> list[RunningProgram]:
    grouped: dict[str, dict] = {}
    frozen_exe = os.path.normcase(str(Path(sys.executable).resolve())) if getattr(sys, "frozen", False) else None

    for pid, raw_exe in records:
        if not raw_exe or not raw_exe.lower().endswith(".exe"):
            continue
        if current_pid is not None and pid == current_pid:
            continue
        norm_key = os.path.normcase(raw_exe)
        if frozen_exe and norm_key == frozen_exe:
            continue
        exe_path = Path(raw_exe)
        if exe_path.name.casefold() == "bypassway.exe":
            continue

        entry = grouped.get(norm_key)
        if entry is None:
            entry = {
                "name": _friendly_name(exe_path),
                "executable": exe_path.name,
                "path": str(exe_path),
                "window_title": "",
                "pids": set(),
            }
            grouped[norm_key] = entry

        entry["pids"].add(int(pid))
        title = window_titles.get(int(pid), "")
        if title and not entry["window_title"]:
            entry["window_title"] = title

    result = [
        RunningProgram(
            name=item["name"],
            executable=item["executable"],
            path=item["path"],
            window_title=item["window_title"],
            pid_count=len(item["pids"]),
            has_window=bool(item["window_title"]),
        )
        for item in grouped.values()
    ]
    return sorted(
        result,
        key=lambda prog: (not prog.has_window, prog.name.casefold(), prog.path.casefold()),
    )


def list_running_programs(
    *,
    title_provider: Callable[[], dict[int, str]] = enum_visible_window_titles,
) -> list[RunningProgram]:
    titles = title_provider()
    records: list[tuple[int, str | None]] = []
    for proc in psutil.process_iter(["pid", "exe"]):
        try:
            info = proc.info
            pid = info.get("pid")
            exe = info.get("exe")
            if pid is not None and exe:
                records.append((int(pid), str(exe)))
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    return group_processes(records, titles, current_pid=os.getpid())
