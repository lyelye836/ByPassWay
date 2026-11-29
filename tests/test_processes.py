from __future__ import annotations

from bypassway.processes import group_processes, list_running_programs


def test_group_processes_merges_same_exe_and_sorts_windowed_first() -> None:
    records = [
        (100, r"C:\Windows\System32\svchost.exe"),
        (200, r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        (201, r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        (300, r"C:\Program Files\BypassWay\BypassWay.exe"),
        (999, r"C:\Tools\helper.exe"),
    ]
    titles = {
        200: "BypassWay - Google Chrome",
    }

    grouped = group_processes(records, titles, current_pid=999)
    assert [p.executable for p in grouped] == ["chrome.exe", "svchost.exe"]

    chrome = grouped[0]
    assert chrome.name == "Chrome"
    assert chrome.pid_count == 2
    assert chrome.has_window is True
    assert chrome.window_title == "BypassWay - Google Chrome"

    svchost = grouped[1]
    assert svchost.has_window is False
    assert svchost.pid_count == 1


def test_list_running_programs_live_smoke() -> None:
    programs = list_running_programs(title_provider=lambda: {})
    assert isinstance(programs, list)
    assert len(programs) > 0
    assert all(p.path.lower().endswith(".exe") for p in programs)
