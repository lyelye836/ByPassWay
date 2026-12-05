from __future__ import annotations

from pathlib import Path
import sys
import threading

from bypassway import main as main_mod


def test_install_crash_handlers_writes_crash_log(tmp_path: Path) -> None:
    orig_sys_hook = sys.excepthook
    orig_thread_hook = threading.excepthook
    try:
        main_mod._install_crash_handlers(tmp_path)
        try:
            raise RuntimeError("boom-main")
        except RuntimeError as exc:
            sys.excepthook(type(exc), exc, exc.__traceback__)

        args = threading.ExceptHookArgs((RuntimeError, RuntimeError("boom-thread"), None, threading.current_thread()))
        threading.excepthook(args)

        crash_log = tmp_path / "crash.log"
        assert crash_log.is_file()
        text = crash_log.read_text(encoding="utf-8")
        assert "boom-main" in text
        assert "boom-thread" in text
    finally:
        sys.excepthook = orig_sys_hook
        threading.excepthook = orig_thread_hook
