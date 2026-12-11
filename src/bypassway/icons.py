from __future__ import annotations

import base64
from pathlib import Path
import threading

_ICON_CACHE: dict[str, str | None] = {}
_ICON_LOCK = threading.Lock()
_MAX_ICON_CACHE = 256


def icon_data_url(path: str) -> str | None:
    """Return a PNG data URL for an executable's icon, or None when unavailable."""
    try:
        file_path = Path(path)
        stat = file_path.stat()
    except OSError:
        return None

    key = f"{file_path}|{stat.st_mtime_ns}|{stat.st_size}"
    with _ICON_LOCK:
        if key in _ICON_CACHE:
            return _ICON_CACHE[key]

    png = _extract_png(file_path)
    value = f"data:image/png;base64,{base64.b64encode(png).decode('ascii')}" if png else None
    with _ICON_LOCK:
        if len(_ICON_CACHE) >= _MAX_ICON_CACHE:
            _ICON_CACHE.clear()
        _ICON_CACHE[key] = value
    return value


def _extract_png(path: Path) -> bytes | None:
    try:
        import clr  # type: ignore[import-not-found]

        clr.AddReference("System.Drawing")
        from System.Drawing import Icon
        from System.Drawing.Imaging import ImageFormat
        from System.IO import MemoryStream
    except Exception:
        return None

    try:
        icon = Icon.ExtractAssociatedIcon(str(path))
        if icon is None:
            return None
        bitmap = icon.ToBitmap()
        stream = MemoryStream()
        try:
            bitmap.Save(stream, ImageFormat.Png)
            return bytes(stream.ToArray())
        finally:
            stream.Dispose()
            bitmap.Dispose()
            icon.Dispose()
    except Exception:
        # Shell/icon APIs fail for some protected or UWP executables; a fallback glyph is fine.
        return None
