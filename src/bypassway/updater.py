from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
from typing import Callable, Literal
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from bypassway.system import _autostart_staging_dir, _secure_staging_dir, is_admin

GITHUB_REPO = "lyelye836/ByPassWay"
RELEASES_LATEST_URL = f"https://github.com/{GITHUB_REPO}/releases/latest"
RELEASE_DOWNLOAD_BASE = f"https://github.com/{GITHUB_REPO}/releases/download"

_ALLOWED_UPDATE_HOSTS = frozenset(
    {
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
_MAX_METADATA_BYTES = 262_144
_MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?$")
_TAG_IN_URL_RE = re.compile(r"/releases/tag/(v?\d+\.\d+\.\d+(?:\.\d+)?)(?:[/?#]|$)")
_SHA256_LINE_RE = re.compile(r"^([a-fA-F0-9]{64})\s+\*?(.+?)\s*$")

InstallMode = Literal["installed", "portable", "singlefile", "source"]


@dataclass(frozen=True)
class UpdateInfo:
    current_version: str
    latest_version: str
    tag: str
    available: bool
    install_mode: InstallMode
    release_url: str
    asset_name: str | None = None
    asset_url: str | None = None
    asset_sha256: str | None = None
    notes: str = ""
    can_auto_install: bool = False


def parse_version(raw: str) -> tuple[int, int, int, int]:
    """Parse a strict X.Y.Z or X.Y.Z.W semantic version tuple."""
    match = _SEMVER_RE.match(str(raw).strip())
    if not match:
        raise ValueError(f"Некорректный формат версии: {raw}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3)), int(match.group(4) or 0)


def clean_version(raw: str) -> str:
    """Return a validated version string without a leading v."""
    text = str(raw).strip()
    if not _SEMVER_RE.match(text):
        raise ValueError(f"Некорректный формат версии: {raw}")
    return text[1:] if text.startswith("v") else text


def is_newer_version(latest: str, current: str) -> bool:
    return parse_version(latest) > parse_version(current)


def detect_install_mode(
    *,
    frozen: bool | None = None,
    executable: str | Path | None = None,
) -> InstallMode:
    """Detect how BypassWay is installed so the updater picks the matching release asset."""
    is_frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    if not is_frozen:
        return "source"
    exe_path = Path(executable or sys.executable).resolve(strict=False)
    app_dir = exe_path.parent
    if (app_dir / "unins000.exe").is_file():
        return "installed"
    if (app_dir / "_internal").is_dir():
        return "portable"
    return "singlefile"


def asset_name_for_mode(version: str, install_mode: InstallMode) -> str | None:
    ver = version.lstrip("v")
    if install_mode == "installed":
        return f"BypassWay-v{ver}-windows-setup.exe"
    if install_mode == "portable":
        return f"BypassWay-v{ver}-windows-portable.zip"
    if install_mode == "singlefile":
        return f"BypassWay-v{ver}-windows-single-file.zip"
    return None


def parse_sha256sums(text: str) -> dict[str, str]:
    """Parse SHA256SUMS.txt into {filename: lowercase_sha256}."""
    sums: dict[str, str] = {}
    for line in text.splitlines():
        match = _SHA256_LINE_RE.match(line.strip())
        if not match:
            continue
        digest, filename = match.group(1).lower(), match.group(2).strip()
        sums[Path(filename).name] = digest
    return sums


def validate_update_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Небезопасная схема URL обновления: {url}")
    host = (parsed.hostname or "").lower().rstrip(".")
    if host not in _ALLOWED_UPDATE_HOSTS:
        raise ValueError(f"Недоверенный хост обновления: {host}")
    return url.strip()


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_update_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _build_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _SafeRedirectHandler(),
    )


def _http_get_text(url: str, *, timeout: float = 8.0, opener: urllib.request.OpenerDirector | None = None) -> tuple[str, str]:
    validate_update_url(url)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "BypassWay-Updater/1.0",
            "Accept": "*/*",
        },
        method="GET",
    )
    active_opener = opener or _build_opener()
    with active_opener.open(req, timeout=timeout) as resp:
        final_url = resp.geturl()
        validate_update_url(final_url)
        data = resp.read(_MAX_METADATA_BYTES)
        return final_url, data.decode("utf-8", errors="replace")


def _extract_tag_from_url(url: str) -> str | None:
    match = _TAG_IN_URL_RE.search(url)
    return match.group(1) if match else None


def check_for_update(
    current_version: str,
    *,
    install_mode: InstallMode | None = None,
    timeout: float = 8.0,
    http_get: Callable[[str, float], tuple[str, str]] | None = None,
    admin_check: Callable[[], bool] | None = None,
) -> UpdateInfo:
    """Check GitHub Releases without using rate-limited api.github.com."""
    mode = install_mode or detect_install_mode()
    cur_clean = clean_version(current_version)
    getter = http_get or (lambda u, t: _http_get_text(u, timeout=t))

    final_url, _ = getter(RELEASES_LATEST_URL, timeout)
    tag = _extract_tag_from_url(final_url)
    if not tag:
        raise ValueError("Не удалось определить последнюю версию на GitHub Releases")

    latest_clean = clean_version(tag)
    if not is_newer_version(latest_clean, cur_clean):
        return UpdateInfo(
            current_version=cur_clean,
            latest_version=latest_clean,
            tag=tag,
            available=False,
            install_mode=mode,
            release_url=final_url,
            can_auto_install=False,
        )

    sums_url = f"{RELEASE_DOWNLOAD_BASE}/{tag}/SHA256SUMS.txt"
    _, sums_text = getter(sums_url, timeout)
    checksums = parse_sha256sums(sums_text)

    notes = ""
    meta_url = f"{RELEASE_DOWNLOAD_BASE}/{tag}/update.json"
    try:
        _, meta_text = getter(meta_url, min(timeout, 5.0))
        meta = json.loads(meta_text)
        if isinstance(meta, dict) and isinstance(meta.get("notes"), str):
            notes = meta["notes"].strip()[:600]
    except Exception:
        pass

    asset_name = asset_name_for_mode(latest_clean, mode)
    expected_sha = checksums.get(asset_name) if asset_name else None
    asset_url = f"{RELEASE_DOWNLOAD_BASE}/{tag}/{asset_name}" if asset_name else None
    can_auto = bool(mode != "source" and asset_name and asset_url and expected_sha)
    # The installed Setup elevates via UAC. Auto-launching it from a non-admin,
    # user-writable staging dir would let a same-user process swap the installer
    # between the SHA-256 check and launch (TOCTOU). Only elevated runs (whose
    # staging dir is ACL-protected, see _create_update_staging_dir) may auto-install.
    if can_auto and mode == "installed" and not (admin_check or is_admin)():
        can_auto = False

    return UpdateInfo(
        current_version=cur_clean,
        latest_version=latest_clean,
        tag=tag,
        available=True,
        install_mode=mode,
        release_url=final_url,
        asset_name=asset_name,
        asset_url=asset_url,
        asset_sha256=expected_sha,
        notes=notes,
        can_auto_install=can_auto,
    )


def _create_update_staging_dir(*, staging_parent: Path | None = None, data_dir: Path | None = None) -> Path:
    if staging_parent is not None:
        staging_parent.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix="BypassWay-update-", dir=str(staging_parent)))
    if is_admin():
        parent = _autostart_staging_dir()
        parent.mkdir(parents=True, exist_ok=True)
        run_dir = Path(tempfile.mkdtemp(prefix="BypassWay-update-", dir=str(parent)))
        try:
            _secure_staging_dir(run_dir)
        except Exception:
            shutil.rmtree(run_dir, ignore_errors=True)
            raise
        return run_dir
    base = (data_dir or Path(tempfile.gettempdir())) / "updates"
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="BypassWay-update-", dir=str(base)))


def download_and_verify(
    info: UpdateInfo,
    *,
    progress_cb: Callable[[int], None] | None = None,
    timeout: float = 30.0,
    staging_parent: Path | None = None,
    data_dir: Path | None = None,
    opener: urllib.request.OpenerDirector | None = None,
) -> Path:
    """Download the release asset to a staging directory and strictly verify its SHA-256."""
    if not info.asset_url or not info.asset_name or not info.asset_sha256:
        raise ValueError("Недостаточно данных релиза для автоматической загрузки")
    validate_update_url(info.asset_url)

    run_dir = _create_update_staging_dir(staging_parent=staging_parent, data_dir=data_dir)
    target_path = run_dir / Path(info.asset_name).name

    req = urllib.request.Request(
        info.asset_url,
        headers={"User-Agent": "BypassWay-Updater/1.0", "Accept": "*/*"},
        method="GET",
    )
    active_opener = opener or _build_opener()
    hasher = hashlib.sha256()
    total_read = 0
    last_pct = -1

    try:
        with active_opener.open(req, timeout=timeout) as resp:
            validate_update_url(resp.geturl())
            raw_len = resp.headers.get("Content-Length")
            expected_size = int(raw_len) if raw_len and raw_len.isdigit() else 0
            if expected_size > _MAX_DOWNLOAD_BYTES:
                raise ValueError("Размер файла обновления превышает допустимый лимит")

            with target_path.open("wb") as fh:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > _MAX_DOWNLOAD_BYTES:
                        raise ValueError("Размер файла обновления превышает допустимый лимит")
                    fh.write(chunk)
                    hasher.update(chunk)
                    if progress_cb is not None and expected_size > 0:
                        pct = min(99, int(total_read * 100 / expected_size))
                        if pct >= last_pct + 2:
                            last_pct = pct
                            progress_cb(pct)

        actual_sha = hasher.hexdigest().lower()
        if not hmac.compare_digest(actual_sha, info.asset_sha256.lower()):
            raise ValueError("Контрольная сумма SHA-256 загруженного обновления не совпадает")

        if progress_cb is not None:
            progress_cb(100)
        return target_path
    except Exception:
        shutil.rmtree(run_dir, ignore_errors=True)
        raise


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            member_target = (dest_dir / member.filename).resolve()
            try:
                member_target.relative_to(dest_resolved)
            except ValueError as exc:
                raise ValueError(f"Небезопасный путь внутри архива обновления: {member.filename}") from exc
        zf.extractall(dest_dir)


def _powershell_exe() -> str:
    sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
    return str(Path(sys_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _is_dir_writable(directory: Path) -> bool:
    try:
        fd, name = tempfile.mkstemp(prefix=".bw-write-", dir=str(directory))
        os.close(fd)
        Path(name).unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _update_launch_log(message: str) -> None:
    try:
        path = Path(tempfile.gettempdir()) / "BypassWay-update-launch.log"
        with path.open("a", encoding="utf-8") as handle:
            handle.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {message}\n")
    except OSError:
        pass


def _shell_execute_open(path: str, parameters: str, workdir: str) -> int:
    import ctypes

    return int(ctypes.windll.shell32.ShellExecuteW(None, "open", path, parameters, workdir, 0))


_JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800
_JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK = 0x00001000
_JOB_NOT_IN_JOB = -1


def _job_limit_flags() -> int | None:
    """Return LimitFlags of the current job, _JOB_NOT_IN_JOB if confirmed not in a job,
    or None when the job status could not be determined."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
        kernel32.IsProcessInJob.restype = wintypes.BOOL
        in_job = wintypes.BOOL()
        if not kernel32.IsProcessInJob(kernel32.GetCurrentProcess(), None, ctypes.byref(in_job)):
            return None
        if not in_job.value:
            return _JOB_NOT_IN_JOB

        class _BasicLimitInformation(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _IoCounters(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_ulonglong),
                ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong),
                ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong),
                ("OtherTransferCount", ctypes.c_ulonglong),
            ]

        class _ExtendedLimitInformation(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BasicLimitInformation),
                ("IoInfo", _IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32.QueryInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryInformationJobObject.restype = wintypes.BOOL
        info = _ExtendedLimitInformation()
        returned = wintypes.DWORD(0)
        if not kernel32.QueryInformationJobObject(
            None, 9, ctypes.byref(info), ctypes.sizeof(info), ctypes.byref(returned)
        ):
            return None
        return int(info.BasicLimitInformation.LimitFlags)
    except (AttributeError, OSError, ValueError):
        return None


def _job_flags_allow_breakaway(flags: int | None) -> bool:
    """True only when confirmed safe: not in a job, or the job permits breakaway."""
    if flags is None:
        return False
    if flags == _JOB_NOT_IN_JOB:
        return True
    return bool(flags & (_JOB_OBJECT_LIMIT_BREAKAWAY_OK | _JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK))


def _encode_powershell(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def _launch_installed_helper_via_wmi(
    script_text: str,
    *,
    powershell_exe: str | None = None,
    runner: Callable[..., object] | None = None,
) -> None:
    """Launch the detached helper through WMI so it survives a restrictive job object."""
    ps_exe = powershell_exe or _powershell_exe()
    helper_encoded = _encode_powershell(script_text)
    helper_cmd = (
        f'"{ps_exe}" -NoProfile -NonInteractive -WindowStyle Hidden '
        f"-ExecutionPolicy Bypass -EncodedCommand {helper_encoded}"
    )
    escaped = helper_cmd.replace("'", "''")
    outer = (
        "$ErrorActionPreference = 'Stop'; "
        f"$cmd = '{escaped}'; "
        "$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd }; "
        'if ($null -eq $r -or $r.ReturnValue -ne 0) { throw "Win32_Process.Create failed: $($r.ReturnValue)" }'
    )
    command = [
        ps_exe,
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        _encode_powershell(outer),
    ]
    run = runner or subprocess.run
    try:
        result = run(
            command,
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise OSError(f"WMI launcher failed: {exc}") from exc
    if getattr(result, "returncode", 1) != 0:
        detail = (getattr(result, "stderr", "") or getattr(result, "stdout", "") or "").strip()
        raise OSError(f"WMI launcher failed: {detail or 'unknown error'}")


def launch_update(
    artifact_path: Path,
    install_mode: InstallMode,
    *,
    current_exe: Path | None = None,
    pid: int | None = None,
    popen: Callable[..., object] = subprocess.Popen,
    shell_execute: Callable[[str, str, str], int] | None = None,
    job_limit_flags: Callable[[], int | None] | None = None,
    wmi_launcher: Callable[[str], None] | None = None,
) -> None:
    """Launch the verified installer or detached replacement helper for the current install mode."""
    # DETACHED_PROCESS must NOT be set here: powershell.exe started with
    # DETACHED_PROCESS (and no inherited console) exits immediately without
    # running the -File script, so the update helper silently does nothing.
    # CREATE_NO_WINDOW gives it a windowless console that works with -File.
    creation_flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    exe_path = (current_exe or Path(sys.executable)).resolve(strict=False)
    cur_pid = os.getpid() if pid is None else pid

    if install_mode == "installed":
        args = ["/SP-", "/SILENT", "/NORESTART", "/CLOSEAPPLICATIONS"]
        base_flags = creation_flags | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        breakaway = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)

        # A detached helper waits for this process to exit before starting Setup, so
        # Setup never races the still-alive app. CREATE_BREAKAWAY_FROM_JOB keeps the
        # helper alive if BypassWay runs inside a job object.
        run_dir = artifact_path.parent
        script_path = run_dir / "apply_installer.ps1"
        script_text = "\n".join(
            [
                "$ErrorActionPreference = 'Stop'",
                f"$targetPid = {int(cur_pid)}",
                "for ($i = 0; $i -lt 120; $i++) {",
                "    if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) { break }",
                "    Start-Sleep -Milliseconds 250",
                "}",
                "Start-Sleep -Milliseconds 800",
                f"Start-Process -FilePath {_ps_quote(str(artifact_path))} -ArgumentList '/SP- /SILENT /NORESTART /CLOSEAPPLICATIONS' -Wait",
                f"Remove-Item -LiteralPath {_ps_quote(str(run_dir))} -Recurse -Force -ErrorAction SilentlyContinue",
            ]
        )
        job_flags = (job_limit_flags or _job_limit_flags)()
        if job_flags is None:
            # Unknown job status: fail closed. Breakaway launches (helper/direct with
            # CREATE_BREAKAWAY_FROM_JOB) are still safe attempts; ShellExecute/startfile
            # and a plain child are not allowed because they may die with the app.
            in_job = True
            allows_breakaway = True
        else:
            in_job = job_flags != _JOB_NOT_IN_JOB
            allows_breakaway = _job_flags_allow_breakaway(job_flags)
        if allows_breakaway:
            try:
                script_path.write_text(script_text, encoding="utf-8-sig")
                popen(
                    [
                        _powershell_exe(),
                        "-NoProfile",
                        "-NonInteractive",
                        "-WindowStyle",
                        "Hidden",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(script_path),
                    ],
                    close_fds=True,
                    creationflags=base_flags | breakaway,
                )
                _update_launch_log(f"Started installer helper with breakaway: {script_path}")
                return
            except OSError as exc:
                _update_launch_log(f"Installer helper launch failed: {exc}; trying WMI launch")
        else:
            _update_launch_log("Current Windows job forbids breakaway; trying WMI launch")

        # WMI creates the helper outside our job object; a plain child (or a
        # ShellExecute child) would be killed when the job closes with BypassWay.
        wmi = wmi_launcher or _launch_installed_helper_via_wmi
        try:
            wmi(script_text)
            _update_launch_log("Started installer helper via WMI")
            return
        except OSError as exc:
            _update_launch_log(f"WMI installer launch failed: {exc}")

        if in_job:
            # Any child started inside a job must explicitly break away; ShellExecute
            # and a plain Popen cannot do that and may die together with BypassWay.
            if allows_breakaway:
                try:
                    popen([str(artifact_path), *args], close_fds=True, creationflags=base_flags | breakaway)
                    _update_launch_log(f"Started installer directly with breakaway: {artifact_path}")
                    return
                except OSError as exc:
                    _update_launch_log(f"Direct installer launch with breakaway failed: {exc}")
            raise OSError(
                "Не удалось запустить установщик обновления: приложение работает в задании Windows "
                "(Job Object), которое может завершить дочерние процессы. Закройте BypassWay и "
                "установите обновление вручную."
            )

        try:
            popen([str(artifact_path), *args], close_fds=True, creationflags=base_flags)
            _update_launch_log(f"Started installer directly: {artifact_path}")
            return
        except OSError as exc:
            _update_launch_log(f"Direct installer launch failed: {exc}")

        parameters = subprocess.list2cmdline(args)
        try:
            code = (shell_execute or _shell_execute_open)(
                str(artifact_path), parameters, str(artifact_path.parent)
            )
        except Exception as exc:
            code = 0
            _update_launch_log(f"ShellExecute failed: {exc}")
        if code > 32:
            _update_launch_log(f"Started installer via shell: {artifact_path}")
            return
        _update_launch_log(f"ShellExecute returned {code}; opening visible installer")
        try:
            os.startfile(str(artifact_path))
        except OSError as exc:
            _update_launch_log(f"Visible installer launch failed: {exc}")
            raise OSError(f"Не удалось запустить установщик обновления: {exc}") from exc
        return

    if install_mode not in {"portable", "singlefile"}:
        raise ValueError("Автоматическая установка недоступна при запуске из исходного кода")

    target_dir = exe_path.parent
    if not _is_dir_writable(target_dir):
        raise PermissionError(f"Нет прав на запись в каталог приложения: {target_dir}")

    run_dir = artifact_path.parent
    extract_dir = run_dir / "extracted"
    extract_dir.mkdir(parents=True, exist_ok=True)
    _safe_extract_zip(artifact_path, extract_dir)

    candidates = list(extract_dir.rglob("BypassWay.exe"))
    if not candidates:
        raise ValueError("В архиве обновления не найден BypassWay.exe")
    new_exe = candidates[0]
    src_root = new_exe.parent

    script_path = run_dir / "apply_update.ps1"
    if install_mode == "singlefile":
        copy_block = f"Copy-Item -LiteralPath {_ps_quote(str(new_exe))} -Destination {_ps_quote(str(exe_path))} -Force"
    else:
        copy_block = f"Copy-Item -Path (Join-Path {_ps_quote(str(src_root))} '*') -Destination {_ps_quote(str(target_dir))} -Recurse -Force"

    script_text = "\n".join(
        [
            "$ErrorActionPreference = 'Stop'",
            f"$targetPid = {int(cur_pid)}",
            "for ($i = 0; $i -lt 120; $i++) {",
            "    if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) { break }",
            "    Start-Sleep -Milliseconds 250",
            "}",
            "Start-Sleep -Milliseconds 300",
            copy_block,
            f"Start-Process -FilePath {_ps_quote(str(exe_path))} -WorkingDirectory {_ps_quote(str(target_dir))}",
            f"Remove-Item -LiteralPath {_ps_quote(str(run_dir))} -Recurse -Force -ErrorAction SilentlyContinue",
        ]
    )
    script_path.write_text(script_text, encoding="utf-8-sig")

    helper_cmd = [
        _powershell_exe(),
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script_path),
    ]
    helper_flags = creation_flags | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    breakaway = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)
    try:
        popen(helper_cmd, close_fds=True, creationflags=helper_flags | breakaway)
    except OSError as exc:
        _update_launch_log(f"Breakaway helper launch failed: {exc}; retrying without breakaway")
        popen(helper_cmd, close_fds=True, creationflags=helper_flags)
    _update_launch_log(f"Started {install_mode} update helper: {script_path}")


class UpdateCheckerWorker:
    """Periodic background worker that checks for new GitHub Releases."""

    def __init__(
        self,
        is_enabled: Callable[[], bool],
        on_check: Callable[[], None],
        *,
        initial_delay_sec: float = 10.0,
        interval_sec: float = 21600.0,
    ) -> None:
        self._is_enabled = is_enabled
        self._on_check = on_check
        self._initial_delay_sec = max(0.0, float(initial_delay_sec))
        self._interval_sec = max(1.0, float(interval_sec))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run_loop, name="BypassWayUpdateWorker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _run_loop(self) -> None:
        if self._stop.wait(timeout=self._initial_delay_sec):
            return
        while not self._stop.is_set():
            try:
                if self._is_enabled():
                    self._on_check()
            except Exception:
                pass
            if self._stop.wait(timeout=self._interval_sec):
                return
