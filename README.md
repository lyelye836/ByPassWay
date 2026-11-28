# BypassWay

Desktop utility for Windows to route selected websites and applications directly through your regular internet connection while a VPN remains active.

> **Project status:** early development (`v0.1.0`). The project structure, `pywebview` desktop shell, and local JSON configuration persistence are in place. System routing, DNS refresh, WinDivert packet routing, system tray, and autostart are planned in upcoming stages.

## Features

### Implemented (`v0.1.0`)
- Desktop window powered by `pywebview` (Microsoft Edge WebView2) with light and dark themes
- Websites rule management: domain validation/normalization (including IDN), route selection (`direct` / `vpn`), rule toggling, and built-in recommended sites list
- Applications rule management: `.exe` file picker, path validation, route selection, and deduplication
- Activity log with level filtering (`action`, `warn`, `error`) and native file export
- Persistent settings stored atomically in `%LOCALAPPDATA%\BypassWay\config.json`

### Roadmap
- Physical gateway / VPN interface detection and DNS IPv4 resolution with periodic refresh
- Host-route management (`/32`) for direct website traffic with automatic cleanup on exit
- Application-level split tunneling via WinDivert and running process picker
- System tray integration (`pystray`), single-instance handling, UAC elevation, and Windows Task Scheduler autostart
- Standalone PyInstaller builds

## Requirements

- Windows 10 or Windows 11 with Microsoft Edge WebView2 Runtime
- Python 3.11 or newer

## Getting Started

```powershell
git clone https://github.com/lyelye625/ByPassWay.git
cd ByPassWay
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m bypassway.main
```

## Running Tests

```powershell
pytest -v
```

## Project Structure

```text
├── assets/                  # Application icons (.ico / .png)
├── src/bypassway/
│   ├── main.py              # Application entry point
│   ├── bridge.py            # Python API exposed to pywebview
│   ├── config.py            # State persistence and validation
│   └── ui/                  # WebView frontend (HTML, CSS, JS)
├── tests/                   # Unit tests
├── pyproject.toml
├── LICENSE
└── THIRD_PARTY_NOTICES.md
```

## License

Licensed under the [MIT License](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party library information.
