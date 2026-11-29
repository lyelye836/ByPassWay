# BypassWay

## Русский

Десктопная утилита для Windows, позволяющая направлять выбранные сайты и приложения напрямую через обычное интернет-подключение, пока VPN остаётся включённым.

### Возможности

- Десктопный интерфейс на базе `pywebview` (Microsoft Edge WebView2) со светлой и тёмной темой
- Определение активного физического адаптера/шлюза, IPv4/IPv6 и VPN-интерфейса через Windows IP Helper API (`iphlpapi.dll`)
- Управление правилами для сайтов: нормализация доменов (включая IDN), режим поддоменов (`*.домен` через `www.` + пассивный WinDivert DNS-сниффер), привязка и автоматический поиск связанных доменов (CNAME, переадресации HTTP, ресурсы страницы и CSP), объединённый DNS-резолв через шлюз и систему, добавление непостоянных маршрутов `/32` со сбросом существующих VPN TCP-соединений и безопасным откатом только своих маршрутов, отключение HTTP/3 QUIC (UDP:443) для прямых сайтов, встроенный список рекомендуемых сайтов
- Фоновое автообновление DNS с учётом реального TTL записей и ручное обновление по кнопке
- Диагностика маршрута для любого сайта: проверка системного и шлюзового DNS (IPv4/IPv6), фактический интерфейс/исходный IP, открытые TCP-соединения и обнаружение сторонних `/32` маршрутов
- Управление правилами для приложений: выбор `.exe` или из списка запущенных программ (с группировкой процессов и поиском по окну), перенаправление TCP/UDP (включая фрагменты IPv4) через PyDivert / WinDivert с подсчётом перенаправленных пакетов, кнопка «Переподключить» и сброс VPN TCP-соединений при включении правила
- Системный трей с контекстным меню («Открыть BypassWay», «Обновить DNS», «Выйти»), фоновым запуском `--minimized` для автозапуска и минимальным потреблением ресурсов в свёрнутом режиме (приостановка WebView2 `TrySuspendAsync` и сжатие рабочей памяти)
- Запрос прав администратора (UAC) при старте, защита от повторного запуска с поднятием открытого окна, выбор поведения при закрытии окна и автозапуск через Планировщик заданий Windows
- Журнал событий с фильтрацией (`Действия`, `Предупреждения`, `Ошибки`) и экспортом через системный диалог сохранения
- Атомарное хранение настроек в `%LOCALAPPDATA%\BypassWay\config.json`

### Требования

- Windows 10 или Windows 11 с Microsoft Edge WebView2 Runtime
- Python 3.11 или новее (для запуска из исходников и сборки)
- Права администратора требуются для изменения системных маршрутов Windows, запуска драйвера WinDivert и настройки автозапуска

### Совместимость с VPN

- **С чем работает:** VPN-клиенты с виртуальным сетевым адаптером (OpenVPN, TAP, TUN, Wintun), которые не блокируют прямой трафик на физический шлюз.
- **Kill Switch:** должен быть **выключен** (или настроен на разрешение прямого трафика) — строгий Kill Switch блокирует любые соединения мимо VPN-туннеля (в том числе профиль `0.0.0.0/0` в WireGuard для Windows).
- **Ограничения:** браузерные расширения-VPN и клиенты в режиме только системного HTTP/SOCKS5-прокси (без TUN-адаптера) не перенаправляются на уровне маршрутов или WinDivert.
- **Проверено на практике:** тестирование проводилось на VPN **hidemy.name** — всё успешно работало.

### Запуск из исходников

```powershell
git clone https://github.com/lyelye625/ByPassWay.git
cd ByPassWay
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m bypassway.main
```

Дополнительные ключи запуска: `--no-elevate` (запуск без UAC-запроса), `--minimized` (старт сразу в системный трей).

### Сборка `.exe`

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

Скрипт соберёт в `dist/` переносимую (`portable`, `--onedir`) и однофайловую (`single-file`, `--onefile`) сборки вместе с драйвером WinDivert и текстами лицензий. Для переносимой версии можно передать `-Target Portable`.

### Запуск тестов

```powershell
pytest -v
```

### Структура проекта

```text
├── assets/                   # Иконки приложения (.ico / .png)
├── scripts/
│   └── build.ps1             # Сборка сборок Windows через PyInstaller
├── src/bypassway/
│   ├── main.py               # Точка входа, окна WebView и жизненный цикл
│   ├── bridge.py             # Python API для pywebview
│   ├── config.py             # Хранение состояния и валидация
│   ├── diagnostics.py        # Диагностика маршрутов IPv4/IPv6 и сокетов
│   ├── discovery.py          # Поиск связанных доменов (CNAME, редиректы, HTML)
│   ├── network.py            # Определение сети (iphlpapi), DNS и сброс TCP
│   ├── routes.py             # Маршруты /32, планировщик по TTL и поддомены
│   ├── processes.py          # Список запущенных приложений и заголовков окон
│   ├── packet_engine.py      # WinDivert: маршрутизация приложений, DNS-сниффер и QUIC fallback
│   ├── system.py             # UAC, single-instance и Task Scheduler автозапуск
│   ├── tray.py               # Иконка в трее и всплывающее окно управления
│   └── ui/                   # Интерфейс WebView (HTML, CSS, JS)
├── tests/                    # Модульные тесты
├── CHANGELOG.md
├── LICENSE
├── LICENSE-LGPL-3.0.txt
├── LICENSE-PSUTIL-BSD-3.txt
├── THIRD_PARTY_NOTICES.md
└── pyproject.toml
```

### Лицензия

Распространяется по лицензии [MIT](LICENSE). Информация о сторонних библиотеках (включая PyDivert / WinDivert под LGPL-3.0 и psutil под BSD-3-Clause) приведена в [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## English

Desktop utility for Windows to route selected websites and applications directly through your regular internet connection while a VPN remains active.

### Features

- Desktop window powered by `pywebview` (Microsoft Edge WebView2) with light and dark themes
- Active physical adapter/gateway, IPv4/IPv6, and VPN interface detection via the Windows IP Helper API (`iphlpapi.dll`)
- Websites rule management: domain normalization (including IDN), subdomain mode (`*.domain` via `www.` + passive WinDivert DNS sniffer), linked domains management and related-domain discovery (CNAME, HTTP redirects, page assets, CSP), merged gateway + system DNS resolution, non-persistent `/32` host routes with reset of existing VPN TCP sockets and safe rollback of owned routes only, optional HTTP/3 QUIC (UDP:443) fallback for direct sites, and a built-in recommended sites list
- Background DNS auto-refresh honoring real record TTL values and manual refresh trigger
- Per-site route diagnostics: system vs. gateway DNS check (IPv4/IPv6), actual OS best interface/source IP probe, open TCP connections view, and detection of external `/32` host routes
- Applications rule management: `.exe` picker or running applications picker (grouped by executable with window title search), TCP/UDP split tunneling (with IPv4 fragment tracking) via PyDivert / WinDivert, per-app routed packet counters, manual reconnect button, and reset of existing VPN TCP connections on activation
- System tray icon with native context menu (Open BypassWay, Refresh DNS, Quit), silent `--minimized` autostart support, and low-resource idle mode when minimized (WebView2 `TrySuspendAsync` + working-set trim)
- UAC administrator elevation, single-instance guard that wakes the running window, configurable close behavior, and Windows Task Scheduler autostart
- Activity log with level filtering (`action`, `warn`, `error`) and native file export
- Atomic settings persistence in `%LOCALAPPDATA%\BypassWay\config.json`

### Requirements

- Windows 10 or Windows 11 with Microsoft Edge WebView2 Runtime
- Python 3.11 or newer (for running from source and building)
- Administrator privileges are required to modify Windows routing table entries, load the WinDivert driver, and manage Task Scheduler autostart

### VPN Compatibility

- **Supported setups:** VPN clients using a virtual network adapter (OpenVPN, TAP, TUN, Wintun) that allow direct traffic to the physical gateway.
- **Kill Switch:** must be **disabled** (or configured to allow direct traffic) — a strict firewall Kill Switch blocks all connections outside the VPN tunnel (including full-tunnel `0.0.0.0/0` profiles in WireGuard for Windows).
- **Limitations:** browser VPN extensions and proxy-only clients (system HTTP/SOCKS5 proxy without a TUN adapter) cannot be bypassed via host routes or WinDivert.
- **Tested on:** tested with **hidemy.name** VPN — everything worked successfully.

### Getting Started

```powershell
git clone https://github.com/lyelye625/ByPassWay.git
cd ByPassWay
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m bypassway.main
```

Optional launch flags: `--no-elevate` (skip automatic UAC prompt), `--minimized` (start hidden in the system tray).

### Building Standalone `.exe`

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

This creates portable (`--onedir`) and single-file (`--onefile`) archives inside `dist/`, bundling the WinDivert driver and license notices. Pass `-Target Portable` to build only the portable package.

### Running Tests

```powershell
pytest -v
```

### Project Structure

```text
├── assets/                   # Application icons (.ico / .png)
├── scripts/
│   └── build.ps1             # PyInstaller Windows build script
├── src/bypassway/
│   ├── main.py               # Entry point, WebView windows, and lifecycle
│   ├── bridge.py             # Python API exposed to pywebview
│   ├── config.py             # State persistence and validation
│   ├── diagnostics.py        # Per-site IPv4/IPv6 route and TCP socket diagnostics
│   ├── discovery.py          # Related domain discovery (CNAME, redirects, page assets)
│   ├── network.py            # Network detection (iphlpapi), DNS, and TCP reset helpers
│   ├── routes.py             # Host-route (/32) manager, subdomain mapping, and TTL scheduler
│   ├── processes.py          # Running applications and window title enumeration
│   ├── packet_engine.py      # WinDivert: app split tunneling, DNS sniffer, and QUIC fallback
│   ├── system.py             # UAC, single-instance guard, and Task Scheduler autostart
│   ├── tray.py               # Tray icon and minimalist flyout menu
│   └── ui/                   # WebView frontend (HTML, CSS, JS)
├── tests/                    # Unit tests
├── CHANGELOG.md
├── LICENSE
├── LICENSE-LGPL-3.0.txt
├── LICENSE-PSUTIL-BSD-3.txt
├── THIRD_PARTY_NOTICES.md
└── pyproject.toml
```

### License

Licensed under the [MIT License](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party library details (including PyDivert / WinDivert under LGPL-3.0 and psutil under BSD-3-Clause).
