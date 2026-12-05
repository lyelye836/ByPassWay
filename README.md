# BypassWay

![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?style=flat-square&logo=windows)
![Release](https://img.shields.io/github/v/release/lyelye625/ByPassWay?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

Раздельное туннелирование (split tunneling) для Windows с простым интерфейсом.

- **Банки и госуслуги** — открываются с реальным IP без отключения VPN.
- **Игры и локальные сервисы** — идут напрямую без лишнего пинга.
- **Всё остальное** — продолжает работать через ваш VPN как обычно.

![BypassWay UI](docs/screenshot.png)

**[Скачать BypassWay для Windows](https://github.com/lyelye625/ByPassWay/releases/latest)** · [Быстрый старт](#быстрый-старт) · [Возможности](#возможности) · [Совместимость с VPN](#совместимость-с-vpn) · [English](#english)

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

---

## Русский

### Быстрый старт

1. Скачайте установщик `BypassWay-v...-windows-setup.exe` (рекомендуется) или архив `BypassWay-v...-windows-portable.zip` на странице [Releases](https://github.com/lyelye625/ByPassWay/releases/latest) *(также доступен отдельный `BypassWay.exe` single-file, но антивирусы чаще дают на него ложные срабатывания)*.
2. Запустите файл и подтвердите запрос прав администратора (UAC) — они нужны для изменения системных маршрутов Windows и запуска драйвера WinDivert.
3. Добавьте нужный сайт или приложение, включите переключатель — трафик пойдёт напрямую.

### Возможности

- **Сайты и поддомены** — добавление доменов (включая кириллические), режим `*.домен`, автоматический поиск связанных доменов и встроенный список рекомендуемых сайтов.
- **Приложения** — выбор `.exe` или из списка уже запущенных программ (с поиском по названию окна), перенаправление TCP/UDP-трафика в обход VPN и кнопка «Переподключить».
- **Диагностика маршрута** — встроенная проверка DNS, фактического сетевого интерфейса/IP и открытых соединений для любого сайта.
- **Системный трей и автозапуск** — сворачивание в трей с минимальным потреблением памяти и фоновый запуск при старте Windows (`--minimized`).
- **Удобный интерфейс** — светлая и тёмная тема, поиск, а также журнал событий с фильтрацией и экспортом.

<details>
<summary>Как это работает под капотом (технические детали)</summary>

- Десктопный интерфейс на базе `pywebview` (Microsoft Edge WebView2) со светлой и тёмной темой
- Определение активного физического адаптера/шлюза, IPv4/IPv6 и VPN-интерфейса через Windows IP Helper API (`iphlpapi.dll`)
- Правила для сайтов: нормализация доменов (включая IDN), режим поддоменов (`*.домен` через `www.` + пассивный WinDivert DNS-сниффер), привязка и автоматический поиск связанных доменов (CNAME, переадресации HTTP, ресурсы страницы и CSP), объединённый DNS-резолв через шлюз и систему, добавление непостоянных маршрутов `/32` со сбросом существующих VPN TCP-соединений и безопасным откатом только своих маршрутов, отключение HTTP/3 QUIC (UDP:443) для прямых сайтов
- Фоновое автообновление DNS с учётом реального TTL записей и ручное обновление по кнопке
- Диагностика маршрута для любого сайта: проверка системного и шлюзового DNS (IPv4/IPv6), фактический интерфейс/исходный IP, открытые TCP-соединения и обнаружение сторонних `/32` маршрутов
- Правила для приложений: выбор `.exe` или из списка запущенных программ (с группировкой процессов и поиском по окну), перенаправление TCP/UDP (включая фрагменты IPv4) через PyDivert / WinDivert с подсчётом перенаправленных пакетов и сбросом VPN TCP-соединений при включении правила
- Системный трей с контекстным меню («Открыть BypassWay», «Обновить DNS», «Выйти»), фоновым запуском `--minimized` и приостановкой WebView2 (`TrySuspendAsync`) со сжатием рабочей памяти в свёрнутом режиме
- Запрос прав администратора (UAC) при старте, защита от повторного запуска с поднятием открытого окна, выбор поведения при закрытии окна и автозапуск через Планировщик заданий Windows
- Журнал событий с фильтрацией (`Действия`, `Предупреждения`, `Ошибки`) и экспортом через системный диалог сохранения
- Атомарное хранение настроек в `%LOCALAPPDATA%\BypassWay\config.json`

</details>

### Требования

- Windows 10 или Windows 11 с Microsoft Edge WebView2 Runtime
- Права администратора (для управления маршрутами Windows, драйвером WinDivert и автозапуском)
- Python 3.11+ *(только при запуске из исходников или сборке)*

### Совместимость с VPN

- **С чем работает:** VPN-клиенты с виртуальным сетевым адаптером (OpenVPN, TAP, TUN, Wintun), которые не блокируют прямой трафик на физический шлюз.
- **Kill Switch:** должен быть **выключен** (или настроен на разрешение прямого трафика) — строгий Kill Switch блокирует любые соединения мимо VPN-туннеля (в том числе профиль `0.0.0.0/0` в WireGuard для Windows).
- **Ограничения:** браузерные расширения-VPN и клиенты в режиме только системного HTTP/SOCKS5-прокси (без TUN-адаптера) не перенаправляются на уровне маршрутов или WinDivert.
- **Проверено на практике:** тестирование проводилось на VPN **hidemy.name** — всё успешно работало.

### Для разработчиков

**Запуск из исходников:**

```powershell
git clone https://github.com/lyelye625/ByPassWay.git
cd ByPassWay
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m bypassway.main
```

Дополнительные ключи запуска: `--no-elevate` (без UAC-запроса), `--minimized` (старт сразу в трей).

**Сборка `.exe` и запуск тестов:**

```powershell
# Сборка portable (--onedir) и single-file (--onefile) в dist/
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1

# Только portable-сборка
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1 -Target Portable

# Модульные тесты
pytest -v
```

<details>
<summary>Структура проекта</summary>

```text
├── assets/                   # Иконки приложения (.ico / .png)
├── docs/                     # Скриншоты и материалы для документации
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

</details>

### Лицензия

Распространяется по лицензии [MIT](LICENSE). Информация о сторонних библиотеках (включая PyDivert / WinDivert под LGPL-3.0 и psutil под BSD-3-Clause) приведена в [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## English

Split tunneling for Windows with a clean desktop interface.

- **Banking & local services** — open directly with your real IP without turning off your VPN.
- **Games & regional apps** — route directly with no extra VPN latency.
- **Everything else** — keeps going through your VPN as usual.

**[Download BypassWay for Windows](https://github.com/lyelye625/ByPassWay/releases/latest)**

### Quick Start

1. Download the installer `BypassWay-v...-windows-setup.exe` (recommended) or `BypassWay-v...-windows-portable.zip` from [Releases](https://github.com/lyelye625/ByPassWay/releases/latest) *(a standalone single-file `BypassWay.exe` is also provided, though antivirus heuristics flag single-file PyInstaller binaries more often)*.
2. Run the file and accept the administrator prompt (UAC) — required to manage Windows routes and load the WinDivert driver.
3. Add a website or application and toggle it on — its traffic will go directly through your regular connection.

### Features

- **Websites & subdomains** — domain rules (including IDN), `*.domain` mode, automatic discovery of related domains, and a built-in recommended sites list.
- **Applications** — pick an `.exe` or a running app (with window title search), route TCP/UDP traffic outside the VPN, and reconnect active sessions in one click.
- **Route diagnostics** — built-in check for DNS, active network interface/source IP, and open TCP connections for any site.
- **System tray & autostart** — minimize to tray with low idle memory usage and silent startup (`--minimized`).
- **Clean UI** — light and dark themes, search, and a filterable activity log with file export.

<details>
<summary>How it works under the hood (technical details)</summary>

- Desktop window powered by `pywebview` (Microsoft Edge WebView2) with light and dark themes
- Active physical adapter/gateway, IPv4/IPv6, and VPN interface detection via the Windows IP Helper API (`iphlpapi.dll`)
- Websites rule management: domain normalization (including IDN), subdomain mode (`*.domain` via `www.` + passive WinDivert DNS sniffer), linked domains management and related-domain discovery (CNAME, HTTP redirects, page assets, CSP), merged gateway + system DNS resolution, non-persistent `/32` host routes with reset of existing VPN TCP sockets and safe rollback of owned routes only, and optional HTTP/3 QUIC (UDP:443) fallback for direct sites
- Background DNS auto-refresh honoring real record TTL values and manual refresh trigger
- Per-site route diagnostics: system vs. gateway DNS check (IPv4/IPv6), actual OS best interface/source IP probe, open TCP connections view, and detection of external `/32` host routes
- Applications rule management: `.exe` picker or running applications picker (grouped by executable with window title search), TCP/UDP split tunneling (with IPv4 fragment tracking) via PyDivert / WinDivert, per-app routed packet counters, manual reconnect button, and reset of existing VPN TCP connections on activation
- System tray icon with native context menu (Open BypassWay, Refresh DNS, Quit), silent `--minimized` autostart support, and low-resource idle mode when minimized (WebView2 `TrySuspendAsync` + working-set trim)
- UAC administrator elevation, single-instance guard that wakes the running window, configurable close behavior, and Windows Task Scheduler autostart
- Activity log with level filtering (`action`, `warn`, `error`) and native file export
- Atomic settings persistence in `%LOCALAPPDATA%\BypassWay\config.json`

</details>

### Requirements

- Windows 10 or Windows 11 with Microsoft Edge WebView2 Runtime
- Administrator privileges (to modify Windows routing table entries, load the WinDivert driver, and manage Task Scheduler autostart)
- Python 3.11+ *(only when running from source or building)*

### VPN Compatibility

- **Supported setups:** VPN clients using a virtual network adapter (OpenVPN, TAP, TUN, Wintun) that allow direct traffic to the physical gateway.
- **Kill Switch:** must be **disabled** (or configured to allow direct traffic) — a strict firewall Kill Switch blocks all connections outside the VPN tunnel (including full-tunnel `0.0.0.0/0` profiles in WireGuard for Windows).
- **Limitations:** browser VPN extensions and proxy-only clients (system HTTP/SOCKS5 proxy without a TUN adapter) cannot be bypassed via host routes or WinDivert.
- **Tested on:** tested with **hidemy.name** VPN — everything worked successfully.

### For Developers

**Running from source:**

```powershell
git clone https://github.com/lyelye625/ByPassWay.git
cd ByPassWay
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m bypassway.main
```

Optional launch flags: `--no-elevate` (skip automatic UAC prompt), `--minimized` (start hidden in the system tray).

**Building standalone `.exe` & running tests:**

```powershell
# Build portable (--onedir) and single-file (--onefile) archives inside dist/
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1

# Build portable package only
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1 -Target Portable

# Unit tests
pytest -v
```

<details>
<summary>Project Structure</summary>

```text
├── assets/                   # Application icons (.ico / .png)
├── docs/                     # Documentation screenshots and assets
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

</details>

### License

Licensed under the [MIT License](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party library details (including PyDivert / WinDivert under LGPL-3.0 and psutil under BSD-3-Clause).
