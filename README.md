# BypassWay

## Русский

Десктопная утилита для Windows, позволяющая направлять выбранные сайты и приложения напрямую через обычное интернет-подключение, пока VPN остаётся включённым.

> **Статус проекта:** ранняя разработка (`v0.1.0`). Каркас проекта, окно на `pywebview`, локальное сохранение конфигурации, определение физического шлюза/VPN, DNS-резолв IPv4, управление маршрутами сайтов и маршрутизация приложений через WinDivert уже реализованы. Системный трей, UAC-перезапуск, автозапуск и готовые сборки запланированы на следующие этапы.

### Возможности

#### Реализовано (`v0.1.0`)
- Десктопный интерфейс на базе `pywebview` (Microsoft Edge WebView2) со светлой и тёмной темой
- Определение активного физического адаптера/шлюза и VPN-интерфейса через Windows IP Helper API
- Управление правилами для сайтов: валидация и нормализация доменов (включая IDN), DNS-резолв публичных IPv4-адресов, добавление и удаление временных маршрутов `/32` через обычный шлюз с автоматической очисткой при выходе, встроенный список рекомендуемых сайтов
- Фоновое автообновление DNS по настраиваемому интервалу и ручное обновление по кнопке
- Управление правилами для приложений: выбор `.exe` или выбор из списка запущенных программ (с группировкой процессов и поиском по названию/окну), перенаправление TCP/UDP-трафика в процессе через PyDivert / WinDivert с подменой адреса отправителя, сброс существующих TCP-соединений через VPN при включении правила
- Журнал событий с фильтрацией (`Действия`, `Предупреждения`, `Ошибки`) и экспортом через системный диалог сохранения
- Атомарное хранение настроек в `%LOCALAPPDATA%\BypassWay\config.json`

#### Дорожная карта
- Интеграция с системным треем (`pystray`), защита от повторного запуска, запрос прав администратора (UAC) и автозапуск через Планировщик заданий Windows
- Готовые сборки в `.exe` через PyInstaller

### Требования

- Windows 10 или Windows 11 с Microsoft Edge WebView2 Runtime
- Python 3.11 или новее
- Права администратора требуются для изменения системных маршрутов Windows и запуска драйвера WinDivert

### Совместимость с VPN

- **С чем работает:** VPN-клиенты с виртуальным сетевым адаптером (OpenVPN, TAP, TUN, Wintun), которые не блокируют прямой трафик на физический шлюз.
- **Kill Switch:** должен быть **выключен** (или настроен на разрешение прямого трафика) — строгий Kill Switch блокирует любые соединения мимо VPN-туннеля (в том числе профиль `0.0.0.0/0` в WireGuard для Windows).
- **Ограничения:** браузерные расширения-VPN и клиенты в режиме только системного HTTP/SOCKS5-прокси (без TUN-адаптера) не перенаправляются на уровне маршрутов или WinDivert.

### Быстрый старт

```powershell
git clone https://github.com/lyelye625/ByPassWay.git
cd ByPassWay
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m bypassway.main
```

### Запуск тестов

```powershell
pytest -v
```

### Структура проекта

```text
├── assets/                   # Иконки приложения (.ico / .png)
├── src/bypassway/
│   ├── main.py               # Точка входа приложения
│   ├── bridge.py             # Python API для pywebview
│   ├── config.py             # Хранение состояния и валидация
│   ├── network.py            # Определение сети (iphlpapi) и DNS-резолв IPv4
│   ├── routes.py             # Управление маршрутами /32 и планировщик DNS
│   ├── processes.py          # Список запущенных приложений и заголовков окон
│   ├── packet_engine.py      # Маршрутизация приложений через PyDivert / WinDivert
│   └── ui/                   # Интерфейс WebView (HTML, CSS, JS)
├── tests/                    # Модульные тесты
├── pyproject.toml
├── LICENSE
├── LICENSE-LGPL-3.0.txt
├── LICENSE-PSUTIL-BSD-3.txt
└── THIRD_PARTY_NOTICES.md
```

### Лицензия

Распространяется по лицензии [MIT](LICENSE). Информация о сторонних библиотеках (включая PyDivert / WinDivert под LGPL-3.0 и psutil под BSD-3-Clause) приведена в [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## English

Desktop utility for Windows to route selected websites and applications directly through your regular internet connection while a VPN remains active.

> **Project status:** early development (`v0.1.0`). The project structure, `pywebview` desktop shell, local JSON configuration persistence, physical gateway/VPN detection, IPv4 DNS resolution, website route management, and WinDivert application routing are in place. System tray, UAC elevation, autostart, and standalone builds are planned in upcoming stages.

### Features

#### Implemented (`v0.1.0`)
- Desktop window powered by `pywebview` (Microsoft Edge WebView2) with light and dark themes
- Active physical adapter/gateway and VPN interface detection via Windows IP Helper API
- Websites rule management: domain validation/normalization (including IDN), public IPv4 DNS resolution, non-persistent `/32` host-route creation/removal through the regular gateway with automatic cleanup on exit, and built-in recommended sites list
- Periodic background DNS auto-refresh with configurable interval and manual refresh action
- Applications rule management: `.exe` file picker or running applications picker (grouped by executable with window title search), in-process TCP/UDP split tunneling via PyDivert / WinDivert with source-address translation, and reset of existing VPN TCP connections on rule activation
- Activity log with level filtering (`action`, `warn`, `error`) and native file export
- Atomic settings persistence in `%LOCALAPPDATA%\BypassWay\config.json`

#### Roadmap
- System tray integration (`pystray`), single-instance handling, UAC elevation, and Windows Task Scheduler autostart
- Standalone PyInstaller builds

### Requirements

- Windows 10 or Windows 11 with Microsoft Edge WebView2 Runtime
- Python 3.11 or newer
- Administrator privileges are required to modify Windows routing table entries and load the WinDivert driver

### VPN Compatibility

- **Supported setups:** VPN clients using a virtual network adapter (OpenVPN, TAP, TUN, Wintun) that allow direct traffic to the physical gateway.
- **Kill Switch:** must be **disabled** (or configured to allow direct traffic) — a strict firewall Kill Switch blocks all connections outside the VPN tunnel (including full-tunnel `0.0.0.0/0` profiles in WireGuard for Windows).
- **Limitations:** browser VPN extensions and proxy-only clients (system HTTP/SOCKS5 proxy without a TUN adapter) cannot be bypassed via host routes or WinDivert.

### Getting Started

```powershell
git clone https://github.com/lyelye625/ByPassWay.git
cd ByPassWay
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m bypassway.main
```

### Running Tests

```powershell
pytest -v
```

### Project Structure

```text
├── assets/                   # Application icons (.ico / .png)
├── src/bypassway/
│   ├── main.py               # Application entry point
│   ├── bridge.py             # Python API exposed to pywebview
│   ├── config.py             # State persistence and validation
│   ├── network.py            # Network detection (iphlpapi) and IPv4 DNS resolution
│   ├── routes.py             # Host-route (/32) management and DNS refresh scheduler
│   ├── processes.py          # Running applications and window title enumeration
│   ├── packet_engine.py      # Application routing via PyDivert / WinDivert
│   └── ui/                   # WebView frontend (HTML, CSS, JS)
├── tests/                    # Unit tests
├── pyproject.toml
├── LICENSE
├── LICENSE-LGPL-3.0.txt
├── LICENSE-PSUTIL-BSD-3.txt
└── THIRD_PARTY_NOTICES.md
```

### License

Licensed under the [MIT License](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party library details (including PyDivert / WinDivert under LGPL-3.0 and psutil under BSD-3-Clause).
