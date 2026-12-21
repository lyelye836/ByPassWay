# BypassWay — полное описание проекта и кодовой базы

Дата составления: 2026-12-10  
Версия проекта: 0.1.2 (`src/bypassway/__init__.py`, `pyproject.toml`)  
Лицензия: MIT (сторонние компоненты — см. `THIRD_PARTY_NOTICES.md`)  
Актуальный отчёт аудита: `docs/AUDIT_2026-12-10.md`

---

## 1. Назначение и границы

BypassWay — менеджер раздельного туннелирования (split tunneling) для Windows 10/11.
Пользователь помечает домены (сайты) и `.exe`-приложения как «Напрямую»; их трафик
должен идти через физический адаптер, минуя VPN, а весь остальной трафик продолжает
идти через VPN/default route.

Два независимых механизма:

| Механизм | Что маршрутизирует | Уровень |
|---|---|---|
| Host-маршруты `/32` | домены сайтов и их поддомены | таблица маршрутов Windows (iphlpapi) |
| WinDivert | трафик выбранных процессов | перехват пакетов + SNAT + `/32` per-destination |

Дополнительно: пассивный DNS-сниффер для поддоменов, отключение QUIC (UDP/443) для
прямых сайтов, диагностика маршрута, трей, автозапуск.

Приложение не является VPN-клиентом и не управляет VPN. Оно ожидает, что VPN
устанавливает default route через виртуальный адаптер, а физический шлюз остаётся
доступным. Строгий Kill Switch и proxy-only VPN не поддерживаются (см. README).

---

## 2. Стек и зависимости

- Python `>=3.11`, только Windows.
- `pywebview >=6.0,<7` (Edge WebView2) — окно и JS↔Python мост.
- `pydivert >=4.0` — Python-обёртка WinDivert (LGPL), драйвер `WinDivert64.sys`.
- `psutil >=7.0` — процессы, TCP-соединения, `net_connections`.
- `pytest >=8` — тесты (dev), `pyinstaller >=6` — сборка (build).
- UI — ванильный HTML/CSS/JS без фреймворка и сборщика: `src/bypassway/ui/`.
- Системные API — `ctypes` (`iphlpapi.dll`, `kernel32`, `user32`, `dwmapi`, `shell32`),
  WinForms/.NET через `pythonnet`, поставляемый pywebview.

---

## 3. Структура репозитория

```text
src/bypassway/
  __init__.py          # __version__ = "0.1.2"
  main.py              # entry point: UAC, single instance, окно, lifecycle, crash log (534 стр.)
  bridge.py            # публичный JS API (pywebview js_api), ~40 методов (542 стр.)
  config.py            # JSON-хранилище, санитайзинг, валидация, журнал (494 стр.)
  data/recommended_sites.json  # версионируемый каталог рекомендуемых сайтов (схема v1)
  routes.py            # RouteManager (/32 сайтов) + DnsRefreshWorker (686 стр.)
  network.py           # iphlpapi-снимок, DNS-парсер/клиент, TCP reset, Win32RouteBackend (959 стр.)
  packet_engine.py     # WinDivert: приложения, DNS-сниффер, QUIC fallback (1079 стр.)
  diagnostics.py       # диагностика домена: DNS, лучший интерфейс, конфликты, TCP (298 стр.)
  discovery.py         # поиск связанных доменов: CNAME, redirect, CSP, HTML (301 стр.)
  processes.py         # список запущенных .exe + заголовки окон (141 стр.)
  system.py            # UAC/relaunch, single instance, Task Scheduler (261 стр.)
  tray.py              # NotifyIcon + кастомное WinForms-окно, WebView2 suspend (770 стр.)
  ui/
    index.html         # каркас, titlebar, <dialog id="modal">
    app.js             # состояние, render, все действия, ~990 стр.
    style.css          # темы, layout, компоненты (924 стр.)
tests/                 # 12 файлов, 95 тестов
scripts/build.ps1      # PyInstaller + Inno Setup + SHA256SUMS
scripts/installer.iss  # Inno Setup (x64, admin)
.github/workflows/release.yml  # tag → tests → build → (optional SignPath) → attestation → release
docs/                  # screenshot.png, этот документ, аудит
assets/                # bypassway.ico/.png
```

---

## 4. Архитектура исполнения

### 4.1 Запуск (`main.py`)

1. `main(argv)` парсит `--no-elevate`, `--elevated`, `--minimized`, `--titlebar`.
2. `run()`:
   - если не админ и нет `BYPASSWAY_NO_ELEVATE=1` → `ShellExecuteW("runas")`
     с теми же флагами; при успехе процесс-родитель завершается, при отмене UAC
     приложение продолжает работу без прав (операции с маршрутами будут падать
     с `PermissionError` и показываться как warning в UI);
   - `SingleInstanceGuard` — мьютекс `Local\BypassWaySingleInstance` + событие
     `Local\BypassWayShowWindow`; второй экземпляр сигналит событие и выходит;
   - создаются `ConfigStore`, `RouteManager`, `PacketEngine`, `DnsRefreshWorker`, `Bridge`;
   - `webview.create_window(..., js_api=bridge)`, затем `webview.start(func=startup)`.
3. `startup()` ждёт `shown` (10 c), применяет DWM-хром, поднимает трей, запускает
   `initial_sync()` в отдельном потоке и `dns_worker.start()`.
4. Закрытие окна → `on_main_closing`: `close_action` = `tray|quit|ask`;
   `quit_app()` идемпотентен, останавливает воркер, движок, удаляет маршруты,
   уничтожает окно.
5. `atexit` + `finally` вызывают `_atexit_cleanup()`; crash handlers пишут
   `crash.log` в каталог данных.

### 4.2 Потоки и владение состоянием

| Поток | Кто | Что делает |
|---|---|---|
| UI (WebView2) | pywebview | JS, вызовы `Bridge` |
| WinForms UI | pywebview native | окно, трей, DWM |
| `BypassWayInitialSync` | main | первичный `sync_all(force_resolve=True)` |
| `BypassWayDnsWorker` | `DnsRefreshWorker` | TTL-цикл `refresh_due_sites` |
| `BypassWaySocketMonitor` | `PacketEngine` | WinDivert SOCKET layer (SNIFF/RECV_ONLY) |
| `BypassWayPacketRouter` | `PacketEngine` | WinDivert NETWORK layer |
| `BypassWayDnsSniffer` | `PacketEngine` | приём DNS-пакетов |
| `BypassWayDnsDispatch` | `PacketEngine` | очередь → callback |
| `BypassWayActivateListener` | `SingleInstanceGuard` | ожидание события второго запуска |
| `BypassWayShutdown`, `BypassWayTrayDns`, таймеры | main/tray/routes | служебные |

Блокировки:

- `ConfigStore._lock` (RLock) — состояние и запись файла.
- `RouteManager._lock` (RLock) — кеши, `_owned_routes`, статусы; `_sync_lock`
  сериализует `sync_sites`, чтобы параллельные синхронизации не теряли сайты.
- `PacketEngine._lock` (RLock) — NAT/reverse/fragments, порты, цели, статусы;
  `_lifecycle_lock` — открытие/закрытие handle и stop.
- `Bridge._shutdown_lock` — идемпотентность `shutdown`.

Важный инвариант: сетевые вызовы (DNS, snapshot, `send`) выполняются вне
`RouteManager._lock`; тест `test_route_manager_does_not_hold_lock_during_dns_resolution`
и `test_packet_engine_does_not_hold_lock_during_send` это фиксируют.

---

## 5. Поток данных: сайты

`RouteManager.sync_sites(sites, force_resolve, max_interval_sec, due_only)`:

1. `_backend.snapshot()` — снимок интерфейсов/маршрутов (`read_windows_snapshot`).
2. Активные сайты = `enabled and route == "direct"`.
3. Под `_lock`: обновляются статусы `disabled/vpn`, вычищаются кеши доменов,
   которых больше нет среди активных; определяется, что резолвить
   (`force_resolve`, отсутствие IP, смена meta, истёк TTL).
4. DNS-резолв **вне блокировки**: `resolve_domain_bundle` для каждого домена;
   до 6 доменов параллельно (`ThreadPoolExecutor`). Для каждого хоста:
   gateway-DNS (UDP/53, A+CNAME+TTL) + системный `getaddrinfo`; при
   `include_subdomains` добавляется `www.<domain>`; плюс `linked_domains` и их `www`.
5. Под `_lock`: инвалидация маршрутов при смене шлюза/интерфейса,
   построение `existing_by_prefix`, добавление недостающих `/32`
   (`CreateIpForwardEntry2`, metric `55`), prune лишних, статусы.
6. Вне блокировки: `reset_tcp_connections` для новых/изменённых IP
   (сброс established соединений, ушедших через VPN), и для удалённых —
   `_reset_rollback_tcp` (сброс «прямых» соединений при откате на VPN).
7. `DnsRefreshWorker` пересчитывает ближайший срок по TTL статических
   доменов (`_effective_ttl`, минимум 30 c, максимум интервала) и по
   собственному TTL обнаруженных пассивным сниффером IP, затем вызывает
   `refresh_due_sites`; после изменений — `on_routes_updated` → bridge
   пересобирает packet-engine assist.

### Поддомены (пассивный DNS)

`PacketEngine` слушает UDP/53 (inbound ответы + outbound запросы). Ответ
принимается только если совпали server IP, client port, TXID и qname с
недавним запросом (окно 5 c, до 512 записей). Результат кладётся в очередь
(256) → `Bridge._on_dns_discovered` → `RouteManager.register_discovered_ips`:
проверка `is_global`, привязка к сайту по `match_site_for_hostname`,
TTL 30–3600 c, лимит 64 IP на сайт; добавляются `/32` на тот же шлюз;
сбрасываются TCP-соединения; обновляется статус сайта.

Ошибки резолва привязанных доменов (`linked_domains`) возвращаются в
`ResolvedDomain.host_errors` и пишутся в журнал предупреждением один раз
на домен; после успешного резолва отметка снимается.

---

## 6. Поток данных: приложения

`PacketEngine.sync_apps(apps, snap)`:

- Цели — `enabled and route == "direct"`, ключ — `normcase(path)`.
- При смене адаптера/локального IP/шлюза старые app-маршруты удаляются,
  NAT/reverse/fragments чистятся, handle переоткрывается.
- SOCKET layer (`SNIFF|RECV_ONLY`, `tcp or udp`) даёт события
  BIND/CONNECT/LISTEN/ACCEPT/CLOSE → карта `(proto, local_port) → exe`,
  `endpoint_id → (proto, port, exe)`. Дополнительно периодически
  `psutil.net_connections(kind="inet")` (не чаще 50 мс) для портов без событий.
- NETWORK layer фильтр: `(ip or ipv6) and (tcp or udp) and (outbound or inbound to local_ip/local_ip6)`.
- Outbound от целевого процесса:
  - IPv4: добавляется `/32` до destination на физический интерфейс
    (metric `56`), source-адрес заменяется на `local_ip` (SNAT), interface
    переключается на физический; fragments учитываются по `(direction, proto, ident, src, dst)`.
  - IPv6: если у физического адаптера нет IPv6 — для TCP SYN генерируется RST,
    UDP отбрасывается; если IPv6 есть — пакет уходит через физический интерфейс.
  - Inbound: по `_reverse` восстанавливается исходный адрес назначения,
    иначе пакет пропускается как есть.
- Пакеты прочих процессов, не-глобальные адреса и служебный трафик
  пропускаются без изменений.
- Счётчик пакетов по приложению (`packets`) отдаётся в UI.

Ограничения: только IPv4 host-маршруты; IPv6 app-маршрутизация не создаётся;
при отсутствии IPv6 трафик IPv6 от целевого приложения блокируется (fail-closed).

---

## 7. QUIC fallback

Если для прямых сайтов включён `quic_fallback`:

- фильтр NETWORK layer — `outbound and ip and udp and udp.DstPort == 443`
  (при ≤100 IP строится точный фильтр по `DstAddr`, иначе широкий);
- на outbound UDP/443 к IP прямого сайта генерируется ICMP port unreachable;
- браузер откатывается на TCP/HTTP2, который идёт по `/32`-маршруту.

---

## 8. Диагностика и discovery

`diagnose_domain`:

- системный IPv4/IPv6 DNS, gateway DNS (A/CNAME/TTL);
- `probe_windows_route` — `GetBestInterfaceEx` + UDP `connect` для получения
  исходного IP;
- longest-prefix match по снимку маршрутов с приоритетом интерфейса;
- классификация `bypassway / external_direct / direct / vpn`, конфликты `/32`,
  открытые TCP-соединения (`inspect_active_tcp_to_ips`), warnings и verdict.

`discover_related_domains`:

- CNAME через gateway DNS для домена и `www`;
- HTTP(S)-проба (таймаут 3 c, https затем http), запись цепочки redirects;
- извлечение хостов из redirect URL, CSP, `src/href/action/srcset`;
- фильтр шума (CDN аналитики, xmlns/schema) и `COMPANION_DOMAINS`;
- SSRF-защита: URL-валидация (схема + публичность всех resolved адресов),
  а HTTP(S)-соединение открывается на **уже проверенный IP** (`_PinnedHTTPConnection`/
  `_PinnedHTTPSConnection`) с исходными `Host`/SNI; каждый redirect проверяется
  заново. Системный proxy не используется, чтобы не расходились проверенный
  и фактический адрес; тело ответа в UI не возвращается.

---

## 9. Состояние, конфигурация, журнал

Файл: `%LOCALAPPDATA%\BypassWay\config.json` (или `~/.bypassway`), атомарная
запись через `mkstemp` + `os.replace`.

Схема (`default_state`):

```json
{
  "theme": "light|dark",
  "onboarding_completed": false,
  "sites": [{"domain": "...", "route": "direct|vpn", "enabled": true,
             "include_subdomains": true, "linked_domains": ["..."]}],
  "apps":  [{"name": "...", "executable": "...", "path": "...",
             "route": "direct|vpn", "enabled": true}],
  "dns": {"enabled": true, "interval_minutes": 1|5|10|15|30},
  "quic_fallback": true,
  "close_action": "tray|quit|ask",
  "autostart": false,
  "logs": [{"time": "HH:MM", "level": "action|warn|error", "message": "..."}]
}
```

Правила:

- По умолчанию тема `dark`; `onboarding_completed=false` запускает онбординг
  при первом старте (для старых конфигов без поля: `true`, если уже есть правила).
- `normalize_domain`: trim/lowercase, схема/порт/логин запрещены, `www.` срезается,
  IDNA, минимум 2 метки, последняя не число, `_LABEL_RE`.
- `normalize_app_path`: `.exe`, `resolve(strict=False)`, опционально `is_file`.
- `_sanitize_state` при загрузке: неизвестные темы/действия/интервалы
  отбрасываются в default, домены нормализуются, дубликаты удаляются.
  Неизвестный `route` → `vpn`; `enabled`/`include_subdomains` принимаются только
  как настоящие `bool`, иначе `false`; в журнал добавляется запись
  «Конфигурация исправлена: …». Битый JSON переименовывается в
  `config.corrupt-<timestamp>.json`; логи ограничены 500.
- Журнал: `MAX_LOG_ENTRIES=500`, новые сверху; фильтрация по уровню;
  `copy_logs(level)` копирует записи вкладки в буфер обмена, `export_logs(level)`
  сохраняет их в `.txt` (без уровня — все записи); пустой журнал не открывает
  диалог; `_log_once` в `RouteManager`/`PacketEngine` подавляет повторы.
- Каталог рекомендуемых сайтов: `src/bypassway/data/recommended_sites.json`
  (`schema_version: 1`, `catalog_version` = дата, `groups`); проверяется при
  импорте `parse_recommended_catalog` (группы, дубликаты, нормализованные домены,
  лимиты), упаковывается в сборку (`--add-data ...;bypassway/data`); в UI
  показывается версия каталога.

---

## 10. Публичный Bridge API

Все методы возвращают `{"ok": true, ...}` либо `{"ok": false, "error": "..."}`
(кроме window-методов, возвращающих `{"ok": true, ...}` напрямую).

| Метод | Назначение |
|---|---|
| `get_state()` | полный state + сетевой снимок |
| `refresh_network()` | sync сайтов/приложений + state |
| `add_site(domain, route, include_subdomains)` | добавить сайт |
| `add_recommended_sites(domains)` | добавить пачкой |
| `toggle_site`, `set_site_route`, `set_site_subdomains`, `set_site_linked_domains`, `remove_site` | управление сайтом |
| `discover_related_domains(domain)` | кандидаты связанных доменов |
| `pick_executable()`, `add_app`, `add_apps_batch`, `toggle_app`, `set_app_route`, `remove_app`, `reconnect_apps` | приложения |
| `list_running_processes()` | запущенные `.exe` для выбора |
| `set_dns_settings(enabled, interval_minutes)` | автообновление DNS |
| `refresh_dns_now()`, `set_quic_fallback`, `set_close_action`, `set_autostart`, `set_theme` | настройки |
| `diagnose_site(domain)`, `list_external_routes()` | диагностика |
| `clear_logs(level)`, `copy_logs(level)`, `export_logs(level)`, `open_data_folder()` | журнал/данные |
| `show_main_window`, `hide_to_tray`, `hide_tray_popup`, `request_quit`, `shutdown`, `relaunch_as_admin` | окно/жизненный цикл |
| `window_minimize`, `window_toggle_maximize`, `window_close`, `window_hit_drag` | кастомный titlebar |

Внутренние callback'и: `on_state_changed`, `on_show_main`, `on_hide_main`,
`on_hide_tray`, `on_quit`, `on_relaunch_admin`, `on_window_action`.

---

## 11. Сетевые примитивы (`network.py`)

- `read_windows_snapshot()` — `GetUnicastIpAddressTable`, `GetIfTable2`,
  `GetIpForwardTable2` (только AF_INET-маршруты); строки копируются до
  `FreeMibTable` (исправление use-after-free из 0.1.1).
- `analyze_snapshot()` — выбирает default route с наименьшей метрикой среди
  hardware-up интерфейсов; определяет VPN по эвристикам имени/типа и
  default/`/1` маршрутам через не-hardware интерфейс.
- `Win32RouteBackend.add_host_route/delete_host_route` — `MIB_IPFORWARD_ROW2`
  (`Protocol=NETMGMT`, lifetime infinite, metric 55/56), коды
  `ERROR_ACCESS_DENIED`/`ERROR_OBJECT_ALREADY_EXISTS`/`ERROR_NOT_FOUND`.
- `query_dns_a(domain, server, timeout=1.5)` — собственный UDP DNS-клиент,
  TXID из `os.urandom`, парсер A/CNAME, TTL; ответы фильтруются по `is_global`.
- `resolve_ipv4` / `resolve_ipv6` — `getaddrinfo`, только global, ошибки → `ValueError`.
- `resolve_domain_bundle` — слияние gateway/system по основному домену, `www`,
  linked; ошибки только для первичного хоста.
- `reset_tcp_connections` / `delete_ipv4_tcp_connection` — `SetTcpEntry`
  (admin), только established/SYN_SENT, только global IPv4, фильтры по IP/local/pid.
- `probe_windows_route` — `GetBestInterfaceEx` + UDP connect (без отправки данных).

---

## 12. UI

- Один HTML-документ, `<dialog id="modal">` для модалок, `hidden` titlebar для
  native-режима, кастомные edge-зоны ресайза.
- Состояние `ui` в `app.js` (`tab`, `query`, `logTab`, `diagDomain`, `state`).
- `render()` перестраивает `#main` целиком; `renderListOnly()` — только список
  при поиске.
- События делегированы на `document`; действия — объект `ACTIONS`.
- Backend push: `window.applyExternalState(state)` (из `Bridge.on_state_changed`)
  и `window.syncFromBackend()` (после восстановления из трея).
- Ошибки RPC показываются тостом; кнопки блокируются на время запроса.
- Экранирование: `esc()` для всех динамических значений; HTML собирается
  шаблонными строками.

---

## 13. Трей, автозапуск, UAC

- `TrayController` — `NotifyIcon` + кастомный WinForms-попап (`Открыть`,
  `Обновить DNS`, `Выйти`), темы, DPI-масштаб, скругления DWM.
- При скрытии: `ShowInTaskbar=False`, `WebView2.Visible=False`,
  `MemoryUsageTargetLevel=Low`, `TrySuspendAsync()`, `SetProcessWorkingSetSizeEx`.
- `--minimized` — старт скрытым; повторный запуск поднимает окно через событие.
- Автозапуск — Task Scheduler: XML с `LogonTrigger`, `InteractiveToken`,
  `RunLevel=HighestAvailable`, `MultipleInstancesPolicy=IgnoreNew`,
  `ExecutionTimeLimit=PT0S`; создание/удаление через `schtasks.exe`.
  XML пишется в случайный каталог `BypassWay-task-*` внутри `%ProgramData%`,
  которому через `icacls` оставлены права только SYSTEM/Administrators; при
  невозможности защитить каталог операция завершается ошибкой (fail closed).
- UAC — `ShellExecuteW("runas")`; из UI — `relaunch_elevated()`, который
  освобождает single-instance guard перед запуском и восстанавливает при отмене.

---

## 14. Сборка, установка, релиз

- `scripts/build.ps1`:
  - версия из `src/bypassway/__init__.py`;
  - PyInstaller `--onedir` (portable) и `--onefile` (single-file), `--windowed`,
    `--add-data` для `ui/`, иконок и маркера `titlebar_mode.txt`;
  - копирование README/CHANGELOG/LICENSE/notices в пакет;
  - ZIP-архивы, Inno Setup (`-Target Installer|All`), `SHA256SUMS.txt`.
- `scripts/installer.iss`: x64-only, `PrivilegesRequired=admin`, `AppMutex`
  совпадает с single-instance, ставит содержимое `dist/portable/BypassWay`.
- `.github/workflows/release.yml`: тег `v*` → Python 3.12 → `pytest -v` →
  `choco install innosetup` → `build.ps1 -Target All` → опциональный SignPath →
  `attest-build-provenance` → GitHub Release.

---

## 15. Тесты

- `pytest`, `testpaths=tests`, `pythonpath=src`; 12 файлов, **111 тестов**,
  время ~2 c (проверено 2026-12-10).
- Покрыто: нормализация домена/пути, персистентность и повреждённый JSON,
  fail-closed санитайзинг, маршруты (общие IP, конфликты, TTL, поддомены,
  лимиты, конкурентность, cleanup, смена шлюза, ошибка DNS, внешнее удаление),
  пакетный движок (SNAT, IPv6 RST, фрагменты, DNS-сниффер, NAT/лимиты, stop,
  watchdog/restart, send/callback-счётчики, отсутствие блокировки при send),
  диагностика, discovery (SSRF, pinned IP/Host, redirect/CSP), сеть
  (snapshot live read-only, DNS-парсер, TCP-reset), tray (state/tooltip/dispose),
  system (XML, secure staging, schtasks-ошибки, single instance), packaging
  (версии, ассеты, workflow-конфиг), bridge (roundtrip, autostart cache/timeout,
  coercion, shutdown, DNS failure).
- Не покрыто: `remove_site`, `format_logs_text`, cap/error-ветки логов,
  `main.run`/CLI, реальный WinForms-трей, UI-поведение в WebView2, сборка/подпись,
  живые WinDivert/маршруты/UAC.

---

## 16. Инварианты и ограничения (важно при доработках)

1. Маршруты создаются только для `is_global` IPv4; приватные/loopback
   игнорируются.
2. Удаляются только маршруты из `_owned_routes`; чужие `/32` не трогаются.
3. Сайт и приложение — разные реестры владения; пересечение возможно.
4. Сетевые вызовы не выполняются под `RouteManager._lock`/`PacketEngine._lock`.
5. `PacketEngine` работает только при наличии физического адаптера и `local_ip`.
6. IPv6 app-трафик без физического IPv6 блокируется (fail-closed).
7. При отсутствии прав — warning в UI, приложение остаётся запущенным.
8. Все внешние строки в UI проходят `esc()`; CSP убран осознанно (см. CHANGELOG).
9. Конфиг пишется атомарно; повреждённый файл переименовывается в
   `config.corrupt-*.json`, а не перезаписывается молча.
10. `PacketEngine` перезапускает упавшие recv-потоки с backoff и показывает
    `error`, а не «Активно»; таймеры отменяются при `stop()`.
11. Неизвестный route в конфиге → `vpn`; не-`bool` флаги → `false` (fail closed).
12. Discovery подключается только к проверенному IP; системный proxy не используется.

---

## 17. Граф кодовой базы

- Инструмент: `codebase-memory`, проект `C-code-BypassWay`
  (`C:/code/BypassWay`, branch `main`).
- Индекс обновлён 2026-12-10 после исправлений: **1158 узлов, 4507 рёбер**,
  режим `moderate`, `status=ready`, ошибок парсинга нет.
- Исключены by design: `.git`, `.venv`, `build`, `dist`, `assets`,
  `.pytest_cache`, `.swarm`; `CHANGELOG.md`/`LICENSE` — skip-list.
- Замечание: каталоги `backups/`, `.swarm-loc-backup/`, `.tmp-swarm-loc/` и файл `REMOVE_SWARM_STATUS.txt` добавлены в `.gitignore`, чтобы не попадать в репозиторий и граф.
- Горячие узлы по fan-in: `ConfigStore.snapshot` (38), `Bridge._handle` (30),
  `ConfigStore.append_log` (20), `ConfigStore.add_sites` (17), `_save` (17).
- Обновление: `index_repository(repo_path="C:/code/BypassWay")`; проверка
  свежести — `check_index_coverage` / `index_status`.

---

## 18. Точки расширения и замены

- Новый backend маршрутов: реализовать `RouteBackend` (`snapshot`,
  `add_host_route`, `delete_host_route`) — тесты используют фейки.
- Новый DNS-резолвер: `RouteManager(resolver=...)`, `gateway_dns_lookup=...`,
  `resolve_domain_bundle(system_lookup=...)`.
- Новый способ сброса TCP: `RouteManager(tcp_resetter=...)`,
  `reset_tcp_connections(tcp_resetter=...)`.
- Тестирование движка без драйвера: `PacketEngine(divert_factory=..., route_backend=...)`.
- Диагностика/ discovery инъектируемы: `domain_diagnoser`, `domain_discoverer`,
  `http_probe`, `route_prober`.
- UI не знает о Python-структурах, кроме JSON state; расширение — новые методы
  `Bridge` + `ACTIONS` в `app.js`.

---

## 19. Как читать аудит

`docs/AUDIT_2026-12-10.md` содержит:

- подтверждение/опровержение 13 находок предыдущего отчёта (M-01…M-07, L-01…L-06);
- новые находки N-01…N-09 с точными строками и сценариями;
- что проверено статически, что — запуском (тесты, UI в Chromium);
- что осталось непроверенным (живые маршруты, WinDivert, UAC, установщик,
  подпись, производительность) и почему.

Статус исправлений: `docs/FIXES_2026-12-10.md` — что уже исправлено, что
исправлено частично (L-02, L-04, N-02) и что отложено (L-03, N-07, N-08).

Документ описания и аудит не заменяют друг друга: здесь — «как устроено»,
там — «что сломано/рискованно и в каком порядке чинить».
