# История изменений / Changelog

## Русский

### 0.1.5.7 — 2027-01-01

- Исправлено автообновление из программы: helper-скрипт PowerShell запускался с флагом `DETACHED_PROCESS`, из-за чего PowerShell завершался сразу, не выполнив скрипт — обновление скачивалось и проверялось, но установщик не запускался и версия не менялась. Флаг убран для helper'ов установленной, portable и single-file сборок (используются `CREATE_NO_WINDOW` и `CREATE_BREAKAWAY_FROM_JOB`).
- Добавлен регресс-тест на флаги запуска helper'ов обновления.

### 0.1.5.6 — 2027-01-01

- В списке сайтов убраны плашки «*.домен» и «+N связ.» — поддомены и связанные домены по-прежнему настраиваются в «Диагностике».
- Конфликты маршрутов теперь можно исправить из интерфейса: строка «конфликт маршрута» открывает диагностику с разделом «Конфликты маршрутов» (IP, интерфейс, шлюз, метрика) и кнопкой «Исправить» с подтверждением; в списке сайтов появляется баннер с кнопкой «Исправить все».
- Новый API `resolve_route_conflicts`: удаляет конкурирующие /32-маршруты только для IP включённых прямых сайтов в состоянии конфликта, затем пересинхронизирует маршруты; при частичном удалении всегда возвращает актуальное состояние.
- Обычная синхронизация больше не удаляет «похожие на свои» маршруты автоматически — только явное действие пользователя с подтверждением.
- Уточнено предупреждение диагностики: «конкурирующий /32 маршрут через другой шлюз или интерфейс».
- Окно диагностики больше не прокручивается вниз при открытии.

### 0.1.5.5 — 2026-12-21

- Онбординг при первом запуске (вариант B): пошаговый слайдер из 3 шагов с кнопками «Пропустить / Назад / Далее» и переходом к добавлению сайта; флаг `onboarding_completed` сохраняется в конфиге (для старых конфигов с уже добавленными правилами онбординг пропускается).
- Тёмная тема теперь по умолчанию для новых установок и без сохранённой темы (включая оболочку UI и макеты); ручное переключение на светлую сохранено.
- Исправлены скачки процента загрузки обновления: устранена гонка `install_update`/`check_updates` (устаревший снимок состояния больше не перезаписывает прогресс), прогресс обновляется монотонно, а UI не откатывает его назад.
- Надёжный запуск установщика обновления в ограниченном Windows Job Object: если `CREATE_BREAKAWAY_FROM_JOB` запрещён, helper запускается через WMI (вне задания); при отказе и этого показывается понятная ошибка, а приложение не закрывается молча.
- Исправлен дедлок `Bridge._update_lock` при повторном вызове `check_updates`/`install_update` во время загрузки.

### 0.1.5.4 — 2026-12-21

- GitHub Actions в release-workflow обновлены до версий на Node 24 (`checkout` v7.0.1, `setup-python` v7.1.0, `attest-build-provenance` v4.2.2, `action-gh-release` v3.1.0), а Inno Setup ставится зафиксированной версии 6.7.4 с проверкой SHA-256 (вместо `choco install innosetup` без версии).
- `pywebview` зафиксирован диапазоном `>=6.0,<7`: проверено на 6.2.1 (полный набор тестов + дымовой запуск окна WebView2: создание окна, `evaluate_js`, файловые диалоги, события, доступ к контролу для трея).
- Журнал: кнопка «Копировать» копирует записи активной вкладки в буфер обмена, «Сохранить» сохраняет их в `.txt` через диалог; пустой журнал не открывает диалог, ошибки сохранения показываются в UI.
- Рекомендуемые сайты вынесены из кода в версионируемый `src/bypassway/data/recommended_sites.json` (схема v1, версия каталога, строгая проверка групп/дублей/доменов); каталог упакован в сборку, версия показывается в окне «Рекомендуемые сайты».
- Тестовые HTML-макеты идей (онбординг, трей, статистика по сайтам) добавлены в `docs/mockups/` и в сборку не входят.

### 0.1.5.3 — 2026-12-13

- Исправлен запуск автообновления установленной версии: скрытый PowerShell-помощник с `CREATE_BREAKAWAY_FROM_JOB` ждёт завершения BypassWay и только потом запускает Setup; если помощник не стартовал, используется прямой запуск установщика, затем `ShellExecuteW` и видимый запуск, а при отказе всех способов ошибка показывается в интерфейсе, и приложение не закрывается.
- Добавлен лог `%TEMP%\BypassWay-update-launch.log`; если тихий запуск не удался, установщик открывается видимо, чтобы ошибка не осталась незамеченной.
- Для portable/single-file helper добавлен `CREATE_BREAKAWAY_FROM_JOB`, чтобы процесс обновления не убивался вместе с приложением.
- Автоустановка обновления для установленной версии теперь доступна только при запуске с правами администратора (staging-каталог в `%ProgramData%` защищён ACL); без прав администратора открывается страница релиза — это исключает подмену установщика перед запросом UAC.
- Ошибки DNS для привязанных доменов пишутся в журнал предупреждением (однократно на домен) и сбрасываются, когда домен снова начинает резолвиться.
- Срок жизни IP, найденных пассивным DNS-сниффером, теперь учитывается планировщиком: просроченные маршруты снимаются вовремя, не дожидаясь общего цикла обновления.
- Пользователям с 0.1.5.2 нужно один раз вручную установить 0.1.5.3; дальнейшие автообновления пойдут через исправленный запуск.

### 0.1.5.2 — 2026-12-12

- Исправлена ситуация, когда после обновления открывался старый интерфейс без новых функций: WebView2 теперь использует отдельный профиль для каждой версии, поэтому старый `app.js` и `style.css` не берутся из кэша.
- Ссылки на `app.js` и `style.css` получили версионный параметр, а старые профили WebView2 удаляются при запуске приложения.
- Установщик и деинсталлятор принудительно завершают старый `BypassWay.exe`, чтобы он не оставался в трее и не перехватывал запуск новой версии.
- Очистка кэша WebView2 не затрагивает `config.json` и пользовательские правила.

### 0.1.5.1 — 2026-12-12

- Установщик теперь корректно обновляет существующую установку: тот же `AppId` и каталог, без второй копии приложения.
- Перед заменой файлов Setup закрывает BypassWay, при необходимости принудительно, останавливает WinDivert и ждёт освобождения драйвера.
- Для занятых файлов включён `restartreplace`: если драйвер всё ещё заблокирован, замена планируется на перезагрузку вместо ошибки «код 5».
- Автообновление установленной версии запускает Setup только после завершения старого процесса, как уже сделано для portable/single-file.
- Поддержаны четырёхкомпонентные версии вида `0.1.5.1` в проверке обновлений.

### 0.1.5 — 2026-12-11

- Полностью переработано окно «Рекомендуемые сайты»: 72 популярных российских сервиса в 11 категориях, карточки с локальными логотипами, выбор всех сайтов и всей категории, снятие выбора, живой счётчик и компактные круглые чекбоксы.
- В список добавлены Госуслуги, банки, маркетплейсы, доставка, кинотеатры, соцсети, операторы связи, транспорт, работа, здоровье и другие сервисы, которые часто не работают через зарубежный VPN.
- Окно «Запущенные приложения» получило настоящие иконки из exe, поиск, переключатель фоновых процессов, счётчик выбранного и блокировку кнопки добавления при пустом выборе.
- Нативные чекбоксы в модальных окнах заменены на кастомные круглые контролы в светлой и тёмной темах.
- При добавлении рекомендуемых сайтов поддомены и companion-домены дедуплицируются, чтобы не создавать лишние правила.
- Исправлена сборка `scripts/build.ps1`: INFO-вывод PyInstaller больше не воспринимается как ошибка PowerShell.

### 0.1.4 — 2026-12-11

- Добавлено встроенное самообновление через GitHub Releases без зависимости от `api.github.com` и без лимитов запросов под VPN: автоматическая и ручная проверка новых версий, компактная кнопка-чип `↓ vX.Y.Z` в заголовке окна, раздел «Обновления» в Параметрах (включая опциональную автоустановку) и индикация в tooltip трея.
- Обеспечена безопасность и поддержка всех форматов сборки при обновлении: строгий allowlist HTTPS-хостов GitHub, обязательная проверка контрольной суммы `SHA-256` по `SHA256SUMS.txt` (fail-closed), защищённый staging-каталог для elevated-процесса, тихое обновление через `Setup.exe` и автозамена файлов для `portable` и `single-file` сборок с автоматическим перезапуском.

### 0.1.3 — 2026-12-10

- Добавлена глобальная пауза всех правил («Пауза для всех сайтов и приложений» / «Возобновить правила») в системном трее и интерфейсе с сохранением пользовательских правил, отображением частичного отказа очистки и блокировкой фонового создания маршрутов во время паузы.
- Добавлен `NetworkMonitor` с debounce для автоматической пересинхронизации маршрутов и `PacketEngine` при смене физического адаптера, IP, шлюза или VPN.
- Повышена стабильность и производительность `PacketEngine` и `RouteManager`: фоновый поток обновления таблицы сокетов (`psutil` вынесен из пакетного цикла и `_lock`), generation guard и защита от deadlock в lifecycle WinDivert, LRU NAT/reverse с отдельными TTL для TCP (300 с) и UDP (120 с), устранена гонка `sync_sites` с пассивным DNS, сохранение ownership при ошибке удаления маршрута и устойчивый цикл `DnsRefreshWorker`.
- Усилена безопасность и отказоустойчивость: абсолютные пути `System32\schtasks.exe` и `icacls.exe`, безопасный staging в `ProgramData`, pinned-IP HTTP(S) в `discovery`, fail-closed санитайзинг и карантин повреждённого `config.json` (включая битый UTF-8 и не-объектный JSON).
- Обновлён интерфейс: плавные GPU-анимации вкладок, модалок, тостов и переключателей с поддержкой `prefers-reduced-motion`, плавный ресайз окна без мерцания и сохранение фокуса поиска при фоновых обновлениях.

### 0.1.2 — 2026-12-05

- Исправлен пустой тёмно-серый экран при запуске на части систем: удалён конфликтный CSP-тег на `file://`, добавлен мгновенный рендер каркаса интерфейса до ответа `get_state`, изолирован `storage_path` WebView2 в `%LOCALAPPDATA%\BypassWay\webview2`, добавлено логирование ошибок `pywebview` в `crash.log` и убран лишний перезапуск UAC в установщике.

### 0.1.1 — 2026-12-05

- Устранено периодическое аварийное завершение (`Access Violation` / ошибка удаления `_MEI*`): добавлено копирование нативных таблиц `iphlpapi.dll` до `FreeMibTable`, заданы явные сигнатуры `ctypes` и добавлены глобальные перехватчики исключений с записью в `crash.log`.
- Повышена надёжность многопоточности и завершения работы: сериализация `RouteManager.sync_sites()`, защита от повторного запуска хендлов в `PacketEngine.stop()`, идемпотентный `Bridge.shutdown()` и безопасный `TrayController.dispose()`.
- Усилена безопасность: аутентификация ответов пассивного DNS-сниффера (`UDP:53`), лимиты таблиц маршрутов и NAT, защита от SSRF в поиске связанных доменов, защита от `sys.path[0]`-hijacking при UAC/автозапуске из исходников и CSP в WebView2 UI.
- Добавлены метаданные версии Windows (`--version-file`), установщик Inno Setup (`Setup.exe`), генерация `SHA256SUMS.txt` и релизный workflow GitHub Actions.

### 0.1.0 — 2026-11-29

- Реализовано десктопное приложение на базе `pywebview` (Edge WebView2) со светлой и тёмной темами оформления и атомарным сохранением настроек в `%LOCALAPPDATA%\BypassWay\config.json`.
- Добавлено определение активного физического шлюза, локального IPv4/IPv6-адреса и VPN-интерфейсов через Windows IP Helper API (`iphlpapi.dll`).
- Реализована маршрутизация выбранных сайтов: нормализация доменов (включая IDN), режим поддоменов (`*.домен`) с пассивным DNS-сниффером и объединённым резолвом шлюз + система, обновление с учётом TTL, непостоянные `/32` маршруты со сбросом активных TCP-соединений и безопасным откатом только своих правил, отключение HTTP/3 QUIC для прямых сайтов, поиск связанных доменов и каталог рекомендуемых сайтов.
- Добавлена диагностика маршрута по домену (IPv4/IPv6 DNS, фактический интерфейс и исходный IP, открытые TCP-соединения) и просмотр сторонних `/32` маршрутов.
- Добавлено раздельное туннелирование для приложений на базе `PyDivert` / `WinDivert` с подменой адреса отправителя, поддержкой фрагментов IPv4, подсчётом перенаправленных пакетов, кнопкой переподключения, сбросом активных VPN TCP-соединений и окном выбора запущенных программ.
- Реализованы иконка и контекстное меню в системном трее («Открыть BypassWay», «Обновить DNS», «Выйти»), тихий старт в трей при автозапуске (`--minimized`) с экономичным режимом (`TrySuspendAsync` для WebView2 и сжатие памяти), запрос прав администратора (UAC), защита от повторного запуска с активацией открытого окна, настройка поведения при закрытии окна и автозапуск через Планировщик заданий Windows.
- Добавлен скрипт сборки `scripts/build.ps1` для создания переносимой (`portable`) и однофайловой (`single-file`) сборок под Windows.

---

## English

### 0.1.5.7 — 2027-01-01

- Fixed in-app auto-update: the PowerShell helper was launched with `DETACHED_PROCESS`, which made PowerShell exit immediately without running the script — the update was downloaded and verified, but Setup never started and the version did not change. The flag is removed for installed, portable, and single-file helpers (`CREATE_NO_WINDOW` + `CREATE_BREAKAWAY_FROM_JOB` are used instead).
- Added a regression test for the update helper launch flags.

### 0.1.5.6 — 2027-01-01

- Removed the `*.домен` and `+N связ.` pills from the Sites list; subdomains and linked domains are still configured in Diagnostics.
- Route conflicts can now be fixed from the UI: the "route conflict" status line opens Diagnostics with a Conflicts section (IP, interface, gateway, metric) and a confirmed Fix button; the Sites view shows a banner with "Fix all".
- New `resolve_route_conflicts` API: removes competing /32 routes only for IPs of enabled direct sites that are in a conflict state, then resyncs routes; after partial deletions it always returns the up-to-date state.
- Regular sync no longer auto-deletes "looks-like-ours" routes; only an explicit confirmed user action removes them.
- Clarified the diagnostics warning wording (competing /32 route via another gateway or interface).
- The diagnostics modal no longer scrolls down when opened.

### 0.1.5.5 — 2026-12-21

- First-run onboarding (variant B): a 3-step slider with "Skip / Back / Next" and a hand-off to adding a site; `onboarding_completed` is persisted in the config (existing configs that already have rules skip the wizard).
- Dark theme is now the default for fresh installs and missing saved theme (including the UI shell and mockups); manual switching to light is preserved.
- Fixed update download percentage jumps: removed the `install_update`/`check_updates` race (stale state snapshots no longer overwrite progress), progress is emitted monotonically, and the UI never rolls it back.
- Reliable installer launch inside a restrictive Windows job object: when `CREATE_BREAKAWAY_FROM_JOB` is denied, the helper is started via WMI (outside the job); if that also fails, a clear error is shown instead of closing silently.
- Fixed a `Bridge._update_lock` deadlock when `check_updates`/`install_update` is called again during a download.

### 0.1.5.4 — 2026-12-21

- Release-workflow GitHub Actions updated to Node 24 versions (`checkout` v7.0.1, `setup-python` v7.1.0, `attest-build-provenance` v4.2.2, `action-gh-release` v3.1.0); Inno Setup is now installed at a pinned 6.7.4 with SHA-256 verification instead of unpinned `choco install innosetup`.
- `pywebview` is pinned to `>=6.0,<7` and verified on 6.2.1 (full test suite plus a WebView2 window smoke run: window creation, `evaluate_js`, file dialogs, events, tray control access).
- Logs: "Copy" copies the active tab into the clipboard, "Save" writes it to a `.txt` file via a dialog; an empty log opens no dialog and save errors are shown in the UI.
- Recommended sites moved out of code into the versioned `src/bypassway/data/recommended_sites.json` (schema v1, catalog version, strict validation of groups/duplicates/domains); the catalog is packaged into builds and its version is shown in the "Recommended sites" dialog.
- Test HTML mockups of ideas (onboarding, tray, per-site stats) added under `docs/mockups/`; they are not part of the build.

### 0.1.5.3 — 2026-12-13

- Fixed installed-version auto-update launch: a hidden PowerShell helper with `CREATE_BREAKAWAY_FROM_JOB` waits for BypassWay to exit and only then starts Setup; if the helper cannot start, the app falls back to a direct installer launch, then `ShellExecuteW`, then a visible launch; if every method fails, the error is shown in the UI and the app stays open.
- Added `%TEMP%\BypassWay-update-launch.log`; if the silent launch fails, the installer opens visibly so the error is not hidden.
- Added `CREATE_BREAKAWAY_FROM_JOB` for the portable/single-file update helper so it is not terminated with the app process tree.
- Installed-version auto-install now requires running elevated (its `%ProgramData%` staging dir is ACL-protected); without elevation BypassWay opens the release page instead, preventing installer replacement before the UAC prompt.
- DNS failures for linked domains are now logged as a one-time warning per domain and cleared once the domain resolves again.
- The TTL of IPs discovered by the passive DNS sniffer is now honored by the scheduler, so expired routes are removed on time instead of waiting for the regular refresh cycle.
- Users on 0.1.5.2 must install 0.1.5.3 manually once; later auto-updates use the fixed launcher.

### 0.1.5.2 — 2026-12-12

- Fixed upgrades opening the old UI without new features: WebView2 now uses a separate profile per app version, so stale `app.js` and `style.css` are never reused from cache.
- Added versioned URLs for `app.js` and `style.css`; old WebView2 profiles are removed on app startup.
- The installer and uninstaller force-close the old `BypassWay.exe` so a tray instance cannot intercept the new build.
- WebView2 cache cleanup does not touch `config.json` or user rules.

### 0.1.5.1 — 2026-12-12

- The installer now upgrades an existing installation in place using the same `AppId` and directory, without creating a second copy.
- Setup closes BypassWay before replacing files, force-closes it when needed, stops WinDivert, and waits for the driver to be released.
- Enabled `restartreplace` for locked files, so a still-locked driver is scheduled for replacement on reboot instead of failing with error 5.
- Installed-mode auto-update now launches Setup only after the old process exits, matching portable/single-file behavior.
- Added support for four-component versions such as `0.1.5.1` in update checks.

### 0.1.5 — 2026-12-11

- Reworked the Recommended Sites dialog: 72 popular Russian services in 11 categories, cards with bundled logos, select all/clear all, per-category select/clear, live counter, and compact circular checkboxes.
- Added government, banking, marketplace, delivery, streaming, social, telecom, travel, work, health, and other services that often fail over a foreign VPN.
- Running Applications picker now shows real executable icons, search, background-process toggle, selected counter, and a disabled add button when nothing is selected.
- Replaced native checkboxes in dialogs with custom circular controls in both themes.
- Recommended-site batches now deduplicate subdomains and companion domains to avoid redundant rules.
- Fixed `scripts/build.ps1` so PyInstaller INFO output on stderr is no longer treated as a PowerShell build failure.

### 0.1.4 — 2026-12-11

- Added built-in self-update powered by GitHub Releases without relying on rate-limited `api.github.com` (works reliably behind shared VPN IPs): automatic and manual update checks, a compact `↓ vX.Y.Z` chip in the window titlebar, an "Updates" section in Settings (with optional auto-install), and tray tooltip notification.
- Hardened update security across all distribution formats: strict GitHub HTTPS host allowlist, mandatory `SHA-256` verification against `SHA256SUMS.txt` (fail-closed), admin-ACL staging directory when elevated, silent `Setup.exe` upgrades, and automated file replacement with restart for `portable` and `single-file` builds.

### 0.1.3 — 2026-12-10

- Added global pause for all rules ("Pause all sites and apps" / "Resume rules") in the system tray and UI, preserving user rules, surfacing partial cleanup warnings, and blocking background route/WinDivert creation while paused.
- Added debounced `NetworkMonitor` to automatically resync routes and `PacketEngine` on adapter, IP, gateway, or VPN changes.
- Improved `PacketEngine` and `RouteManager` stability and performance: moved `psutil` socket table refreshes to a background thread outside the packet loop and `_lock`, added generation guards and deadlock-safe worker failure handling, switched NAT/reverse tables to synchronized LRU with separate TCP (300s) and UDP (120s) TTLs, fixed `sync_sites` vs passive DNS races, preserved ownership on delete failures, and hardened `DnsRefreshWorker`.
- Hardened security and config resilience: absolute `System32\schtasks.exe` and `icacls.exe` paths, secure `ProgramData` task staging, pinned-IP HTTP(S) in discovery, fail-closed config sanitization, and quarantine for invalid UTF-8 / non-object JSON.
- Polished UI with smooth GPU-composited transitions/animations (`prefers-reduced-motion` aware), flicker-free window resize, and search focus preservation during background updates.

### 0.1.2 — 2026-12-05

- Fixed blank dark-grey window on startup on some systems: removed restrictive `file://` CSP meta tag, rendered the UI shell immediately before `get_state`, isolated WebView2 `storage_path` to `%LOCALAPPDATA%\BypassWay\webview2`, routed `pywebview` errors to `crash.log`, and removed redundant `runascurrentuser` relaunch from the installer.

### 0.1.1 — 2026-12-05

- Fixed intermittent native crashes (`Access Violation` / `_MEI*` cleanup failure) by copying `iphlpapi.dll` table rows before `FreeMibTable`, defining explicit `ctypes` signatures, and adding global crash logging to `crash.log`.
- Hardened concurrency and shutdown lifecycle: serialized `RouteManager.sync_sites()`, guarded `PacketEngine.stop()` against handle reopening, made `Bridge.shutdown()` idempotent, and fixed `TrayController.dispose()` / `update_tooltip()` races.
- Improved security boundaries: correlated passive DNS sniffer responses against outbound queries, capped route/NAT tables, added SSRF validation in related-domain discovery, fixed `sys.path[0]` hijacking on non-frozen UAC/autostart, and added WebView2 CSP.
- Added Windows version metadata (`--version-file`), Inno Setup installer (`Setup.exe`), `SHA256SUMS.txt`, and GitHub Actions release automation.

### 0.1.0 — 2026-11-29

- Implemented the `pywebview` (Edge WebView2) desktop interface with light/dark themes and atomic configuration persistence in `%LOCALAPPDATA%\BypassWay\config.json`.
- Added physical gateway, local IPv4/IPv6, and VPN interface detection via the Windows IP Helper API (`iphlpapi.dll`).
- Implemented website split-tunneling: domain normalization (including IDN), subdomain mode (`*.domain`) with passive DNS sniffing and merged gateway + system resolution, TTL-aware DNS refreshes, non-persistent `/32` host-route management with TCP socket resets and safe rollback of owned routes only, HTTP/3 QUIC fallback for direct sites, related-domain discovery, and a built-in recommended sites list.
- Added per-domain route diagnostics (IPv4/IPv6 DNS, OS best interface/source IP probe, open TCP connections) and external `/32` host-route inspection.
- Added application-level split tunneling via `PyDivert` / `WinDivert` with TCP/UDP source-address translation, IPv4 fragment tracking, routed packet counters, manual reconnect, VPN TCP reset on activation, and a running applications picker.
- Implemented a lightweight system tray icon and context menu (Open, Refresh DNS, Quit), silent `--minimized` autostart mode with WebView2 suspend and memory trimming when hidden in tray, UAC elevation support, single-instance window activation, configurable close behavior, and Windows Task Scheduler autostart.
- Added `scripts/build.ps1` to package Windows portable (`--onedir`) and single-file (`--onefile`) PyInstaller releases.
