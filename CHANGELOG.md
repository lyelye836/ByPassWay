# История изменений / Changelog

## Русский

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

### 0.1.0 — 2026-11-29

- Implemented the `pywebview` (Edge WebView2) desktop interface with light/dark themes and atomic configuration persistence in `%LOCALAPPDATA%\BypassWay\config.json`.
- Added physical gateway, local IPv4/IPv6, and VPN interface detection via the Windows IP Helper API (`iphlpapi.dll`).
- Implemented website split-tunneling: domain normalization (including IDN), subdomain mode (`*.domain`) with passive DNS sniffing and merged gateway + system resolution, TTL-aware DNS refreshes, non-persistent `/32` host-route management with TCP socket resets and safe rollback of owned routes only, HTTP/3 QUIC fallback for direct sites, related-domain discovery, and a built-in recommended sites list.
- Added per-domain route diagnostics (IPv4/IPv6 DNS, OS best interface/source IP probe, open TCP connections) and external `/32` host-route inspection.
- Added application-level split tunneling via `PyDivert` / `WinDivert` with TCP/UDP source-address translation, IPv4 fragment tracking, routed packet counters, manual reconnect, VPN TCP reset on activation, and a running applications picker.
- Implemented a lightweight system tray icon and context menu (Open, Refresh DNS, Quit), silent `--minimized` autostart mode with WebView2 suspend and memory trimming when hidden in tray, UAC elevation support, single-instance window activation, configurable close behavior, and Windows Task Scheduler autostart.
- Added `scripts/build.ps1` to package Windows portable (`--onedir`) and single-file (`--onefile`) PyInstaller releases.
