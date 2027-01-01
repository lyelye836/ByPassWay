const ICONS = {
  globe: '<circle cx="8" cy="8" r="6"/><path d="M2 8h12M8 2c2 2 2 10 0 12M8 2c-2 2-2 10 0 12"/>',
  app: '<rect x="2" y="3" width="12" height="10" rx="2"/><path d="M2 6.5h12"/>',
  gear: '<circle cx="8" cy="8" r="2"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M3.4 12.6l1.4-1.4M11.2 4.8l1.4-1.4"/>',
  moon: '<path d="M13 9.5A5.5 5.5 0 0 1 6.5 3 5.5 5.5 0 1 0 13 9.5z"/>',
  sun: '<circle cx="8" cy="8" r="3"/><path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1 1M11.6 11.6l1 1M3.4 12.6l1-1M11.6 4.4l1-1"/>',
  exit: '<path d="M6 2.5H4a1 1 0 0 0-1 1v9a1 1 0 0 0 1 1h2M10 5l3 3-3 3M13 8H6"/>',
  info: '<circle cx="8" cy="8" r="6.5"/><path d="M8 7v4M8 4.6h.01"/>',
  search: '<circle cx="7" cy="7" r="4.5"/><path d="M10.5 10.5L14 14"/>',
  trash: '<path d="M3 4.5h10M6.5 4.5V3h3v1.5M4.5 4.5l.6 8h5.8l.6-8"/>',
  plus: '<path d="M8 3v10M3 8h10"/>',
  diag: '<path d="M2 8h3l2-4.5 2.5 9L11.5 8H14"/>',
  pause: '<path d="M5.5 3.5v9M10.5 3.5v9"/>',
  play: '<path d="M5 3.5l7.5 4.5L5 12.5z"/>',
  update: '<path d="M8 2.5v8M4.5 7L8 10.5 11.5 7M3 13h10"/>',
  winMin: '<path d="M3 8h10"/>',
  winMax: '<rect x="3" y="3" width="10" height="10" rx="1"/>',
  winRestore: '<rect x="3" y="5" width="8" height="8" rx="1"/><path d="M5.5 5V3.5a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H11"/>',
  winClose: '<path d="M3.5 3.5l9 9M12.5 3.5l-9 9"/>',
};

const LOGO_SVG =
  '<svg viewBox="0 0 32 32" style="width:26px;height:26px;stroke:none">' +
  '<rect width="32" height="32" rx="7" style="fill:var(--tx)"/>' +
  '<path d="M10 7h7a4.5 4.5 0 0 1 0 9h-7zM10 16h8a4.5 4.5 0 0 1 0 9h-8z" style="fill:var(--bg)"/>' +
  '<path d="M6 27L26 5" style="stroke:var(--tx);stroke-width:2.6;stroke-linecap:round"/>' +
  '</svg>';

const ROUTE_LABEL = { direct: "Напрямую", vpn: "Через VPN" };
const LOG_COLOR = { action: "var(--ok)", warn: "var(--warn)", error: "var(--err)" };

const ui = {
  tab: "sites",
  _lastTab: null,
  query: "",
  logTab: "action",
  onboardingStep: 0,
  onbOpen: false,
  diagDomain: "",
  _chipShown: false,
  state: {
    version: "0.1.5.6",
    theme: "dark",
    paused: false,
    onboarding_completed: true,
    pause_warning: null,
    updates: { auto_check: true, auto_install: false },
    update: { state: "idle", latest_version: null, progress: 0, notes: "", release_url: "", error: null, can_auto_install: false },
    sites: [],
    apps: [],
    dns: { enabled: true, interval_minutes: 5 },
    quic_fallback: true,
    close_action: "tray",
    autostart: false,
    logs: [],
    recommended: [],
    recommended_catalog_version: "",
    network: {
      gateway: "—",
      adapter: "—",
      local_ip: "—",
      local_ip6: "—",
      vpn: "—",
      is_admin: false,
      external_routes_count: 0,
    },
  },
};

const $ = (sel) => document.querySelector(sel);
const ic = (name) => `<svg viewBox="0 0 16 16">${ICONS[name]}</svg>`;
const esc = (s) =>
  String(s).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
const REC_CHECK_SVG = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-6.5"/></svg>';
const siteIcon = (domain) => `icons/sites/${String(domain).replace(/\./g, "_")}.png`;

function api() {
  return window.pywebview && window.pywebview.api;
}

async function callApi(method, ...args) {
  const bridge = api();
  if (!bridge || typeof bridge[method] !== "function") {
    throw new Error("Python API недоступен");
  }
  const res = await bridge[method](...args);
  if (res && res.ok === false) {
    throw new Error(res.error || "Ошибка выполнения операции");
  }
  if (res && res.state) {
    applyState(res.state);
  }
  return res;
}

function updateChipProps() {
  const upd = ui.state.update || {};
  const show = upd.state === "available" || upd.state === "downloading" || upd.state === "installing";
  if (!show) return null;
  const ver = upd.latest_version ? `v${upd.latest_version}` : "";
  const isBusy = upd.state === "downloading" || upd.state === "installing";
  const label =
    upd.state === "downloading"
      ? `${upd.progress || 0}%`
      : upd.state === "installing"
        ? "Установка…"
        : ver || "Обновить";
  const fullTitle =
    upd.state === "downloading"
      ? `Загрузка BypassWay ${ver}: ${upd.progress || 0}%`
      : upd.state === "installing"
        ? `Установка BypassWay ${ver}…`
        : upd.can_auto_install
          ? `Доступна версия ${ver} — нажмите, чтобы обновить`
          : `Доступна версия ${ver} — открыть страницу релиза`;
  return { show: true, isBusy, label, fullTitle };
}

function syncUpdateChip(btn) {
  if (!btn) return;
  const props = updateChipProps();
  if (!props) {
    btn.hidden = true;
    btn.classList.remove("chip-enter");
    ui._chipShown = false;
    return;
  }
  const firstReveal = !ui._chipShown;
  ui._chipShown = true;
  btn.hidden = false;
  if (firstReveal) btn.classList.add("chip-enter");
  btn.disabled = props.isBusy;
  btn.title = props.fullTitle;
  btn.setAttribute("aria-label", props.fullTitle);
  btn.innerHTML = `${ic("update")}<span>${esc(props.label)}</span>`;
}

function renderTitlebar() {
  const tb = $("#titlebar");
  const edges = $("#resizeEdges");
  const isCustom = ui.state.titlebar_mode === "custom";
  if (tb) tb.hidden = !isCustom;
  if (edges) edges.hidden = !isCustom;
  if (!isCustom) return;

  syncUpdateChip($("#tbUpdateBtn"));

  const isMax = document.documentElement.dataset.maximized === "true";
  const minBtn = $('[data-win="min"]');
  const maxBtn = $('[data-win="max"]');
  const closeBtn = $('[data-win="close"]');
  if (minBtn) minBtn.innerHTML = ic("winMin");
  if (maxBtn) {
    maxBtn.innerHTML = ic(isMax ? "winRestore" : "winMax");
    maxBtn.title = isMax ? "Восстановить" : "Развернуть";
  }
  if (closeBtn) closeBtn.innerHTML = ic("winClose");
}

function mergeUpdateState(prev, next) {
  if (!prev || !next) return next;
  const p = prev.update || null;
  const n = next.update || null;
  if (!p) return next;
  if (!n) return { ...next, update: p };
  const sameVersion = !p.latest_version || !n.latest_version || p.latest_version === n.latest_version;
  if (!sameVersion) return next;
  if (p.state === "downloading" && n.state === "downloading") {
    return { ...next, update: { ...n, progress: Math.max(Number(n.progress) || 0, Number(p.progress) || 0) } };
  }
  const staleWhileBusy =
    (p.state === "downloading" || p.state === "installing") &&
    (!n.state || ["idle", "checking", "available", "up_to_date", "downloading"].includes(n.state));
  if (staleWhileBusy) {
    return { ...next, update: p };
  }
  return next;
}

function applyState(next) {
  const merged = mergeUpdateState(ui.state, next);
  ui.state = merged;
  document.documentElement.dataset.theme = merged.theme || "dark";
  document.documentElement.dataset.titlebar = merged.titlebar_mode || "native";
  renderTitlebar();
}

const prefersReducedMotion = () =>
  typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

function toast(message) {
  document.querySelectorAll(".toast").forEach((el) => el.remove());
  const el = document.createElement("div");
  el.className = "toast";
  el.setAttribute("role", "status");
  el.setAttribute("aria-live", "polite");
  el.setAttribute("aria-atomic", "true");
  el.textContent = message;
  document.body.appendChild(el);
  setTimeout(() => {
    if (!el.isConnected) return;
    if (prefersReducedMotion()) {
      el.remove();
      return;
    }
    el.classList.add("out");
    setTimeout(() => el.remove(), 170);
  }, 2200);
}

const sw = (on, attrs, label = "") =>
  `<button class="sw ${on ? "on" : ""}" type="button" role="switch" aria-checked="${Boolean(on)}"` +
  `${label ? ` aria-label="${esc(label)}"` : ""} ${attrs}></button>`;

const routeBtn = (route, attrs) =>
  `<button class="route ${esc(route)}" type="button" ${attrs} title="Сменить маршрут">${esc(ROUTE_LABEL[route] || route)}</button>`;

function renderSidebar() {
  $("#logo").innerHTML = LOGO_SVG;
  // In native titlebar mode (#titlebar hidden), keep the compact update chip accessible in the brand row.
  const brand = $(".brand");
  if (brand) {
    let nativeChip = $("#nativeUpdateBtn");
    if (ui.state.titlebar_mode !== "custom") {
      if (!nativeChip) {
        nativeChip = document.createElement("button");
        nativeChip.type = "button";
        nativeChip.id = "nativeUpdateBtn";
        nativeChip.className = "tb-update";
        nativeChip.hidden = true;
        brand.appendChild(nativeChip);
      }
      syncUpdateChip(nativeChip);
    } else if (nativeChip) {
      nativeChip.remove();
    }
  }

  const navItems = [
    ["sites", "globe", "Сайты"],
    ["apps", "app", "Приложения"],
    ["settings", "gear", "Параметры"],
  ];
  $("#nav").innerHTML = navItems
    .map(
      ([key, icon, title]) =>
        `<button class="nav ${ui.tab === key ? "on" : ""}" type="button" data-nav="${key}" title="${title}">` +
        `${ic(icon)}<span class="lb">${title}</span></button>`
    )
    .join("");

  const pauseBtn = $("#pauseBtn");
  if (pauseBtn) {
    const paused = Boolean(ui.state.paused);
    pauseBtn.classList.toggle("is-paused", paused);
    pauseBtn.innerHTML = ic(paused ? "play" : "pause") + `<span class="lb">${paused ? "Возобновить" : "Пауза"}</span>`;
    const label = paused ? "Возобновить правила" : "Пауза для всех сайтов и приложений";
    pauseBtn.title = label;
    pauseBtn.setAttribute("aria-label", label);
  }

  const dark = ui.state.theme === "dark";
  $("#theme").innerHTML = ic(dark ? "sun" : "moon") + `<span class="lb">${dark ? "Светлая тема" : "Тёмная тема"}</span>`;
  $("#theme").setAttribute("aria-label", dark ? "Светлая тема" : "Тёмная тема");
  $("#quit").innerHTML = ic("exit") + '<span class="lb">Выйти</span>';
  $("#quit").setAttribute("aria-label", "Выйти из BypassWay");
}

function pauseBannerMarkup() {
  if (!ui.state.paused) return "";
  const warn = ui.state.pause_warning;
  const text = warn || "Все правила на паузе — трафик идёт по системным маршрутам (VPN).";
  const retryBtn = warn
    ? '<button class="btn sm" type="button" data-act="retryPause">Повторить очистку</button>'
    : "";
  return (
    `<div class="pause-banner ${warn ? "warn" : ""}" role="status">` +
    `<div class="pause-banner-info"><span class="dot"></span><span>${esc(text)}</span></div>` +
    `<div class="pause-banner-acts">${retryBtn}` +
    `<button class="btn pri sm" type="button" data-act="resumeRules">Возобновить</button></div></div>`
  );
}

function sitesListMarkup() {
  const q = ui.query.trim().toLowerCase();
  const rows = ui.state.sites.filter((s) => s.domain.toLowerCase().includes(q));
  if (!rows.length) {
    return `<div class="empty">${ui.state.sites.length ? "Ничего не найдено" : "Список пуст. Добавьте первый сайт."}</div>`;
  }
  return rows
    .map((s) => {
      const st = s.status || {};
      const statusClass =
        st.state === "active" || st.state === "warn" || st.state === "error" || st.state === "paused"
          ? `st-${st.state}`
          : "";
      const ipsTitle = Array.isArray(st.ips) && st.ips.length ? st.ips.join(", ") : "";
      const conflict = st.state === "warn" && Boolean(st.conflict);
      const sub = st.text
        ? conflict
          ? `<button class="nm-fix st-warn" type="button" data-site-diag="${esc(s.domain)}" title="Конфликт маршрута. Нажмите, чтобы посмотреть и исправить">${esc(st.text)} · исправить</button>`
          : `<small class="${statusClass}" title="${esc(ipsTitle)}">${esc(st.text)}</small>`
        : "";
      return (
        `<div class="row ${s.enabled ? "" : "off"}">` +
        `<div class="nm"><b>${esc(s.domain)}</b>${sub}</div>` +
        routeBtn(s.route, `data-site-route="${esc(s.domain)}"`) +
        sw(s.enabled, `data-site-toggle="${esc(s.domain)}"`, `${s.enabled ? "Отключить" : "Включить"} ${s.domain}`) +
        `<button class="ib diag" type="button" data-site-diag="${esc(s.domain)}" title="Диагностика и связанные домены">${ic("diag")}</button>` +
        `<button class="ib" type="button" data-site-del="${esc(s.domain)}" title="Удалить">${ic("trash")}</button>` +
        "</div>"
      );
    })
    .join("");
}

function appsListMarkup() {
  const q = ui.query.trim().toLowerCase();
  const rows = ui.state.apps.filter(
    (a) => a.name.toLowerCase().includes(q) || a.executable.toLowerCase().includes(q) || a.path.toLowerCase().includes(q)
  );
  if (!rows.length) {
    return `<div class="empty">${ui.state.apps.length ? "Ничего не найдено" : "Список пуст. Добавьте приложение."}</div>`;
  }
  return rows
    .map((a) => {
      const key = esc(a.path || a.executable);
      const st = a.status || {};
      const statusClass =
        st.state === "active" || st.state === "warn" || st.state === "error" || st.state === "paused"
          ? `st-${st.state}`
          : "";
      const pktText = st.state === "active" && st.packets > 0 ? ` · ${st.packets} пак.` : "";
      const subText = st.text ? `${a.executable} · ${st.text}${pktText}` : a.executable;
      return (
        `<div class="row ${a.enabled ? "" : "off"}">` +
        `<div class="ico">${ic("app")}</div>` +
        `<div class="nm"><b>${esc(a.name)}</b><small class="${statusClass}" title="${esc(a.path)}">${esc(subText)}</small></div>` +
        routeBtn(a.route, `data-app-route="${key}"`) +
        sw(a.enabled, `data-app-toggle="${key}"`, `${a.enabled ? "Отключить" : "Включить"} ${a.name}`) +
        `<button class="ib" type="button" data-app-del="${key}" title="Удалить">${ic("trash")}</button>` +
        "</div>"
      );
    })
    .join("");
}

function renderListOnly() {
  const list = $("#list");
  if (!list) return;
  if (ui.tab === "sites") list.innerHTML = sitesListMarkup();
  else if (ui.tab === "apps") list.innerHTML = appsListMarkup();
}

function conflictedSiteCount() {
  return (ui.state.sites || []).filter(
    (s) => s.enabled && s.route === "direct" && s.status && s.status.conflict
  ).length;
}

function sitesConflictBannerMarkup() {
  const count = conflictedSiteCount();
  if (!count) return "";
  return (
    `<div class="pause-banner warn" role="status">` +
    `<div class="pause-banner-info"><span class="dot"></span><span>Конфликты маршрутов: ${count}. ` +
    `Другой /32-маршрут (старый шлюз или VPN) мешает прямым IP сайтов.</span></div>` +
    `<div class="pause-banner-acts">` +
    `<button class="btn pri sm" type="button" data-act="fixAllConflicts">Исправить все</button></div></div>`
  );
}

function renderSitesView() {
  return (
    `<div class="head"><h1>Сайты</h1>` +
    `<button class="btn" type="button" data-act="rec">Рекомендуемые</button>` +
    `<button class="btn pri" type="button" data-act="addSite">${ic("plus")}Добавить сайт</button></div>` +
    sitesConflictBannerMarkup() +
    `<div class="search">${ic("search")}<input id="q" class="field" placeholder="Поиск" value="${esc(ui.query)}"></div>` +
    `<div class="list" id="list">${sitesListMarkup()}</div>`
  );
}

function renderAppsView() {
  return (
    `<div class="head"><h1>Приложения</h1>` +
    `<button class="btn" type="button" data-act="reconnectApps" title="Сбросить открытые соединения приложений для переключения маршрута">Переподключить</button>` +
    `<button class="btn" type="button" data-act="procs">Запущенные процессы</button>` +
    `<button class="btn pri" type="button" data-act="addApp">${ic("plus")}Добавить приложение</button></div>` +
    `<div class="search">${ic("search")}<input id="q" class="field" placeholder="Поиск" value="${esc(ui.query)}"></div>` +
    `<div class="list" id="list">${appsListMarkup()}</div>`
  );
}

function renderSettingsView() {
  const s = ui.state;
  const closeModes = [
    ["tray", "Сворачивать в трей"],
    ["quit", "Завершать работу"],
    ["ask", "Спрашивать"],
  ];
  const logTabs = [
    ["action", "Действия"],
    ["warn", "Предупреждения"],
    ["error", "Ошибки"],
  ];
  const logs = s.logs.filter((entry) => entry.level === ui.logTab);
  const net = s.network || {};

  return (
    `<div class="head"><h1>Параметры</h1></div>` +
    `<div class="sec"><h2>Автообновление DNS и QUIC</h2>` +
    `<div class="kv"><span>Включить автообновление DNS</span>${sw(s.dns.enabled, 'data-opt="dns"', "Автообновление DNS")}</div>` +
    `<div class="kv"><span>Интервал (верхний предел, с учётом TTL)</span><select id="dnsInterval">${[1, 5, 10, 15, 30]
      .map((m) => `<option value="${m}" ${m === s.dns.interval_minutes ? "selected" : ""}>${m} мин</option>`)
      .join("")}</select></div>` +
    `<div class="kv"><span>Отключать QUIC (HTTP/3) для прямых сайтов</span>${sw(s.quic_fallback !== false, 'data-opt="quic"', "Отключать QUIC для прямых сайтов")}</div>` +
    `<div class="kv"><span></span><button class="btn" type="button" data-act="dnsNow">Обновить сейчас</button></div></div>` +
    `<div class="sec"><div class="sec-head"><h2>Сетевое подключение</h2><button class="btn sm" type="button" data-act="refreshNet">Обновить</button></div>` +
    [
      ["Физический шлюз", net.gateway || "—"],
      ["Физический адаптер", net.adapter || "—"],
      ["Локальный IPv4", net.local_ip || "—"],
      ["Локальный IPv6", net.local_ip6 || "Отсутствует"],
      ["VPN-интерфейс", net.vpn || "—"],
    ]
      .map(([k, v]) => `<div class="kv"><span>${k}</span><span>${esc(v)}</span></div>`)
      .join("") +
    (net.is_admin
      ? ""
      : `<div class="kv"><span></span><button class="btn" type="button" data-act="elevate">Перезапустить от администратора</button></div>`) +
    `</div>` +
    `<div class="sec"><h2>Поведение</h2>` +
    `<div class="kv"><span>При закрытии окна</span><span class="seg">${closeModes
      .map(([k, t]) => `<button type="button" class="${s.close_action === k ? "on" : ""}" data-close="${k}">${t}</button>`)
      .join("")}</span></div>` +
    `<div class="kv"><span>Запускать вместе с Windows</span>${sw(s.autostart, 'data-opt="autostart"', "Запускать вместе с Windows")}</div></div>` +
    `<div class="sec"><h2>Обновления</h2>` +
    `<div class="kv"><span>Проверять обновления автоматически</span>${sw((s.updates || {}).auto_check !== false, 'data-opt="updCheck"', "Проверять обновления автоматически")}</div>` +
    `<div class="kv"><span>Устанавливать обновления автоматически</span>${sw(Boolean((s.updates || {}).auto_install), 'data-opt="updInstall"', "Устанавливать обновления автоматически")}</div>` +
    (() => {
      const upd = s.update || {};
      const statusText =
        upd.state === "checking"
          ? "Проверяю обновления…"
          : upd.state === "available"
            ? `Доступна версия v${upd.latest_version}`
            : upd.state === "downloading"
              ? `Загрузка: ${upd.progress || 0}%`
              : upd.state === "installing"
                ? "Установка обновления…"
                : upd.state === "up_to_date"
                  ? `Актуальная версия (${s.version || "0.1.5.6"})`
                  : upd.state === "error"
                    ? `Ошибка: ${upd.error || "не удалось проверить"}`
                    : `Текущая версия: ${s.version || "0.1.5.6"}`;
      const actionBtn =
        upd.state === "available"
          ? `<button class="btn pri sm" type="button" data-act="installUpdate">${upd.can_auto_install ? `Обновить до v${esc(upd.latest_version)}` : "Открыть релиз"}</button>`
          : `<button class="btn sm" type="button" data-act="checkUpdates" ${upd.state === "checking" || upd.state === "downloading" || upd.state === "installing" ? "disabled" : ""}>Проверить сейчас</button>`;
      const progBar =
        upd.state === "downloading" || upd.state === "installing"
          ? `<div class="update-prog"><i style="width:${Math.max(4, Math.min(100, Number(upd.progress) || 0))}%"></i></div>`
          : "";
      return `<div class="kv"><span>${esc(statusText)}</span><span>${actionBtn}</span></div>${progBar}`;
    })() +
    `</div>` +
    `<div class="sec"><h2>Журнал</h2>` +
    `<div class="tabs"><span class="seg">${logTabs
      .map(([k, t]) => `<button type="button" class="${ui.logTab === k ? "on" : ""}" data-log="${k}">${t}</button>`)
      .join("")}</span>` +
    `<button class="btn sm" type="button" data-act="copyLogs">Копировать</button>` +
    `<button class="btn sm" type="button" data-act="exportLogs">Сохранить</button>` +
    `<button class="btn sm" type="button" data-act="clearLogs">Очистить</button></div>` +
    `<div class="log">${
      logs.length
        ? logs
            .map(
              (x) =>
                `<div class="row"><time>${esc(x.time)}</time>` +
                `<span class="dot" style="background:${LOG_COLOR[x.level] || "var(--tx2)"}"></span>` +
                `<span class="nm">${esc(x.message)}</span></div>`
            )
            .join("")
        : '<div class="empty" style="padding:24px 0">Записей нет</div>'
    }</div></div>` +
    `<div class="sec"><details><summary>О программе</summary>` +
    [
      ["Программа", "BypassWay"],
      ["Версия", s.version || "0.1.5.6"],
      ["Разработчик", "lyelye836"],
      ["Лицензия", "MIT"],
    ]
      .map(([k, v]) => `<div class="kv"><span>${k}</span><span>${esc(v)}</span></div>`)
      .join("") +
    `</details></div>`
  );
}

function render({ animate = false } = {}) {
  renderSidebar();
  const main = $("#main");
  const tabChanged = ui._lastTab !== null && ui._lastTab !== ui.tab;
  ui._lastTab = ui.tab;
  const shouldAnimate = animate || tabChanged;
  const viewHtml =
    ui.tab === "sites" ? renderSitesView() : ui.tab === "apps" ? renderAppsView() : renderSettingsView();
  main.innerHTML = `<div class="view-wrap${shouldAnimate ? " view-enter" : ""}">${pauseBannerMarkup()}${viewHtml}</div>`;
}

let _modalCloseTimer = null;

function openModal(title, subtitle, body, actions, { wide = false, rec = false, onboarding = false, bodyClass = "" } = {}) {
  const dlg = $("#modal");
  if (_modalCloseTimer) {
    clearTimeout(_modalCloseTimer);
    _modalCloseTimer = null;
  }
  dlg.classList.remove("closing");
  dlg.classList.toggle("wide", Boolean(wide));
  dlg.classList.toggle("rec", Boolean(rec));
  dlg.classList.toggle("onb", Boolean(onboarding));
  dlg.innerHTML =
    `<h3 id="modalTitle">${esc(title)}</h3>` +
    (subtitle ? `<p class="s">${esc(subtitle)}</p>` : "") +
    `<div class="body${bodyClass ? ` ${bodyClass}` : ""}">${body}</div>` +
    `<div class="acts">${actions}</div>`;
  if (onboarding) {
    dlg.removeAttribute("aria-labelledby");
    dlg.setAttribute("aria-label", title || "Знакомство с BypassWay");
  } else {
    dlg.setAttribute("aria-labelledby", "modalTitle");
    dlg.removeAttribute("aria-label");
  }
  if (!dlg.open) dlg.showModal();
  const field = dlg.querySelector(".field");
  if (field) field.focus({ preventScroll: true });
}

function closeModal({ immediate = false } = {}) {
  const dlg = $("#modal");
  if (!dlg.open) {
    dlg.classList.remove("wide", "rec", "onb", "closing");
    dlg.removeAttribute("aria-labelledby");
    dlg.removeAttribute("aria-label");
    dlg.innerHTML = "";
    return;
  }
  if (immediate || prefersReducedMotion()) {
    dlg.close();
    dlg.classList.remove("wide", "rec", "onb", "closing");
    dlg.removeAttribute("aria-labelledby");
    dlg.removeAttribute("aria-label");
    dlg.innerHTML = "";
    return;
  }
  if (dlg.classList.contains("closing")) return;
  dlg.classList.add("closing");
  _modalCloseTimer = setTimeout(() => {
    _modalCloseTimer = null;
    if (dlg.open) dlg.close();
    dlg.classList.remove("wide", "rec", "onb", "closing");
    dlg.removeAttribute("aria-labelledby");
    dlg.removeAttribute("aria-label");
    dlg.innerHTML = "";
  }, 150);
}

const routeSeg = () =>
  '<span class="seg" data-route-seg><button type="button" class="on" data-v="direct">Напрямую</button>' +
  '<button type="button" data-v="vpn">Через VPN</button></span>';

const selectedRoute = () => ($("#modal .seg .on") || { dataset: { v: "direct" } }).dataset.v;
const CANCEL_BTN = '<button class="btn" type="button" data-act="close">Отмена</button>';

const ONB_STEPS = 3;

function onbStepMarkup() {
  if (ui.onboardingStep === 0) {
    return (
      '<h2 tabindex="-1">Что делает BypassWay?</h2>' +
      '<p>Выбранные сайты и приложения идут через обычное подключение напрямую, а всё остальное — как обычно, через VPN.</p>' +
      '<div class="onb-illus">' +
      '<div class="onb-lane direct"><b>Напрямую</b><span class="onb-arrow" aria-hidden="true">←</span>' +
      '<span class="onb-chip"><em></em>Госуслуги</span><span class="onb-chip"><em></em>Wildberries</span><span class="onb-chip"><em></em>Банк</span></div>' +
      '<div class="onb-lane vpn"><b>Через VPN</b><span class="onb-arrow" aria-hidden="true">←</span>' +
      '<span class="onb-chip">Остальные сайты</span><span class="onb-chip">и приложения</span></div>' +
      '</div>'
    );
  }
  if (ui.onboardingStep === 1) {
    return (
      '<h2 tabindex="-1">Проверьте VPN и Kill Switch</h2>' +
      '<p>BypassWay работает поверх вашего VPN. Если VPN-клиент включает строгий Kill Switch, он может блокировать и прямые соединения.</p>' +
      '<div class="onb-cards">' +
      '<div class="onb-card"><span class="onb-num">1</span><div><b>VPN запущен</b><span>Обычный туннель продолжает работать для всего остального трафика.</span></div></div>' +
      '<div class="onb-card"><span class="onb-num">2</span><div><b>Kill Switch не мешает</b><span>Выключите его или разрешите прямой трафик на физический шлюз.</span></div></div>' +
      '</div>'
    );
  }
  return (
    '<h2 tabindex="-1">Готово — добавьте первый сайт</h2>' +
    '<p>Начните с готового списка популярных сервисов или введите домен вручную. Правило сразу появится в списке, и его можно будет выключить в любой момент.</p>' +
    `<div class="onb-note">${ic("info")}<span>Если сайт грузится не полностью, откройте «Диагностика → Найти связанные домены» — часть ресурсов может жить на других доменах.</span></div>`
  );
}

function onboardingBodyMarkup() {
  const dots = Array.from({ length: ONB_STEPS }, (_, i) => `<i class="${i === ui.onboardingStep ? "on" : ""}"></i>`).join("");
  return (
    '<div class="onb-top"><div class="onb-dots" aria-hidden="true">' + dots + '</div>' +
    `<span class="onb-counter">Шаг ${ui.onboardingStep + 1} из ${ONB_STEPS}</span></div>` +
    `<div class="onb-step">${onbStepMarkup()}</div>`
  );
}

function onboardingActionsMarkup() {
  const isLast = ui.onboardingStep === ONB_STEPS - 1;
  return (
    '<button class="onb-skip" type="button" data-onb="skip">Пропустить</button>' +
    '<span class="onb-spacer"></span>' +
    `<button class="btn" type="button" data-onb="back"${ui.onboardingStep === 0 ? " disabled" : ""}>Назад</button>` +
    `<button class="btn pri" type="button" data-onb="${isLast ? "add" : "next"}">${isLast ? "Добавить сайт" : "Далее"}</button>`
  );
}

function paintOnboarding() {
  openModal("Знакомство с BypassWay", "", onboardingBodyMarkup(), onboardingActionsMarkup(), {
    onboarding: true,
    bodyClass: "onb-body",
  });
  const heading = document.querySelector("#modal .onb-step h2");
  if (heading) heading.focus({ preventScroll: true });
}

function showOnboarding() {
  ui.onboardingStep = 0;
  ui.onbOpen = true;
  paintOnboarding();
}

async function ensureOnboardingCompleted() {
  if (ui.state.onboarding_completed) return;
  ui.state.onboarding_completed = true;
  try {
    await callApi("complete_onboarding");
  } catch (err) {
    toast(err.message);
  }
}

async function finishOnboarding() {
  await ensureOnboardingCompleted();
  ui.onbOpen = false;
}

function hydrateSiteIcons(root) {
  if (!root) return;
  root.querySelectorAll(".rec-logo img").forEach((img) => {
    const drop = () => img.remove();
    if (img.complete && img.naturalWidth === 0) drop();
    else img.addEventListener("error", drop, { once: true });
  });
}

function refreshProcessSelection() {
  const count = document.querySelectorAll("#pl .proc-row input:checked").length;
  const countEl = $("[data-proc-count]");
  if (countEl) countEl.textContent = `Выбрано ${count}`;
  const addCount = $("[data-proc-add]");
  if (addCount) addCount.textContent = String(count);
  const addBtn = $("[data-act=doProcs]");
  if (addBtn) addBtn.disabled = count === 0;
}

function refreshRecommendedState() {
  const modal = $("#modal");
  if (!modal || !modal.classList.contains("rec")) return;
  const boxes = [...modal.querySelectorAll(".rec-card input")];
  const count = boxes.filter((box) => box.checked).length;
  const countEl = $("#recCount");
  if (countEl) countEl.textContent = String(count);
  const addCount = $("#recAddCount");
  if (addCount) addCount.textContent = String(count);
  const addBtn = $("[data-act=recSel]");
  if (addBtn) addBtn.disabled = count === 0;
  const allBtn = modal.querySelector('[data-rec-action="all"]');
  if (allBtn) allBtn.disabled = count === boxes.length;
  const noneBtn = modal.querySelector('[data-rec-action="none"]');
  if (noneBtn) noneBtn.disabled = count === 0;
  modal.querySelectorAll(".rec-group").forEach((group) => {
    const groupBoxes = [...group.querySelectorAll(".rec-card input")];
    const selected = groupBoxes.filter((box) => box.checked).length;
    const selectBtn = group.querySelector('[data-rec-cat-action="all"]');
    const clearBtn = group.querySelector('[data-rec-cat-action="none"]');
    if (selectBtn) selectBtn.disabled = selected === groupBoxes.length;
    if (clearBtn) clearBtn.disabled = selected === 0;
  });
}

const ACTIONS = {
  close: closeModal,

  addSite() {
    openModal(
      "Добавить сайт",
      "",
      `<input id="dom" class="field" placeholder="example.com">` +
        `<label class="chk"><input type="checkbox" id="domSub" checked>Включая поддомены (*.домен)</label>` +
        `${routeSeg()}<div id="err" class="err-msg"></div>`,
      CANCEL_BTN + '<button class="btn pri" type="button" data-act="doAddSite">Добавить</button>'
    );
  },

  async doAddSite() {
    const err = $("#err");
    const btn = $("[data-act=doAddSite]");
    if (btn && btn.disabled) return;
    if (btn) btn.disabled = true;
    try {
      const incSub = Boolean($("#domSub") && $("#domSub").checked);
      await callApi("add_site", $("#dom").value, selectedRoute(), incSub);
      closeModal();
      render();
      toast("Сайт добавлен");
    } catch (e) {
      if (err) err.textContent = e.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  },

  rec() {
    const existing = new Set(ui.state.sites.map((s) => s.domain));
    const groups = (ui.state.recommended || [])
      .map((group) => {
        const sites = Array.isArray(group.sites) ? group.sites : [];
        const rows = sites
          .map((site) => {
            const domain = site.domain;
            const name = site.name || domain;
            const added = existing.has(domain);
            return (
              `<label class="rec-card">` +
              `<span class="rec-logo"><span class="rec-logo-fallback" aria-hidden="true">${esc(name.slice(0, 1).toUpperCase())}</span>` +
              `<img src="${esc(siteIcon(domain))}" alt="" width="20" height="20" loading="lazy" decoding="async"></span>` +
              `<span class="rec-text"><span class="rec-name">${esc(name)}</span>` +
              `<span class="rec-domain">${esc(domain)}${added ? " · уже добавлен" : ""}</span></span>` +
              `<input class="rec-input" type="checkbox" value="${esc(domain)}" checked>` +
              `<span class="rec-check" aria-hidden="true">${REC_CHECK_SVG}</span>` +
              `</label>`
            );
          })
          .join("");
        return (
          `<section class="rec-group" data-rec-group="${esc(group.group)}">` +
          `<div class="rec-group-head">` +
          `<span class="rec-group-name">${esc(group.group)}</span>` +
          `<span class="rec-group-count">${sites.length}</span>` +
          `<span class="rec-group-line" aria-hidden="true"></span>` +
          `<span class="rec-group-actions">` +
          `<button class="rec-link" type="button" data-rec-cat="${esc(group.group)}" data-rec-cat-action="all">Выбрать</button>` +
          `<button class="rec-link" type="button" data-rec-cat="${esc(group.group)}" data-rec-cat-action="none">Снять</button>` +
          `</span>` +
          `</div>` +
          `<div class="rec-grid">${rows}</div>` +
          `</section>`
        );
      })
      .join("");
    const total = (ui.state.recommended || []).reduce(
      (sum, group) => sum + (Array.isArray(group.sites) ? group.sites.length : 0),
      0
    );
    const body =
      `<div class="rec-toolbar">` +
      `<span class="rec-count">Выбрано <b id="recCount">0</b> из ${total}</span>` +
      `<span class="rec-toolbar-actions">` +
      `<button class="rec-link" type="button" data-rec-action="all">Выбрать все</button>` +
      `<span class="rec-sep" aria-hidden="true"></span>` +
      `<button class="rec-link" type="button" data-rec-action="none">Снять все</button>` +
      `</span>` +
      `</div>` +
      `<div class="rec-list" id="recList">${groups}</div>`;
    const catalogNote = ui.state.recommended_catalog_version
      ? ` · каталог ${ui.state.recommended_catalog_version}`
      : "";
    openModal(
      "Рекомендуемые сайты",
      `Популярные сервисы, которые лучше пускать напрямую${catalogNote}`,
      body,
      CANCEL_BTN +
        '<button class="btn pri" type="button" data-act="recSel">Добавить выбранные (<span id="recAddCount">0</span>)</button>',
      { rec: true, bodyClass: "rec-body" }
    );
    hydrateSiteIcons($("#modal"));
    refreshRecommendedState();
  },

  async recSel() {
    const btn = $("[data-act=recSel]");
    if (btn && btn.disabled) return;
    if (btn) btn.disabled = true;
    try {
      const list = [...document.querySelectorAll("#modal .rec-card input:checked")].map((i) => i.value);
      const res = await callApi("add_recommended_sites", list);
      closeModal({ immediate: true });
      render();
      toast(res.added ? `Добавлено сайтов: ${res.added}` : "Все выбранные уже добавлены");
    } catch (e) {
      toast(e.message);
    } finally {
      if (btn && btn.isConnected) btn.disabled = false;
    }
  },

  addApp() {
    openModal(
      "Добавить приложение",
      "",
      `<div style="display:flex;gap:8px"><input id="appPath" class="field" placeholder="C:\\Program Files\\App\\app.exe">` +
        `<button class="btn" type="button" data-act="pickExe">Выбрать</button></div>${routeSeg()}<div id="err" class="err-msg"></div>`,
      CANCEL_BTN + '<button class="btn pri" type="button" data-act="doAddApp">Добавить</button>'
    );
  },

  async pickExe() {
    try {
      const res = await callApi("pick_executable");
      if (res && res.path) {
        $("#appPath").value = res.path;
        $("#err").textContent = "";
      }
    } catch (e) {
      toast(e.message);
    }
  },

  async doAddApp() {
    const err = $("#err");
    const btn = $("[data-act=doAddApp]");
    if (btn && btn.disabled) return;
    if (btn) btn.disabled = true;
    try {
      await callApi("add_app", $("#appPath").value, selectedRoute());
      closeModal({ immediate: true });
      render();
      toast("Приложение добавлено");
    } catch (e) {
      if (err) err.textContent = e.message;
    } finally {
      if (btn && btn.isConnected) btn.disabled = false;
    }
  },

  async procs() {
    try {
      const res = await callApi("list_running_processes");
      const list = res.processes || [];
      if (!list.length) {
        openModal(
          "Запущенные процессы",
          "",
          '<p class="s">Подходящих запущенных процессов не найдено.</p>',
          '<button class="btn pri" type="button" data-act="close">Понятно</button>'
        );
        return;
      }
      const existing = new Set(ui.state.apps.map((a) => (a.path || a.executable).toLowerCase()));
      const hasWindowed = list.some((p) => p.has_window);
      openModal(
        "Запущенные приложения",
        "Выберите процессы, которые нужно добавить",
        `<div class="proc-tools">` +
          `<div class="search">${ic("search")}<input id="pq" class="field" placeholder="Поиск по названию, окну или пути"></div>` +
          `<div class="proc-toggle"><span>Показать фоновые процессы</span>` +
          `<button class="sw ${hasWindowed ? "" : "on"}" id="showBg" type="button" role="switch" aria-checked="${!hasWindowed}" aria-label="Показать фоновые процессы"></button></div>` +
          `</div>` +
          `<div class="proc-list" id="pl">${list
            .map((p) => {
              const title = p.window_title || p.executable;
              const count = p.pid_count > 1 ? ` (${p.pid_count})` : "";
              const searchKey = `${p.name} ${p.window_title || ""} ${p.executable} ${p.path}`;
              const hidden = hasWindowed && !p.has_window ? "hid" : "";
              const added = existing.has(p.path.toLowerCase());
              const icon = p.icon
                ? `<img src="${esc(p.icon)}" alt="" width="22" height="22" loading="lazy" decoding="async">`
                : ic("app");
              return (
                `<label class="proc-row ${hidden}" data-p="${esc(searchKey)}" data-bg="${p.has_window ? "0" : "1"}">` +
                `<span class="proc-ic" aria-hidden="true">${icon}</span>` +
                `<span class="proc-lb"><b>${esc(p.name + count)}</b><small title="${esc(p.path)}">${esc(title)}${added ? " · уже добавлен" : ""}</small></span>` +
                `<input class="proc-input" type="checkbox" value="${esc(p.path)}">` +
                `<span class="proc-check" aria-hidden="true">${REC_CHECK_SVG}</span>` +
                `</label>`
              );
            })
            .join("")}</div>`,
        `<span class="proc-count" data-proc-count>Выбрано 0</span>` +
          CANCEL_BTN +
          '<button class="btn pri" type="button" data-act="doProcs">Добавить выбранные (<span data-proc-add>0</span>)</button>',
        { wide: true, bodyClass: "proc-body" }
      );
      refreshProcessSelection();
    } catch (e) {
      toast(e.message);
    }
  },

  async doProcs() {
    const btn = $("[data-act=doProcs]");
    if (btn && btn.disabled) return;
    if (btn) btn.disabled = true;
    try {
      const paths = [...document.querySelectorAll("#pl input:checked")].map((i) => i.value);
      const res = await callApi("add_apps_batch", paths);
      closeModal({ immediate: true });
      render();
      toast(res.added ? `Добавлено: ${res.added}` : "Нечего добавлять");
    } catch (e) {
      toast(e.message);
    } finally {
      if (btn && btn.isConnected) btn.disabled = false;
    }
  },

  async dnsNow() {
    try {
      const res = await callApi("refresh_dns_now");
      render();
      toast(res.message || "DNS проверен");
    } catch (e) {
      toast(e.message);
    }
  },

  async refreshNet() {
    try {
      await callApi("refresh_network");
      render();
      toast("Сведения о сети обновлены");
    } catch (e) {
      toast(e.message);
    }
  },

  async elevate() {
    try {
      await callApi("relaunch_as_admin");
    } catch (e) {
      toast(e.message);
    }
  },

  async hideToTray() {
    closeModal();
    await callApi("hide_to_tray");
  },

  async diagnoseSite(domain) {
    ui.diagDomain = domain;
    openModal(
      `Диагностика: ${domain}`,
      "Проверяю DNS, таблицу маршрутов и открытые соединения...",
      "",
      CANCEL_BTN,
      { wide: true }
    );
    try {
      const res = await callApi("diagnose_site", domain);
      const r = res.report;
      const verdictColor =
        r.verdict.state === "active" ? "var(--ok)" : r.verdict.state === "warn" ? "var(--warn)" : "var(--err)";
      const dns = r.dns || {};
      const ownerLabel = {
        bypassway: "BypassWay",
        external_direct: "Сторонний маршрут",
        direct: "Прямой",
        vpn: "VPN",
      };

      const warnsHtml = (r.warnings || []).length
        ? `<div class="diag-sec"><h4>Предупреждения</h4>${r.warnings
            .map((w) => `<div class="diag-warn">• ${esc(w)}</div>`)
            .join("")}</div>`
        : "";

      const probesHtml = (r.probes || []).length
        ? r.probes
            .map(
              (p) =>
                `<div class="diag-card">` +
                `<div class="diag-row"><b>${esc(p.ip)} (IPv${p.family})</b>` +
                `<span class="diag-tag ${p.path === "direct" ? "direct" : "vpn"}">` +
                `${p.path === "direct" ? "Напрямую" : "Через VPN"} · ${esc(ownerLabel[p.ownership] || p.ownership)}</span></div>` +
                `<div>Интерфейс: ${esc(p.interface)} · Исходный IP: ${esc(p.source_ip)}</div>` +
                `<div style="color:var(--tx2)">Маршрут: ${esc(p.route)}</div></div>`
            )
            .join("")
        : '<div class="diag-card">Адреса не найдены</div>';

      const connsHtml = (r.active_connections || []).length
        ? `<div class="diag-sec"><h4>Открытые TCP-соединения (${r.active_connections.length})</h4>` +
          r.active_connections
            .slice(0, 12)
            .map(
              (c) =>
                `<div class="diag-card"><div class="diag-row"><b>${esc(c.process)}</b>` +
                `<span class="diag-tag ${c.path === "direct" ? "direct" : "vpn"}">${c.path === "direct" ? "Напрямую" : "Через VPN"}</span></div>` +
                `<div>${esc(c.local)} → ${esc(c.remote)} (${esc(c.status)})</div></div>`
            )
            .join("") +
          `</div>`
        : "";

      const sys4 = (dns.system_ipv4 || []).join(", ") || dns.system_ipv4_error || "нет";
      const gw4 = (dns.gateway_ipv4 || []).join(", ") || dns.gateway_error || "не ответил";
      const sys6 = (dns.system_ipv6 || []).join(", ") || "нет";
      const ttlText = dns.gateway_ttl !== null && dns.gateway_ttl !== undefined ? `${dns.gateway_ttl} с` : "—";
      const cnamesText = (dns.gateway_cnames || []).length ? dns.gateway_cnames.join(" → ") : "нет";

      const siteCfg = ui.state.sites.find((s) => s.domain === r.domain);
      const linkedList = siteCfg && Array.isArray(siteCfg.linked_domains) ? siteCfg.linked_domains : [];
      const chipsHtml = linkedList.length
        ? `<div class="chip-row">${linkedList
            .map(
              (dom) =>
                `<span class="chip">${esc(dom)}<button type="button" data-unlink="${esc(dom)}" title="Отвязать">×</button></span>`
            )
            .join("")}</div>`
        : '<div style="color:var(--tx2)">Связанных доменов пока нет.</div>';

      const siteRulesHtml = siteCfg
        ? `<div class="diag-sec"><h4>Поддомены и связанные домены</h4><div class="diag-card">` +
          `<label class="chk" style="min-height:24px"><input type="checkbox" id="diagSub" ${siteCfg.include_subdomains !== false ? "checked" : ""}>` +
          `Включая поддомены (*.${esc(r.domain)})</label>` +
          chipsHtml +
          `<div style="display:flex;gap:8px;margin-top:4px">` +
          `<input id="linkDomInput" class="field" placeholder="Добавить связанный домен (например, 2ip.io)">` +
          `<button class="btn" type="button" data-act="addLinkDom">Привязать</button></div>` +
          `<div style="display:flex;gap:8px;align-items:center;margin-top:2px">` +
          `<button class="btn sm" type="button" data-act="discoverDomains">Найти связанные домены</button></div>` +
          `<div id="discoverBox"></div>` +
          `</div></div>`
        : "";

      const conflicts = Array.isArray(r.conflicts) ? r.conflicts : [];
      const blockingConflicts = conflicts.filter((c) => c.kind === "competing");
      const conflictKind = {
        competing: "Другой шлюз или интерфейс",
        external_direct: "Сторонний прямой маршрут",
      };
      const canFixConflicts = Boolean(
        siteCfg && siteCfg.enabled && siteCfg.route === "direct" && blockingConflicts.length
      );
      const conflictsHtml = conflicts.length
        ? `<div class="diag-sec"><h4>Конфликты маршрутов (${conflicts.length})</h4>` +
          conflicts
            .map(
              (c) =>
                `<div class="diag-card"><div class="diag-row"><b>${esc(c.prefix)}</b>` +
                `<span class="diag-tag vpn">${esc(conflictKind[c.kind] || "Конфликт")}</span></div>` +
                `<div>Интерфейс: ${esc(c.interface)} · Шлюз: ${esc(c.gateway)} · Метрика: ${esc(c.metric)}</div></div>`
            )
            .join("") +
          `<div class="diag-card">` +
          (blockingConflicts.length
            ? `<div>Эти IP уже заняты /32-маршрутом через другой шлюз или интерфейс, поэтому BypassWay не может создать свой прямой маршрут.</div>` +
              (canFixConflicts
                ? `<div class="diag-row"><span style="color:var(--tx2)">Исправление удалит занятые /32 и создаст прямые через текущий шлюз. Если маршруты создаёт VPN-клиент, он может вернуть их при переподключении.</span>` +
                  `<button class="btn pri sm" type="button" data-act="fixConflicts">Исправить</button></div>`
                : `<div style="color:var(--tx2)">Включите сайт с маршрутом «Напрямую», чтобы исправить конфликт.</div>`)
            : `<div style="color:var(--tx2)">Маршруты уже идут напрямую через текущий шлюз (стороннее правило). Исправление не требуется.</div>`) +
          `</div></div>`
        : "";

      const body =
        `<div class="diag-banner"><span class="dot" style="background:${verdictColor}"></span><span>${esc(r.verdict.text)}</span></div>` +
        warnsHtml +
        conflictsHtml +
        siteRulesHtml +
        `<div class="diag-sec"><h4>DNS (IPv4 / IPv6)</h4><div class="diag-card">` +
        `<div>Системный IPv4: ${esc(sys4)}</div>` +
        `<div>DNS шлюза (${esc(dns.gateway_server || "—")}): ${esc(gw4)} · TTL: ${esc(ttlText)}</div>` +
        `<div>CNAME: ${esc(cnamesText)}</div>` +
        `<div>IPv6 (AAAA): ${esc(sys6)} · IPv6 на физическом адаптере: ${dns.physical_has_ipv6 ? "да" : "нет"}</div>` +
        `</div></div>` +
        `<div class="diag-sec"><h4>Фактический маршрут Windows</h4>${probesHtml}</div>` +
        connsHtml;

      openModal(
        `Диагностика: ${r.domain}`,
        "",
        body,
        '<button class="btn" type="button" data-act="refreshDiag">Проверить снова</button>' +
          '<button class="btn pri" type="button" data-act="close">Закрыть</button>',
        { wide: true }
      );
    } catch (e) {
      closeModal();
      toast(e.message);
    }
  },

  async refreshDiag() {
    if (ui.diagDomain) {
      await ACTIONS.diagnoseSite(ui.diagDomain);
    }
  },

  fixConflicts() {
    if (!ui.diagDomain) return;
    const domain = ui.diagDomain;
    openModal(
      "Исправить конфликты маршрутов?",
      "",
      `<p>BypassWay удалит конфликтующие /32-маршруты для IP сайта <b>${esc(domain)}</b> и создаст прямые через текущий шлюз.</p>` +
        `<p style="color:var(--tx2)">Если эти маршруты создаёт VPN-клиент или другое приложение, оно может вернуть их при переподключении.</p>`,
      CANCEL_BTN + '<button class="btn pri" type="button" data-act="doFixConflicts">Удалить и исправить</button>'
    );
  },

  async doFixConflicts() {
    if (!ui.diagDomain) return;
    const domain = ui.diagDomain;
    try {
      const res = await callApi("resolve_route_conflicts", domain);
      render();
      toast(res.message || "Конфликты исправлены");
      await ACTIONS.diagnoseSite(domain);
    } catch (e) {
      toast(e.message);
    }
  },

  fixAllConflicts() {
    const count = conflictedSiteCount();
    if (!count) return;
    openModal(
      "Исправить конфликты маршрутов?",
      "",
      `<p>BypassWay удалит конфликтующие /32-маршруты для IP сайтов с конфликтами (${count}) и создаст прямые через текущий шлюз.</p>` +
        `<p style="color:var(--tx2)">Если эти маршруты создаёт VPN-клиент или другое приложение, оно может вернуть их при переподключении.</p>`,
      CANCEL_BTN + '<button class="btn pri" type="button" data-act="doFixAllConflicts">Удалить и исправить</button>'
    );
  },

  async doFixAllConflicts() {
    try {
      const res = await callApi("resolve_route_conflicts", "");
      closeModal();
      render();
      toast(res.message || "Конфликты исправлены");
    } catch (e) {
      toast(e.message);
    }
  },

  async addLinkDom() {
    const inp = $("#linkDomInput");
    if (!ui.diagDomain || !inp) return;
    const raw = inp.value.trim();
    if (!raw) return;
    const siteCfg = ui.state.sites.find((s) => s.domain === ui.diagDomain);
    const current = siteCfg && Array.isArray(siteCfg.linked_domains) ? siteCfg.linked_domains : [];
    try {
      await callApi("set_site_linked_domains", ui.diagDomain, [...current, raw]);
      render();
      toast("Связанный домен добавлен");
      await ACTIONS.diagnoseSite(ui.diagDomain);
    } catch (e) {
      toast(e.message);
    }
  },

  async discoverDomains() {
    const box = $("#discoverBox");
    if (!ui.diagDomain || !box) return;
    box.innerHTML = '<div style="color:var(--tx2)">Ищу переадресации, CNAME и ресурсы страницы...</div>';
    try {
      const res = await callApi("discover_related_domains", ui.diagDomain);
      const list = res.candidates || [];
      if (!list.length) {
        const errHint = (res.errors || []).length ? ` (${esc(res.errors[0])})` : "";
        box.innerHTML = `<div style="color:var(--tx2)">Новых связанных доменов не обнаружено${errHint}.</div>`;
        return;
      }
      box.innerHTML =
        list
          .map(
            (c) =>
              `<label class="chk" style="min-height:26px"><input type="checkbox" value="${esc(c.domain)}" checked>` +
              `<span>${esc(c.domain)}</span><small>${esc(c.source)}</small></label>`
          )
          .join("") +
        `<div style="margin-top:6px"><button class="btn pri sm" type="button" data-act="attachDiscovered">Привязать выбранные</button></div>`;
    } catch (e) {
      box.innerHTML = `<div class="err-msg">${esc(e.message)}</div>`;
    }
  },

  async attachDiscovered() {
    if (!ui.diagDomain) return;
    const picked = [...document.querySelectorAll("#discoverBox input:checked")].map((i) => i.value);
    if (!picked.length) {
      toast("Выберите хотя бы один домен");
      return;
    }
    const siteCfg = ui.state.sites.find((s) => s.domain === ui.diagDomain);
    const current = siteCfg && Array.isArray(siteCfg.linked_domains) ? siteCfg.linked_domains : [];
    try {
      await callApi("set_site_linked_domains", ui.diagDomain, [...current, ...picked]);
      render();
      toast(`Привязано доменов: ${picked.length}`);
      await ACTIONS.diagnoseSite(ui.diagDomain);
    } catch (e) {
      toast(e.message);
    }
  },

  async reconnectApps() {
    try {
      const res = await callApi("reconnect_apps");
      render();
      toast(res.message || "Соединения сброшены");
    } catch (e) {
      toast(e.message);
    }
  },

  async togglePause() {
    const btn = $("#pauseBtn");
    if (btn && btn.disabled) return;
    if (btn) btn.disabled = true;
    try {
      const res = await callApi("toggle_pause");
      render();
      toast(res.message || (ui.state.paused ? "Все правила на паузе" : "Правила возобновлены"));
    } catch (e) {
      toast(e.message);
    } finally {
      if (btn && btn.isConnected) btn.disabled = false;
    }
  },

  async resumeRules() {
    try {
      const res = await callApi("set_paused", false);
      render();
      toast(res.message || "Правила возобновлены");
    } catch (e) {
      toast(e.message);
    }
  },

  async retryPause() {
    try {
      const res = await callApi("set_paused", true);
      render();
      toast(res.message || "Повторная очистка выполнена");
    } catch (e) {
      toast(e.message);
    }
  },

  async checkUpdates() {
    try {
      const res = await callApi("check_updates");
      render();
      if (res && res.message) toast(res.message);
    } catch (e) {
      toast(e.message);
    }
  },

  async installUpdate() {
    try {
      const res = await callApi("install_update");
      render();
      if (res && res.message) toast(res.message);
    } catch (e) {
      toast(e.message);
    }
  },

  async onbNext() {
    if (ui.onboardingStep < ONB_STEPS - 1) {
      ui.onboardingStep += 1;
      paintOnboarding();
    }
  },

  async onbBack() {
    if (ui.onboardingStep > 0) {
      ui.onboardingStep -= 1;
      paintOnboarding();
    }
  },

  async onbSkip() {
    await finishOnboarding();
    closeModal();
    render();
  },

  async onbAdd() {
    await finishOnboarding();
    ACTIONS.addSite();
  },

  async clearLogs() {
    try {
      await callApi("clear_logs", ui.logTab);
      render();
      toast("Журнал очищен");
    } catch (e) {
      toast(e.message);
    }
  },

  async copyLogs() {
    try {
      const res = await callApi("copy_logs", ui.logTab);
      if (res && res.copied) toast(`Скопировано записей: ${res.count}`);
      else toast("Журнал пуст");
    } catch (e) {
      toast(e.message);
    }
  },

  async exportLogs() {
    try {
      const res = await callApi("export_logs", ui.logTab);
      if (res && res.saved) toast("Журнал сохранён в файл");
      else if (res && res.empty) toast("Журнал пуст");
    } catch (e) {
      toast(e.message);
    }
  },

  async toggleTheme() {
    try {
      const next = ui.state.theme === "dark" ? "light" : "dark";
      await callApi("set_theme", next);
      render();
    } catch (e) {
      toast(e.message);
    }
  },

  quit() {
    openModal(
      "Выйти из BypassWay?",
      "Все активные правила перестанут применяться.",
      "",
      CANCEL_BTN + '<button class="btn pri" type="button" data-act="doQuit">Выйти</button>'
    );
  },

  async doQuit() {
    closeModal();
    await callApi("request_quit");
  },
};

document.addEventListener("click", async (e) => {
  const dlg = $("#modal");
  if (e.target === dlg) {
    closeModal();
    return;
  }

  const btn = e.target.closest("button");
  if (!btn) return;
  const d = btn.dataset;

  if (btn.closest("#modal .seg")) {
    btn.parentNode.querySelectorAll("button").forEach((b) => b.classList.toggle("on", b === btn));
    return;
  }
  if (d.nav) {
    ui.tab = d.nav;
    ui.query = "";
    render();
    if (d.nav === "settings") {
      try {
        await callApi("refresh_network");
        if (ui.tab === "settings") render();
      } catch (err) {
        toast(err.message);
      }
    }
    return;
  }
  if (d.recAction) {
    const boxes = [...document.querySelectorAll("#modal .rec-card input")];
    boxes.forEach((box) => {
      box.checked = d.recAction === "all";
    });
    refreshRecommendedState();
    return;
  }
  if (d.recCat !== undefined) {
    const group = btn.closest(".rec-group");
    if (group) {
      const boxes = [...group.querySelectorAll(".rec-card input")];
      boxes.forEach((box) => {
        box.checked = d.recCatAction === "all";
      });
      refreshRecommendedState();
    }
    return;
  }
  if (d.onb) {
    const onbActions = { next: "onbNext", back: "onbBack", skip: "onbSkip", add: "onbAdd" };
    const name = onbActions[d.onb];
    if (name && ACTIONS[name]) await ACTIONS[name]();
    return;
  }
  if (d.act && ACTIONS[d.act]) {
    await ACTIONS[d.act]();
    return;
  }
  if (btn.id === "tbUpdateBtn" || btn.id === "nativeUpdateBtn") return ACTIONS.installUpdate();
  if (btn.id === "pauseBtn") return ACTIONS.togglePause();
  if (btn.id === "showBg") {
    const on = btn.classList.toggle("on");
    btn.setAttribute("aria-checked", String(on));
    filterProcessModal();
    return;
  }
  if (btn.id === "theme") return ACTIONS.toggleTheme();
  if (btn.id === "quit") return ACTIONS.quit();
  if (d.win) {
    const bridge = api();
    if (!bridge) return;
    if (d.win === "min") await bridge.window_minimize();
    else if (d.win === "max") {
      const res = await bridge.window_toggle_maximize();
      if (res && typeof res.maximized === "boolean") {
        window.setMaximizedState(res.maximized);
      }
    } else if (d.win === "close") await bridge.window_close();
    return;
  }

  if (btn.disabled) return;
  btn.disabled = true;
  try {
    if (d.siteRoute !== undefined) {
      const cur = ui.state.sites.find((s) => s.domain === d.siteRoute);
      await callApi("set_site_route", d.siteRoute, cur && cur.route === "direct" ? "vpn" : "direct");
    } else if (d.siteToggle !== undefined) {
      await callApi("toggle_site", d.siteToggle);
    } else if (d.siteDel !== undefined) {
      const rowEl = btn.closest(".row");
      if (rowEl && !prefersReducedMotion()) {
        rowEl.classList.add("removing");
        await new Promise((r) => setTimeout(r, 120));
      }
      await callApi("remove_site", d.siteDel);
    } else if (d.siteDiag !== undefined) {
      await ACTIONS.diagnoseSite(d.siteDiag);
      return;
    } else if (d.unlink !== undefined && ui.diagDomain) {
      const siteCfg = ui.state.sites.find((s) => s.domain === ui.diagDomain);
      const next = ((siteCfg && siteCfg.linked_domains) || []).filter((x) => x !== d.unlink);
      await callApi("set_site_linked_domains", ui.diagDomain, next);
      render();
      await ACTIONS.diagnoseSite(ui.diagDomain);
      return;
    } else if (d.appRoute !== undefined) {
      const cur = ui.state.apps.find((a) => (a.path || a.executable) === d.appRoute);
      await callApi("set_app_route", d.appRoute, cur && cur.route === "direct" ? "vpn" : "direct");
    } else if (d.appToggle !== undefined) {
      await callApi("toggle_app", d.appToggle);
    } else if (d.appDel !== undefined) {
      const rowEl = btn.closest(".row");
      if (rowEl && !prefersReducedMotion()) {
        rowEl.classList.add("removing");
        await new Promise((r) => setTimeout(r, 120));
      }
      await callApi("remove_app", d.appDel);
    } else if (d.opt === "dns") {
      await callApi("set_dns_settings", !ui.state.dns.enabled, ui.state.dns.interval_minutes);
    } else if (d.opt === "quic") {
      await callApi("set_quic_fallback", !(ui.state.quic_fallback !== false));
    } else if (d.opt === "autostart") {
      await callApi("set_autostart", !ui.state.autostart);
    } else if (d.opt === "updCheck") {
      const u = ui.state.updates || { auto_check: true, auto_install: false };
      await callApi("set_update_settings", !(u.auto_check !== false), Boolean(u.auto_install));
    } else if (d.opt === "updInstall") {
      const u = ui.state.updates || { auto_check: true, auto_install: false };
      await callApi("set_update_settings", u.auto_check !== false, !Boolean(u.auto_install));
    } else if (d.close) {
      await callApi("set_close_action", d.close);
    } else if (d.log) {
      ui.logTab = d.log;
    } else {
      return;
    }
    render();
  } catch (err) {
    toast(err.message);
  } finally {
    if (btn.isConnected) btn.disabled = false;
  }
});

function filterProcessModal() {
  const pq = $("#pq");
  const showBg = $("#showBg");
  if (!pq) return;
  const q = pq.value.trim().toLowerCase();
  const includeBg = Boolean(showBg && showBg.classList.contains("on"));
  document.querySelectorAll("#pl [data-p]").forEach((el) => {
    const isBg = el.dataset.bg === "1";
    const matchesQuery = !q || el.dataset.p.toLowerCase().includes(q);
    el.classList.toggle("hid", (!includeBg && isBg) || !matchesQuery);
  });
}

document.addEventListener("input", (e) => {
  if (e.target.id === "q") {
    ui.query = e.target.value;
    renderListOnly();
  }
  if (e.target.id === "pq") {
    filterProcessModal();
  }
});

document.addEventListener("change", async (e) => {
  if (e.target.matches(".rec-card input")) {
    refreshRecommendedState();
    return;
  }
  if (e.target.matches(".proc-row input")) {
    refreshProcessSelection();
    return;
  }
  if (e.target.id === "diagSub" && ui.diagDomain) {
    try {
      await callApi("set_site_subdomains", ui.diagDomain, Boolean(e.target.checked));
      render();
      toast(e.target.checked ? "Поддомены включены" : "Поддомены отключены");
      await ACTIONS.diagnoseSite(ui.diagDomain);
    } catch (err) {
      toast(err.message);
    }
    return;
  }
  if (e.target.id === "dnsInterval") {
    try {
      await callApi("set_dns_settings", ui.state.dns.enabled, Number(e.target.value));
      render();
      toast("Интервал обновлён");
    } catch (err) {
      toast(err.message);
    }
  }
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.id === "dom") {
    e.preventDefault();
    ACTIONS.doAddSite();
  } else if (e.key === "Enter" && e.target.id === "linkDomInput") {
    e.preventDefault();
    ACTIONS.addLinkDom();
  } else if (e.key === "Enter" && e.target.id === "appPath") {
    e.preventDefault();
    ACTIONS.doAddApp();
  }
});

async function init() {
  try {
    await callApi("get_state");
    render();
    if (ui.state.onboarding_completed === false) {
      showOnboarding();
    }
  } catch (err) {
    toast(err.message);
    render();
  }
}

$("#modal").addEventListener("close", () => {
  const wasOnboarding = ui.onbOpen;
  ui.onbOpen = false;
  $("#modal").classList.remove("wide", "rec", "onb", "closing");
  $("#modal").removeAttribute("aria-labelledby");
  $("#modal").removeAttribute("aria-label");
  $("#modal").innerHTML = "";
  if (wasOnboarding) {
    ensureOnboardingCompleted();
  }
  render();
});

function renderPreservingSearch() {
  const active = document.activeElement;
  if (active && active.id === "q" && (ui.tab === "sites" || ui.tab === "apps")) {
    renderSidebar();
    renderListOnly();
    return;
  }
  render();
}

window.applyExternalState = (next) => {
  if (!next || typeof next !== "object") return;
  applyState(next);
  if (!$("#modal").open) renderPreservingSearch();
};

window.syncFromBackend = async () => {
  if ($("#modal").open) return;
  try {
    await callApi("get_state");
    renderPreservingSearch();
  } catch (_) {}
};

let _resizeTimer = null;
window.addEventListener("resize", () => {
  document.documentElement.classList.add("resizing");
  if (_resizeTimer) clearTimeout(_resizeTimer);
  _resizeTimer = setTimeout(() => {
    _resizeTimer = null;
    document.documentElement.classList.remove("resizing");
  }, 120);
});

window.onWindowCloseRequested = () => {
  openModal(
    "Закрыть BypassWay?",
    "При завершении работы правила для сайтов и приложений перестанут действовать.",
    "",
    CANCEL_BTN +
      '<button class="btn" type="button" data-act="hideToTray">Свернуть в трей</button>' +
      '<button class="btn pri" type="button" data-act="doQuit">Выйти</button>'
  );
};

window.setMaximizedState = (maximized) => {
  document.documentElement.dataset.maximized = maximized ? "true" : "false";
  renderTitlebar();
};

const tbDrag = $("#tbDrag");
if (tbDrag) {
  tbDrag.addEventListener("mousedown", (e) => {
    if (e.button === 0 && e.detail === 1 && api() && api().window_hit_drag) {
      api().window_hit_drag(2);
    }
  });
  tbDrag.addEventListener("dblclick", async (e) => {
    if (e.button === 0 && api() && api().window_toggle_maximize) {
      const res = await api().window_toggle_maximize();
      if (res && typeof res.maximized === "boolean") {
        window.setMaximizedState(res.maximized);
      }
    }
  });
}

const resizeEdges = $("#resizeEdges");
if (resizeEdges) {
  resizeEdges.addEventListener("mousedown", (e) => {
    if (e.button !== 0) return;
    const edge = e.target.closest("[data-hit]");
    if (edge && api() && api().window_hit_drag) {
      api().window_hit_drag(Number(edge.dataset.hit));
    }
  });
}

render();
if (api()) {
  init();
} else {
  window.addEventListener("pywebviewready", init);
}
