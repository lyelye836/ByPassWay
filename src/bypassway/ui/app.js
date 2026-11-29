const ICONS = {
  globe: '<circle cx="8" cy="8" r="6"/><path d="M2 8h12M8 2c2 2 2 10 0 12M8 2c-2 2-2 10 0 12"/>',
  app: '<rect x="2" y="3" width="12" height="10" rx="2"/><path d="M2 6.5h12"/>',
  gear: '<circle cx="8" cy="8" r="2"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M3.4 12.6l1.4-1.4M11.2 4.8l1.4-1.4"/>',
  moon: '<path d="M13 9.5A5.5 5.5 0 0 1 6.5 3 5.5 5.5 0 1 0 13 9.5z"/>',
  sun: '<circle cx="8" cy="8" r="3"/><path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1 1M11.6 11.6l1 1M3.4 12.6l1-1M11.6 4.4l1-1"/>',
  folder: '<path d="M2 4.5a1 1 0 0 1 1-1h3l1.5 1.5H13a1 1 0 0 1 1 1V12a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1z"/>',
  exit: '<path d="M6 2.5H4a1 1 0 0 0-1 1v9a1 1 0 0 0 1 1h2M10 5l3 3-3 3M13 8H6"/>',
  search: '<circle cx="7" cy="7" r="4.5"/><path d="M10.5 10.5L14 14"/>',
  trash: '<path d="M3 4.5h10M6.5 4.5V3h3v1.5M4.5 4.5l.6 8h5.8l.6-8"/>',
  plus: '<path d="M8 3v10M3 8h10"/>',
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
  query: "",
  logTab: "action",
  state: {
    version: "0.1.0",
    theme: "light",
    sites: [],
    apps: [],
    dns: { enabled: true, interval_minutes: 5 },
    close_action: "tray",
    autostart: false,
    logs: [],
    recommended: [],
    network: {
      gateway: "—",
      adapter: "—",
      local_ip: "—",
      vpn: "—",
      is_admin: false,
    },
  },
};

const $ = (sel) => document.querySelector(sel);
const ic = (name) => `<svg viewBox="0 0 16 16">${ICONS[name]}</svg>`;
const esc = (s) =>
  String(s).replace(/[&<>"]/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[ch]));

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

function applyState(next) {
  ui.state = next;
  document.documentElement.dataset.theme = next.theme || "light";
}

function toast(message) {
  document.querySelectorAll(".toast").forEach((el) => el.remove());
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = message;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 2200);
}

const sw = (on, attrs) =>
  `<button class="sw ${on ? "on" : ""}" type="button" role="switch" aria-checked="${Boolean(on)}" ${attrs}></button>`;

const routeBtn = (route, attrs) =>
  `<button class="route ${esc(route)}" type="button" ${attrs} title="Сменить маршрут">${ROUTE_LABEL[route] || route}</button>`;

function renderSidebar() {
  $("#logo").innerHTML = LOGO_SVG;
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

  const dark = ui.state.theme === "dark";
  $("#theme").innerHTML = ic(dark ? "sun" : "moon") + `<span class="lb">${dark ? "Светлая тема" : "Тёмная тема"}</span>`;
  $("#folder").innerHTML = ic("folder") + '<span class="lb">Открыть папку</span>';
  $("#quit").innerHTML = ic("exit") + '<span class="lb">Выйти</span>';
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
      const statusClass = st.state === "active" || st.state === "warn" || st.state === "error" ? `st-${st.state}` : "";
      const ipsTitle = Array.isArray(st.ips) && st.ips.length ? st.ips.join(", ") : "";
      const sub = st.text ? `<small class="${statusClass}" title="${esc(ipsTitle)}">${esc(st.text)}</small>` : "";
      return (
        `<div class="row ${s.enabled ? "" : "off"}">` +
        `<div class="nm"><b>${esc(s.domain)}</b>${sub}</div>` +
        routeBtn(s.route, `data-site-route="${esc(s.domain)}"`) +
        sw(s.enabled, `data-site-toggle="${esc(s.domain)}"`) +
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
      const statusClass = st.state === "active" || st.state === "warn" || st.state === "error" ? `st-${st.state}` : "";
      const subText = st.text ? `${a.executable} · ${st.text}` : a.executable;
      return (
        `<div class="row ${a.enabled ? "" : "off"}">` +
        `<div class="ico">${ic("app")}</div>` +
        `<div class="nm"><b>${esc(a.name)}</b><small class="${statusClass}" title="${esc(a.path)}">${esc(subText)}</small></div>` +
        routeBtn(a.route, `data-app-route="${key}"`) +
        sw(a.enabled, `data-app-toggle="${key}"`) +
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

function renderSitesView() {
  return (
    `<div class="head"><h1>Сайты</h1>` +
    `<button class="btn" type="button" data-act="rec">Рекомендуемые</button>` +
    `<button class="btn pri" type="button" data-act="addSite">${ic("plus")}Добавить сайт</button></div>` +
    `<div class="search">${ic("search")}<input id="q" class="field" placeholder="Поиск" value="${esc(ui.query)}"></div>` +
    `<div class="list" id="list">${sitesListMarkup()}</div>`
  );
}

function renderAppsView() {
  return (
    `<div class="head"><h1>Приложения</h1>` +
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
    `<div class="sec"><h2>Автообновление DNS</h2>` +
    `<div class="kv"><span>Включить автообновление</span>${sw(s.dns.enabled, 'data-opt="dns"')}</div>` +
    `<div class="kv"><span>Интервал</span><select id="dnsInterval">${[1, 5, 10, 15, 30]
      .map((m) => `<option value="${m}" ${m === s.dns.interval_minutes ? "selected" : ""}>${m} мин</option>`)
      .join("")}</select></div>` +
    `<div class="kv"><span></span><button class="btn" type="button" data-act="dnsNow">Обновить сейчас</button></div></div>` +
    `<div class="sec"><div class="sec-head"><h2>Сетевое подключение</h2><button class="btn sm" type="button" data-act="refreshNet">Обновить</button></div>` +
    [
      ["Физический шлюз", net.gateway || "—"],
      ["Физический адаптер", net.adapter || "—"],
      ["Локальный IP", net.local_ip || "—"],
      ["VPN-интерфейс", net.vpn || "—"],
      ["Права администратора", net.is_admin ? "Да" : "Нет (нужен запуск от администратора)"],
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
    `<div class="kv"><span>Запускать вместе с Windows</span>${sw(s.autostart, 'data-opt="autostart"')}</div></div>` +
    `<div class="sec"><h2>Журнал</h2>` +
    `<div class="tabs"><span class="seg">${logTabs
      .map(([k, t]) => `<button type="button" class="${ui.logTab === k ? "on" : ""}" data-log="${k}">${t}</button>`)
      .join("")}</span>` +
    `<button class="btn" type="button" data-act="exportLogs">Экспорт</button>` +
    `<button class="btn" type="button" data-act="clearLogs">Очистить</button></div>` +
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
      ["Версия", s.version || "0.1.0"],
      ["Лицензия", "MIT"],
      ["Сторонние библиотеки", "pywebview, PyDivert (WinDivert), psutil"],
    ]
      .map(([k, v]) => `<div class="kv"><span>${k}</span><span>${esc(v)}</span></div>`)
      .join("") +
    `</details></div>`
  );
}

function render() {
  renderSidebar();
  const main = $("#main");
  if (ui.tab === "sites") main.innerHTML = renderSitesView();
  else if (ui.tab === "apps") main.innerHTML = renderAppsView();
  else main.innerHTML = renderSettingsView();
}

function openModal(title, subtitle, body, actions) {
  const dlg = $("#modal");
  dlg.innerHTML =
    `<h3>${esc(title)}</h3>` +
    (subtitle ? `<p class="s">${esc(subtitle)}</p>` : "") +
    `<div class="body">${body}</div>` +
    `<div class="acts">${actions}</div>`;
  if (!dlg.open) dlg.showModal();
  const field = dlg.querySelector(".field");
  if (field) field.focus();
}

function closeModal() {
  const dlg = $("#modal");
  if (dlg.open) dlg.close();
  dlg.innerHTML = "";
}

const routeSeg = () =>
  '<span class="seg" data-route-seg><button type="button" class="on" data-v="direct">Напрямую</button>' +
  '<button type="button" data-v="vpn">Через VPN</button></span>';

const selectedRoute = () => ($("#modal .seg .on") || { dataset: { v: "direct" } }).dataset.v;
const CANCEL_BTN = '<button class="btn" type="button" data-act="close">Отмена</button>';

const ACTIONS = {
  close: closeModal,

  addSite() {
    openModal(
      "Добавить сайт",
      "",
      `<input id="dom" class="field" placeholder="example.com">${routeSeg()}<div id="err" class="err-msg"></div>`,
      CANCEL_BTN + '<button class="btn pri" type="button" data-act="doAddSite">Добавить</button>'
    );
  },

  async doAddSite() {
    const err = $("#err");
    try {
      await callApi("add_site", $("#dom").value, selectedRoute());
      closeModal();
      render();
      toast("Сайт добавлен");
    } catch (e) {
      err.textContent = e.message;
    }
  },

  rec() {
    const existing = new Set(ui.state.sites.map((s) => s.domain));
    const groups = (ui.state.recommended || [])
      .map(
        (g) =>
          `<div><div class="grp">${esc(g.group)}</div>` +
          g.domains
            .map(
              (d) =>
                `<label class="chk"><input type="checkbox" checked value="${esc(d)}">${esc(d)}` +
                `${existing.has(d) ? "<small>уже добавлен</small>" : ""}</label>`
            )
            .join("") +
          "</div>"
      )
      .join("");
    openModal(
      "Рекомендуемые сайты",
      "Популярные сервисы, которые можно добавить в обход VPN.",
      groups,
      CANCEL_BTN +
        '<button class="btn" type="button" data-act="recSel">Добавить выбранные</button>' +
        '<button class="btn pri" type="button" data-act="recAll">Добавить все</button>'
    );
  },

  async recSel() {
    const list = [...document.querySelectorAll("#modal input:checked")].map((i) => i.value);
    const res = await callApi("add_recommended_sites", list);
    closeModal();
    render();
    toast(res.added ? `Добавлено сайтов: ${res.added}` : "Все выбранные уже добавлены");
  },

  async recAll() {
    const all = (ui.state.recommended || []).flatMap((g) => g.domains);
    const res = await callApi("add_recommended_sites", all);
    closeModal();
    render();
    toast(res.added ? `Добавлено сайтов: ${res.added}` : "Все сайты уже добавлены");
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
    try {
      await callApi("add_app", $("#appPath").value, selectedRoute());
      closeModal();
      render();
      toast("Приложение добавлено");
    } catch (e) {
      err.textContent = e.message;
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
        "",
        `<input id="pq" class="field" placeholder="Поиск по названию, окну или пути">` +
          `<label class="chk"><input type="checkbox" id="showBg" ${hasWindowed ? "" : "checked"}>Показать фоновые процессы</label>` +
          `<div id="pl">${list
            .map((p) => {
              const title = p.window_title || p.executable;
              const count = p.pid_count > 1 ? ` (${p.pid_count})` : "";
              const searchKey = `${p.name} ${p.window_title || ""} ${p.executable} ${p.path}`;
              const hidden = hasWindowed && !p.has_window ? "hid" : "";
              return (
                `<label class="chk ${hidden}" data-p="${esc(searchKey)}" data-bg="${p.has_window ? "0" : "1"}">` +
                `<input type="checkbox" value="${esc(p.path)}">` +
                `<span class="proc-lb"><b>${esc(p.name + count)}</b><small title="${esc(p.path)}">${esc(title)}</small></span>` +
                `${existing.has(p.path.toLowerCase()) ? "<small>уже добавлен</small>" : ""}</label>`
              );
            })
            .join("")}</div>`,
        CANCEL_BTN + '<button class="btn pri" type="button" data-act="doProcs">Добавить выбранные</button>'
      );
    } catch (e) {
      toast(e.message);
    }
  },

  async doProcs() {
    const paths = [...document.querySelectorAll("#pl input:checked")].map((i) => i.value);
    const res = await callApi("add_apps_batch", paths);
    closeModal();
    render();
    toast(res.added ? `Добавлено: ${res.added}` : "Нечего добавлять");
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

  async clearLogs() {
    await callApi("clear_logs", ui.logTab);
    render();
    toast("Журнал очищен");
  },

  async exportLogs() {
    try {
      const res = await callApi("export_logs");
      if (res && res.saved) toast("Журнал экспортирован");
    } catch (e) {
      toast(e.message);
    }
  },

  async toggleTheme() {
    const next = ui.state.theme === "dark" ? "light" : "dark";
    await callApi("set_theme", next);
    render();
  },

  async openFolder() {
    try {
      await callApi("open_data_folder");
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
  if (d.act && ACTIONS[d.act]) {
    await ACTIONS[d.act]();
    return;
  }
  if (btn.id === "theme") return ACTIONS.toggleTheme();
  if (btn.id === "folder") return ACTIONS.openFolder();
  if (btn.id === "quit") return ACTIONS.quit();

  try {
    if (d.siteRoute !== undefined) {
      const cur = ui.state.sites.find((s) => s.domain === d.siteRoute);
      await callApi("set_site_route", d.siteRoute, cur && cur.route === "direct" ? "vpn" : "direct");
    } else if (d.siteToggle !== undefined) {
      await callApi("toggle_site", d.siteToggle);
    } else if (d.siteDel !== undefined) {
      await callApi("remove_site", d.siteDel);
    } else if (d.appRoute !== undefined) {
      const cur = ui.state.apps.find((a) => (a.path || a.executable) === d.appRoute);
      await callApi("set_app_route", d.appRoute, cur && cur.route === "direct" ? "vpn" : "direct");
    } else if (d.appToggle !== undefined) {
      await callApi("toggle_app", d.appToggle);
    } else if (d.appDel !== undefined) {
      await callApi("remove_app", d.appDel);
    } else if (d.opt === "dns") {
      await callApi("set_dns_settings", !ui.state.dns.enabled, ui.state.dns.interval_minutes);
    } else if (d.opt === "autostart") {
      await callApi("set_autostart", !ui.state.autostart);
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
  }
});

function filterProcessModal() {
  const pq = $("#pq");
  const showBg = $("#showBg");
  if (!pq) return;
  const q = pq.value.trim().toLowerCase();
  const includeBg = Boolean(showBg && showBg.checked);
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
  if (e.target.id === "showBg") {
    filterProcessModal();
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
  } else if (e.key === "Enter" && e.target.id === "appPath") {
    e.preventDefault();
    ACTIONS.doAddApp();
  }
});

async function init() {
  try {
    await callApi("get_state");
  } catch (err) {
    toast(err.message);
  }
  render();
}

$("#modal").addEventListener("close", () => {
  $("#modal").innerHTML = "";
});

window.syncFromBackend = async () => {
  if ($("#modal").open) return;
  try {
    await callApi("get_state");
    render();
  } catch (_) {}
};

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

if (api()) {
  init();
} else {
  window.addEventListener("pywebviewready", init);
}
