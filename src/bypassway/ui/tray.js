const ICONS = {
  open: '<rect x="2" y="3" width="12" height="10" rx="2"/><path d="M2 6.5h12"/>',
  dns: '<circle cx="8" cy="8" r="6"/><path d="M2 8h12M8 2c2 2 2 10 0 12M8 2c-2 2-2 10 0 12"/>',
  moon: '<path d="M13 9.5A5.5 5.5 0 0 1 6.5 3 5.5 5.5 0 1 0 13 9.5z"/>',
  sun: '<circle cx="8" cy="8" r="3"/><path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1 1M11.6 11.6l1 1M3.4 12.6l1-1M11.6 4.4l1-1"/>',
  exit: '<path d="M6 2.5H4a1 1 0 0 0-1 1v9a1 1 0 0 0 1 1h2M10 5l3 3-3 3M13 8H6"/>',
};

const LOGO_SVG =
  '<svg viewBox="0 0 32 32" style="width:22px;height:22px;stroke:none">' +
  '<rect width="32" height="32" rx="7" style="fill:var(--tx)"/>' +
  '<path d="M10 7h7a4.5 4.5 0 0 1 0 9h-7zM10 16h8a4.5 4.5 0 0 1 0 9h-8z" style="fill:var(--bg)"/>' +
  '<path d="M6 27L26 5" style="stroke:var(--tx);stroke-width:2.6;stroke-linecap:round"/>' +
  '</svg>';

const $ = (sel) => document.querySelector(sel);
const ic = (name) => `<svg viewBox="0 0 16 16">${ICONS[name]}</svg>`;
const esc = (s) =>
  String(s).replace(/[&<>"]/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[ch]));

function api() {
  return window.pywebview && window.pywebview.api;
}

function summarizeState(state) {
  const net = state.network || {};
  const activeSites = (state.sites || []).filter((s) => s.enabled && s.route === "direct").length;
  const activeApps = (state.apps || []).filter((a) => a.enabled && a.route === "direct").length;

  let dot = "var(--ok)";
  let badge = "Готово";
  if (!net.is_admin && (activeSites || activeApps)) {
    dot = "var(--warn)";
    badge = "Нет прав";
  } else if (!net.gateway || net.gateway === "Не найден") {
    dot = "var(--err)";
    badge = "Нет шлюза";
  } else if (activeSites || activeApps) {
    dot = "var(--ok)";
    badge = "Активно";
  } else {
    dot = "var(--tx2)";
    badge = "Ожидание";
  }

  const vpnText = net.vpn && net.vpn.startsWith("Обнаружен") ? "VPN активен" : "Без VPN";
  const netLine = net.gateway && net.gateway !== "Не найден" ? `${net.gateway} · ${vpnText}` : vpnText;
  return { activeSites, activeApps, dot, badge, netLine };
}

function renderTray(state) {
  document.documentElement.dataset.theme = state.theme || "light";
  const info = summarizeState(state);
  const dark = state.theme === "dark";

  $("#tray").innerHTML =
    `<div class="tray-head"><i>${LOGO_SVG}</i><span class="tray-title">BypassWay</span>` +
    `<span class="tray-badge"><span class="dot" style="background:${info.dot}"></span>${esc(info.badge)}</span></div>` +
    `<div class="tray-meta">` +
    `<div class="tray-kv"><span>Сайты</span><span>${info.activeSites} актив.</span></div>` +
    `<div class="tray-kv"><span>Приложения</span><span>${info.activeApps} актив.</span></div>` +
    `<div class="tray-kv"><span>Сеть</span><span>${esc(info.netLine)}</span></div>` +
    `</div>` +
    `<div class="tray-actions">` +
    `<button class="tray-item" type="button" data-act="open">${ic("open")}<span>Открыть BypassWay</span></button>` +
    `<button class="tray-item" type="button" data-act="dns">${ic("dns")}<span>Обновить DNS</span></button>` +
    `<button class="tray-item" type="button" data-act="theme">${ic(dark ? "sun" : "moon")}<span>${dark ? "Светлая тема" : "Тёмная тема"}</span></button>` +
    `<div class="tray-sep"></div>` +
    `<button class="tray-item danger" type="button" data-act="quit">${ic("exit")}<span>Выйти</span></button>` +
    `</div>`;
}

async function refreshTray() {
  const bridge = api();
  if (!bridge) return;
  const res = await bridge.get_state();
  if (res && res.ok && res.state) {
    renderTray(res.state);
  }
}

window.refreshTray = refreshTray;

document.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-act]");
  if (!btn) return;
  const bridge = api();
  if (!bridge) return;

  const act = btn.dataset.act;
  if (act === "open") {
    await bridge.show_main_window();
  } else if (act === "dns") {
    await bridge.refresh_dns_now();
    await refreshTray();
  } else if (act === "theme") {
    const cur = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    const res = await bridge.set_theme(cur);
    if (res && res.ok && res.state) renderTray(res.state);
  } else if (act === "quit") {
    await bridge.request_quit();
  }
});

document.addEventListener("keydown", async (e) => {
  if (e.key === "Escape" && api()) {
    await api().hide_tray_popup();
  }
});

if (api()) {
  refreshTray();
} else {
  window.addEventListener("pywebviewready", refreshTray);
}
