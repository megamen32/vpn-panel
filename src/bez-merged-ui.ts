/**
 * Pieces that used to live only on the separate shared dashboard and now belong
 * to the single Bez web page: the connection-change stages, PAC/WPAD facts and
 * the WSL inheritance and Chrome site recovery controls. Every renderer takes plain data and returns DOM
 * or text; the only state is the polling timer while a change is visible.
 */

export const BEZ_STAGES_CSS = String.raw`
    .stage-strip { display: flex; flex-wrap: wrap; gap: 6px; list-style: none; margin: 14px 0 0; padding: 0; }
    .stage-step { padding: 4px 10px; border-radius: 999px; border: 1px solid var(--line); color: var(--muted); font-size: 12px; font-weight: 600; }
    .stage-step.done { color: var(--mint); border-color: #4c6b45; }
    .stage-step.current { color: var(--text); border-color: var(--violet); background: var(--selected); }
    .stage-step.failed { color: #ffb6b9; border-color: #714252; background: var(--danger-bg); }
    .dot.changing { background: var(--violet); box-shadow: 0 0 0 4px rgba(159,138,239,.15); }
`;

export const BEZ_STAGES_HTML = String.raw`<ol class="stage-strip" id="transition-steps" aria-label="Стадии смены подключения" hidden></ol>`;

export const BEZ_PAC_FACT_HTML = String.raw`<div class="fact"><span class="label">PAC / WPAD</span><span class="value" id="fact-pac">—</span></div>`;

export const BEZ_PAC_WARNING_HTML = String.raw`<p class="notice error" id="pac-warning" hidden>Конфликт: PAC или WPAD может перенаправлять браузер в обход выбранного системного прокси.</p>`;

export const BEZ_WSL_HTML = String.raw`<section id="wsl-section" hidden><h2>WSL</h2><p class="hint">Наследование HTTP-прокси и DNS Windows. Собственный туннель в Linux не нужен.</p><div class="smart-actions"><button class="secondary" id="wsl-toggle" type="button">Включить для WSL</button><button class="secondary" id="wsl-restore" type="button" hidden>Отменить незавершённую настройку</button></div><p class="notice" id="wsl-status" role="status"></p><p class="notice" id="wsl-notice" role="status"></p><p class="hint">Для команды с явным HTTP и SOCKS: <code>bez wsl run Ubuntu codex</code>. Рабочие дистрибутивы автоматически не перезапускаются.</p></section>`;

export const BEZ_BROWSER_RECOVERY_HTML = String.raw`<section id="browser-recovery-section" hidden><h2>Недоступные сайты в Chrome</h2><p class="hint">Установите расширение Bez в Chrome и разрешите ему доступ к сайтам. Связь с клиентом настраивается здесь.</p><div class="smart-actions"><button class="secondary" id="browser-link" type="button" disabled>Подключить Chrome</button></div><p class="notice" id="browser-registration-status" role="status"></p><div id="browser-heal-controls"><label><input type="checkbox" id="browser-heal-toggle" disabled> Пробовать недоступные сайты через VPN</label><p class="hint">Работает в профиле Smart. При выключении временные правила удаляются.</p></div><p class="notice" id="browser-recovery-status" role="status"></p><p class="notice" id="browser-recovery-notice" role="status"></p></section>`;

export const BEZ_MERGED_UI_JS = String.raw`
/* merged-ui:start */
// Local mode serves only applications set to its HTTP/SOCKS proxy: a green
// "running" there read as if the whole computer went through Bez.
function headerStatus(data) {
  if (!data.running) return {text: "Bez выключен", ok: false};
  const smartDns = data.smartDns;
  const localOnly = data.scope === "local" && !(data.vpn && data.vpn.running === true)
    && data.activeProxy !== "http" && data.activeProxy !== "socks"
    && !(smartDns && smartDns.configured && (smartDns.running || !smartDns.perService));
  return localOnly
    ? {text: "Только приложения с прокси, браузер идёт мимо Bez. Для всего трафика выберите Global или VPN", ok: false}
    : {text: "Bez запущен", ok: true};
}
const pacLabels = {off: "PAC выключен", bez: "PAC Bez", external: "Сторонний PAC", unknown: "PAC неизвестен"};
const pacText = diagnostics => (pacLabels[diagnostics.pac] || pacLabels.unknown) + " / WPAD " +
  (diagnostics.wpad === true ? "вкл." : diagnostics.wpad === false ? "выкл." : "неизвестно");
function renderPacFacts(data) {
  const diagnostics = (data && data.proxyDiagnostics) || {};
  const fact = document.getElementById("fact-pac");
  if (fact) fact.textContent = pacText(diagnostics);
  const warning = document.getElementById("pac-warning");
  if (warning) warning.hidden = diagnostics.conflict !== true;
}
const transitionStepNode = step => {
  const node = document.createElement("li");
  node.className = "stage-step " + step.state;
  node.textContent = step.label;
  if (step.state === "current") node.setAttribute("aria-current", "step");
  return node;
};
const transitionVisible = transition => Boolean(transition && Array.isArray(transition.steps) && transition.steps.length);
function renderTransition(transition) {
  const strip = document.getElementById("transition-steps");
  const visible = transitionVisible(transition);
  if (strip) {
    strip.hidden = !visible;
    strip.replaceChildren(...(visible ? transition.steps.map(transitionStepNode) : []));
  }
  const dot = document.getElementById("status-dot");
  if (dot) dot.classList.toggle("changing", visible && transition.active === true);
  if (visible && (transition.active === true || transition.stage === "failed")) {
    document.getElementById("status-text").textContent = transition.statusLabel || transition.title || transition.stageLabel;
  }
  return visible;
}
let transitionTimer = null;
async function pollTransition() {
  try {
    const state = await request("/api/v1/state");
    const visible = renderTransition(state.transition);
    if (!visible && !changingConnection) watchTransition(false);
  } catch (error) { /* the next poll or the action result reports the failure */ }
}
function watchTransition(on) {
  if (on && transitionTimer === null) { transitionTimer = setInterval(pollTransition, 800); pollTransition(); }
  if (!on && transitionTimer !== null) { clearInterval(transitionTimer); transitionTimer = null; }
}
const wslLabels = {pending_apply: "Настройка прервалась до применения. Можно завершить её или оставить прежние настройки.", configured: "Настройки сохранены", configured_elsewhere: "Наследование настроено вне Bez", off: "Наследование выключено", changed_elsewhere: "Настройки изменены вне Bez. Сохранённая копия доступна для восстановления.", snapshot_unavailable: "Не удалось прочитать сохранённые настройки", interactive_user_required: "Откройте Bez в своей сессии Windows"};
const wslToggleText = wsl => wsl.enabled ? "Вернуть прежние настройки" : wsl.status === "pending_apply" ? "Завершить настройку" : wsl.status === "configured_elsewhere" ? "Управлять через Bez" : "Включить для WSL";
let wslBusy = false;
function renderWsl(state) {
  const section = document.getElementById("wsl-section");
  const allowed = Boolean(state && (state.capabilities?.actions || []).includes("wsl-integration"));
  section.hidden = !allowed;
  if (!allowed) return;
  const wsl = state.wsl || {};
  const toggle = document.getElementById("wsl-toggle");
  toggle.textContent = wslToggleText(wsl);
  toggle.disabled = wslBusy || ["changed_elsewhere", "snapshot_unavailable", "interactive_user_required"].includes(wsl.status);
  toggle.setAttribute("aria-pressed", String(Boolean(wsl.enabled)));
  const restore = document.getElementById("wsl-restore");
  restore.hidden = wsl.status !== "pending_apply" || !wsl.canRestore;
  restore.disabled = wslBusy;
  sectionNotice("wsl-status", (wslLabels[wsl.status] || "Статус неизвестен") + (wsl.restartRequired ? " После изменения настроек может потребоваться перезапуск WSL. Сначала сохраните работу." : ""), ["changed_elsewhere", "snapshot_unavailable"].includes(wsl.status));
}
async function changeWsl(value) {
  if (wslBusy || !bezDesktopState) return;
  wslBusy = true; renderWsl(bezDesktopState);
  sectionNotice("wsl-notice", "Сохраняем настройки WSL…", false);
  try {
    const data = await request("/api/v1/actions", {action: "wsl-integration", value});
    if (data.ok === false) throw new Error(data.error || data.detail || "Не удалось изменить настройки WSL");
    sectionNotice("wsl-notice", data.changed ? "Настройки WSL сохранены." : "Настройки WSL уже в выбранном состоянии.", false);
    if (data.state) applyDesktopCapabilities(data.state);
  } catch (error) { sectionNotice("wsl-notice", error.message, true); }
  finally { wslBusy = false; renderWsl(bezDesktopState); }
}
document.getElementById("wsl-toggle").addEventListener("click", () => changeWsl(!(bezDesktopState && bezDesktopState.wsl && bezDesktopState.wsl.enabled)));
document.getElementById("wsl-restore").addEventListener("click", () => changeWsl(false));
function browserRecoveryView(data, inProgress) {
  const actions = data.capabilities?.actions || [], host = data.browserRecovery || {};
  const canRegister = actions.includes("browser-integration"), canHeal = actions.includes("heal");
  const registrationKnown = typeof host.registered === "boolean" && typeof host.managed === "boolean";
  const linked = registrationKnown && host.registered && host.managed;
  const foreign = registrationKnown && host.registered && !host.managed;
  const enabled = typeof host.enabled === "boolean" ? host.enabled : null;
  const registrationStatus = !registrationKnown ? "Не удалось прочитать связь с Chrome." : foreign ? "В Chrome уже есть другая регистрация Bez." : linked ? "Связь с клиентом настроена." : "Chrome ещё не связан с клиентом.";
  const base = !host.supported ? "Восстановление сайтов пока доступно на macOS." : enabled === null ? "Не удалось прочитать настройку восстановления." : !enabled ? "Восстановление выключено." : "Восстановление включено в Bez.";
  const hint = host.supported && enabled === true
    ? (!linked ? " Подключите Chrome к клиенту." : data.routing?.mode !== "smart" ? " Выберите профиль Smart." : !data.running || !["global", "vpn", "smart-dns"].includes(data.connection) ? " Для запросов браузера выберите Global, VPN или Smart DNS." : "")
    : "";
  return {visible: canRegister || canHeal, recoveryVisible: host.supported === true, enabled, linked, registrationStatus, status: base + hint,
    registrationLabel: linked ? "Отключить связь" : "Подключить Chrome",
    registrationDisabled: inProgress || !canRegister || !registrationKnown || foreign,
    toggleDisabled: inProgress || !canHeal || enabled === null || (!enabled && !linked)};
}
let browserRecoveryBusy = false;
function renderBrowserRecovery(state) {
  const section = document.getElementById("browser-recovery-section");
  const view = browserRecoveryView(state || {}, browserRecoveryBusy);
  section.hidden = !view.visible;
  if (!view.visible) return;
  const link = document.getElementById("browser-link");
  link.textContent = view.registrationLabel;
  link.disabled = view.registrationDisabled;
  link.setAttribute("aria-pressed", String(view.linked));
  document.getElementById("browser-registration-status").textContent = view.registrationStatus;
  document.getElementById("browser-heal-controls").hidden = !view.recoveryVisible;
  const toggle = document.getElementById("browser-heal-toggle");
  toggle.checked = view.enabled === true;
  toggle.indeterminate = view.enabled === null;
  toggle.disabled = view.toggleDisabled;
  document.getElementById("browser-recovery-status").textContent = view.status;
}
const browserRecoveryMessage = (action, observed) =>
  action === "browser-integration" && typeof observed.registered === "boolean" && typeof observed.managed === "boolean"
    ? {text: observed.registered && observed.managed ? "Связь с клиентом настроена. Разрешите расширение Bez в Chrome." : !observed.registered ? "Связь с Chrome отключена." : "В Chrome есть другая регистрация Bez.", uncertain: observed.registered && !observed.managed}
    : action === "heal" && typeof observed.enabled === "boolean"
      ? {text: observed.enabled ? "Восстановление включено в Bez." : "Восстановление выключено.", uncertain: false}
      : {text: "Команда выполнена; состояние пока неизвестно.", uncertain: true};
async function changeBrowserRecovery(action, value) {
  if (browserRecoveryBusy || !bezDesktopState) return;
  browserRecoveryBusy = true; renderBrowserRecovery(bezDesktopState);
  sectionNotice("browser-recovery-notice", "Сохраняем настройку…", false);
  try {
    const data = await request("/api/v1/actions", {action, value});
    if (data.ok === false) throw new Error(data.error || data.detail || "Не удалось сохранить настройку");
    if (data.state) applyDesktopCapabilities(data.state);
    const message = browserRecoveryMessage(action, (data.state && data.state.browserRecovery) || {});
    sectionNotice("browser-recovery-notice", message.text, message.uncertain);
  } catch (error) { sectionNotice("browser-recovery-notice", error.message, true); }
  finally { browserRecoveryBusy = false; renderBrowserRecovery(bezDesktopState); }
}
document.getElementById("browser-link").addEventListener("click", () => changeBrowserRecovery("browser-integration", !browserRecoveryView(bezDesktopState || {}, browserRecoveryBusy).linked));
document.getElementById("browser-heal-toggle").addEventListener("change", event => changeBrowserRecovery("heal", event.target.checked));
/* merged-ui:end */
`;
