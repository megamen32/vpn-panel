/* paths:start */
function preferredCountryCodes(group) {
  return group?.preferredCountries ?? (group?.country && group.country !== "auto" ? [group.country] : []);
}

function preferredCountryLabels(group, options = []) {
  return preferredCountryCodes(group).map(code =>
    options.find(item => item.code === code)?.label || countryName(code.toUpperCase())).join(", ");
}

function countryChoiceFields(codes, previous) {
  const country = codes.includes(previous?.country) ? previous.country : codes[0] || "auto";
  return {
    country,
    // Preserve the single-country wire shape unless replacing an existing set.
    ...(codes.length > 1 || Array.isArray(previous?.preferredCountries) ? {preferredCountries: codes} : {})
  };
}

function countryChoices(options, selected) {
  const labels = new Map(options.filter(({code}) => code !== "auto").map(({code,label}) => [code,label]));
  return [...new Set([...selected, ...labels.keys()])].map(code => ({
    code, label: labels.get(code) || countryName(code.toUpperCase()), checked: selected.includes(code)
  })).sort((a,b) => Number(b.checked) - Number(a.checked) || a.label.localeCompare(b.label,"ru"));
}

function paintCountryChoices(id, choices) {
  const list = groupEl(id);
  const rows = choices.map(({code,label,checked}) => {
    const row = document.createElement("label"), input = document.createElement("input");
    input.type = "checkbox"; input.value = code; input.checked = checked;
    row.append(input, " " + label);
    return row;
  });
  list.replaceChildren(...rows);
  list.scrollTop = 0;
}

function checkedCountryCodes(id) {
  return [...groupEl(id).querySelectorAll("input:checked")].map(input => input.value);
}

function openCountryChoices(data, group) {
  paintCountryChoices("group-country",countryChoices(data.countries,preferredCountryCodes(group)));
  const guard = (data.guardCountryCodes || []).map(code => ({code,label:countryName(code)}));
  paintCountryChoices("group-guard-countries",countryChoices(guard,group?.egressGuard?.denyCountries || []));
  groupEl("group-guard-search").value = "";
}

groupEl("group-guard-search").addEventListener("input", event => {
  const query = event.target.value.trim().toLocaleLowerCase("ru");
  for (const row of groupEl("group-guard-countries").children) {
    const input = row.firstElementChild;
    row.hidden = !row.textContent.toLocaleLowerCase("ru").includes(query)
      && !input.value.toLowerCase().includes(query);
  }
});

// The page «Путь» and the choice of what goes through the VPN. Everything here
// is read from the client's own state; the client decides, the page shows it.
// `var` and functions only: the router above may call them before this line.
var pathsView = {all: false, key: ""};
var PATH_MAIN_TAGS = ["bez-de", "bez-all", "manual"];
var PATH_PURPOSES = {leastping: "Выбираем по самому быстрому ответу.", balanced: "Выбираем, где страница откроется быстрее всего: ответ и загрузка вместе.", maxspeed: "Выбираем по самой высокой скорости загрузки."};

/** The words for a time in which a page of 1 MB arrives. */
function pathRating(ms) {
  if (ms === null) return {dots: 0, text: "Замеров пока нет"};
  if (ms < 1500) return {dots: 5, text: "Сайты открываются быстро"};
  if (ms < 3000) return {dots: 4, text: "Открываются с небольшой паузой"};
  if (ms < 6000) return {dots: 3, text: "Открываются медленно"};
  if (ms < 20000) return {dots: 2, text: "Терпимо только для текста"};
  return {dots: 1, text: "Хватит только на переписку"};
}
/** Every server of a group, in the client's own order; the silent ones last. */
function pathRows(candidates, ranking, strategy) {
  const measured = historySortRows(ranking, "auto", strategy);
  const known = new Set(measured.map(row => row.endpoint));
  const rows = measured.concat((candidates || []).filter(tag => tag !== "bez-system" && !known.has(tag)).map(endpoint => ({endpoint})));
  const rank = row => row.lastCheck?.reachable === false ? 2 : historyBalancedCost(row) === null ? 1 : 0;
  return rows.sort((a, b) => rank(a) - rank(b));
}
/** Three best; the chosen and the used one are always among them. */
function pathVisible(rows, keep, all) {
  return all ? rows : rows.filter((row, index) => index < 3 || keep.includes(row.endpoint));
}
/** The group of sites behind the tag under which its measurements are kept. */
function pathGroup(data, tag) {
  if (PATH_MAIN_TAGS.includes(tag)) return {id: "main", saved: null};
  const saved = (groupsView.data?.groups || []).find(group => (group.routingTag || "bez-user-" + group.id) === tag) || null;
  return {id: saved ? saved.id : String(tag).replace(/^bez-user-/, ""), saved};
}
function speedUnit() {
  try { return localStorage.getItem("bez.speedUnit") === "МБ/с" ? "МБ/с" : "Мбит/с"; } catch (_) { return "Мбит/с"; }
}
function speedText(mbps) {
  const unit = speedUnit();
  return historyNum(unit === "МБ/с" ? mbps / 8 : mbps, 1) + " " + unit;
}
function pathSeconds(ms) { return historyNum(ms / 1000, ms < 10000 ? 1 : 0) + " с"; }

function pathRowNode(data, row, facts) {
  const item = historyNode("li", null, "path-row");
  const silent = row.lastCheck?.reachable === false, cost = silent ? null : historyBalancedCost(row);
  const used = facts.active === row.endpoint, pinned = facts.pinned === row.endpoint;
  if (used) item.classList.add("used");
  if (silent) item.classList.add("silent");
  const name = historyNode("div", null, "path-name");
  name.append(historyNode("strong", friendlyEndpointName(data.endpoint, row.endpoint)));
  if (used) name.append(historyNode("span", "Сейчас", "path-badge"));
  const rating = silent ? {dots: 1, text: "Не отвечает на проверки"} : pathRating(cost);
  const dots = historyNode("span", "●".repeat(rating.dots) + "○".repeat(5 - rating.dots), "path-dots");
  dots.setAttribute("aria-hidden", "true");
  const words = historyNode("div", null, "path-words");
  words.append(dots, historyNode("span", rating.text));
  item.append(name, words);
  if (cost !== null) {
    const ping = row.ping.median, speed = historyValid(row.speed?.median) && row.speed.median > 0 ? row.speed.median : null;
    const bar = historyNode("div", null, "path-bar"), wait = historyNode("span", null, "paths-wait"), load = historyNode("span", null, "paths-load");
    wait.style.width = (100 * ping / facts.longest).toFixed(1) + "%";
    load.style.width = (100 * (cost - ping) / facts.longest).toFixed(1) + "%";
    if (speed === null) load.classList.add("unknown");
    bar.append(wait, load);
    item.append(bar, historyNode("small", "ответ " + historyNum(ping, 0) + " мс · " + (speed === null ? "скорость ещё не меряли" : "скорость " + speedText(speed)), "path-detail"),
      historyNode("div", pathSeconds(cost), "path-time"));
  }
  const pin = historyNode("button", pinned ? "Закреплён" : "Закрепить", "secondary path-pin");
  pin.type = "button";
  pin.dataset.endpoint = row.endpoint;
  pin.setAttribute("aria-pressed", String(pinned));
  pin.setAttribute("aria-label", pin.textContent + " " + friendlyEndpointName(data.endpoint, row.endpoint));
  pin.disabled = !data.running || row.endpoint === "bez-system" || Boolean(facts.allowed && !facts.allowed.includes(row.endpoint));
  item.append(pin);
  return item;
}

function renderPaths(data) {
  const tag = dashboardHistory.group, list = document.getElementById("paths-list");
  if (!list || !data?.endpoint) return;
  const names = data.siteGroupNames || {}, {id, saved} = pathGroup(data, tag);
  const own = (data.endpoint.groups || []).find(row => row.id === id);
  const strategy = saved?.strategy || data.routeHistory?.decisions?.[tag]?.strategy || data.siteGroupStrategies?.[tag] || data.endpoint.strategy;
  const picked = own ? own.selected : data.endpoint.mode === "manual" ? data.endpoint.selected : "auto";
  const facts = {pinned: picked && picked !== "auto" ? picked : null, active: data.running ? data.endpoint.active?.[tag] || own?.active || null : null, allowed: own?.allowed || null};
  const rows = pathRows(data.endpoint.candidates, data.routeHistory?.ranking?.[tag], strategy);
  facts.longest = Math.max(1, ...rows.map(row => row.lastCheck?.reachable === false ? 0 : historyBalancedCost(row) || 0));
  const visible = pathVisible(rows, [facts.pinned, facts.active], pathsView.all);
  const key = JSON.stringify([tag, names, facts, visible, rows.length, data.running, speedUnit(), strategy, id, own?.why, preferredCountryCodes(saved)]);
  if (key === pathsView.key) return;
  pathsView.key = key;
  const shown = facts.pinned || facts.active;
  document.getElementById("paths-title").textContent = !tag ? "Замеров пока нет" : !data.running ? "BezVPN выключен" : shown
    ? (facts.pinned ? "Вы закрепили: " : "Сам выбрал: ") + friendlyEndpointName(data.endpoint, shown) : "Путь ещё выбирается";
  const countries = preferredCountryLabels(saved);
  document.getElementById("paths-why").textContent = (facts.pinned ? "BezVPN не меняет этот путь сам. " : PATH_PURPOSES[strategy] ? PATH_PURPOSES[strategy] + " " : "") + (countries ? "Предпочтительные страны: " + countries + "." : "");
  document.getElementById("paths-edit").hidden = !saved;
  document.getElementById("paths-purpose").hidden = !tag || (id !== "main" && !saved);
  for (const input of document.querySelectorAll('input[name="paths-purpose"]')) input.checked = input.value === strategy;
  const focused = list.contains(document.activeElement) ? document.activeElement.dataset.endpoint : null;
  list.replaceChildren(...visible.map(row => pathRowNode(data, row, facts)));
  if (focused) Array.from(list.querySelectorAll("button[data-endpoint]")).find(button => button.dataset.endpoint === focused)?.focus({preventScroll: true});
  const more = document.getElementById("paths-more"), hidden = rows.length - visible.length;
  more.hidden = !pathsView.all && !hidden;
  more.textContent = pathsView.all ? "Свернуть" : "Показать ещё " + hidden;
  document.getElementById("paths-auto").hidden = !facts.pinned;
}

/** Pins a server for the group that is shown, or gives the choice back. */
async function pinPath(endpoint) {
  const {id} = pathGroup(current, dashboardHistory.group);
  await mutate("/api/endpoint", id === "main" ? {endpoint} : {group: id, endpoint}, endpoint === "auto" ? "Возвращаем автовыбор…" : "Закрепляем путь…");
  sectionNotice("paths-notice", document.getElementById("notice").textContent, document.getElementById("notice").classList.contains("error"));
  pathsView.key = "";
  if (current) renderPaths(current);
}
async function setPathPurpose(strategy) {
  const {id, saved} = pathGroup(current, dashboardHistory.group);
  if (id === "main") await mutate("/api/endpoint", {endpoint: "auto", strategy}, "Меняем, для чего выбирать путь…");
  else if (saved) {
    await saveFromRow(saved.id, group => ({...group, strategy}), "Сохраняем…", "Сохранено.");
    sectionNotice("paths-notice", document.getElementById("groups-notice").textContent, document.getElementById("groups-notice").classList.contains("error"));
  }
  pathsView.key = "";
  if (current) renderPaths(current);
}

function renderTraffic(data) {
  const custom = document.getElementById("traffic-custom");
  if (!custom) return;
  const value = data.connection === "off" || !data.running ? "off" : data.profile;
  custom.hidden = data.profile !== "custom";
  for (const input of document.querySelectorAll('input[name="traffic"]')) input.checked = input.value === value;
}
async function chooseTraffic(value) {
  if (value === "off") await mutate("/api/connection", {mode: "off"}, "Выключаем…");
  else await mutate("/api/profile", {profile: value}, "Переключение маршрутизации…");
  const from = document.getElementById("connection-notice");
  const off = value !== "off" && current && !current.running;
  sectionNotice("traffic-notice", from.textContent + (off ? " BezVPN выключен: включите его кнопкой сверху." : ""), from.classList.contains("error"));
}

document.getElementById("paths-list").addEventListener("click", event => {
  const button = event.target.closest("button[data-endpoint]");
  if (button && current) pinPath(button.getAttribute("aria-pressed") === "true" ? "auto" : button.dataset.endpoint);
});
document.getElementById("paths-auto").addEventListener("click", () => pinPath("auto"));
document.getElementById("paths-more").addEventListener("click", () => { pathsView.all = !pathsView.all; if (current) renderPaths(current); });
document.getElementById("paths-purpose").addEventListener("change", event => setPathPurpose(event.target.value));
document.getElementById("dashboard-groups").addEventListener("change", () => { pathsView.all = false; if (current) renderPaths(current); });
document.getElementById("paths-new").addEventListener("click", async () => {
  if (!groupsView.data) await loadGroups();
  if (document.getElementById("group-editor").hidden) openGroup(null);
  document.getElementById("group-editor").scrollIntoView({block: "start"});
});
document.getElementById("paths-edit").addEventListener("click", () => {
  const {saved} = pathGroup(current, dashboardHistory.group);
  if (saved && document.getElementById("group-editor").hidden) openGroup(saved);
  document.getElementById("group-editor").scrollIntoView({block: "start"});
});
document.getElementById("traffic-choice").addEventListener("change", event => chooseTraffic(event.target.value));
document.getElementById("speed-unit").value = speedUnit();
document.getElementById("speed-unit").addEventListener("change", event => {
  try { localStorage.setItem("bez.speedUnit", event.target.value); } catch (_) {}
  dashboardHistory.trendKey = "";
});
/* paths:end */
