import { escapeHtml } from "./html.js";
import { PROTECTED_PROXY_SUFFIXES, smartDnsPolicyRevision } from "./smart-dns-policy.js";
import { BEZ_CONTROL_DIRECT_CIDRS, type RoutingRule } from "./routing-rules.js";

/**
 * The routing editor renders one row per policy rule. The panel has no frontend
 * framework, so every interaction is plain DOM code shipped inside the page.
 */

const MATCH_OPTIONS: { value: RoutingRule["match"]; label: string; hint: string }[] = [
  { value: "exact", label: "Точное", hint: "только сам домен" },
  { value: "suffix", label: "Суффикс", hint: "домен и все его поддомены" },
  { value: "set", label: "Набор", hint: "готовый список IP или сайтов" },
];

const ROUTE_OPTIONS: { value: string; label: string }[] = [
  { value: "direct", label: "Прямой" },
  { value: "vpn2", label: "VPN 2" },
  { value: "vusa", label: "VUSA" },
  { value: "vpn2,vusa", label: "VPN 2 → VUSA" },
  { value: "vusa,vpn2", label: "VUSA → VPN 2" },
];

const CONDITION_OPTIONS: { value: string; label: string; hint: string }[] = [
  { value: "internalDns", label: "Из локальной сети", hint: "запрос пришёл из локальной сети — снять значит «здесь правило не действует»" },
  { value: "externalDns", label: "Из внешней сети", hint: "запрос пришёл извне, через публичный Smart DNS — снять значит «здесь правило не действует»" },
  { value: "vpn", label: "При включённом VPN", hint: "у клиента включён профиль VPN — снять значит «здесь правило не действует»" },
];

const ICON_LOCK = '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';
const ICON_REVERT = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/></svg>';
const ICON_TRASH = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M6 6l1 14a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-14"/><path d="M10 11v6M14 11v6"/></svg>';

function isGeoSelector(text: string): boolean {
  return /^(geoip|geosite):/i.test(text.trim());
}

/** A protected suffix is pinned to VPN 2 by the policy, so the editor must not pretend it is editable. */
function isProtectedText(text: string): boolean {
  const host = text.trim().toLowerCase();
  return PROTECTED_PROXY_SUFFIXES.some((suffix) => host === suffix || host.endsWith(`.${suffix}`));
}

function targetName(target: string): string {
  if (target === "vpn2") return "VPN 2";
  if (target === "vusa") return "VUSA";
  return target;
}

/** The route a rule sends the DNS request to. */
export function routePhrase(through: readonly string[]): string {
  if (!through.length) return "маршрут не задан";
  if (through[0] === "direct") return "напрямую, без туннеля";
  if (through.length > 1) return `сначала ${targetName(through[0])}, при сбое ${targetName(through[1])}`;
  return `через ${targetName(through[0])}`;
}

/** The conditions under which a rule applies at all. */
export function conditionPhrase(conditions: readonly string[]): string {
  if (conditions.length >= 3) return "применяется всегда";
  const parts = conditions.map((condition) =>
    condition === "internalDns" ? "в локальной сети" : condition === "externalDns" ? "во внешней сети" : "при включённом VPN");
  if (!parts.length) return "не применяется ни при каких условиях";
  return `только ${parts.join(" и ")}`;
}

/** One human sentence per rule: the ambiguity of "route" plus "condition" disappears here. */
export function ruleSummary(rule: Pick<RoutingRule, "text" | "through" | "conditions">): string {
  return `${rule.text} → ${routePhrase(rule.through)}, ${conditionPhrase(rule.conditions)}`;
}

function originalState(rule: RoutingRule): string {
  // The stored condition order differs from the DOM order, so the signature has to be normalised.
  return escapeHtml(JSON.stringify({ text: rule.text, match: rule.match, through: rule.through, conditions: [...rule.conditions].sort() }));
}

function renderMatchSelect(rule: RoutingRule, locked: boolean): string {
  const options = MATCH_OPTIONS.map((option) =>
    `<option value="${option.value}"${option.value === rule.match ? " selected" : ""}>${option.label}</option>`
  ).join("");
  return `<select class="input rule-select" data-field="match"${locked ? " disabled" : ""} title="Как сопоставлять домен">${options}</select>`;
}

function renderRouteSelect(rule: RoutingRule, locked: boolean, geo: boolean): string {
  const value = rule.through.join(",");
  const choices = geo ? ROUTE_OPTIONS.filter((option) => option.value !== "direct") : ROUTE_OPTIONS;
  const known = choices.some((option) => option.value === value);
  const options = choices.map((option) =>
    `<option value="${option.value}"${option.value === value ? " selected" : ""}>${option.label}</option>`
  ).join("");
  const unknown = known ? "" : `<option value="${escapeHtml(value)}" selected>${escapeHtml(value)}</option>`;
  return `<select class="input rule-select" data-field="through"${locked ? " disabled" : ""} title="Куда направляется DNS-запрос: напрямую или через туннель">${options}${unknown}</select>`;
}

function renderConditions(rule: RoutingRule, locked: boolean, geo: boolean): string {
  const chips = CONDITION_OPTIONS.map((option) => {
    const checked = geo ? option.value === "vpn" : rule.conditions.includes(option.value as RoutingRule["conditions"][number]);
    const disabled = locked || (geo && option.value !== "vpn");
    return `<label class="chip" title="${escapeHtml(option.hint)}"><input type="checkbox" data-condition="${option.value}"${checked ? " checked" : ""}${disabled ? " disabled" : ""}><span>${option.label}</span></label>`;
  }).join("");
  return `<div class="rule-conds">${chips}</div>`;
}

function renderRule(rule: RoutingRule, index: number, duplicated = false): string {
  const geo = isGeoSelector(rule.text) || rule.match === "set";
  const protectedRule = isProtectedText(rule.text) || rule.id.startsWith("protected:");
  const locked = geo || protectedRule;
  const badges = [
    geo ? `<span class="tag tag-info rule-badge" title="Готовый список IP или сайтов: работает только с VPN">geo-набор</span>` : "",
    protectedRule ? `<span class="tag tag-warning rule-badge" title="Системное правило: маршрут закреплён за VPN 2, изменить или удалить нельзя">${ICON_LOCK} защищено</span>` : "",
    duplicated ? `<span class="tag tag-neutral rule-badge" title="На этот домен есть другое правило с другими условиями — сработает самое специфичное">дубль домена</span>` : "",
  ].join("");
  return `<div class="rule${locked ? " is-locked" : ""}" data-routing-row data-id="${escapeHtml(rule.id)}" data-domain="${escapeHtml(rule.text)}" data-route="${escapeHtml(rule.through.join(","))}" data-conditions="${escapeHtml(rule.conditions.join(","))}" data-locked="${locked ? "1" : "0"}" data-original="${originalState(rule)}">
    <span class="rule-num" title="Номер строки. На выбор маршрута не влияет">${index + 1}</span>
    <div class="rule-domain">
      <div class="rule-domain-box">
        <span class="rule-domain-paint" aria-hidden="true"></span>
        <input class="input rule-domain-input" data-field="text" value="${escapeHtml(rule.text)}" spellcheck="false" autocomplete="off" title="${escapeHtml(rule.text)}"${locked ? " readonly" : ""} aria-label="Домен или набор">
      </div>
    </div>
    <span class="rule-match">${renderMatchSelect(rule, locked)}</span>
    <span class="rule-route">${renderRouteSelect(rule, locked, geo)}</span>
    <span class="rule-conds-cell">${renderConditions(rule, locked, geo)}</span>
    <span class="rule-actions">
      <button type="button" class="rule-action" data-role="revert" title="Вернуть это правило к сохранённому виду" hidden>${ICON_REVERT}</button>
      ${protectedRule ? "" : `<button type="button" class="rule-action rule-action-danger" data-role="remove" title="Удалить правило">${ICON_TRASH}</button>`}
    </span>
    <p class="rule-summary"><span data-role="summary-text">${escapeHtml(ruleSummary(rule))}</span>${badges}</p>
  </div>`;
}

function renderTemplate(): string {
  const blank: RoutingRule = { id: "", text: "", match: "suffix", through: ["direct"], conditions: ["externalDns", "internalDns", "vpn"] };
  return renderRule(blank, 0);
}

function helpBlock(title: string, body: string): string {
  return `<div class="rules-help-block"><h4>${title}</h4>${body}</div>`;
}

/** The editor of the unified routing policy: search, filters, honest ordering and an explicit save state. */
export function routingRulesEditor(policy: { rules?: RoutingRule[]; revision?: string }): string {
  const rules = policy.rules ?? [];
  const domainCounts = new Map<string, number>();
  for (const rule of rules) domainCounts.set(rule.text, (domainCounts.get(rule.text) ?? 0) + 1);
  const rows = rules.map((rule, index) => renderRule(rule, index, (domainCounts.get(rule.text) ?? 0) > 1)).join("");
  const routeCounts = new Map<string, number>();
  for (const rule of rules) {
    const key = rule.through[0] ?? "—";
    routeCounts.set(key, (routeCounts.get(key) ?? 0) + 1);
  }
  const summary = ["direct", "vpn2", "vusa"]
    .filter((key) => routeCounts.get(key))
    .map((key) => `${routeCounts.get(key)} ${key === "direct" ? "прямых" : key === "vpn2" ? "VPN 2" : "VUSA"}`)
    .join(" · ");
  const lockedCount = rules.filter((rule) => isProtectedText(rule.text) || rule.id.startsWith("protected:")).length;
  const help = [
    helpBlock("Совпадение", `<ul>
      <li><b>Точное</b> — только сам домен: <code>api.telegram.org</code>.</li>
      <li><b>Суффикс</b> — домен и все поддомены: <code>ru</code> закроет <code>mail.ru</code>.</li>
      <li><b>Набор</b> — готовый список IP или сайтов (<code>geoip:ru</code>, <code>geosite:category-ru</code>). Работает только с VPN.</li>
    </ul>`),
    helpBlock("Куда", `<ul>
      <li><b>Прямой</b> — DNS-запрос уходит напрямую, без туннеля.</li>
      <li><b>VPN 2</b> и <b>VUSA</b> — запрос уходит через туннель.</li>
      <li>Стрелка <b>VPN 2 → VUSA</b> означает «сначала VPN 2, при его недоступности VUSA».</li>
      <li>Маршрут «Прямой» и маршрут через туннель нельзя выбрать одновременно — это взаимоисключающие варианты.</li>
    </ul>`),
    helpBlock("Применять, когда", `<ul>
      <li>Это условия, а не маршрут. Снятая галочка означает: в этом случае правило <b>не применяется</b>.</li>
      <li><b>Внутренний DNS</b> — запрос пришёл из локальной сети.</li>
      <li><b>Внешний DNS</b> — запрос пришёл извне, через публичный Smart DNS.</li>
      <li><b>VPN</b> — у клиента включён профиль VPN.</li>
      <li>Поэтому «Прямой» вместе с условием «VPN» — норма: тогда сайт идёт напрямую, но только пока VPN включён.</li>
    </ul>`),
    helpBlock("Как выбирается маршрут", `<p>Побеждает <b>самое специфичное</b> правило: точное совпадение важнее суффикса, длинный суффикс важнее короткого.</p>
      <p>Номер строки на маршрут не влияет — правила упорядочены по группам для удобства чтения.</p>
      <p>Правила со значком <b>защищено</b> закреплены политикой безопасности: маршрут всегда VPN 2, изменить или удалить их нельзя.</p>
      <p>Введите домен в поиск — ниже появится, какое правило сработает и куда уйдёт запрос.</p>`),
  ].join("");
  return `<form method="post" action="/api/admin/smart-dns/policy" id="routing-rules-form" class="rules-editor">
    <div class="card rules-card">
      <div class="rules-header">
        <div class="rules-header-text">
          <h3>Правила маршрутизации</h3>
          <p class="rules-header-sub">Единая политика Smart DNS: ${rules.length} правил (${summary})${lockedCount ? `, ${lockedCount} из них закреплены политикой безопасности` : ""}. Порядок строк не влияет на маршрут — выигрывает самое специфичное правило.</p>
        </div>
        <span class="tag tag-info">Политика Smart DNS</span>
      </div>
      <details class="rules-help" open>
        <summary>Как читать правила</summary>
        <div class="rules-help-grid">${help}</div>
      </details>
      <div class="rules-toolbar">
        <div class="rules-search">
          <input class="input" type="search" data-role="search" placeholder="Найти домен или IP…" autocomplete="off" aria-label="Поиск правила по домену или IP">
        </div>
        <div class="rules-filters" role="group" aria-label="Фильтр правил">
          <button type="button" class="rules-filter is-active" data-filter="all">Все</button>
          <button type="button" class="rules-filter" data-filter="vpn2">Через VPN 2</button>
          <button type="button" class="rules-filter" data-filter="vusa">Через VUSA</button>
          <button type="button" class="rules-filter" data-filter="direct">Прямой маршрут</button>
          <button type="button" class="rules-filter" data-filter="local">Локальная сеть</button>
          <button type="button" class="rules-filter" data-filter="external">Внешний DNS</button>
          <button type="button" class="rules-filter" data-filter="vpnonly">Когда VPN включён</button>
          <button type="button" class="rules-filter" data-filter="custom">Можно менять</button>
        </div>
        <div class="rules-count" data-role="count">Найдено ${rules.length + BEZ_CONTROL_DIRECT_CIDRS.length} из ${rules.length + BEZ_CONTROL_DIRECT_CIDRS.length}</div>
      </div>
      <p class="rules-verdict" data-role="verdict" hidden></p>
      <div class="rules-list" data-role="list">
        <div class="rule-head" aria-hidden="true">
          <span>№</span><span>Домен или IP</span><span>Совпадение</span><span>Куда</span><span>Когда применяет</span><span></span>
        </div>
        ${BEZ_CONTROL_DIRECT_CIDRS.map((cidr) => `<div class="rule is-locked" data-system-route data-domain="${escapeHtml(cidr)}" data-route="direct" data-conditions="vpn" data-locked="1">
          <span class="rule-num">${ICON_LOCK}</span><code>${escapeHtml(cidr)}</code><span>IP / CIDR</span>
          <strong>Прямой</strong><span>Все режимы BezVPN на Mac</span><span></span>
          <p class="rule-summary">Системное правило. BezVPN подключается к этому адресу напрямую.</p>
        </div>`).join("")}
        ${rows}
        <p class="rules-more" data-role="more" hidden></p>
      </div>
      <p class="rules-error" data-role="error" hidden></p>
      <div class="rules-footer">
        <div class="rules-state"><span class="rules-state-dot" data-role="state-dot"></span><span data-role="state-text">Нет несохранённых изменений</span></div>
        <div class="rules-footer-actions">
          <button type="button" class="btn btn-ghost" data-role="undo" disabled title="Вернуть все правила к тому виду, в котором они были при открытии страницы">Вернуть всё как было</button>
          <button type="button" class="btn btn-secondary" data-role="add">+ Новое правило</button>
          <button type="submit" class="btn btn-success" data-role="save" disabled>Сохранить правила</button>
        </div>
      </div>
    </div>
    <input type="hidden" name="revision" value="${escapeHtml(policy.revision || smartDnsPolicyRevision({rules}))}">
    <input type="hidden" name="rules" data-role="payload">
    <template data-role="template">${renderTemplate()}</template>
  </form>
  <script>
    (function () {
      var form = document.getElementById('routing-rules-form');
      if (!form) return;
      var list = form.querySelector('[data-role="list"]');
      var search = form.querySelector('[data-role="search"]');
      var countEl = form.querySelector('[data-role="count"]');
      var moreEl = form.querySelector('[data-role="more"]');
      var verdictEl = form.querySelector('[data-role="verdict"]');
      var emptyEl = form.querySelector('[data-role="empty"]');
      var errorEl = form.querySelector('[data-role="error"]');
      var stateText = form.querySelector('[data-role="state-text"]');
      var stateDot = form.querySelector('[data-role="state-dot"]');
      var undoBtn = form.querySelector('[data-role="undo"]');
      var addBtn = form.querySelector('[data-role="add"]');
      var saveBtn = form.querySelector('[data-role="save"]');
      var payload = form.querySelector('[data-role="payload"]');
      var template = form.querySelector('[data-role="template"]');
      var pristine = list.innerHTML;
      var originalIds = [];
      var filter = 'all';
      var newCounter = 0;
      var pendingDelete = null;
      var verdictTimer = null;

      function allRules() { return Array.prototype.slice.call(list.querySelectorAll('[data-routing-row]')); }
      function filterableRules() { return Array.prototype.slice.call(list.querySelectorAll('[data-routing-row], [data-system-route]')); }
      function visibleRules() { return allRules().filter(function (row) { return !row.hidden; }); }
      function currentQuery() { return search ? String(search.value || '').trim().toLowerCase() : ''; }

      function readRule(row) {
        var textField = row.querySelector('[data-field="text"]');
        var matchField = row.querySelector('[data-field="match"]');
        var routeField = row.querySelector('[data-field="through"]');
        var checked = Array.prototype.slice.call(row.querySelectorAll('[data-condition]')).filter(function (box) { return box.checked; });
        return {
          id: row.getAttribute('data-id') || '',
          text: textField ? String(textField.value || '').trim() : '',
          match: matchField ? matchField.value : 'suffix',
          through: routeField && routeField.value ? String(routeField.value).split(',') : ['direct'],
          conditions: checked.map(function (box) { return box.getAttribute('data-condition'); })
        };
      }

      function signature(rule) {
        return JSON.stringify({ text: rule.text, match: rule.match, through: rule.through, conditions: rule.conditions.slice().sort() });
      }

      function isChanged(row) {
        return row.getAttribute('data-original') !== signature(readRule(row));
      }

      function collectRules() {
        var seen = {};
        return allRules().map(function (row, index) {
          var rule = readRule(row);
          if (!rule.id) rule.id = 'rule-' + index;
          if (seen[rule.id]) rule.id = rule.id + '-' + index;
          seen[rule.id] = true;
          return rule;
        });
      }

      function targetName(target) {
        if (target === 'vpn2') return 'VPN 2';
        if (target === 'vusa') return 'VUSA';
        return target;
      }

      function routePhrase(through) {
        if (!through.length) return 'маршрут не задан';
        if (through[0] === 'direct') return 'напрямую, без туннеля';
        if (through.length > 1) return 'сначала ' + targetName(through[0]) + ', при сбое ' + targetName(through[1]);
        return 'через ' + targetName(through[0]);
      }

      function conditionPhrase(conditions) {
        if (conditions.length >= 3) return 'применяется всегда';
        if (!conditions.length) return 'не применяется ни при каких условиях';
        var parts = conditions.map(function (condition) {
          if (condition === 'internalDns') return 'в локальной сети';
          if (condition === 'externalDns') return 'во внешней сети';
          return 'при включённом VPN';
        });
        return 'только ' + parts.join(' и ');
      }

      function paintDomain(row, query) {
        var box = row.querySelector('.rule-domain-box');
        var paint = row.querySelector('.rule-domain-paint');
        var input = row.querySelector('[data-field="text"]');
        if (!box || !paint || !input) return;
        var value = String(input.value || '');
        paint.textContent = '';
        if (!query) { box.classList.remove('is-searching'); return; }
        box.classList.add('is-searching');
        var lower = value.toLowerCase();
        var position = 0;
        var index = lower.indexOf(query, position);
        while (index !== -1) {
          if (index > position) paint.appendChild(document.createTextNode(value.slice(position, index)));
          var mark = document.createElement('mark');
          mark.textContent = value.slice(index, index + query.length);
          paint.appendChild(mark);
          position = index + query.length;
          index = lower.indexOf(query, position);
        }
        if (position < value.length) paint.appendChild(document.createTextNode(value.slice(position)));
      }

      function paintSummary(row) {
        var cell = row.querySelector('[data-role="summary-text"]');
        if (!cell) return;
        var rule = readRule(row);
        cell.textContent = rule.text + ' → ' + routePhrase(rule.through) + ', ' + conditionPhrase(rule.conditions);
      }

      function applyFilter() {
        var query = currentQuery();
        var rows = filterableRules();
        var visible = 0;
        rows.forEach(function (row) {
          var domain = String(row.getAttribute('data-domain') || '').toLowerCase();
          var route = String(row.getAttribute('data-route') || '');
          var conditions = String(row.getAttribute('data-conditions') || '');
          var show = true;
          if (query && domain.indexOf(query) === -1) show = false;
          if (show && filter === 'vpn2' && route.indexOf('vpn2') === -1) show = false;
          if (show && filter === 'vusa' && route.indexOf('vusa') === -1) show = false;
          if (show && filter === 'direct' && route !== 'direct') show = false;
          if (show && filter === 'local' && conditions.indexOf('internalDns') === -1) show = false;
          if (show && filter === 'external' && conditions.indexOf('externalDns') === -1) show = false;
          if (show && filter === 'vpnonly' && conditions.indexOf('vpn') === -1) show = false;
          if (show && filter === 'custom' && row.getAttribute('data-locked') === '1') show = false;
          row.hidden = !show;
          if (show) visible += 1;
          paintDomain(row, query);
        });
        if (countEl) countEl.textContent = 'Найдено ' + visible + ' из ' + rows.length;
        if (emptyEl) emptyEl.hidden = visible > 0;
        updateMore();
      }

      /* The list is long: the footer always says how much is still below the fold. */
      function updateMore() {
        if (!moreEl) return;
        var shown = filterableRules().filter(function (row) { return !row.hidden; });
        if (!shown.length) { moreEl.hidden = true; return; }
        var limit = list.scrollTop + list.clientHeight;
        var below = shown.filter(function (row) { return row.offsetTop + row.offsetHeight > limit + 4; }).length;
        moreEl.textContent = below > 0 ? '↓ ещё ' + below + ' правил ниже — прокрутите список' : 'это последнее правило';
        moreEl.hidden = false;
      }

      function setFilter(next) {
        filter = next;
        Array.prototype.slice.call(form.querySelectorAll('.rules-filter')).forEach(function (button) {
          button.classList.toggle('is-active', button.getAttribute('data-filter') === next);
        });
        applyFilter();
      }

      function updateState() {
        var rows = allRules();
        var changed = 0;
        rows.forEach(function (row) {
          var dirty = isChanged(row);
          if (dirty) changed += 1;
          row.classList.toggle('is-changed', dirty);
          var revert = row.querySelector('[data-role="revert"]');
          if (revert) revert.hidden = !dirty;
        });
        var present = {};
        rows.forEach(function (row) { present[row.getAttribute('data-id') || ''] = true; });
        var added = 0;
        var removed = 0;
        rows.forEach(function (row) {
          var id = row.getAttribute('data-id') || '';
          if (id.indexOf('rule-new-') === 0) added += 1;
        });
        originalIds.forEach(function (id) { if (!present[id]) removed += 1; });
        if (changed > 0) {
          var parts = [];
          if (changed) parts.push('изменено ' + changed);
          if (added) parts.push('добавлено ' + added);
          if (removed) parts.push('удалено ' + removed);
          stateText.textContent = 'Несохранённые изменения: ' + parts.join(', ') + '. Политика обновится после сохранения.';
          stateDot.className = 'rules-state-dot is-dirty';
          if (undoBtn) undoBtn.disabled = false;
          if (saveBtn) saveBtn.disabled = false;
          form.classList.add('is-dirty');
        } else {
          stateText.textContent = 'Нет несохранённых изменений';
          stateDot.className = 'rules-state-dot';
          if (undoBtn) undoBtn.disabled = true;
          if (saveBtn) saveBtn.disabled = true;
          form.classList.remove('is-dirty');
        }
        payload.value = JSON.stringify(collectRules());
        applyFilter();
      }

      function syncRow(row) {
        var textField = row.querySelector('[data-field="text"]');
        var matchField = row.querySelector('[data-field="match"]');
        var routeField = row.querySelector('[data-field="through"]');
        if (!textField || !matchField || !routeField) return;
        var text = String(textField.value || '').trim();
        var geo = /^(geoip|geosite):/i.test(text);
        var locked = row.getAttribute('data-locked') === '1';
        if (geo && !locked) {
          matchField.value = 'set';
          matchField.disabled = true;
          routeField.value = 'vpn2';
          routeField.disabled = true;
          Array.prototype.slice.call(row.querySelectorAll('[data-condition]')).forEach(function (box) {
            box.checked = box.getAttribute('data-condition') === 'vpn';
            box.disabled = true;
          });
        } else if (!locked) {
          matchField.disabled = false;
          routeField.disabled = false;
          Array.prototype.slice.call(row.querySelectorAll('[data-condition]')).forEach(function (box) { box.disabled = false; });
        }
        row.setAttribute('data-domain', text);
        row.setAttribute('data-route', routeField.value);
        row.setAttribute('data-conditions', Array.prototype.slice.call(row.querySelectorAll('[data-condition]'))
          .filter(function (box) { return box.checked; })
          .map(function (box) { return box.getAttribute('data-condition'); })
          .join(','));
        paintDomain(row, currentQuery());
        paintSummary(row);
      }

      function revertRule(row) {
        var raw = row.getAttribute('data-original');
        if (!raw) return;
        var saved;
        try { saved = JSON.parse(raw); } catch (error) { return; }
        var textField = row.querySelector('[data-field="text"]');
        var matchField = row.querySelector('[data-field="match"]');
        var routeField = row.querySelector('[data-field="through"]');
        if (textField) textField.value = saved.text;
        if (matchField) matchField.value = saved.match;
        if (routeField) routeField.value = saved.through.join(',');
        Array.prototype.slice.call(row.querySelectorAll('[data-condition]')).forEach(function (box) {
          box.checked = saved.conditions.indexOf(box.getAttribute('data-condition')) !== -1;
        });
        syncRow(row);
        updateState();
      }

      function addRule() {
        if (!template) return;
        var fragment = template.content.cloneNode(true);
        var row = fragment.querySelector('[data-routing-row]');
        if (!row) return;
        newCounter += 1;
        row.setAttribute('data-id', 'rule-new-' + Date.now().toString(36) + '-' + newCounter);
        row.setAttribute('data-domain', '');
        row.setAttribute('data-route', 'direct');
        row.setAttribute('data-conditions', 'externalDns,internalDns,vpn');
        row.setAttribute('data-locked', '0');
        list.appendChild(fragment);
        if (search) search.value = '';
        setFilter('all');
        updateState();
        var input = row.querySelector('[data-field="text"]');
        if (input) input.focus();
        if (row.scrollIntoView) row.scrollIntoView({ block: 'center' });
      }

      function deleteWarning(row) {
        var rule = readRule(row);
        if (rule.match === 'suffix') return 'Удалить правило «' + rule.text + '»? Суффикс «' + rule.text + '» правит все домены .' + rule.text + ' — отменяйте, только если уверены.';
        return 'Удалить правило «' + rule.text + '»?';
      }

      function removeRule(row) {
        if (pendingDelete !== row) {
          pendingDelete = row;
          var button = row.querySelector('[data-role="remove"]');
          var summary = row.querySelector('[data-role="summary-text"]');
          if (button) { button.classList.add('is-confirm'); button.setAttribute('title', 'Нажмите ещё раз, чтобы удалить правило'); }
          if (summary) summary.textContent = deleteWarning(row);
          setTimeout(function () {
            if (pendingDelete === row) {
              pendingDelete = null;
              if (button) { button.classList.remove('is-confirm'); button.setAttribute('title', 'Удалить правило'); }
              paintSummary(row);
            }
          }, 4000);
          return;
        }
        pendingDelete = null;
        row.remove();
        updateState();
      }

      function resetRules() {
        list.innerHTML = pristine;
        updateState();
      }

      function showError(message) {
        if (!errorEl) return;
        errorEl.textContent = message;
        errorEl.hidden = false;
      }

      function clearError() {
        if (!errorEl) return;
        errorEl.textContent = '';
        errorEl.hidden = true;
      }

      function validateRule(rule, index) {
        if (!rule.text) return 'Правило ' + (index + 1) + ': укажите домен или набор.';
        if (!rule.conditions.length) return 'Правило «' + rule.text + '»: отметьте хотя бы одно условие.';
        var geo = /^(geoip|geosite):/i.test(rule.text);
        if (geo && rule.match !== 'set') return 'Правило «' + rule.text + '»: набор гео-доменов работает только с совпадением «Набор».';
        if (!geo && rule.match === 'set') return 'Правило ' + (index + 1) + ': совпадение «Набор» бывает только у гео-доменов вида geoip:ru или geosite:category-ru.';
        if (geo && rule.through.indexOf('direct') !== -1) return 'Правило «' + rule.text + '»: набор гео-доменов ходит только через VPN.';
        if (rule.through.length > 1 && rule.through.indexOf('direct') !== -1) return 'Правило «' + rule.text + '»: маршрут «Прямой» нельзя совмещать с туннелем.';
        return '';
      }

      function submitRoutingRules(event) {
        var rules = collectRules();
        for (var index = 0; index < rules.length; index += 1) {
          var problem = validateRule(rules[index], index);
          if (problem) {
            event.preventDefault();
            showError(problem);
            return false;
          }
        }
        clearError();
        payload.value = JSON.stringify(rules);
        return true;
      }

      function requestVerdict(query) {
        if (!verdictEl) return;
        var host = String(query || '').trim();
        var controlCidrs = ${JSON.stringify(BEZ_CONTROL_DIRECT_CIDRS).replaceAll("<", "\\u003c")};
        var controlCidr = controlCidrs.find(function (cidr) { return host === cidr || host === cidr.split('/')[0]; });
        if (controlCidr) {
          if (verdictTimer) clearTimeout(verdictTimer);
          verdictEl.textContent = controlCidr + ' · Прямой маршрут во всех режимах BezVPN на Mac';
          verdictEl.hidden = false;
          return;
        }
        if (!host || host.indexOf('.') === -1 || /\\s/.test(host)) {
          verdictEl.hidden = true;
          return;
        }
        if (verdictTimer) clearTimeout(verdictTimer);
        verdictTimer = setTimeout(function () {
          fetch('/api/admin/smart-dns/check?url=' + encodeURIComponent(host), { credentials: 'include' })
            .then(function (response) { return response.ok ? response.json() : null; })
            .then(function (data) {
              if (currentQuery() !== host) return;
              if (!data || !data.result) { verdictEl.hidden = true; return; }
              var result = data.result;
              var parts = [];
              if (result.publicRoute) parts.push('внешняя сеть: ' + (result.publicRoute === 'proxy' ? (result.publicEdgeProfile === 'vusa' ? 'через VUSA' : 'через VPN 2') : 'напрямую'));
              if (result.localRoute) parts.push('локальная сеть: ' + (result.localRoute === 'proxy' ? 'через VPN 2' : 'напрямую'));
              if (result.matched) parts.push('сработало правило: ' + result.matched);
              verdictEl.textContent = host + ' → ' + (parts.join(' · ') || 'маршрут по умолчанию');
              verdictEl.hidden = false;
            })
            .catch(function () { verdictEl.hidden = true; });
        }, 350);
      }

      form.addEventListener('input', function (event) {
        var row = event.target.closest('[data-routing-row]');
        if (row) syncRow(row);
        clearError();
        updateState();
        requestVerdict(currentQuery());
      });
      form.addEventListener('change', function (event) {
        var row = event.target.closest('[data-routing-row]');
        if (row) syncRow(row);
        updateState();
        requestVerdict(currentQuery());
      });
      form.addEventListener('focusin', function (event) {
        var box = event.target.closest ? event.target.closest('.rule-domain-box') : null;
        if (box) box.classList.remove('is-searching');
      });
      form.addEventListener('focusout', function (event) {
        var row = event.target.closest ? event.target.closest('[data-routing-row]') : null;
        if (row) paintDomain(row, currentQuery());
      });
      form.addEventListener('click', function (event) {
        var target = event.target.closest ? event.target.closest('button') : null;
        if (!target) return;
        var role = target.getAttribute('data-role');
        var row = target.closest('[data-routing-row]');
        if (role === 'remove' && row) removeRule(row);
        if (role === 'revert' && row) revertRule(row);
        if (target.classList.contains('rules-filter')) setFilter(target.getAttribute('data-filter'));
      });
      if (search) search.addEventListener('input', function () { applyFilter(); requestVerdict(currentQuery()); });
      list.addEventListener('scroll', updateMore);
      window.addEventListener('resize', updateMore);
      if (addBtn) addBtn.addEventListener('click', addRule);
      if (undoBtn) undoBtn.addEventListener('click', resetRules);
      window.addEventListener('beforeunload', function (event) {
        if (!form.classList.contains('is-dirty')) return;
        event.preventDefault();
        event.returnValue = '';
      });

      var help = form.querySelector('.rules-help');
      if (help) {
        try {
          if (window.localStorage.getItem('routing-help-seen')) help.removeAttribute('open');
          else window.localStorage.setItem('routing-help-seen', '1');
        } catch (error) { /* private mode keeps the help open */ }
      }

      originalIds = allRules().map(function (row) { return row.getAttribute('data-id') || ''; });
      updateState();
    })();
  </script>`;
}
