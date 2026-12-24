export const macosHistoryHtml = String.raw`<details class="update-panel route-history-panel" id="route-history-ranking" open>
  <summary><span><strong>История качества маршрутов</strong><small id="route-history-network">Текущая сеть</small></span><span class="history-summary-label">Auto · аналитика</span></summary>
  <div class="history-content">
    <p id="history-day-activity" class="history-chart-note" hidden></p>
    <div class="history-toolbar">
      <label><span>Группа маршрутизации</span><select id="history-group" aria-label="Группа маршрутизации"></select></label>
      <label><span>Порядок сравнения</span><select id="history-sort"><option value="auto">По оценке Auto</option><option value="ping">Меньше задержка</option><option value="speed">Больше скорость</option><option value="reliability">Выше успешность</option></select></label>
    </div>
    <p id="history-import-notice" class="notice" role="status" hidden></p>
    <div id="history-empty" class="history-empty" hidden></div>
    <div id="history-data">
      <div class="history-overview">
        <div class="history-decision" id="history-decision"></div>
        <div class="history-plan" id="history-plan"></div>
      </div>
      <div class="history-chart-heading"><div><strong>Сравнение маршрутов</strong><p>Взвешенные медианы текущего режима качества. Меньше задержка, больше скорость и успешность.</p></div><span id="history-count" class="history-count"></span></div>
      <div class="history-legend"><span><i class="history-legend-bar"></i> Медиана</span><span><i class="history-legend-tail"></i> P90 задержки / P25 скорости</span><span><i class="history-legend-stale"></i> Устаревшие данные</span></div>
      <div class="history-chart-scroll"><table class="history-chart" aria-label="Сравнение исторических показателей маршрутов">
        <thead><tr><th scope="col">Маршрут</th><th scope="col"><span>Задержка ↓</span><small id="history-ping-axis"></small></th><th scope="col"><span>Скорость ↑</span><small id="history-speed-axis"></small></th><th scope="col"><span>Успешность ↑</span><small>0 — 100%</small></th></tr></thead>
        <tbody id="history-rows"></tbody>
      </table></div>
      <button type="button" class="secondary history-more" id="history-more" hidden>Показать все маршруты</button>
      <div class="history-detail" id="route-history-detail">
        <div class="history-detail-heading"><div><span class="history-eyebrow">Выбранный маршрут</span><strong id="history-selected-route">—</strong></div>
          <label class="history-period-label"><span>Период графика</span><select id="history-period"><option value="6">6 часов</option><option value="24">24 часа</option></select></label>
        </div>
        <div class="history-trends" id="history-trends" aria-live="polite"></div>
        <p class="history-chart-note">Точки — реальные сохранённые измерения (медианы за минуту). Красные крестики — недоступность. Пропуски не заполнены. Скорость сопоставима с Auto Speed: полные пробы 1 МиБ.</p>
        <details class="history-evidence" id="history-evidence"><summary>Подробности оценки и свежесть данных</summary><div id="history-evidence-body"></div></details>
      </div>
    </div>
  </div>
</details>`;

export const macosHistoryCss = String.raw`
    .route-history-panel { padding: 0; overflow: hidden; background: var(--field); }
    .route-history-panel > summary { display:flex; align-items:center; gap:10px; padding:17px 18px; cursor:pointer; list-style:none; border-radius:11px; }
    .route-history-panel > summary::-webkit-details-marker { display:none; }
    .route-history-panel > summary::before { content:""; border:solid var(--muted); border-width:0 1.5px 1.5px 0; padding:3.5px; transform:rotate(-45deg); flex:none; margin-right:2px; }
    .route-history-panel[open] > summary::before { transform:rotate(45deg); margin-top:-4px; }
    .route-history-panel > summary strong { font-size:15px; font-weight:650; display:block; }
    .route-history-panel > summary small { color:var(--muted); display:block; font-size:11px; margin-top:3px; }
    .history-summary-label { margin-left:auto; color:var(--muted); font-size:11px; white-space:nowrap; }
    .history-content { padding:0 18px 18px; min-width:0; }
    .history-toolbar { display:flex; gap:10px; flex-wrap:wrap; padding:15px 0; border-top:1px solid var(--line); }
    .history-toolbar label,.history-period-label { display:flex; flex-direction:column; gap:4px; color:var(--muted); font-size:11px; font-weight:600; min-width:0; }
    .history-toolbar label { flex:1 1 190px; max-width:280px; }
    .history-toolbar select,.history-period-label select { width:100%; min-width:0; }
    .history-overview { display:grid; grid-template-columns:minmax(0,1.3fr) minmax(0,1fr); gap:10px; margin-bottom:22px; }
    .history-decision,.history-plan,.history-detail,.history-plot { border:1px solid var(--line); border-radius:10px; background:var(--panel); min-width:0; }
    .history-decision,.history-plan { padding:13px 14px; }
    .history-eyebrow { display:block; color:var(--muted); font-size:10px; font-weight:650; letter-spacing:.05em; text-transform:uppercase; margin-bottom:5px; }
    .history-decision-title { font-size:14px; font-weight:650; display:flex; align-items:center; gap:7px; flex-wrap:wrap; }
    .history-decision-title::before { content:""; width:8px; height:8px; border-radius:50%; background:var(--violet); flex:none; }
    .history-decision[data-tone="ok"] .history-decision-title::before { background:var(--mint); }
    .history-decision[data-tone="error"] .history-decision-title::before { background:#ff9ba9; }
    .history-decision p,.history-plan p { color:var(--muted); margin:5px 0 0; font-size:12px; overflow-wrap:anywhere; line-height:1.5; }
    .history-route-tag { display:inline-block; margin-top:7px; color:var(--mint); font-size:12px; font-weight:650; overflow-wrap:anywhere; }
    .history-plan-nums { display:flex; align-items:baseline; gap:16px; flex-wrap:wrap; }
    .history-plan-stat { display:flex; gap:5px; align-items:baseline; }
    .history-plan-stat strong { font-size:21px; font-variant-numeric:tabular-nums; letter-spacing:-.04em; }
    .history-plan-stat small { color:var(--muted); font-size:11px; }
    .history-plan-list { display:flex; flex-wrap:wrap; gap:5px; margin-top:9px; }
    .history-plan-chip { background:var(--surface); border:1px solid var(--line); border-radius:6px; padding:4px 6px; color:var(--muted); font-size:10px; overflow-wrap:anywhere; }
    .history-chart-heading { display:flex; align-items:flex-start; justify-content:space-between; gap:8px; }
    .history-chart-heading strong { font-size:14px; font-weight:650; }
    .history-chart-heading p { color:var(--muted); font-size:12px; margin:4px 0 0; }
    .history-count { font-size:11px; color:var(--muted); white-space:nowrap; }
    .history-legend { display:flex; gap:13px; flex-wrap:wrap; margin:12px 0; color:var(--muted); font-size:10px; }
    .history-legend span { display:inline-flex; align-items:center; gap:5px; }
    .history-legend i { display:inline-block; width:16px; height:5px; border-radius:3px; }
    .history-legend-bar { background:var(--violet); }
    .history-legend-tail { width:2px!important; height:11px!important; background:var(--text); }
    .history-legend-stale { background:repeating-linear-gradient(135deg,#62697b 0 3px,transparent 3px 6px); }
    .history-chart-scroll { overflow-x:auto; border:1px solid var(--line); border-radius:10px; }
    .history-chart { width:100%; min-width:540px; table-layout:fixed; border-collapse:collapse; background:var(--field); }
    .history-chart th:first-child { width:33%; }
    .history-chart th:nth-child(2),.history-chart th:nth-child(3) { width:25%; }
    .history-chart th:nth-child(4) { width:17%; }
    .history-chart th { white-space:normal; font-size:11px; background:var(--surface); padding:10px 10px 8px; }
    .history-chart th span,.history-chart th small { display:block; }
    .history-chart th small { font-size:10px; color:var(--muted); font-weight:400; margin-top:2px; }
    .history-chart td { padding:10px; vertical-align:middle; border-bottom:1px solid var(--line); }
    .history-chart tbody tr:last-child td { border-bottom:0; }
    .history-chart tr.history-active { background:#1d2c28; }
    .history-chart tr.history-selected { box-shadow:inset 3px 0 0 var(--violet); }
    .history-route-button { width:100%; text-align:left; min-width:0; padding:0!important; min-height:0!important; border:0!important; background:none!important; display:flex; flex-direction:column; align-items:flex-start; gap:4px; }
    .history-route-button:hover .history-route-name { color:var(--violet-pale); }
    .history-route-name { color:var(--text); font-size:12px; font-weight:650; overflow-wrap:anywhere; }
    .history-role { font-size:10px; color:var(--muted); font-weight:550; }
    .history-active .history-role { color:var(--mint); }
    .history-value { display:flex; gap:4px; align-items:baseline; color:var(--text); font-size:12px; font-weight:650; font-variant-numeric:tabular-nums; white-space:nowrap; }
    .history-value small { font-size:9px; font-weight:500; color:var(--muted); }
    .history-track { height:6px; border-radius:6px; background:var(--surface); position:relative; margin-top:6px; }
    .history-bar { display:block; height:100%; border-radius:6px; max-width:100%; background:var(--violet); }
    .history-speed .history-bar { background:#79b9d6; }
    .history-reliability .history-bar { background:#93cfa0; }
    .history-reliability[data-level="low"] .history-bar { background:#d3979b; }
    .history-tail { width:1.5px; height:10px; position:absolute; top:-2px; background:#e1e5f0; opacity:.8; transform:translateX(-50%); border-radius:2px; }
    .history-stale .history-bar { opacity:.48; background-image:repeating-linear-gradient(135deg,transparent 0 3px,#161822 3px 5px); }
    .history-cell-note { color:var(--muted); font-size:9px; margin-top:4px; }
    .history-missing { color:var(--muted); font-size:11px; }
    .history-more { width:100%; margin-top:8px; }
    .history-detail { padding:14px; margin-top:18px; }
    .history-detail-heading { display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap; margin-bottom:12px; }
    .history-detail-heading strong { font-size:14px; overflow-wrap:anywhere; display:block; }
    .history-period-label { flex:0 0 100px; }
    .history-trends { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px; }
    .history-plot { background:var(--field); padding:11px; }
    .history-plot-title { display:flex; align-items:baseline; justify-content:space-between; gap:4px; font-size:12px; font-weight:650; flex-wrap:wrap; }
    .history-plot-title small { color:var(--muted); font-size:10px; font-weight:500; }
    .history-plot svg { display:block; width:100%; height:auto; margin-top:7px; }
    .history-plot svg .grid { stroke:var(--line); stroke-width:1; }
    .history-plot svg text { fill:var(--muted); font-size:9px; font-family:inherit; }
    .history-plot svg .trend-line { fill:none; stroke-width:1.8; stroke-linejoin:round; stroke-linecap:round; }
    .history-plot { position:relative; }
    .history-plot svg { cursor:crosshair; touch-action:pan-y; }
    .history-plot svg .hover-guide { stroke:var(--muted); stroke-width:1; stroke-dasharray:3 3; pointer-events:none; }
    .history-tip { position:absolute; z-index:5; pointer-events:none; transform:translate(-50%,calc(-100% - 10px)); background:#11131c; color:var(--text); border:1px solid var(--line); border-radius:8px; padding:6px 9px; font-size:12px; line-height:1.35; white-space:nowrap; box-shadow:0 6px 18px rgba(0,0,0,.35); }
    .history-tip[data-side="start"] { transform:translate(0,calc(-100% - 10px)); }
    .history-tip[data-side="end"] { transform:translate(-100%,calc(-100% - 10px)); }
    .history-tip strong { display:block; font-size:14px; font-weight:650; }
    .history-tip small { color:var(--muted); font-size:11px; }
    .history-plot-empty { min-height:135px; display:grid; place-items:center; color:var(--muted); font-size:12px; text-align:center; }
    .history-chart-note { margin:10px 0 0; color:var(--muted); font-size:11px; line-height:1.5; }
    .history-evidence { margin-top:12px; padding-top:11px; border-top:1px solid var(--line); }
    .history-evidence summary { color:var(--muted); font-size:12px; cursor:pointer; }
    .history-evidence-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px; margin-top:10px; }
    .history-evidence-grid dl { margin:0; display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1.15fr); gap:5px 8px; font-size:11px; }
    .history-evidence-grid dt { color:var(--muted); }
    .history-evidence-grid dd { margin:0; overflow-wrap:anywhere; }
    .history-evidence h4 { font-size:12px; margin:0 0 6px; }
    .history-empty { padding:16px; color:var(--muted); font-size:13px; text-align:center; border:1px dashed var(--line); border-radius:10px; }
    .history-trends > .history-empty { grid-column:1/-1; }
    @media(max-width:1050px) { .history-overview,.history-trends { grid-template-columns:1fr; } }
    @media(max-width:700px) { .history-content { padding:0 11px 12px; } .route-history-panel > summary { padding:13px 11px; } .history-summary-label { display:none; } .history-evidence-grid { grid-template-columns:1fr; } .history-toolbar label { max-width:none; } .history-detail { padding:11px; } .history-count { white-space:normal; text-align:right; } }
`;

export const macosHistoryJs = String.raw`
const historyView = {data:null,group:null,sort:"auto",all:false,route:null,period:6,network:null,renderKey:"",trendKey:"",trendRequest:0,lastTrendAt:0};
function historyNode(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}
function historyNum(value, digits=1) {
  return typeof value === "number" && Number.isFinite(value) ? value.toLocaleString("ru-RU",{maximumFractionDigits:digits}) : "—";
}
function historyValid(value) { return typeof value === "number" && Number.isFinite(value) && value >= 0; }
function historyAt(value) {
  if (!value) return "—";
  const d = new Date(typeof value === "number" ? value * 1000 : value);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString("ru-RU",{day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit"});
}
function historyScale(rows, key) {
  let max = 0;
  for (const row of rows) for (const val of [row[key]?.median,row[key]?.tail]) if (historyValid(val)) max = Math.max(max,val);
  return historyNiceMax(max);
}
function historyNiceMax(max) {
  if (!Number.isFinite(max) || max <= 0) return 1;
  const unit = Math.pow(10,Math.floor(Math.log10(max)));
  const scaled = max/unit;
  return ([1,2,2.5,5,10].find(v=>v>=scaled)||10)*unit;
}
// Balanced Auto: expected wait for 1 MiB = latency + transfer time (ms).
function historyBalancedCost(row) {
  const ping=row.ping?.median, speed=row.speed?.median;
  if (!historyValid(ping)) return null;
  return ping + 8388.608/(historyValid(speed) && speed>0 ? speed : 10);
}
function historySortRows(routes, sort, strategy) {
  const rows = Object.values(routes || {}).slice();
  if (sort === "auto" && strategy === "balanced") {
    return rows.sort((a,b)=>{
      const av=historyBalancedCost(a), bv=historyBalancedCost(b);
      if ((av===null)!==(bv===null)) return av===null ? 1 : -1;
      return (av===null ? 0 : av-bv) || String(a.endpoint).localeCompare(String(b.endpoint));
    });
  }
  const mode = sort === "auto" ? (strategy === "maxspeed" ? "speed" : "ping") : sort;
  function value(row) { return mode === "reliability" ? row.reliability : row[mode]?.[sort === "auto" ? "score" : "median"]; }
  return rows.sort((a,b)=>{
    const av=value(a),bv=value(b);
    const aok=historyValid(av),bok=historyValid(bv);
    if (aok!==bok) return aok ? -1:1;
    if (sort==="auto" && aok && Boolean(a[mode]?.ready)!==Boolean(b[mode]?.ready)) return a[mode]?.ready?-1:1;
    return (aok ? (mode==="ping"?av-bv:bv-av) : 0) || String(a.endpoint).localeCompare(String(b.endpoint));
  });
}
function historyMetricCell(row,key,max) {
  const metric=key==="reliability"?null:row[key];
  const value=key==="reliability" ? (historyValid(row.reliability)?row.reliability*100:null) : metric?.median;
  const td=historyNode("td",null,"history-"+key);
  if (!historyValid(value)) { td.append(historyNode("span","Нет данных","history-missing")); return td; }
  const unit=key==="ping"?"мс":key==="speed"?"Мбит/с":"%";
  const line=historyNode("div",null,"history-value");
  line.append(historyNode("span",historyNum(value,key==="ping"?0:1)),historyNode("small",unit));
  const track=historyNode("div",null,"history-track");
  const bar=historyNode("span",null,"history-bar");bar.style.width=Math.min(100,Math.max(0,value/max*100))+"%";track.append(bar);
  if (metric && historyValid(metric.tail)) {
    const marker=historyNode("span",null,"history-tail");
    marker.style.left=Math.min(100,Math.max(0,metric.tail/max*100))+"%";
    marker.title=(key==="ping"?"P90: ":"P25: ")+historyNum(metric.tail)+" "+unit;
    track.append(marker);
  }
  if (metric?.fresh===false) td.classList.add("history-stale");
  if (key==="reliability") td.dataset.level=value<80?"low":"normal";
  td.append(line,track);
  if (metric && metric.fresh===false) td.append(historyNode("div","Устарело","history-cell-note"));
  else if (metric && metric.ready===false) td.append(historyNode("div","Мало данных","history-cell-note"));
  td.title=key==="reliability" ? "Взвешенная доля успешных проверок" :
    "Медиана: "+historyNum(value)+" "+unit+"; "+(key==="ping"?"P90":"P25")+": "+historyNum(metric?.tail)+"; последний замер "+historyAt(metric?.lastMeasuredAt);
  return td;
}
function historyGroupLabel(key,names={}) {
  if(names[key])return names[key];
  return ["bez-de","bez-all","manual"].includes(key)?"Основной маршрут":key;
}
function historyDecision(h,group,active,el=document.getElementById("history-decision"),compact=false) {
  if(h.historyAvailable===false){
    el.dataset.tone="error";
    el.replaceChildren(historyNode("div","История недоступна","history-decision-title"),historyNode("p",h.historyError||"Не удалось прочитать сохранённые измерения."));
    return;
  }
  if(h.groupEnabled?.[group]===false) {
    el.dataset.tone="neutral";
    el.replaceChildren(historyNode("span","Группа выключена","history-eyebrow"),historyNode("div","Сайты используют основной маршрут","history-decision-title"));
    el.append(historyNode("p","История прошлых проверок группы сохранена."));
    return;
  }
  const d=(h.decisions||{})[group];
  el.replaceChildren(historyNode("span",h.decisionSource==="live"&&h.autoChecking?"Текущий прогон Auto":"Последнее решение Auto","history-eyebrow"));
  const names={"service-degraded":"Проверочный сервис отвечает медленно",hold:"Маршрут сохранён","confirm-next":"Нужно подтверждение",recovered:"Связь восстановилась",switched:"Маршрут переключён",rollback:"Возврат к прежнему маршруту","rollback-failed":"Возврат не подтверждён","preflight-failed":"Кандидат не прошёл проверку","comparison-hold":"Преимущество не подтверждено",cooldown:"Проверка отложена",superseded:"Учтён ручной выбор",interrupted:"Проверка прервана",unavailable:"Рабочий маршрут не подтверждён"};
  el.dataset.tone=!d?"neutral":["hold","recovered","switched"].includes(d.status)?"ok":["service-degraded","rollback-failed","unavailable","preflight-failed"].includes(d.status)?"error":"pending";
  el.append(historyNode("div",d?(names[d.status]||d.status):h.autoChecking?"Измеряем маршруты":h.autoEnabled===false?"Auto неактивен":"Ожидаем завершённый прогон","history-decision-title"));
  if (d?.reason) el.append(historyNode("p",d.reason));
  if (compact) {
    if (h.decisionAt) el.append(historyNode("p",historyAt(h.decisionAt)));
    return;
  }
  if (active) el.append(historyNode("span","Сейчас: "+active,"history-route-tag"));
  if (d?.candidate && d.candidate!==active) el.append(historyNode("p","Кандидат: "+d.candidate));
  const service = d?.serviceCheck || d?.comparison?.serviceCheck;
  if (service?.origin) {
    const timings = values => (values || []).map(ms => ms == null ? "нет ответа" : historyNum(ms,0) + " мс").join(" / ");
    const before = timings(service.activeMs);
    if (before) el.append(historyNode("p",service.origin + " через " + (d.active || "действующий маршрут") + ": " + before));
    const candidates = service.candidatesMs || (d.candidate ? {[d.candidate]:service.candidateMs} : {});
    for (const [name, values] of Object.entries(candidates)) {
      const times = timings(values);
      if (times) el.append(historyNode("p",service.origin + " через " + name + ": " + times));
    }
  }
  if (d?.retryAt) el.append(historyNode("p","Повторная проверка после "+historyAt(d.retryAt)));
  if (d?.comparison?.reason) el.append(historyNode("p","Контрольная пара: "+d.comparison.reason));
  if (h.decisionAt) el.append(historyNode("p","Завершённый прогон · "+historyAt(h.decisionAt)));
  if (h.autoChecking) el.append(historyNode("p",h.decisionAt?"Идёт следующий прогон":"Идёт текущий прогон; решение появится после завершения."));
  else if (h.autoEnabled===false) el.append(historyNode("p","Auto сейчас неактивен."));
  else if (!d) el.append(historyNode("p","Рейтинг рассчитан из сохранённых измерений."));
}
function historyPlan(h,group) {
  const plan=h.probePlan;
  const el=document.getElementById("history-plan");
  el.replaceChildren(historyNode("span","Последний план измерений","history-eyebrow"));
  if(h.groupEnabled?.[group]===false){el.append(historyNode("p","Группа выключена и не участвует в автоматических проверках."));return;}
  if (!plan || plan.selected==null) {
    el.append(historyNode("p",h.autoStrategy==="leastping"?"Auto Ping не выполняет загрузки скорости.":h.autoChecking?"Идёт прогон; план появится после подготовки.":h.autoEnabled===false?"Auto сейчас неактивен.":"Ожидаем завершённый прогон Auto."));
    return;
  }
  const stats=historyNode("div",null,"history-plan-nums");
  for (const [n,label] of [[plan.selected,"маршрутов"],[plan.attempted??0,"загрузок"]]) {
    const stat=historyNode("div",null,"history-plan-stat");stat.append(historyNode("strong",historyNum(n,0)),historyNode("small",label));stats.append(stat);
  }
  el.append(stats);
  const deferral = plan.deferredGroups?.[group];
  if (deferral?.reason === "stable") {
    const minutes = Math.ceil(Number(deferral.refreshInSeconds) / 60);
    el.append(historyNode("p","Скорость недавно измерена, маршрут стабилен." +
      (minutes > 0 ? " При принятии решения срок свежести оценки составлял ещё " + minutes + " мин." : " Повторная загрузка отложена.")));
  }
  if (plan.comparisonReused) el.append(historyNode("p","Использована свежая контрольная пара."));
  if (plan.budgetBlocked) el.append(historyNode("p","Отложено по лимиту: "+plan.budgetBlocked));
  if (plan.at) el.append(historyNode("p",historyAt(plan.at)));
  const roles={active:"текущий",challenger:"кандидат",explore:"альтернатива"};
  const list=historyNode("div",null,"history-plan-list");
  for(const item of plan.groups?.[group]||[])list.append(historyNode("span",item.endpoint+" · "+(roles[item.role]||item.role),"history-plan-chip"));
  el.append(list);
}
function historyEvidence(row) {
  const body=document.getElementById("history-evidence-body");
  const grid=historyNode("div",null,"history-evidence-grid");
  for (const [key,title,unit,tailName] of [["ping","Задержка","мс","P90"],["speed","Скорость","Мбит/с","P25"]]) {
    const m=row?.[key];
    const col=historyNode("div");col.append(historyNode("h4",title));
    const entries=[
      ["Медиана",historyNum(m?.median)+" "+unit],
      [tailName,historyNum(m?.tail)+" "+unit],
      ["Оценка Auto",historyNum(m?.score)],
      ["Раздельных замеров",historyNum(m?.currentRegimeCount??m?.count,0)],
      ["Эффективных наблюдений",historyNum(m?.effectiveN)],
      ["Последний замер",historyAt(m?.lastMeasuredAt)],
      ["Уверенность",!m?"Нет данных":m.ready?"Достаточно данных":m.fresh===false?"Устарело":"Пока недостаточно"],
    ];
    if(m?.regimeChange && m.regimeSince)entries.push(["Новый уровень качества",historyAt(m.regimeSince)]);
    if(m?.pendingChange)entries.push(["Изменение проверяется",m.pendingChange.count+" наблюдений"]);
    const dl=historyNode("dl");
    for(const [k,v] of entries)dl.append(historyNode("dt",k),historyNode("dd",v));
    col.append(dl);grid.append(col);
  }
  body.replaceChildren(grid);
}
function historySvg(tag,attrs) {
  const node=document.createElementNS("http://www.w3.org/2000/svg",tag);
  for(const [k,v] of Object.entries(attrs||{}))node.setAttribute(k,String(v));
  return node;
}
// Nearest mark in time, so the whole chart area answers the pointer.
function historyNearest(marks,t) {
  let best=null;
  for(const m of marks){ if(!best || Math.abs(m.t-t)<Math.abs(best.t-t)) best=m; }
  return best;
}
function historyPlot(series,title,unit,color,start,end,failures=[],prominent=false) {
  const panel=historyNode("div",null,"history-plot");
  const points=(series||[]).filter(p=>Array.isArray(p)&&historyValid(p[0])&&historyValid(p[1])&&p[0]>=start&&p[0]<=end).sort((a,b)=>a[0]-b[0]);
  const head=historyNode("div",null,"history-plot-title");head.append(historyNode("span",title),historyNode("small",points.length+" замеров · "+unit));panel.append(head);
  if(prominent && points.length) {
    const last=points[points.length-1], value=historyNode("div",null,"quality-plot-value");
    value.append(historyNode("span",historyNum(last[1],unit==="мс"?0:1)),historyNode("small"," "+unit));
    head.lastElementChild.textContent="Последний замер · "+historyAt(last[0]);
    panel.append(value);
  }
  const missing=failures.filter(p=>Array.isArray(p)&&p[1]===0&&p[0]>=start&&p[0]<=end);
  if (!points.length && !missing.length) {panel.append(historyNode("div","Нет сохранённых замеров за этот период","history-plot-empty"));return panel;}
  const width=420,height=160,left=43,right=12,top=10,bottom=26;
  const pw=width-left-right,ph=height-top-bottom;
  const max=historyNiceMax(Math.max(0,...points.map(p=>p[1])));
  const x=t=>left+Math.max(0,Math.min(1,(t-start)/Math.max(1,end-start)))*pw;
  const y=v=>top+ph-Math.min(1,Math.max(0,v/max))*ph;
  const svg=historySvg("svg",{viewBox:"0 0 "+width+" "+height,role:"img","aria-label":title+" за выбранный период"});
  for(let i=0;i<=3;i++){
    const v=max*i/3, yy=y(v);
    svg.append(historySvg("line",{x1:left,y1:yy,x2:width-right,y2:yy,class:"grid"}));
    const text=historySvg("text",{x:left-5,y:yy+3,"text-anchor":"end"});text.textContent=historyNum(v,v>=100?0:1);svg.append(text);
  }
  for(let i=0;i<=3;i++){
    const t=start+(end-start)*i/3,xx=x(t);
    const text=historySvg("text",{x:xx,y:height-7,"text-anchor":i===0?"start":i===3?"end":"middle"});
    text.textContent=new Date(t*1000).toLocaleTimeString("ru-RU",{hour:"2-digit",minute:"2-digit"});svg.append(text);
  }
  if (prominent && points.length>1) {
    let segment=[];
    const fillSegment=()=>{
      if(segment.length<2)return;
      const base=top+ph, first=segment[0], last=segment[segment.length-1];
      const line=segment.map(p=>x(p[0]).toFixed(2)+" "+y(p[1]).toFixed(2)).join(" L ");
      svg.append(historySvg("path",{d:"M "+x(first[0])+" "+base+" L "+line+" L "+x(last[0])+" "+base+" Z", fill:color,opacity:.09}));
    };
    for(const p of points){
      if(segment.length && p[0]-segment[segment.length-1][0]>15*60){fillSegment();segment=[];}
      segment.push(p);
    }
    fillSegment();
  }
  let path="",prev=null;
  for(const p of points){
    // Do not draw a continuous curve across a gap without observations.
    const command=prev && p[0]-prev[0]<=15*60?" L ":" M ";
    path+=command+x(p[0]).toFixed(2)+" "+y(p[1]).toFixed(2);prev=p;
  }
  if(path)svg.append(historySvg("path",{d:path,stroke:color,class:"trend-line"}));
  for(const p of points){
    const circle=historySvg("circle",{cx:x(p[0]),cy:y(p[1]),r:2.15,fill:color,opacity:.9});
    const tip=historySvg("title");tip.textContent=historyAt(p[0])+" · "+historyNum(p[1])+" "+unit;circle.append(tip);svg.append(circle);
  }
  for(const p of missing){
    const cx=x(p[0]),yy=top+ph-3;
    const mark=historySvg("path",{d:"M"+(cx-2.5)+" "+(yy-2.5)+" l5 5 M"+(cx-2.5)+" "+(yy+2.5)+" l5 -5",stroke:"#f1a4b1","stroke-width":1.4});
    const tip=historySvg("title");tip.textContent=historyAt(p[0])+" · маршрут недоступен";mark.append(tip);svg.append(mark);
  }
  const marks=points.map(p=>({t:p[0],v:p[1]})).concat(missing.map(p=>({t:p[0],v:null})));
  const guide=historySvg("line",{x1:0,y1:top,x2:0,y2:top+ph,class:"hover-guide",visibility:"hidden"});
  const dot=historySvg("circle",{cx:0,cy:0,r:4.5,fill:color,stroke:"#ffffff","stroke-width":1.5,visibility:"hidden","pointer-events":"none"});
  svg.append(guide,dot);
  const hover=historyNode("div",null,"history-tip");hover.hidden=true;
  const hide=()=>{guide.setAttribute("visibility","hidden");dot.setAttribute("visibility","hidden");hover.hidden=true;};
  const show=event=>{
    const box=svg.getBoundingClientRect();
    if(!box.width||!box.height)return;
    const vx=(event.clientX-box.left)*width/box.width;
    const t=start+(Math.max(left,Math.min(width-right,vx))-left)/pw*(end-start);
    const m=historyNearest(marks,t);
    if(!m)return;
    const cx=x(m.t), cy=m.v===null?top+ph-3:y(m.v);
    guide.setAttribute("x1",cx);guide.setAttribute("x2",cx);guide.setAttribute("visibility","visible");
    dot.setAttribute("cx",cx);dot.setAttribute("cy",cy);dot.setAttribute("fill",m.v===null?"#f1a4b1":color);dot.setAttribute("visibility","visible");
    hover.replaceChildren(historyNode("strong",m.v===null?"Маршрут недоступен":historyNum(m.v,unit==="мс"?0:1)+" "+unit),historyNode("small",historyAt(m.t)));
    const outer=panel.getBoundingClientRect();
    hover.dataset.side=cx<width*0.25?"start":cx>width*0.75?"end":"";
    hover.style.left=(box.left-outer.left+cx*box.width/width).toFixed(1)+"px";
    hover.style.top=(box.top-outer.top+cy*box.height/height).toFixed(1)+"px";
    hover.hidden=false;
  };
  svg.onpointermove=show;svg.onpointerdown=show;svg.onpointerleave=hide;
  panel.append(svg,hover);return panel;
}
const dashboardHistory = {data:null,group:null,period:6,rowsKey:"",trendKey:"",network:null,request:0,loadedAt:0};
function dashboardPlotState(message) {
  for (const [id,title] of [["dashboard-ping","Задержка"],["dashboard-speed","Скорость"]]) {
    const box=historyNode("div",null,"history-plot");
    box.append(historyNode("span",title,"history-plot-title"),historyNode("div",message,"history-plot-empty"));
    document.getElementById(id).replaceChildren(box);
  }
}
function dashboardLoadTrend(network,group,route) {
  const v=dashboardHistory, key=JSON.stringify([network,group,route,v.period]);
  if (v.trendKey===key && Date.now()-v.loadedAt<60000) return;
  const changed=v.trendKey!==key;
  const seq=++v.request; v.trendKey=key; v.loadedAt=Date.now();
  if (!network || network==="unknown" || !route) {
    dashboardPlotState("Нет измерений для этого маршрута в текущей сети");
    return;
  }
  if (changed) dashboardPlotState("Загружаем измерения…");
  const params=new URLSearchParams({network,group,route,hours:String(v.period)});
  request("/api/route-history/trend?"+params).then(data=>{
    if (seq!==v.request || v.trendKey!==key || activePage!=="dashboard") return;
    if (data.networkKey!==network || data.group!==group || data.endpoint!==route) {
      dashboardPlotState("Физическая сеть или маршрут изменились"); v.trendKey=""; return;
    }
    document.getElementById("dashboard-ping").replaceChildren(historyPlot(data.ping,"Задержка","мс","#b4a2f7",data.from,data.to,data.reach,true));
    document.getElementById("dashboard-speed").replaceChildren(historyPlot(data.speed,"Скорость","Мбит/с","#80cdb8",data.from,data.to,[],true));
  }).catch(error=>{if(seq===v.request) dashboardPlotState("Не удалось загрузить замеры. "+error.message);});
}
function dashboardGroupTabs(groups,chosen,names) {
  const tabs=document.getElementById("dashboard-groups");
  const labels=groups.map(g=>historyGroupLabel(g,names));
  const key=JSON.stringify([groups,labels]);
  if (tabs.dataset.groups!==key) {
    tabs.dataset.groups=key;
    tabs.replaceChildren(historyNode("legend","Группа маршрутов","sr-quality"));
    const multi=groups.length>4;
    const dropdown=historyNode("select");dropdown.name="dashboard-group";dropdown.setAttribute("aria-label","Группа сайтов для графиков");
    dropdown.append(new Option("Группы сайтов…",""));dropdown.firstElementChild.disabled=true;
    for (const [i,g] of groups.entries()) {
      if(multi && i>=2){dropdown.append(new Option(labels[i],g));continue;}
      const label=historyNode("label"), radio=historyNode("input");
      radio.type="radio";radio.name="dashboard-group";radio.value=g;
      label.append(radio,historyNode("span",labels[i])); tabs.append(label);
    }
    if(dropdown.options.length>1)tabs.append(dropdown);
  }
  for (const input of tabs.querySelectorAll("input")) input.checked=input.value===chosen;
  const more=tabs.querySelector("select");
  if(more)more.value=Array.from(more.options).some(o=>o.value===chosen)?chosen:"";
}
function renderDashboardQuality(data) {
  const v=dashboardHistory, h={...(data?.routeHistory || {}),groupEnabled:data?.siteGroupEnabled||{}}, network=h.network?.key || "unknown";
  if(v.network!==network) {v.network=network;v.group=null;v.rowsKey="";v.trendKey="";v.request++;}
  v.data=data;
  const names=data.siteGroupNames||{};
  const available=new Set([...Object.keys(h.ranking||{}),...Object.keys(data.endpoint?.active||{}),...Object.keys(h.decisions||{}),...Object.keys(names)]);
  const groups=Array.from(available).sort((a,b)=>Number(["bez-de","bez-all","manual"].includes(b))-Number(["bez-de","bez-all","manual"].includes(a))||historyGroupLabel(a,names).localeCompare(historyGroupLabel(b,names),"ru"));
  if (!groups.includes(v.group)) v.group=groups[0]||null;
  const group=v.group, strategy=h.decisions?.[group]?.strategy || data.siteGroupStrategies?.[group] || data.endpoint?.strategy;
  const rows=historySortRows(h.ranking?.[group],"auto",strategy);
  const active=data.running ? data.endpoint?.active?.[group] : null;
  const route=active || h.decisions?.[group]?.active || rows[0]?.endpoint || null;
  dashboardGroupTabs(groups,group,names);
  document.getElementById("dashboard-chart-context").textContent=h.network?.label || "Физическая сеть не определена";
  document.getElementById("dashboard-chart-route").textContent=route?(active?"Активный маршрут · ":"Маршрут из истории · ")+route:"Маршрут пока не определён";
  const key=JSON.stringify([network,group,h.groupEnabled?.[group],active,rows,h.decisions?.[group],h.decisionSource,h.decisionAt,h.autoChecking,h.autoEnabled]);
  if (key!==v.rowsKey) {
    v.rowsKey=key;
    historyDecision(h,group,active,document.getElementById("dashboard-decision"),true);
    let visible=rows.slice(0,4);
    if(active && !visible.some(r=>r.endpoint===active)) {
      const incumbent=rows.find(r=>r.endpoint===active);
      if(incumbent) visible=visible.slice(0,3).concat(incumbent);
    }
    document.getElementById("dashboard-route-count").textContent=rows.length?visible.length+" из "+rows.length:"";
    const pmax=historyScale(rows,"ping"),smax=historyScale(rows,"speed"),frag=document.createDocumentFragment();
    for(const row of visible){
      const tr=historyNode("tr"),name=historyNode("td");
      name.append(historyNode("span",row.endpoint==="bez-system"?"Системный выход":row.endpoint,"history-route-name"));
      if(row.endpoint===active){tr.className="history-active";name.append(historyNode("small","Активный","history-role"));}
      tr.append(name,historyMetricCell(row,"ping",pmax),historyMetricCell(row,"speed",smax));frag.append(tr);
    }
    if(!visible.length){const tr=historyNode("tr"),td=historyNode("td","Пока нет оценок в этой сети","history-missing");td.colSpan=3;tr.append(td);frag.append(tr);}
    document.getElementById("dashboard-routes").replaceChildren(frag);
  }
  dashboardLoadTrend(network,group,route);
}
function historyLoadTrend(force=false) {
  const h=historyView.data?.routeHistory;
  if (!h || !historyView.route || !historyView.group || h.network.key==="unknown") {
    historyView.trendRequest++;historyView.trendKey="";
    document.getElementById("history-trends").replaceChildren(historyNode("div","Нет измерений выбранного маршрута в текущей сети","history-empty"));
    return;
  }
  const panel=document.getElementById("route-history-ranking");
  if (!panel?.open) return;
  const key=JSON.stringify([h.network.key,historyView.group,historyView.route,historyView.period]);
  const now=Date.now();
  if(!force && key===historyView.trendKey && now-historyView.lastTrendAt<60000)return;
  const changed=key!==historyView.trendKey;
  historyView.trendKey=key;historyView.lastTrendAt=now;
  const seq=++historyView.trendRequest;
  const target=document.getElementById("history-trends");
  if(changed||force)target.replaceChildren(historyNode("div","Загрузка сохранённых замеров…","history-empty"));
  const params=new URLSearchParams({network:h.network.key,group:historyView.group,route:historyView.route,hours:String(historyView.period)});
  request("/api/route-history/trend?"+params.toString()).then(data=>{
    if(seq!==historyView.trendRequest||key!==historyView.trendKey)return;
    if(data.networkKey!==h.network.key||data.group!==historyView.group||data.endpoint!==historyView.route)return;
    target.replaceChildren(historyPlot(data.ping,"Задержка","мс","#ad9af2",data.from,data.to,data.reach),historyPlot(data.speed,"Скорость","Мбит/с","#79b9d6",data.from,data.to));
  }).catch(error=>{
    if(seq===historyView.trendRequest)target.replaceChildren(historyNode("div","Не удалось загрузить историю: "+error.message,"history-empty"));
  });
}
function historyDraw(force=false) {
  const data=historyView.data;
  if(!data?.routeHistory)return;
  const h={...data.routeHistory,groupEnabled:data.siteGroupEnabled||{}};
  const names=data.siteGroupNames||{};
  const groups=Array.from(new Set([...Object.keys(h.ranking||{}),...Object.keys(names)]));
  const empty=document.getElementById("history-empty"),content=document.getElementById("history-data");
  empty.hidden=groups.length>0;content.hidden=!groups.length;
  if(!groups.length){
    historyView.trendRequest++;historyView.trendKey="";
    empty.textContent=h.historyAvailable===false?"История недоступна. "+(h.historyError||"Не удалось прочитать сохранённые измерения."):h.rankingSource==="unknown-network"?"Текущая сеть не определена. История других подключений доступна ниже.":"Пока нет сохранённых измерений для этой сети и текущих маршрутов.";
    return;
  }
  const groupSelect=document.getElementById("history-group");
  if(!groups.includes(historyView.group)){historyView.group=groups[0];historyView.route=null;historyView.all=false;}
  if(JSON.stringify(Array.from(groupSelect.options,o=>[o.value,o.textContent]))!==JSON.stringify(groups.map(g=>[g,historyGroupLabel(g,names)]))){
    groupSelect.replaceChildren(...groups.map(g=>{const o=historyNode("option",historyGroupLabel(g,names));o.value=g;return o;}));
  }
  groupSelect.value=historyView.group;
  const group=historyView.group,routes=h.ranking?.[group]||{};
  const active=h.groupEnabled?.[group]===false?null:data.endpoint?.active?.[group]||(h.decisions||{})[group]?.active||null;
  const strategy=h.decisions?.[group]?.strategy||data.siteGroupStrategies?.[group]||data.endpoint?.strategy;
  const rows=historySortRows(routes,historyView.sort,strategy);
  if(!rows.some(r=>r.endpoint===historyView.route))historyView.route=active||rows[0]?.endpoint;
  const key=JSON.stringify([h.network.key,group,h.groupEnabled?.[group],historyView.sort,historyView.all,historyView.route,strategy,active,routes,h.decisions?.[group],h.probePlan,h.decisionAt,h.autoChecking,h.autoEnabled,h.autoStrategy]);
  if(force||key!==historyView.renderKey){
    historyView.renderKey=key;
    historyDecision(h,group,active);historyPlan(h,group);
    const pmax=historyScale(rows,"ping"),smax=historyScale(rows,"speed");
    document.getElementById("history-ping-axis").textContent="0 — "+historyNum(pmax,0)+" мс";
    document.getElementById("history-speed-axis").textContent="0 — "+historyNum(smax)+" Мбит/с";
    let visible=historyView.all?rows:rows.slice(0,6);
    if(!historyView.all&&active&&!visible.some(r=>r.endpoint===active)){
      const incumbent=rows.find(r=>r.endpoint===active);if(incumbent)visible=rows.slice(0,5).concat(incumbent);
    }
    document.getElementById("history-count").textContent=visible.length+" из "+rows.length;
    const tbody=document.getElementById("history-rows"),frag=document.createDocumentFragment();
    const focusTag=document.activeElement?.dataset?.historyRoute;
    for(const row of visible){
      const tr=historyNode("tr");tr.classList.toggle("history-active",row.endpoint===active);tr.classList.toggle("history-selected",row.endpoint===historyView.route);
      const td=historyNode("td"),button=historyNode("button",null,"history-route-button");
      button.type="button";button.dataset.historyRoute=row.endpoint;button.setAttribute("aria-pressed",String(row.endpoint===historyView.route));
      button.append(historyNode("span",row.endpoint==="bez-system"?"Системный выход":row.endpoint,"history-route-name"));
      if(row.endpoint===active)button.append(historyNode("span","● Активный маршрут","history-role"));
      else if(row.endpoint===historyView.route)button.append(historyNode("span","Выбран для графика","history-role"));
      button.addEventListener("click",()=>{historyView.route=row.endpoint;historyDraw(true);});
      td.append(button);tr.append(td,historyMetricCell(row,"ping",pmax),historyMetricCell(row,"speed",smax),historyMetricCell(row,"reliability",100));frag.append(tr);
    }
    tbody.replaceChildren(frag);
    if(focusTag){const same=Array.from(tbody.querySelectorAll("button")).find(b=>b.dataset.historyRoute===focusTag);if(same)same.focus({preventScroll:true});}
    const more=document.getElementById("history-more");more.hidden=rows.length<=6;more.textContent=historyView.all?"Свернуть список":"Все маршруты ("+rows.length+")";
    document.getElementById("history-selected-route").textContent=historyView.route||"—";
    historyEvidence(rows.find(r=>r.endpoint===historyView.route));
  }
  historyLoadTrend();
}
function renderRouteHistory(data) {
  const h=data.routeHistory;
  if(!h)return;
  const importNotice=document.getElementById("history-import-notice");
  importNotice.hidden=h.historyImport?.status!=="error";
  importNotice.textContent=importNotice.hidden?"":"Не удалось добавить сохранённую историю. "+(h.historyImport.error||"Проверьте файл архива.");
  const activity = document.getElementById("history-day-activity");
  const day = h.activity24h;
  activity.hidden = !day || !day.rounds;
  if (!activity.hidden) {
    const parts = ["Прогонов: " + day.rounds, "с ошибкой: " + day.errors];
    if (day.bytesKnown) {
      parts.push("загрузки теста скорости: " + historyNum(day.bytes / 1048576) + " МиБ" +
        (day.bytesKnown < day.rounds ? " (учтено " + day.bytesKnown + " из " + day.rounds + " прогонов)" : ""));
    }
    if (day.reports) {
      parts.push("переключений: " + day.switches + ", из них аварийных: " + day.emergency +
        " (отчётов с решениями: " + day.reports + " из " + day.rounds + ")");
    } else {
      parts.push("отчётов с решениями пока нет");
    }
    activity.textContent = "Auto за 24 часа в этой сети · " + parts.join(" · ");
  }
  historyView.data=data;
  if(historyView.network!==h.network.key){
    historyView.network=h.network.key;historyView.group=null;historyView.route=null;historyView.renderKey="";historyView.trendKey="";historyView.trendRequest++;
  }
  const source=h.rankingSource==="history"?" · сохранённые измерения":h.rankingSource==="checking"?" · идёт проверка":"";
  document.getElementById("route-history-network").textContent=(h.network.label||"Неизвестная сеть")+source;
  historyDraw();
}
document.getElementById("history-group").addEventListener("change",function(){historyView.group=this.value;historyView.route=null;historyView.all=false;historyDraw(true);});
document.getElementById("history-sort").addEventListener("change",function(){historyView.sort=this.value;historyDraw(true);});
document.getElementById("history-more").addEventListener("click",()=>{historyView.all=!historyView.all;historyDraw(true);});
document.getElementById("history-period").addEventListener("change",function(){historyView.period=Number(this.value);historyLoadTrend(true);});
document.getElementById("dashboard-quality").addEventListener("change",event=>{
  const input=event.target;
  if(input.name==="dashboard-period")dashboardHistory.period=Number(input.value);
  if(input.name==="dashboard-group")dashboardHistory.group=input.value;
  if(dashboardHistory.data)renderDashboardQuality(dashboardHistory.data);
});

document.getElementById("route-history-ranking").addEventListener("toggle",()=>historyLoadTrend());
`;

export const macosHistoryPython = String.raw`

def auto_activity_entry(run):
    if run.get("source") not in ("leastping", "maxspeed"):
        return None
    stamp = observation_time(run.get("finishedAt"))
    if stamp <= 0:
        return None
    size = run.get("speedTransferBytes", 0 if run["source"] == "leastping" else None)
    if type(size) is not int or size < 0:
        size = None
    report = run.get("autoResult")
    decisions = report.get("decisions") if isinstance(report, dict) and not run.get("error") else None
    switched = [d for d in decisions.values() if isinstance(d, dict) and d.get("status") == "switched"] if isinstance(decisions, dict) else []
    return [stamp, bool(run.get("error")), size, bool(decisions), len(switched), sum(d.get("urgent") is True for d in switched)]


def auto_day_activity(history, network_key, now=None):
    if network_key == "unknown":
        return None
    now = time.time() if now is None else now
    result = {"rounds": 0, "errors": 0, "bytes": 0, "bytesKnown": 0,
              "reports": 0, "switches": 0, "emergency": 0}

    def count(entry):
        if not isinstance(entry, list) or len(entry) != 6:
            return
        stamp, error, size, reported, switches, emergency = entry
        if not now - 86400 <= observation_time(stamp) <= now:
            return
        result["rounds"] += 1
        result["errors"] += int(error is True)
        if type(size) is int and size >= 0:
            result["bytes"] += size
            result["bytesKnown"] += 1
        if reported is True and type(switches) is int and type(emergency) is int:
            result["reports"] += 1
            result["switches"] += switches
            result["emergency"] += emergency

    for run in history.get("runs", []):
        if run_network(run)["key"] == network_key:
            count(auto_activity_entry(run))
    earliest_day = datetime.fromtimestamp(now - 86400).date().isoformat()
    for date, day in history.get("daily", {}).items():
        if date < earliest_day:
            continue
        for entry in day.get("autoActivityOverflow", {}).get(network_key, []):
            count(entry)
    return result


def route_history_series(history, network_key, config, group, tag, hours=6, now=None):
    # Read-only visual projection. No changes to Auto's evidence or ranking.
    now = time.time() if now is None else now
    hours = hours if hours in (6, 24) else 6
    start = now - hours * 3600
    result = {"networkKey": network_key, "group": group, "endpoint": tag,
              "from": start, "to": now, "ping": [], "speed": [], "reach": []}
    revision = route_revisions(config).get(tag)
    if network_key == "unknown" or not revision:
        return result
    observations = []
    def add(obs):
        if (not isinstance(obs, (list, tuple)) or len(obs) != 10 or obs[8] != revision or not obs[9]):
            return
        if max(observation_time(obs[0]), observation_time(obs[3])) >= start:
            observations.append(obs)
    for day in history.get("daily", {}).values():
        network = day.get("networks", {}).get(network_key, {})
        row = network.get("routes", {}).get(group, {}).get(tag, {})
        for obs in row.get("observations", ()):
            add(obs)
    for run in history.get("runs", ()):
        if run_network(run)["key"] != network_key or run.get("error"):
            continue
        for sample in run.get("results", ()):
            if (sample.get("group") or "other") == group and sample.get("endpoint") == tag:
                add(observation(sample, run))
    evidence = history_evidence(observations, now)
    for key in ("ping", "speed", "reach"):
        result[key] = [(t, v) for t, v in evidence[key] if start <= t <= now]
    return result


def route_history_series_payload(query):
    group = query.get("group", [""])[0]
    tag = query.get("route", [""])[0]
    requested_network = query.get("network", [""])[0]
    hours = 24 if query.get("hours", ["6"])[0] == "24" else 6
    network = network_context()
    if requested_network != network["key"]:
        raise ValueError("Физическая сеть изменилась; обновите рейтинг")
    if not group or not tag or len(group) > 128 or len(tag) > 128:
        raise ValueError("Выберите маршрут")
    try:
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        config = config_data()
    with DIAGNOSTICS_LOCK:
        return route_history_series(load_diagnostics_history(), network["key"], config, group, tag, hours)
`;