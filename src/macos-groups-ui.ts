/** Routing groups share one editor, including presets and local groups. */
export const macosGroupsHtml = String.raw`<section id="site-groups">
  <div class="section-bar"><h2>Группы сайтов</h2><button type="button" class="secondary" id="group-new">Создать группу</button></div>
  <p class="hint">У сайтов в группе общая страна выхода и условия выбора маршрута. Выключенная группа использует основной маршрут. Индивидуальные правила уточняют маршрут. Защита выхода действует поверх Direct.</p>
  <div id="group-list" class="group-list"></div>
  <p id="groups-notice" class="notice" role="status"></p>
  <button id="groups-refresh" type="button" class="secondary" hidden>Перечитать группы</button>
  <form id="group-editor" class="group-editor" hidden>
    <h3 id="group-caption">Новая группа</h3>
    <label class="group-enabled"><input id="group-enabled" type="checkbox" checked> Группа включена</label>
    <div class="group-fields"><label>Название<input id="group-name" required maxlength="80" placeholder="Видео"></label>
      <label>Предпочтительная страна<select id="group-country"></select></label></div>
    <label>Сайты<textarea id="group-domains" rows="3" required spellcheck="false" placeholder="youtube.com&#10;instagram.com&#10;facebook.com"></textarea></label>
    <p class="hint">По одному домену в строке. Новые домены включают поддомены; точные правила профиля сохраняются.</p>
    <label class="group-enabled"><input id="group-sticky" type="checkbox"> Удерживать подходящий IP</label>
    <p class="hint">Для сайтов, которым не нравится смена адреса. Если ниже выбрано «Решает BezVPN», IP сохраняется, пока соблюдаются ваши пороги, а без порогов BezVPN уйдёт с сервера, только если другой втрое быстрее. Выбранный вами выигрыш действует вместо этих правил. Предпочтительная страна учитывается при первом выборе и замене маршрута.</p>
    <label>Когда переходить на другой сервер<select id="group-gain"></select></label>
    <label class="group-enabled"><input id="group-system" type="checkbox"> Разрешить проверенный системный маршрут или внешний VPN</label>
    <p class="hint">Bez может использовать текущий системный выход после проверки. При собственном VPN/TUN Bez этот вариант не предлагается.</p>
    <label class="group-enabled"><input id="group-guard-enabled" type="checkbox" aria-controls="group-guard-fields"> Контролировать фактический выход</label>
    <div id="group-guard-fields" hidden>
      <div class="group-fields">
        <label>Запрещённые страны<textarea id="group-guard-countries" rows="2" spellcheck="false" placeholder="RU&#10;CN"></textarea></label>
        <label>Запрещённые IP и подсети выхода<textarea id="group-guard-ips" rows="2" spellcheck="false" placeholder="203.0.113.7&#10;198.51.100.0/24&#10;2001:db8::/32"></textarea></label>
      </div>
      <p class="hint">Двухбуквенные коды стран и адреса публичного выхода, с которого отправляется запрос. Это не адрес сайта назначения. Разделяйте записи строками, пробелами или запятыми. Совпадение с любым из списков блокирует соединение; списки можно оставить пустыми, чтобы требовать только проверенный выход.</p>
      <p class="hint">Непроверенный выход блокируется. Защита действует поверх Direct для соединений через Bez. Проверяется IPv4 TCP-выход; UDP группы блокируется. Внешний VPN может направлять отдельные домены иначе, чем проверочный запрос: такой отдельный путь этой проверкой не подтверждён.</p>
    </div>
    <label>Как выбирать маршрут<select id="group-strategy"><option value="balanced">Авто: задержка и скорость</option><option value="maxspeed">По скорости загрузки</option><option value="leastping">По задержке</option></select></label>
    <label>Проверочный сервис<select id="group-check"><option value="neutral">Нейтральная проверка HTTPS</option></select></label>
    <p class="hint">По желанию Bez дополнительно проверяет известный сервис. Список ваших сайтов не используется для фоновых запросов.</p>
    <div class="group-fields"><label>Максимальный отклик, мс<input id="group-latency" type="number" min="0" max="60000" step="any" placeholder="Без порога"></label>
      <label>Минимальная скорость, Мбит/с<input id="group-speed" type="number" min="0" max="100000" step="any" placeholder="Без порога"></label></div>
    <div class="smart-actions"><button type="submit" class="primary">Сохранить группу</button><button id="group-close" type="button" class="secondary">Отмена</button><button id="group-delete" type="button" class="danger" hidden>Удалить группу</button></div>
    <div id="group-delete-confirm" hidden><p>Удалить группу? Её сайты перейдут на основной маршрут. Индивидуальные правила сайтов сохранят приоритет.</p><div class="smart-actions"><button type="button" class="danger" id="group-confirm-yes">Удалить группу</button><button type="button" class="secondary" id="group-confirm-no">Оставить</button></div></div>
    <p id="group-error" class="notice" role="status"></p>
  </form>
  <details class="route-catalog">
    <summary>Выходы и реле</summary>
    <p id="route-catalog-note" class="hint">Читаем сведения о выходах…</p>
    <div class="route-table-scroll"><table class="route-table">
      <thead><tr><th>Маршрут</th><th>Вход</th><th>Заявленный выход</th><th>Измеренный выход</th><th>Реле</th></tr></thead>
      <tbody id="route-catalog-rows"></tbody>
    </table></div>
  </details>
</section>`;

export const macosGroupsCss = String.raw`
    .group-list { margin-top:12px; }
    .group-row { display:flex; align-items:center; justify-content:space-between; gap:14px; border-top:1px solid var(--line); padding:12px 0; }
    .group-row > div { min-width:0; }
    .group-row strong { display:block; font-size:14px; overflow-wrap:anywhere; }
    .group-row small { display:block; font-size:12px; color:var(--muted); overflow-wrap:anywhere; margin-top:3px; }
    .group-editor { margin-top:16px; padding:16px; background:var(--field); border:1px solid var(--line); border-radius:12px; }
    .group-editor h3 { margin:0 0 10px; font-size:16px; }
    .group-editor label { display:block; font-size:12px; font-weight:600; color:var(--muted); margin-top:9px; min-width:0; }
    .group-editor input,.group-editor select,.group-editor textarea { display:block; width:100%; margin-top:4px; }
    .group-editor textarea { min-height:75px; }
    .group-editor .group-enabled { display:flex; align-items:center; gap:8px; }
    .group-editor .group-enabled input { width:auto; margin:0; }
    .group-actions { display:flex; gap:8px; flex-wrap:wrap; }
    .group-row[data-enabled="false"] strong { color:var(--muted); }
    .group-editor .hint { margin-top:3px; }
    .group-fields { display:grid; gap:12px; grid-template-columns:repeat(2,minmax(0,1fr)); }
    #group-delete { margin-left:auto; }
    #group-delete-confirm { margin-top:14px; }
    #group-delete-confirm p { color:var(--muted); font-size:13px; }
    .route-catalog { margin-top:18px; border-top:1px solid var(--line); padding-top:12px; }
    .route-catalog summary { cursor:pointer; font-weight:600; }
    .route-table-scroll { overflow-x:auto; }
    .route-table { width:100%; min-width:640px; border-collapse:collapse; font-size:12px; text-align:left; }
    .route-table th,.route-table td { vertical-align:top; border-top:1px solid var(--line); padding:9px 10px 9px 0; overflow-wrap:anywhere; }
    .route-table th { color:var(--muted); font-weight:600; }
    .route-table small { display:block; color:var(--muted); margin-top:4px; }
    #site-groups [hidden] { display:none!important; }
    @media(max-width:560px){.group-fields { grid-template-columns:minmax(0,1fr); gap:0; } #group-delete { margin-left:0; }}
`;

export const macosGroupsJs = String.raw`
const groupsView={data:null,editId:null,editGroup:null,editRevision:null,busy:false,loading:false};
const GROUP_GAINS=[["","Решает BezVPN"],["10","Даже при небольшом выигрыше (от 10%)"],["50","Если он быстрее в полтора раза"],["200","Если он быстрее втрое"],["900","Если он быстрее в десять раз"]];
const groupEl = id => document.getElementById(id);
function groupCountryLabel(countries,code) {
  return countries.find(item=>item.code===code)?.label || (code==="auto"?"Автоматически":String(code).toUpperCase());
}
function renderRouteCatalog(catalog) {
  const note=groupEl("route-catalog-note"), body=groupEl("route-catalog-rows"), rows=document.createDocumentFragment();
  if(!note||!body)return;
  if(catalog?.available)
    note.textContent="Сервер сообщает конфигурацию TCP. Фактический IP показан отдельно по последней проверке; допуск соединений проверяется отдельно. UDP и IPv6 здесь не проверены.";
  else if(catalog?.legacyFallback)
    note.textContent="Сервер не передал каталог. Для предпочтений страны используется режим совместимости; это не подтверждает фактический выход.";
  else
    note.textContent="Каталог выходов недоступен. Фактический IP определяется отдельной проверкой.";
  const cell=(row,text,detail)=>{
    const el=document.createElement("td");el.textContent=text;
    if(detail){const small=document.createElement("small");small.textContent=detail;el.append(small);}
    row.append(el);
  };
  for(const route of catalog?.routes||[]){
    const row=document.createElement("tr"), entry=route.entry, declared=route.declared, measured=route.observed;
    cell(row,route.label||route.id,route.id);
    cell(row,entry?entry.address+":"+entry.port:"Не указан",entry?.vpsId?"VPS: "+entry.vpsId:"");
    const ips=[...(declared?.expectedExitIpv4||[]),...(declared?.expectedExitIpv6||[])];
    cell(row,declared?[declared.exitCountry||"Страна неизвестна",...ips].join(" · "):"Не заявлен",
      declared?[!route.bound?"Не подтверждено для профиля":"",declared.exitVpsId?"Выход: "+declared.exitVpsId:""].filter(Boolean).join(" · "):"");
    const exit=measured?[measured.country||"Страна неизвестна",measured.ip||"IP неизвестен"].join(" · "):"";
    cell(row,!measured?"Не проверен":measured.fresh?"TCP: "+exit:"Устаревший замер: "+exit,
      measured?(measured.fresh?"Недавний TCP-замер":"Текущий выход неизвестен"):"");
    cell(row,declared?.relay===true?"Реле настроено":declared?.relay===false?"Без заявленного реле":"Неизвестно",
      declared?"По конфигурации сервера":"");
    rows.append(row);
  }
  body.replaceChildren(rows);
}
function renderGroups(data) {
  groupsView.data=data;
  renderRouteCatalog(data.routeCatalog);
  const list=groupEl("group-list"), fragment=document.createDocumentFragment();
  for(const g of data.groups){
    const row=document.createElement("div"), copy=document.createElement("div"), name=document.createElement("strong"), meta=document.createElement("small"), actions=document.createElement("div"), toggle=document.createElement("button"), btn=document.createElement("button");
    row.className="group-row"; row.dataset.enabled=String(g.enabled!==false); name.textContent=g.name;
    const parts=[g.enabled===false?"Выключена · основной маршрут":"Включена",g.domains.length+" доменов",groupCountryLabel(data.countries,g.country),g.strategy==="balanced"?"Задержка и скорость":g.strategy==="maxspeed"?"По скорости":"По задержке"];
    if(g.selection?.mode==="sticky")parts.push("IP удерживается");
    if(g.selection?.allowSystem)parts.push("Проверенный системный выход разрешён");
    if(g.egressGuard){
      const denied=[];
      if(g.egressGuard.denyCountries?.length)denied.push("страны "+g.egressGuard.denyCountries.join(", "));
      if(g.egressGuard.denyIps?.length)denied.push("IP/подсети "+g.egressGuard.denyIps.join(", "));
      parts.push((denied.length?"Запрет выхода: "+denied.join("; "):"Только проверенный выход")+"; непроверенный блокируется");
    }
    if(g.maxLatencyMs!=null)parts.push("до "+g.maxLatencyMs+" мс");
    if(g.minSpeedMbps!=null)parts.push("от "+g.minSpeedMbps+" Мбит/с");
    meta.textContent=parts.join(" · ");copy.append(name,meta);
    btn.type="button";btn.className="secondary";btn.textContent="Изменить";btn.dataset.groupId=g.id;
    btn.setAttribute("aria-label","Изменить группу "+g.name);
    actions.className="group-actions";toggle.type="button";toggle.className="secondary";toggle.dataset.groupToggle=g.id;
    toggle.textContent=g.enabled===false?"Включить":"Выключить";toggle.setAttribute("aria-label",toggle.textContent+" группу "+g.name);
    toggle.setAttribute("aria-pressed",String(g.enabled!==false));
    btn.disabled=toggle.disabled=groupsView.busy||!groupEl("group-editor").hidden;actions.append(toggle,btn);row.append(copy,actions);fragment.append(row);
  }
  list.replaceChildren(fragment);
  sectionNotice("groups-notice",data.groups.length?"":"Групп пока нет.",false);
  groupEl("groups-refresh").hidden=true;
}
async function loadGroups(force=false) {
  if(groupsView.loading||groupsView.busy||(!force&&!groupEl("group-editor").hidden))return;
  groupsView.loading=true;
  if(!groupsView.data)groupEl("group-new").disabled=true;
  if(!groupsView.data)sectionNotice("groups-notice","Читаем группы…",false);
  try { renderGroups(await request("/api/site-groups")); }
  catch(error){sectionNotice("groups-notice",error.message,true);groupEl("groups-refresh").hidden=false;}
  finally{groupsView.loading=false;groupEl("group-new").disabled=!groupEl("group-editor").hidden;}
}
function groupEditing(open) {
  groupEl("group-editor").hidden=!open;groupEl("group-new").disabled=open;
  for(const button of groupEl("group-list").querySelectorAll("button"))button.disabled=open;
}
function openGroup(g) {
  if(groupsView.busy||!groupsView.data)return;
  const data=groupsView.data;
  groupsView.editId=g?.id||null;groupsView.editGroup=g||null;groupsView.editRevision=data.revision;
  groupEl("group-caption").textContent=g?"Настройки группы":"Новая группа";
  groupEl("group-enabled").checked=g?.enabled!==false;
  groupEl("group-name").value=g?.name||"";groupEl("group-domains").value=(g?.domains||[]).join("\n");
  const country=groupEl("group-country"), options=data.countries.map(c=>new Option(c.label,c.code));
  if(!data.countries.some(c=>c.code==="auto"))options.unshift(new Option("Автоматически","auto"));
  if(g?.country&&!options.some(o=>o.value===g.country))options.push(new Option(groupCountryLabel(data.countries,g.country),g.country));
  country.replaceChildren(...options);country.value=g?.country||"auto";
  groupEl("group-strategy").value=g?.strategy||"maxspeed";
  groupEl("group-sticky").checked=g?.selection?.mode==="sticky";
  groupEl("group-system").checked=g?.selection?.allowSystem===true;
  const gain=groupEl("group-gain"), wanted=String(g?.selection?.switchGainPercent??"");
  const gains=GROUP_GAINS.map(([value,label])=>new Option(label,value));
  if(!gains.some(o=>o.value===wanted))gains.push(new Option("Если он быстрее на "+wanted+"%",wanted));
  gain.replaceChildren(...gains);gain.value=wanted;
  groupEl("group-guard-enabled").checked=!!g?.egressGuard;
  groupEl("group-guard-countries").value=(g?.egressGuard?.denyCountries||[]).join("\n");
  groupEl("group-guard-ips").value=(g?.egressGuard?.denyIps||[]).join("\n");
  groupGuardEditing();
  groupEl("group-check").replaceChildren(...(data.checks||[{id:"neutral",label:"Нейтральная проверка HTTPS"}]).map(c=>new Option(c.label,c.id)));
  groupEl("group-check").value=g?.check||"neutral";
  groupEl("group-latency").value=g?.maxLatencyMs??"";groupEl("group-speed").value=g?.minSpeedMbps??"";
  groupEl("group-delete").hidden=!g;groupEl("group-delete-confirm").hidden=true;
  groupEditing(true);sectionNotice("group-error","",false);groupEl("group-name").focus();
}
function groupThreshold(id) {
  const input=groupEl(id);
  if(!input.value.trim())return null;
  if(!Number.isFinite(input.valueAsNumber)||input.valueAsNumber<=0)throw new Error("Укажите положительные пороги или оставьте поля пустыми.");
  return input.valueAsNumber;
}
function groupGuardEntries(id,uppercase=false) {
  const values=groupEl(id).value.split(/[\s,;]+/).filter(Boolean).map(value=>uppercase?value.toUpperCase():value);
  return [...new Set(values)];
}
function groupGuardEditing() {
  groupEl("group-guard-fields").hidden=!groupEl("group-guard-enabled").checked;
}
function groupDraft() {
  const name=groupEl("group-name").value.trim();
  const domains=[...new Set(groupEl("group-domains").value.split(/[\s,]+/).map(v=>v.trim()).filter(Boolean))];
  if(!name||!domains.length)throw new Error("Введите название и хотя бы один домен.");
  const group={name,domains,enabled:groupEl("group-enabled").checked,country:groupEl("group-country").value,strategy:groupEl("group-strategy").value,
    maxLatencyMs:groupThreshold("group-latency"),minSpeedMbps:groupThreshold("group-speed")};
  const check=groupEl("group-check").value;
  if(check)group.check=check;
  if(groupsView.editId)group.id=groupsView.editId;
  if(groupsView.editGroup?.routingTag)group.routingTag=groupsView.editGroup.routingTag;
  const previous=groupsView.editGroup, sticky=groupEl("group-sticky").checked, allowSystem=groupEl("group-system").checked;
  const gain=Number(groupEl("group-gain").value)||null;
  if(sticky || allowSystem || gain || previous?.selection){
    group.selection={...(previous?.selection||{}),mode:sticky?"sticky":"adaptive",affinity:"egress-ip"};
    if(allowSystem || previous?.selection?.allowSystem!==undefined)group.selection.allowSystem=allowSystem;
    if(gain || previous?.selection?.switchGainPercent!==undefined)group.selection.switchGainPercent=gain;
  }
  if(groupEl("group-guard-enabled").checked){
    const denyCountries=groupGuardEntries("group-guard-countries",true), denyIps=groupGuardEntries("group-guard-ips");
    if(denyCountries.some(code=>!/^[A-Z]{2}$/.test(code)))throw new Error("Укажите двухбуквенные коды стран, например DE или FI.");
    group.egressGuard={...(previous?.egressGuard||{}),denyCountries,unknown:"block"};
    if(denyIps.length)group.egressGuard.denyIps=denyIps;else delete group.egressGuard.denyIps;
  }else if(previous?.egressGuard)group.egressGuard=null;
  return group;
}
async function changeGroup(action) {
  if(groupsView.busy || groupEl("group-editor").hidden) return;
  const revision=groupsView.editRevision, editor=groupEl("group-editor");
  const wanted=action==="delete" ? {action,revision,id:groupsView.editId} : {action,revision};
  try{if(action==="save")wanted.group=groupDraft();}catch(error){sectionNotice("group-error",error.message,true);return;}
  groupsView.busy=true;for(const control of editor.elements)control.disabled=true;
  sectionNotice("group-error",action==="save"?"Сохраняем группу…":"Удаляем группу…",false);
  try{
    const data=await request("/api/site-groups",wanted);renderGroups(data);
    groupEditing(false);sectionNotice("groups-notice",data.message||(action==="save"?"Группа сохранена.":"Группа удалена."),false);
    groupEl("group-new").focus();
  }catch(error){
    sectionNotice("group-error",error.message,true);
    groupEl("groups-refresh").hidden=false;
  }finally{groupsView.busy=false;for(const control of editor.elements)control.disabled=false;}
}
groupEl("group-guard-enabled").addEventListener("change",groupGuardEditing);
groupEl("group-new").onclick=async()=>{if(!groupsView.data)await loadGroups();if(groupEl("group-editor").hidden)openGroup(null);};
async function toggleGroup(id) {
  if(groupsView.busy||!groupEl("group-editor").hidden)return;
  const g=groupsView.data?.groups.find(row=>row.id===id);
  if(!g)return;
  const enabled=g.enabled===false;
  groupsView.busy=true;groupEl("group-new").disabled=true;
  for(const button of groupEl("group-list").querySelectorAll("button"))button.disabled=true;
  sectionNotice("groups-notice",enabled?"Включаем группу…":"Переводим сайты на основной маршрут…",false);
  try {
    const data=await request("/api/site-groups",{action:"save",revision:groupsView.data.revision,group:{...g,enabled}});
    renderGroups(data);sectionNotice("groups-notice",enabled?"Группа включена.":"Группа выключена. Её сайты используют основной маршрут.",false);
  } catch(error) {
    sectionNotice("groups-notice",error.message,true);groupEl("groups-refresh").hidden=false;
  } finally {groupsView.busy=false;groupEditing(false);}
}
groupEl("group-list").onclick=e=>{
  const toggle=e.target.closest("button[data-group-toggle]");
  if(toggle){toggleGroup(toggle.dataset.groupToggle);return;}
  const id=e.target.closest("button[data-group-id]")?.dataset.groupId;
  if(id&&groupEl("group-editor").hidden)openGroup(groupsView.data?.groups.find(g=>g.id===id));
};
groupEl("group-editor").onsubmit=e=>{e.preventDefault();changeGroup("save");};
groupEl("group-delete").onclick=()=>{groupEl("group-delete-confirm").hidden=false;groupEl("group-confirm-no").focus();};
groupEl("group-confirm-yes").onclick=()=>changeGroup("delete");
groupEl("group-confirm-no").onclick=()=>{groupEl("group-delete-confirm").hidden=true;groupEl("group-delete").focus();};
groupEl("group-close").onclick=()=>{if(!groupsView.busy){groupEditing(false);groupEl("group-new").focus();loadGroups();}};
groupEl("groups-refresh").onclick=async()=>{
  await loadGroups(true);
  if(!groupEl("group-editor").hidden&&groupsView.editRevision!==groupsView.data?.revision)
    sectionNotice("group-error","Список перечитан. Для редактирования новой версии нажмите «Отмена» и снова откройте группу.",true);
};
`;
