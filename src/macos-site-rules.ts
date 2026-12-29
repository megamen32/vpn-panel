export const macosSiteRulesHtml = String.raw`<section class="panel" id="site-settings"><h2>Как открывается сайт?</h2>
<form id="site-form"><label for="site-address">Адрес сайта</label><div class="controls"><input type="text" inputmode="url" id="site-address" placeholder="youtube.com" autocomplete="off" required><button class="secondary" type="submit">Проверить</button></div></form>
<div id="site-result" class="notice" role="status" aria-live="polite"></div>
<div id="site-actions" class="controls" hidden><button type="button" class="secondary" data-site-action="proxy">Через VPN</button><button type="button" class="secondary" data-site-action="direct">Напрямую</button><button type="button" class="secondary" data-site-action="default">Убрать моё правило</button></div>
<details id="site-saved"><summary>Мои правила для сайтов</summary><div id="site-list"></div></details>
<details id="site-portable"><summary>Перенос и восстановление правил</summary>
<p class="hint">Только правила сайтов и группы. Без ключей подписки, истории и настроек сетевого интерфейса.</p>
<textarea id="site-portable-json" rows="5" aria-label="Переносимые правила Bez" placeholder="JSON правил сайтов и групп"></textarea>
<div class="controls"><button type="button" class="secondary" id="site-portable-export">Экспорт</button><button type="button" class="secondary" id="site-portable-import">Импорт</button><button type="button" class="secondary" id="site-portable-reset">Вернуть рекомендации</button><button type="button" class="secondary" id="site-portable-sync">Обновить рекомендации</button></div>
<p id="site-portable-status" class="notice" role="status"></p></details></section>`;

export const macosSiteRulesJs = String.raw`let inspectedSite = null, siteEpoch = 0, siteSaving = false;
const siteAddress=document.getElementById("site-address"), siteActions=document.getElementById("site-actions");
const siteLabels={proxy:"Через VPN",direct:"Напрямую",block:"Заблокирован",conditional:"Зависит от IP, протокола или сетевого правила"};
function showSite(result) {
  inspectedSite=result.host;
  siteAddress.value=result.host;
  document.getElementById("site-result").textContent=result.host+" · "+siteLabels[result.route]+" · "+
    (result.source==="site"?"ваше правило":result.group?"группа «"+result.group+"»":"правила текущего профиля") + (result.activeRoute ? " · " + result.activeRoute : "");
  siteActions.hidden=false;
  for(const button of siteActions.querySelectorAll("button")) button.disabled=button.dataset.siteAction===result.override || (button.dataset.siteAction==="default" && !result.override);
}
async function loadSiteList(){
 const list=document.getElementById("site-list");
 try{const data=await request("/api/site-rules");list.replaceChildren();
 for(const [host,action] of Object.entries(data.sites).sort()){
  const button=document.createElement("button");button.className="secondary";button.type="button";button.textContent=host+" · "+siteLabels[action];
  button.addEventListener("click",()=>{if(!siteSaving){siteAddress.value=host;querySite("check");}});list.append(button);
 }
 if(!list.childNodes.length)list.textContent="Вы пока не добавили правил для отдельных сайтов.";
 }catch(e){list.textContent=e.message;}
}
async function querySite(action){
 if(siteSaving)return;
 const address=action==="check"?siteAddress.value:inspectedSite;
 if(!address)return;
 const epoch=++siteEpoch;
 siteSaving=action!=="check";siteAddress.disabled=siteSaving;
 siteActions.hidden=true;
 document.getElementById("site-result").textContent=siteSaving?"Применяем правило…":"Проверяем правила…";
 try{const r=await request("/api/site-rule",{address,action});if(epoch!==siteEpoch)return;showSite(r);
 if(siteSaving&&document.getElementById("site-saved").open)await loadSiteList();
 }catch(e){if(epoch===siteEpoch)document.getElementById("site-result").textContent=e.message;}
 finally{if(epoch===siteEpoch){siteSaving=false;siteAddress.disabled=false;}}
}
document.getElementById("site-form").addEventListener("submit",ev=>{ev.preventDefault();querySite("check");});
siteAddress.addEventListener("input",()=>{siteEpoch++;inspectedSite=null;siteActions.hidden=true;document.getElementById("site-result").textContent="";});
siteActions.addEventListener("click",ev=>{const button=ev.target.closest("[data-site-action]");if(button)querySite(button.dataset.siteAction);});
document.getElementById("site-saved").addEventListener("toggle",ev=>{if(ev.target.open)loadSiteList();});
let portableBusy=false;
async function portablePolicy(action) {
  if(portableBusy)return;
  const area=document.getElementById("site-portable-json"), status=document.getElementById("site-portable-status");
  const buttons=document.querySelectorAll("#site-portable button");
  portableBusy=true;for(const button of buttons)button.disabled=true;
  try {
    let current=await request("/api/site-groups");
    if(action!=="export") {
      const policy=action==="import-policy"?JSON.parse(area.value):undefined;
      if(action!=="sync-policy"&&!window.confirm(action==="reset-policy"?"Удалить личные правила сайтов и групп, вернув рекомендации?":"Заменить текущие правила сайтов и групп импортированными?"))return;
      current=await request("/api/site-groups",{action,revision:current.revision,policy});
      if(document.getElementById("site-saved").open)await loadSiteList();
      inspectedSite=null;siteActions.hidden=true;
      document.getElementById("site-result").textContent="";
    }
    area.value=JSON.stringify(current.portablePolicy,null,2);
    status.textContent=current.message||"Правила готовы к копированию. Ревизия рекомендаций: "+current.recommendedRevision;
  } catch(error) {status.textContent=error.message;}
  finally {portableBusy=false;for(const button of buttons)button.disabled=false;}
}
for(const [id,action] of [["site-portable-export","export"],["site-portable-import","import-policy"],["site-portable-reset","reset-policy"],["site-portable-sync","sync-policy"]])
  document.getElementById(id).addEventListener("click",()=>portablePolicy(action));

`;

export const macosSiteRulesCore = String.raw`import ipaddress
from urllib.parse import urlsplit

def site_host(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 4096:
        raise ValueError("Введите домен или ссылку на сайт.")
    value = value.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in value) or "\\" in value:
        raise ValueError("Проверьте адрес сайта.")
    parsed = urlsplit(value if "://" in value else "//" + value)
    if parsed.scheme not in ("", "http", "https") or parsed.username is not None or parsed.password is not None:
        raise ValueError("Используйте адрес сайта без логина и пароля.")
    if parsed.port is not None and not parsed.scheme:
        raise ValueError("Для адреса с портом укажите http:// или https://.")
    try:
        host = (parsed.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise ValueError("Проверьте доменное имя.") from error
    if (len(host) > 253 or "." not in host or host.endswith((".local", ".lan", ".localhost"))
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split("."))):
        raise ValueError("Введите публичное доменное имя, например youtube.com.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    raise ValueError("Введите домен сайта. Для IP-адресов применяются сетевые правила.")

def site_load(directory):
    data = bez_policy_merge(bez_policy_base(directory), bez_policy_local(directory))
    for group in data["groups"]: group.setdefault("enabled",True)
    return data

def site_removed_groups(directory):
    if directory is None: return []
    state=bez_policy_overlay(bez_policy_local(directory))
    return [{**entry["values"],"id":key,"enabled":False} for key,entry in state["groupOverrides"].items()
            if isinstance(entry,dict) and entry.get("deleted") is True and isinstance(entry.get("values"),dict)]

def site_group_tag(group):
    return group.get("routingTag") or "bez-user-"+group["id"]

def site_group_selector(config, group, domain):
    if group["id"]=="bez-ai-us" and domain=="chatgpt.site":return "domain:"+domain
    selectors={value for rule in config.get("routing",{}).get("rules",[])
               if rule.get("balancerTag")==site_group_tag(group) and not rule.get("inboundTag")
               for value in rule.get("domain",[]) if value in ("full:"+domain,"domain:"+domain)}
    return "full:"+domain if "full:"+domain in selectors and "domain:"+domain not in selectors else "domain:"+domain

def site_group_matches(config, group, domain, host):
    return host==domain or (site_group_selector(config,group,domain).startswith("domain:") and host.endswith("."+domain))


def site_allowed_routes(config):
    balancers = [b for b in config.get("routing", {}).get("balancers", []) if not b.get("tag","").startswith("bez-user-")]
    return [o["tag"] for o in config.get("outbounds", []) if o.get("protocol") in ("vless","hysteria","hysteria2") and o.get("tag") and
            any(o["tag"] == b.get("fallbackTag") or any(o["tag"].startswith(p) for p in b.get("selector", [])) for b in balancers)]

def site_materialize(config, data, main, subscription=None):
    routing = config["routing"]
    # The selected main country is local to its group. Groups use the original subscription's eligible pool.
    source = copy.deepcopy(config if subscription is None else subscription)
    declared = {g["id"]:g for g in source.get("bezPolicy",{}).get("groups",[])}
    declared.update({g["id"]:g for g in site_removed_groups(globals().get("APP_DIR"))})
    groups = {g["id"]:g for g in data["groups"]}
    claimed = {domain for g in groups.values() for domain in g["domains"]}
    managed = {site_group_tag(g) for g in [*declared.values(),*groups.values()]}
    original = [b for b in routing.get("balancers", []) if not b.get("tag", "").startswith("bez-user-") and b.get("tag") not in managed]
    allowed = site_allowed_routes(source)
    # Previously published group rules must not restore a disabled/deleted group.
    for rule in routing.get("rules",[]):
        if rule.get("balancerTag") in managed: rule["balancerTag"] = main
    countries = country_route_map(source) if data["groups"] else {}
    overlay = []
    for action in ("direct", "proxy"):
        domains = sorted("full:" + name for name, value in data["sites"].items() if value == action)
        if domains:
            destination = {"outboundTag": "direct"} if action == "direct" else {"balancerTag": main}
            overlay.append({"type":"field","ruleTag":"bez-site-" + action,"domain":domains, **destination})
    balancers = list(original)
    suffixes = []
    for key, group in {**declared,**groups}.items():
        if key not in groups or group.get("enabled",True) is False:
            suffixes.extend((domain,main,site_group_selector(source,group,domain)) for domain in group["domains"] if key in groups or domain not in claimed)
            continue
        if not allowed:
            raise ValueError("В профиле нет маршрутов для группы " + group["name"])
        group_tag = site_group_tag(group)
        preferred = [tag for tag in allowed if countries.get(tag) == group["country"]]
        fallback = next((b.get("fallbackTag") for b in original if b.get("tag") == main and b.get("fallbackTag") in allowed), allowed[0])
        balancers.append({"tag":group_tag,"selector": list(dict.fromkeys(preferred + allowed)),
                          "fallbackTag":preferred[0] if preferred else fallback, "strategy":{"type":"leastPing"}})
        suffixes.extend((domain,group_tag,site_group_selector(source,group,domain)) for domain in group["domains"])
    routing["balancers"] = balancers
    for domain, tag, selector in sorted(suffixes, key=lambda pair:(-pair[0].count("."), pair[0])):
        overlay.append({"type":"field", "ruleTag":tag+"-"+domain, "domain":[selector], "balancerTag":tag})
    return overlay
`;

export const macosSiteRulesPython = String.raw`def site_group_metadata():
    try:
        defaults={site_group_tag(g):{**g,"enabled":False} for g in bez_policy_base(APP_DIR)["groups"]}
        defaults.update({site_group_tag(g):g for g in site_removed_groups(APP_DIR)})
        return {**defaults,**{site_group_tag(g):g for g in site_load(APP_DIR)["groups"]}}
    except (OSError,ValueError,KeyError,TypeError):
        return {}

def site_group_preferences(tag):
    if not isinstance(tag, str): return None
    return next((g for g in site_load(APP_DIR)["groups"] if site_group_tag(g) == tag and g.get("enabled",True)), None)

def site_revision(data):
    return hashlib.sha256(json.dumps(data, ensure_ascii=False, sort_keys=True).encode()).hexdigest()[:24]

def site_result(host, data):
    own = data["sites"].get(host)
    if own:
        return {"host":host, "route":own, "source":"site", "override":own}
    source = config_data()
    matches = [(d.count("."), g) for g in [*data["groups"],*site_removed_groups(APP_DIR)] for d in g["domains"] if site_group_matches(source,g,d,host)]
    if matches:
        group = max(matches, key=lambda item:item[0])[1]
        enabled = group.get("enabled",True)
        primary = next((b for tag in ("bez-all","bez-de") for b in source.get("routing",{}).get("balancers",[]) if b.get("tag")==tag),None) if not enabled else None
        target = site_group_tag(group) if enabled else primary.get("tag","manual") if primary else "manual"
        return {"host":host,"route":"proxy","source":"group","group":group["name"],"groupEnabled":enabled,"target":target,"override":None}
    try:
        config = json.loads(CONFIG_PATH.read_text())
    except (OSError,ValueError):
        config = config_data()
    protocols = {o.get("tag"):o.get("protocol") for o in config.get("outbounds", [])}
    def action(target):
        return {"freedom":"direct","blackhole":"block"}.get(protocols.get(target),"proxy")
    conditional = False
    routing = config.get("routing", {})
    # For a domain destination the first pass cannot match IP-only rules
    # under AsIs or IPIfNonMatch. IPOnDemand may resolve inside that pass.
    domain_first = routing.get("domainStrategy","AsIs").lower() in ("asis","ipifnonmatch")
    for rule in routing.get("rules", []):
        tag = rule.get("ruleTag","")
        if rule.get("inboundTag") or tag.startswith(("bez-site-","bez-user-")) or tag == "bez-control-direct":
            continue
        target = rule.get("balancerTag") or rule.get("outboundTag")
        if not target or target == "bez-api":
            continue
        if domain_first and rule.get("ip"):
            continue
        domain = rule.get("domain")
        if domain:
            matched = any(v == "full:"+host or (v.startswith("domain:") and (v[7:] == host or host.endswith("."+v[7:]))) for v in domain if isinstance(v,str))
            if not matched:
                if any(not v.startswith(("domain:","full:")) for v in domain if isinstance(v,str)):conditional=True
                continue
        if set(rule) - {"ruleTag","type","domain","outboundTag","balancerTag","network"} or (rule.get("network") and "tcp" not in rule["network"]):
            conditional = True
            continue
        # A prior geosite/IP rule may override this broad fallback at connection time.
        if not domain and conditional:
            return {"host":host,"route":"conditional","source":"profile","override":None}
        if domain and conditional:
            return {"host":host,"route":"conditional","source":"profile","override":None,"candidate":target}
        result = {"host":host,"route":action(target),"target":target,"source":"profile","override":None}
        if rule.get("balancerTag"):
            names = {"bez-de":"Основной маршрут","bez-all":"Основной маршрут",**{site_group_tag(g):g["name"] for g in source.get("bezPolicy",{}).get("groups",[])},**{site_group_tag(g):g["name"] for g in data["groups"]}}
            if target in names:result["group"] = names[target]
        return result
    return {"host":host,"route":"conditional","source":"profile","override":None}

def site_commit(data, previous, reset=False):
    if data == previous and not reset:
        return
    kind = bez_policy_refresh_kind(previous,data)
    path = APP_DIR / "site-routing.json"
    previous_exists = path.exists()
    raw = bez_policy_local(APP_DIR)
    if reset:
        wanted={group["id"] for group in data["groups"]}
        removed={group["id"]:group for group in [*site_removed_groups(APP_DIR),*previous["groups"]] if group["id"] not in wanted}
        overlay={"schema":2,"siteOverrides":{},"groupOverrides":{key:{"owned":True,"deleted":True,"values":copy.deepcopy(group)} for key,group in removed.items()}}
    else:
        overlay=bez_policy_edit(bez_policy_base(APP_DIR), raw, previous, data)
    # An old CLI can still read the last effective snapshot after rollback.
    overlay.update({"sites":copy.deepcopy(data["sites"]),"groups":copy.deepcopy(data["groups"])})
    atomic_json(path,overlay)
    if kind == "none":
        # Display names, group strategy and quality limits are read at runtime.
        return
    command = ["site-rules-refresh" if kind == "sites" else "routes-refresh"]
    try:
        run_cli(command)
    except (OSError,RuntimeError,subprocess.SubprocessError) as error:
        if previous_exists:
            atomic_json(path,raw)
        else:
            path.unlink(missing_ok=True)
        try:
            run_cli(command)
        except (OSError,RuntimeError,subprocess.SubprocessError) as rollback:
            raise RuntimeError("Вернули прежние правила на диск. Повторное применение к подключению не удалось: " + str(rollback)[:180]) from error
        raise

def site_edit(payload):
    host = site_host(payload.get("address"))
    action = payload.get("action")
    if action not in ("check","proxy","direct","default"):
        raise ValueError("Выберите действие для сайта.")
    old = site_load(APP_DIR)
    if action != "check":
        data = copy.deepcopy(old)
        if action == "default":
            if host in bez_policy_base(APP_DIR)["sites"]:
                data["sites"][host] = bez_policy_base(APP_DIR)["sites"][host]
            else:
                data["sites"].pop(host,None)
        else:
            if host not in data["sites"] and len(data["sites"]) >= 1000:
                raise ValueError("Сохранено максимальное число правил сайтов.")
            data["sites"][host] = action
        site_commit(data,old)
    result = site_result(host,site_load(APP_DIR))
    if result.get("group") and is_running():
        try:
            mode, selected = endpoint_selection(config_data())
            active = selected if mode == "manual" else routing_targets(result["target"])[1]
            if active:result["activeRoute"] = active
        except (OSError,ValueError,subprocess.SubprocessError):
            pass
    return result

def site_available_countries():
    config = config_data()
    countries = country_route_map(config)
    return {countries[tag] for tag in site_allowed_routes(config) if tag in countries}

def site_groups_payload():
    data = site_load(APP_DIR)
    countries = site_available_countries()
    labels = {"de":"Германия","fi":"Финляндия","us":"США"}
    return {"revision":site_revision(data), "groups":data["groups"],
            "recommendedRevision":bez_policy_defaults(APP_DIR)["revision"],
            "checks":[{"id":key,"label":value["label"]} for key,value in BEZ_RECOMMENDED_POLICY["probeProfiles"].items()],
            "portablePolicy":{"schema":1,"sites":data["sites"],"groups":data["groups"]},
            "countries":[{"code":c,"label":labels.get(c,c.upper())} for c in sorted(countries)]}

def site_group_input(raw, existing, countries):
    if not isinstance(raw,dict):
        raise ValueError("Проверьте параметры группы.")
    if raw.get("egressGuard") is not None:
        raise ValueError("Контроллер восстановления не поддерживает ограничения выходного IP. Откройте Rust-клиент Bez.")
    name = raw.get("name")
    if not isinstance(name,str) or not name.strip() or len(name.strip())>80:
        raise ValueError("Укажите название группы до 80 символов.")
    domains = raw.get("domains")
    if not isinstance(domains,list) or not 1 <= len(domains) <= 128:
        raise ValueError("Добавьте от 1 до 128 доменов.")
    domains = list(dict.fromkeys(site_host(domain) for domain in domains))
    enabled = raw.get("enabled",True)
    if type(enabled) is not bool: raise ValueError("Некорректное состояние группы.")
    country = raw.get("country","auto")
    if country not in {"auto","de","fi","us", *countries}:
        raise ValueError("В профиле нет выхода в выбранной стране.")
    strategy = raw.get("strategy")
    if strategy not in ("maxspeed","leastping"):
        raise ValueError("Выберите скорость или отклик.")
    group = {"id":existing or uuid.uuid4().hex[:12],"enabled":enabled,"name":name.strip(),"domains":domains,"country":country,"strategy":strategy}
    routing_tag = raw.get("routingTag")
    if routing_tag is not None:
        if (not isinstance(routing_tag,str) or not re.fullmatch(r"bez-[A-Za-z0-9_-]{1,60}",routing_tag)
                or routing_tag in {"bez-de","bez-all","bez-api","bez-block"}
                or routing_tag.startswith(("bez-canary-","bez-dns-","bez-control-","bez-site-","bez-custom-","bez-heal-","bez-group-"))):
            raise ValueError("Некорректный маршрут группы.")
        group["routingTag"]=routing_tag
    check = raw.get("check","neutral")
    if not isinstance(check,str) or check not in BEZ_RECOMMENDED_POLICY["probeProfiles"]:
        raise ValueError("Выберите известный проверочный сервис.")
    if "check" in raw:
        group["check"] = check
    for key, maximum in (("maxLatencyMs",60000),("minSpeedMbps",100000)):
        value=raw.get(key)
        if value is not None and (type(value) not in (int,float) or not math.isfinite(value) or not 0 < value <= maximum):
            raise ValueError("Укажите положительный порог или оставьте поле пустым.")
        group[key]=value
    return group

def site_policy_import(raw):
    if not isinstance(raw,dict) or raw.get("schema") != 1 or set(raw) != {"schema","sites","groups"}:
        raise ValueError("Нужен переносимый конфиг Bez: schema, sites и groups.")
    sites, groups = raw["sites"],raw["groups"]
    if not isinstance(sites,dict) or len(sites)>1000 or not isinstance(groups,list) or len(groups)>26:
        raise ValueError("Слишком много правил или групп.")
    clean_sites = {}
    for host,action in sites.items():
        normalized = site_host(host)
        if host != normalized or action not in ("proxy","direct"):
            raise ValueError("Некорректное правило сайта.")
        clean_sites[host] = action
    clean_groups, ids, tags, domains = [],set(),set(),set()
    countries = site_available_countries()
    for group in groups:
        if not isinstance(group,dict) or not isinstance(group.get("id"),str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}",group["id"]):
            raise ValueError("Некорректный идентификатор группы.")
        if set(group) - {"id","enabled","routingTag","name","domains","country","strategy","maxLatencyMs","minSpeedMbps","check"}:
            raise ValueError("Неизвестное поле группы.")
        normalized = site_group_input(group,group["id"],countries)
        if normalized["id"] in ids or site_group_tag(normalized) in tags or set(normalized["domains"]) & domains:
            raise ValueError("Повторный идентификатор или домен группы.")
        ids.add(normalized["id"])
        tags.add(site_group_tag(normalized))
        domains.update(normalized["domains"])
        clean_groups.append(normalized)
    return {"sites":clean_sites,"groups":clean_groups}


def site_groups_edit(payload):
    old = site_load(APP_DIR)
    if payload.get("revision") != site_revision(old):
        raise ValueError("Правила изменились в другой вкладке. Обновите список и повторите.")
    action=payload.get("action")
    if action == "sync-policy":
        message = run_cli(["policy-sync"])
        return {**site_groups_payload(),"message":message}
    if action in ("import-policy","reset-policy"):
        reset = action == "reset-policy"
        data = bez_policy_base(APP_DIR) if reset else site_policy_import(payload.get("policy"))
        site_commit(data,old,reset=reset)
        return {**site_groups_payload(),"message":"Рекомендации восстановлены." if reset else "Правила импортированы."}
    data = copy.deepcopy(old)
    raw=payload.get("group",{})
    if not isinstance(raw,dict):
        raise ValueError("Проверьте параметры группы.")
    key=payload.get("id") if action=="delete" else raw.get("id")
    idx=next((i for i,g in enumerate(data["groups"]) if g["id"]==key),None)
    if key is not None and idx is None:
        raise ValueError("Группа больше не существует.")
    if action=="delete" and idx is not None:
        data["groups"].pop(idx)
    elif action=="save":
        if idx is not None:
            raw={**{field:data["groups"][idx][field] for field in ("enabled","routingTag","egressGuard") if field in data["groups"][idx]},**raw}
        group=site_group_input(raw,key,site_available_countries())
        others=[g for g in data["groups"] if g["id"]!=group["id"]]
        if any(site_group_tag(group)==site_group_tag(g) or set(group["domains"]).intersection(g["domains"]) for g in others):
            raise ValueError("Такой домен уже входит в другую группу.")
        if idx is None:
            if len(others)>=26:raise ValueError("Достигнут предел в 26 групп.")
            data["groups"].append(group)
        else:
            data["groups"][idx]=group
    else:
        raise ValueError("Выберите действие для группы.")
    site_commit(data,old)
    return {**site_groups_payload(),"message":"Группа удалена." if action=="delete" else "Правила группы сохранены."}
`;
