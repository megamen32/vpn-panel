import { readFile } from "node:fs/promises";
import { isIP } from "node:net";
import { z } from "zod";
import { bezDefaultGroups, bezGroupsRevision } from "./bez-group-presets.js";

/** Portable server recommendations. All service groups use the same schema. */
export const bezRecommendedPolicy = {
  revision: bezGroupsRevision,
  sites: {},
  groups: bezDefaultGroups,
  probeProfiles: {
    neutral: {label:"Нейтральная проверка HTTPS",url:"https://www.gstatic.com/generate_204",codes:["204"]},
    chatgpt: {label:"ChatGPT",url:"https://chatgpt.com/robots.txt",codes:["200"],slowMs:1500,recoveryMs:1000},
    claude: {label:"Claude",url:"https://claude.ai/robots.txt",codes:["200"],slowMs:2000,recoveryMs:1200},
    youtube: {label:"YouTube",url:"https://www.youtube.com/robots.txt",codes:["200"],slowMs:2000,recoveryMs:1200},
    telegram: {label:"Telegram",url:"https://t.me/",codes:["200","301","302","303","307","308"],slowMs:2000,recoveryMs:1200},
  },
};
export const BEZ_RECOMMENDATIONS_PATH = "/etc/vpn-panel/bez-recommendations.json";
const publicHost = z.string().max(253).regex(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:[.][a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/)
  .refine(host => !/^[0-9.]+$/.test(host) && !/[.](local|lan|localhost)$/.test(host), "public domain required");
const groupId = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/);
const reservedTags = new Set(["bez-de","bez-all","bez-api","bez-block"]);
const routingTag = groupId.refine(tag => tag.startsWith("bez-") && !reservedTags.has(tag)
  && !/^bez-(canary|dns|control|site|custom|heal|group)-/.test(tag), "reserved or invalid routing tag");
const selectionSchema = z.object({
  mode:z.enum(["adaptive","sticky"]),affinity:z.literal("egress-ip"),allowSystem:z.boolean().optional().default(false),
}).strict();
function validEgressIpFilter(value: string): boolean {
  const parts=value.split("/"), address=parts[0], family=isIP(address);
  if(parts.length>2 || !family || address.includes("%"))return false;
  if(parts.length===1)return true;
  if(!/^[0-9]{1,3}$/.test(parts[1]))return false;
  const prefix=Number(parts[1]);
  if(prefix>(family===4?32:128))return false;
  return family!==6 || prefix>=96 || !new URL("http://["+address+"]/").hostname.startsWith("[::ffff:");
}
const egressGuardSchema = z.object({
  denyCountries:z.array(z.string().trim().toUpperCase().regex(/^[A-Z]{2}$/)).max(249)
    .refine(countries=>new Set(countries).size===countries.length,"duplicate country"),
  denyIps:z.array(z.string().trim().refine(validEgressIpFilter,"invalid egress IP/CIDR")).max(256)
    .refine(ips=>new Set(ips).size===ips.length,"duplicate egress IP/CIDR").optional(),
  unknown:z.literal("block"),
}).strict();
const groupSchema = z.object({
  id:groupId,name:z.string().min(1).max(80).refine(name=>name.trim().length>0,"group name must not be blank"),
  domains:z.array(publicHost).min(1).max(128),
  country:z.enum(["auto","us","de","fi"]),strategy:z.enum(["leastping","maxspeed"]),
  enabled:z.boolean().default(true),routingTag:routingTag.optional(),
  maxLatencyMs:z.number().positive().max(60000).nullable().optional().default(null),
  minSpeedMbps:z.number().positive().max(100000).nullable().optional().default(null),
  check:z.enum(["neutral","chatgpt","claude","youtube","telegram"]).optional(),
  selection:selectionSchema.nullable().optional(),egressGuard:egressGuardSchema.nullable().optional(),
}).strict();
const revisionSchema = z.string().regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}[.][0-9]{1,9}$/);
const sitesSchema = z.record(publicHost,z.enum(["proxy","direct"]));
export const bezPublicationSchema = z.object({
  schema:z.literal(2),revision:revisionSchema,sites:sitesSchema,groups:z.array(groupSchema).max(26),
}).strict().superRefine((value,ctx)=>{
  if(Object.keys(value.sites).length>1000)ctx.addIssue({code:"custom",message:"too many sites"});
  const ids=new Set<string>(), domains=new Set<string>(), tags=new Set<string>();
  for(const group of value.groups) {
    const tag=group.routingTag ?? "bez-user-"+group.id;
    if(ids.has(group.id))ctx.addIssue({code:"custom",message:"duplicate group ID"});
    if(tags.has(tag))ctx.addIssue({code:"custom",message:"duplicate routing tag"});
    ids.add(group.id); tags.add(tag);
    for(const host of group.domains) {
      if(domains.has(host))ctx.addIssue({code:"custom",message:"duplicate group domain"});
      domains.add(host);
    }
  }
});
export type BezPublication = z.infer<typeof bezPublicationSchema>;
export type BezGroup = BezPublication["groups"][number];

const legacyAiSchema = z.object({
  country:z.enum(["auto","us"]),maxLatencyMs:z.number().int().min(1).max(60000),minSpeedMbps:z.number().min(0).max(10000),
}).strict();
const legacyPublicationSchema = z.object({
  schema:z.literal(1),revision:revisionSchema,sites:sitesSchema,groups:z.array(groupSchema).max(26),ai:legacyAiSchema,
}).strict();

/** Read-only compatibility boundary for installed pre-schema2 clients. */
export function legacyBezPublication(publication: BezPublication) {
  if(publication.groups.some(group=>group.enabled && group.egressGuard))
    throw new Error("egress guard requires a schema 2 client");
  const preset=publication.groups.find(group=>group.id==="bez-ai-us");
  const ai=legacyAiSchema.parse({
    country:preset?.country==="us"?"us":"auto",
    maxLatencyMs:Math.max(1,Math.round(preset?.maxLatencyMs ?? 60000)),minSpeedMbps:Math.min(preset?.minSpeedMbps ?? 0,10000),
  });
  const groups=publication.groups.filter(group=>/^[a-f0-9]{12}$/.test(group.id) && group.enabled
    && (!group.routingTag || group.routingTag==="bez-user-"+group.id))
    .map(({enabled:_enabled,routingTag:_routingTag,selection:_selection,egressGuard:_egressGuard,...group})=>({...group,...(group.check==="claude"?{check:"neutral" as const}:{})}));
  return {schema:1 as const,revision:publication.revision,sites:publication.sites,groups,ai};
}

/** Old server publications are migrated once at the format boundary. */
export function parseBezPublication(input: unknown): BezPublication {
  if((input as {schema?:unknown})?.schema!==1)return bezPublicationSchema.parse(input);
  const old=legacyPublicationSchema.parse(input);
  const groups=bezDefaultGroups.map(group=>group.id==="bez-ai-us"?{...group,...old.ai,minSpeedMbps:old.ai.minSpeedMbps || null}:group);
  const oldIds=new Set(old.groups.map(group=>group.id));
  return bezPublicationSchema.parse({schema:2,revision:old.revision,sites:old.sites,
    groups:[...groups.filter(group=>!oldIds.has(group.id)).map(group=>({...group,domains:group.domains.filter(host=>!old.groups.some(item=>item.domains.includes(host)))})).filter(group=>group.domains.length),...old.groups]});
}
export function embeddedBezPublication(): BezPublication {
  const {revision,sites,groups}=bezRecommendedPolicy;
  return bezPublicationSchema.parse({schema:2,revision,sites,groups});
}
export async function loadBezPublication(file=process.env.VPN_PANEL_BEZ_RECOMMENDATIONS_PATH || BEZ_RECOMMENDATIONS_PATH): Promise<BezPublication> {
  try {
    const body=await readFile(file,"utf8");
    if(Buffer.byteLength(body)>256*1024)throw new Error("Bez recommendations too large");
    const result=parseBezPublication(JSON.parse(body));
    const revisionKey=(revision:string)=>[revision.split(".")[0],Number(revision.split(".")[1])] as const;
    const [date,n]=revisionKey(result.revision), [baseDate,baseN]=revisionKey(bezRecommendedPolicy.revision);
    if(date<baseDate || (date===baseDate&&n<baseN))throw new Error("Bez recommendation revision predates embedded policy");
    if(result.revision===bezRecommendedPolicy.revision && JSON.stringify(result)!==JSON.stringify(embeddedBezPublication()))
      throw new Error("Bez recommendation content changed without a revision increment");
    return result;
  } catch(error) {
    if((error as NodeJS.ErrnoException).code==="ENOENT")return embeddedBezPublication();
    throw error;
  }
}

export const macosRecommendedPolicyPython = String.raw`BEZ_RECOMMENDED_POLICY = json.loads(${JSON.stringify(JSON.stringify(bezRecommendedPolicy))})

import copy
import re
import math
import ipaddress

# Only the packaged recovery controller consumes this old lookup. Derive it
# from ordinary group/check data; normal installed control is native Rust.
BEZ_RECOMMENDED_POLICY["builtinGroups"]={}
for _group in BEZ_RECOMMENDED_POLICY["groups"]:
    _check=_group.get("check","neutral")
    _probe=BEZ_RECOMMENDED_POLICY["probeProfiles"][_check]
    BEZ_RECOMMENDED_POLICY["builtinGroups"][_group.get("routingTag","bez-user-"+_group["id"])]={
        "check":_check,
        "reachUrl":"https://api.openai.com/v1/models" if _check=="chatgpt" else _probe["url"],
        "reachCodes":["401"] if _check=="chatgpt" else _probe["codes"]}
for _tag in ("bez-de","bez-all"):
    BEZ_RECOMMENDED_POLICY["builtinGroups"][_tag]={"reachUrl":"https://t.me/","reachCodes":["200","301","302","303","307","308"]}

def bez_publication_revision(value):
    if not isinstance(value,str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[.][0-9]{1,9}",value):
        raise ValueError("Некорректная ревизия рекомендаций")
    date,number=value.rsplit(".",1)
    return date,int(number)

def bez_egress_ip_valid(value):
    if not isinstance(value,str):return False
    parts=value.strip().split("/")
    if len(parts)>2 or "%" in parts[0]:return False
    try:address=ipaddress.ip_address(parts[0])
    except ValueError:return False
    if len(parts)==1:return True
    if not re.fullmatch(r"[0-9]{1,3}",parts[1]):return False
    prefix=int(parts[1])
    if prefix>address.max_prefixlen:return False
    return address.version!=6 or address.ipv4_mapped is None or prefix>=96

def bez_publication_validate(data):
    if not isinstance(data,dict) or type(data.get("schema")) is not int or data["schema"] not in (1,2):
        raise ValueError("Несовместимый формат рекомендаций")
    expected={"schema","revision","sites","groups"} | ({"ai"} if data["schema"]==1 else set())
    if set(data)!=expected:
        raise ValueError("Несовместимый формат рекомендаций")
    bez_publication_revision(data["revision"])
    def host(value):
        return isinstance(value,str) and len(value)<=253 and not re.fullmatch(r"[0-9.]+",value) and not value.endswith((".local",".lan",".localhost")) and bool(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:[.][a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+",value))
    def number(value,low,high):
        return type(value) in (int,float) and math.isfinite(value) and low<=value<=high
    sites,groups=data["sites"],data["groups"]
    if not isinstance(sites,dict) or len(sites)>1000 or any(not host(k) or v not in ("proxy","direct") for k,v in sites.items()):
        raise ValueError("Некорректные рекомендуемые сайты")
    if not isinstance(groups,list) or len(groups)>26:
        raise ValueError("Некорректные рекомендуемые группы")
    ids,domains,tags=set(),set(),set()
    required={"id","name","domains","country","strategy"}
    optional={"check","enabled","routingTag","maxLatencyMs","minSpeedMbps","selection","egressGuard"}
    for g in groups:
        if not isinstance(g,dict) or not required<=set(g) or set(g)-required-optional:
            raise ValueError("Некорректные поля группы")
        if not isinstance(g["id"],str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}",g["id"]) or g["id"] in ids:
            raise ValueError("Повторный или неверный ID")
        ids.add(g["id"])
        tag=g.get("routingTag","bez-user-"+g["id"])
        if tag in tags or ("routingTag" in g and (not isinstance(tag,str) or not re.fullmatch(r"bez-[A-Za-z0-9_-]{1,60}",tag) or tag in ("bez-de","bez-all","bez-api","bez-block") or re.match(r"bez-(canary|dns|control|site|custom|heal|group)-",tag))):
            raise ValueError("Повторный или зарезервированный маршрут группы")
        tags.add(tag)
        if type(g.get("enabled",True)) is not bool:
            raise ValueError("Некорректное состояние группы")
        if not isinstance(g["name"],str) or not 1<=len(g["name"].strip())<=80 or not isinstance(g["domains"],list) or not 1<=len(g["domains"])<=128:
            raise ValueError("Некорректная группа")
        for domain in g["domains"]:
            if not host(domain) or domain in domains:
                raise ValueError("Повторный или неверный домен")
            domains.add(domain)
        if g["country"] not in ("auto","us","de","fi") or g["strategy"] not in ("leastping","maxspeed") or g.get("check","neutral") not in BEZ_RECOMMENDED_POLICY["probeProfiles"]:
            raise ValueError("Некорректное предпочтение")
        selection=g.get("selection")
        if selection is not None and (not isinstance(selection,dict) or not {"mode","affinity"}<=set(selection) or set(selection)-{"mode","affinity","allowSystem"} or selection["mode"] not in ("adaptive","sticky") or selection["affinity"]!="egress-ip" or ("allowSystem" in selection and not isinstance(selection["allowSystem"],bool))):
            raise ValueError("Некорректный выбор маршрута")
        guard=g.get("egressGuard")
        if guard is not None:
            if not isinstance(guard,dict) or not {"denyCountries","unknown"}<=set(guard) or set(guard)-{"denyCountries","denyIps","unknown"} or guard["unknown"]!="block" or not isinstance(guard["denyCountries"],list) or len(guard["denyCountries"])>249:
                raise ValueError("Некорректный запрет стран")
            if any(not isinstance(country,str) or not re.fullmatch(r"[A-Z]{2}",country) for country in guard["denyCountries"]) or len(set(guard["denyCountries"]))!=len(guard["denyCountries"]):
                raise ValueError("Некорректные страны выхода")
            ips=guard.get("denyIps",[])
            if not isinstance(ips,list) or len(ips)>256 or any(not bez_egress_ip_valid(ip) for ip in ips) or len({ip.strip() for ip in ips})!=len(ips):
                raise ValueError("Некорректный или повторный IP/CIDR выхода")
            if g.get("enabled",True):
                raise ValueError("This recovery controller cannot enforce egress guards; use native Bez")
        for field,maximum in (("maxLatencyMs",60000),("minSpeedMbps",100000)):
            if g.get(field) is not None and (not number(g[field],0,maximum) or g[field]<=0):
                raise ValueError("Некорректный порог")
    if data["schema"]==1:
        ai=data["ai"]
        if not isinstance(ai,dict) or set(ai)!={"country","maxLatencyMs","minSpeedMbps"} or ai["country"] not in ("auto","us") or type(ai["maxLatencyMs"]) is not int or not number(ai["maxLatencyMs"],1,60000) or not number(ai["minSpeedMbps"],0,10000):
            raise ValueError("Некорректные старые рекомендации")
        migrated=copy.deepcopy(BEZ_RECOMMENDED_POLICY["groups"])
        for group in migrated:
            if group["id"]=="bez-ai-us":group.update({**ai,"minSpeedMbps":ai["minSpeedMbps"] or None})
        old_ids={g["id"] for g in groups}
        claimed={host for group in groups for host in group["domains"]}
        migrated=[{**g,"domains":[host for host in g["domains"] if host not in claimed]} for g in migrated if g["id"] not in old_ids]
        return bez_publication_validate({"schema":2,"revision":data["revision"],"sites":sites,"groups":[g for g in migrated if g["domains"]]+groups})
    return copy.deepcopy(data)

def bez_policy_defaults(directory=None):
    embedded=bez_publication_validate({"schema":2,**{k:BEZ_RECOMMENDED_POLICY[k] for k in ("revision","sites","groups")}})
    if directory is None:return embedded
    try:
        cached=bez_publication_validate(json.loads((directory/"recommended-policy.json").read_text(encoding="utf-8")))
    except FileNotFoundError:
        return embedded
    return cached if bez_publication_revision(cached["revision"])>=bez_publication_revision(embedded["revision"]) else embedded

def bez_prepare_policy_update(directory,response):
    new=bez_publication_validate(response)
    old=bez_policy_defaults(directory)
    if bez_publication_revision(new["revision"])<bez_publication_revision(old["revision"]):
        return None,"none"
    if new["revision"]==old["revision"]:
        if new!=old:
            raise ValueError("Содержание рекомендаций изменилось без новой ревизии")
        return None,"none"
    raw=bez_policy_local(directory)
    before=bez_policy_merge(old,raw)
    after=bez_policy_merge(new,raw)
    return new,bez_policy_refresh_kind(before,after)

def bez_policy_base(directory=None):
    p=bez_policy_defaults(directory)
    return copy.deepcopy({"sites":p["sites"],"groups":p["groups"]})

def bez_policy_refresh_kind(old,new):
    def routes(value):
        return {g["id"]:(g["country"],g.get("enabled",True),g.get("routingTag"),sorted(g["domains"])) for g in value["groups"]}
    def domains(value):
        return {d for g in value["groups"] for d in g["domains"]}
    if old["sites"]!=new["sites"] or domains(old)!=domains(new):return "sites"
    if routes(old)!=routes(new):return "routes"
    return "none"

def bez_policy_overlay(raw):
    if not isinstance(raw,dict):
        raise ValueError("invalid policy")
    if raw.get("schema")==2:
        if not isinstance(raw.get("siteOverrides"),dict) or not isinstance(raw.get("groupOverrides"),dict):
            raise ValueError("invalid overrides")
        return copy.deepcopy(raw)
    if not isinstance(raw.get("sites"),dict) or not isinstance(raw.get("groups"),list):
        raise ValueError("invalid legacy policy")
    return {"schema":2,"siteOverrides":copy.deepcopy(raw["sites"]),
            "groupOverrides":{g["id"]:{"owned":True,"values":copy.deepcopy(g)} for g in raw["groups"]}}

def bez_policy_merge(base,raw):
    state=bez_policy_overlay(raw)
    sites=copy.deepcopy(base["sites"])
    groups={g["id"]:copy.deepcopy(g) for g in base["groups"]}
    for host,value in state["siteOverrides"].items():
        if value is None: sites.pop(host,None)
        else: sites[host]=value
    for key,entry in state["groupOverrides"].items():
        if entry is None or entry.get("deleted") is True: groups.pop(key,None)
        elif entry.get("owned"): groups[key]={**copy.deepcopy(entry["values"]),"id":key}
        elif key in groups: groups[key].update({k:copy.deepcopy(v) for k,v in entry["values"].items() if k!="id"})
    # On an upstream addition, a local claim of an exact domain wins. A
    # conflicting inherited membership is suppressed, not copied to disk.
    claimed=set()
    local=[]
    for key,g in groups.items():
        entry=state["groupOverrides"].get(key)
        if entry and (entry.get("owned") or "domains" in entry["values"]):
            local.append(key);claimed.update(g.get("domains",[]))
    for key,g in groups.items():
        if key not in local:
            g["domains"]=[d for d in g.get("domains",[]) if d not in claimed]
    return {"sites":sites,"groups":[g for g in groups.values() if g.get("domains")]}

def bez_policy_edit(base,raw,previous,desired):
    state=bez_policy_overlay(raw)
    sites,groups=state["siteOverrides"],state["groupOverrides"]
    for host in previous["sites"].keys() | desired["sites"].keys():
        before,after=previous["sites"].get(host),desired["sites"].get(host)
        if before==after:continue
        if host in base["sites"]:
            if after==base["sites"][host]:sites.pop(host,None)
            else:sites[host]=after
        elif after is None:sites.pop(host,None)
        else:sites[host]=after
    old={g["id"]:g for g in previous["groups"]}
    new={g["id"]:g for g in desired["groups"]}
    defaults={g["id"]:g for g in base["groups"]}
    for key in dict.fromkeys([*old,*new]):
        before,after=old.get(key),new.get(key)
        if before==after:continue
        default=defaults.get(key)
        if after is None:
            groups[key]={"owned":True,"deleted":True,"values":copy.deepcopy(before)}
            continue
        existing=groups.get(key)
        if default is None or (existing and existing.get("owned")):
            groups[key]={"owned":True,"values":copy.deepcopy(after)}
            continue
        fields=copy.deepcopy(existing["values"]) if existing else {}
        for field,value in after.items():
            if field=="id" or (before is not None and field in before and before[field]==value):continue
            if field in default and default[field]==value:fields.pop(field,None)
            else:fields[field]=copy.deepcopy(value)
        if fields:groups[key]={"owned":False,"values":fields}
        else:groups.pop(key,None)
    return state

def bez_policy_local(directory):
    try:return json.loads((directory/"site-routing.json").read_text(encoding="utf-8"))
    except FileNotFoundError:return {"schema":2,"siteOverrides":{},"groupOverrides":{}}
`;

export const macosRecommendationSyncShell = String.raw`
recommended_policy_sync() (
  [[ $# == 0 ]] || return 2
  installed || { echo "bez: клиент не установлен" >&2; return 1; }
  if bundle_mode; then
    echo "bez: офлайн-конфигурация; рекомендации сохранены"
    return 0
  fi
  local stage cache="$APP_DIR/recommended-policy.json" pending="$APP_DIR/recommended-policy.pending" kind moved=0
  stage="$(mktemp -d "$APP_DIR/.recommended-policy.XXXXXXXX")" || return 1
  cleanup() {
    local rc="$?"
    trap - EXIT HUP INT TERM
    if (( rc != 0 && moved )); then
      if [[ -f "$stage/previous" ]]; then mv -f "$stage/previous" "$cache" || rc=1
      else rm -f "$cache" || rc=1; fi
      # Mark a possible interrupted apply for a future reconciliation.
      if [[ "$kind" == sites || "$kind" == routes ]]; then
        if routes_refresh_bez "$kind"; then rm -f "$pending"
        else echo "bez: не удалось подтвердить восстановление прежних правил" >&2; fi
      else
        rm -f "$pending"
      fi
    fi
    rm -rf "$stage"
    return "$rc"
  }
  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM
  # An interrupted prior apply must be reconciled before accepting another.
  if [[ -e "$pending" ]]; then
    routes_refresh_bez sites || return 1
    rm -f "$pending" || return 1
  fi
  chmod 700 "$stage"
  printf 'header = "Authorization: Bearer %s"\n' "$CONFIG_TOKEN" > "$stage/auth"
  chmod 600 "$stage/auth"
  panel_curl --proto '=https' --config "$stage/auth" -fsS --connect-timeout 8 --max-time 15 --max-filesize 1048576 "$BASE_URL/api/user/client-policy?schema=2" -o "$stage/response" || return 1
  kind="$("$BEZ_PYTHON" - "$APP_DIR" "$stage/response" "$stage/next" <<'BEZ_RECOMMENDATIONS'
import json,sys,os
from pathlib import Path
${macosRecommendedPolicyPython}
directory,response,stage=map(Path,sys.argv[1:4])
try:
    body=json.loads(response.read_text(encoding="utf-8"))
    # Backward-compatible with a panel that does not yet publish this field.
    if "bezRecommendations" not in body:
        print("none")
        sys.exit(0)
    new,kind=bez_prepare_policy_update(directory,body["bezRecommendations"])
    if new is not None:
        with os.fdopen(os.open(stage,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),"w") as stream:
            json.dump(new,stream,ensure_ascii=False)
    print(kind)
except (OSError,ValueError,TypeError,KeyError) as error:
    print(str(error),file=sys.stderr)
    sys.exit(1)
BEZ_RECOMMENDATIONS
)" || return 1
  case "$kind" in none|sites|routes) ;; *) return 1 ;; esac
  if [[ ! -f "$stage/next" ]]; then echo "bez: рекомендации актуальны"; return 0; fi
  if [[ -f "$cache" ]]; then cp -p "$cache" "$stage/previous" || return 1; fi
  if [[ "$kind" != none ]]; then (umask 077; touch "$pending") || return 1; fi
  moved=1
  mv -f "$stage/next" "$cache" || return 1
  if [[ "$kind" != none ]]; then routes_refresh_bez "$kind" || return 1; fi
  rm -f "$pending" || return 1
  moved=0
  echo "bez: рекомендации обновлены; личные настройки сохранены"
)
`;
