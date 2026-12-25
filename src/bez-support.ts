import type { FastifyInstance } from "fastify";
import type { DbPool } from "./db.js";
import { z } from "zod";
import { createHash, randomUUID } from "node:crypto";
import { accountFromRequest } from "./auth.js";
import { bearerToken, accountIdForClientToken } from "./client-token.js";
import { escapeHtml } from "./html.js";

import { BEZ_SUPPORT, BEZ_SUPPORT_ACTION_IDS, supportActionsFor } from "./bez-support-contract.js";
import { BEZ_CLIENT_VERSION } from "./bez-version.js";
const actions=BEZ_SUPPORT_ACTION_IDS;
const actionSchema = z.enum(actions);
const keySchema = z.string().regex(/^[a-f0-9]{64}$/);
const accountSchema = z.string().regex(/^[1-9][0-9]{0,18}$/);
const receiptSchema = z.object({id:z.string().uuid(),result:z.enum(["applied","accepted","failed","declined"])}).strict();
const connectionModes = ["local","http","socks","vpn","smart-dns","off","global","unknown"] as const;
/** The client names a failure only by these codes, never by a site or an address. */
const problemCodes = ["no-internet","no-exit","chosen-exit","path","engine","mode-failed"] as const;
export const deviceStateSchema = z.object({
  platform:z.enum(["macos","windows","linux"]),
  arch:z.enum(["arm64","x64"]).optional(),
  lastError:z.object({code:z.enum(problemCodes),mode:z.enum(connectionModes),at:z.string().datetime()}).strict().optional(),
  version:z.string().regex(/^\d+(?:\.\d+){1,3}$/),
  running:z.boolean(),
  profile:z.enum(["smart","all","ru","custom","full","except-ru","unknown"]),
  connection:z.enum(connectionModes),
  strategy:z.enum(["leastping","maxspeed","balanced","manual","unknown"]).optional(),
  activeRoutes:z.array(z.object({group:z.string().regex(/^[a-zA-Z0-9_.-]{1,96}$/),endpoint:z.string().regex(/^[a-zA-Z0-9_.-]{1,96}$/)}).strict()).max(24).optional(),
  diagnostics:z.object({status:z.enum(["healthy","degraded","unavailable","error","unknown","disabled","stopped","manual"]),lastCheck:z.string().datetime().nullable()}).strict().optional(),
}).strict();
export const supportPollSchema = z.object({
  deviceKey:keySchema,
  installation:z.string().uuid(),
  consentUntil:z.string().datetime(),
  state:deviceStateSchema,
  receipt:receiptSchema.optional(),
}).strict();

export function supportDeviceId(key:string):string {
  return createHash("sha256").update(key).digest("hex");
}
const maxSessionMs = 3600000;

export function registerBezSupportRoutes(app:FastifyInstance, deps:{pool:DbPool;baseUrl:string}):void {
  const origin = new URL(deps.baseUrl).origin;
  app.post("/api/user/bez-device-status", {bodyLimit:8192}, async(request,reply)=>{
    reply.header("cache-control","no-store");
    const parsed=z.object({installation:z.string().uuid(),state:deviceStateSchema}).strict().safeParse(request.body);
    if(!parsed.success) return reply.code(400).send({error:"invalid status"});
    const token=bearerToken(request.headers);
    const accountId=token && await accountIdForClientToken(deps.pool,token);
    if(!accountId) return reply.code(401).send({error:"unauthorized"});
    await deps.pool.query(`
      insert into bez_device_status(account_id,installation,state,last_seen)
      values($1,$2,$3,now())
      on conflict(account_id,installation) do update set state=excluded.state,last_seen=now()
      where bez_device_status.last_seen<now()-interval '15 seconds'
    `,[accountId,parsed.data.installation,JSON.stringify(parsed.data.state)]);
    return reply.code(202).send({ok:true});
  });
  app.post("/api/user/bez-support/revoke", {bodyLimit:1024}, async(request,reply)=>{
    reply.header("cache-control","no-store");
    const parsed=z.object({deviceKey:keySchema,installation:z.string().uuid()}).strict().safeParse(request.body);
    if(!parsed.success) return reply.code(400).send({error:"invalid revoke"});
    const token=bearerToken(request.headers);
    const accountId=token && await accountIdForClientToken(deps.pool,token);
    if(!accountId) return reply.code(401).send({error:"unauthorized"});
    await deps.pool.query(`
      with revoked as (
        update bez_support_devices set consent_until=now(),lease_until=now()
        where account_id=$1 and device_id=$2 and installation=$3
        returning account_id,device_id
      )
      update bez_support_requests r set result='declined',finished_at=now()
      from revoked d where r.account_id=d.account_id and r.device_id=d.device_id
        and r.claimed_at is null and r.finished_at is null
    `,[accountId,supportDeviceId(parsed.data.deviceKey),parsed.data.installation]);
    return reply.code(202).send({ok:true});
  });
  app.post("/api/user/bez-support/poll", {bodyLimit:4096}, async (request,reply)=>{
    reply.header("cache-control","no-store");
    const token=bearerToken(request.headers);
    const accountId=token && await accountIdForClientToken(deps.pool,token);
    if (!accountId) return reply.code(401).send({error:"unauthorized"});
    const parsed=supportPollSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({error:"invalid support request"});
    const data=parsed.data, now=Date.now(), until=Date.parse(data.consentUntil);
    if (!Number.isFinite(until) || until<=now || until-now>maxSessionMs+60000)
      return reply.code(403).send({error:"local support consent expired"});
    const device=supportDeviceId(data.deviceKey);
    // Each local enable generates a fresh private key. The server cannot create
    // consent or renew a lease by itself; it can only respond to that client.
    const admitted=await deps.pool.query(`
      insert into bez_support_devices(account_id,device_id,installation,device_state,consent_until,lease_until,last_seen)
      values($1,$2,$3,$4,$5,least($5::timestamptz,now()+interval '90 seconds'),now())
      on conflict(account_id,device_id) do update set
        device_state=excluded.device_state, last_seen=now(),
        lease_until=least(bez_support_devices.consent_until, excluded.lease_until)
      where bez_support_devices.installation=excluded.installation
        and bez_support_devices.consent_until>now()
    `,[accountId,device,data.installation,JSON.stringify(data.state),data.consentUntil]);
    if(!admitted.rowCount) return reply.code(403).send({error:"support session revoked or installation mismatch"});
    if(data.receipt) await deps.pool.query(`
      update bez_support_requests set result=$4, finished_at=now()
      where account_id=$1 and device_id=$2 and id=$3 and claimed_at is not null and finished_at is null
    `,[accountId,device,data.receipt.id,data.receipt.result]);
    const claim=await deps.pool.query<{id:string;action:string;expires_at:Date}>(`
      update bez_support_requests set claimed_at=now()
      where id=(select r.id from bez_support_requests r
        join bez_support_devices d on d.account_id=r.account_id and d.device_id=r.device_id
        where r.account_id=$1 and r.device_id=$2 and d.installation=$3
          and d.lease_until>now() and d.consent_until>now()
          and r.claimed_at is null and r.expires_at>now()
        order by r.created_at limit 1 for update of r skip locked)
        and claimed_at is null
      returning id::text,action,expires_at
    `,[accountId,device,data.installation]);
    const row=claim.rows[0];
    return {request:row?{id:row.id,action:row.action,expiresAt:new Date(row.expires_at).toISOString()}:null};
  });
  app.post("/api/admin/users/:id/bez-support/:device", {bodyLimit:1024},async(request,reply)=>{
    reply.header("cache-control","no-store");
    if(request.headers.origin!==origin) return reply.code(403).send("Origin rejected");
    const admin=await accountFromRequest(deps.pool,request);
    if(admin?.role!=="admin") return reply.code(403).send("Admin required");
    const params=z.object({id:accountSchema,device:keySchema}).safeParse(request.params);
    const body=z.object({action:actionSchema}).strict().safeParse(request.body);
    if(!params.success||!body.success) return reply.code(400).send("Invalid action");
    const {id,device}=params.data;
    const client=await deps.pool.connect();
    let inserted;
    try {
      await client.query("begin");
      await client.query("select 1 from bez_support_devices where account_id=$1 and device_id=$2 for update",[id,device]);
      inserted=await client.query(`
      insert into bez_support_requests(id,account_id,device_id,admin_id,action,expires_at)
      select $1,d.account_id,d.device_id,$4,$5,least(d.consent_until,now()+interval '120 seconds')
      from bez_support_devices d join accounts a on a.id=d.account_id
      where d.account_id=$2 and d.device_id=$3 and a.enabled
        and d.consent_until>now() and d.lease_until>now()
        and (d.device_state->>'platform'='macos' or $5 = any($6::text[]))
        and not exists(select 1 from bez_support_requests r
          where r.account_id=d.account_id and r.device_id=d.device_id and r.finished_at is null and r.expires_at>now())
      on conflict do nothing returning id
    `,[randomUUID(),id,device,admin.id,body.data.action,supportActionsFor("windows")]);
      await client.query("commit");
    } catch(error) { await client.query("rollback"); throw error; }
    finally { client.release(); }
    if(!inserted?.rowCount) return reply.code(409).send("Device not consenting, offline, or a request is already pending");
    return reply.redirect("/admin/users/"+id);
  });
}

export async function getBezDeviceReports(pool:DbPool,accountId:string){
  const reports=await pool.query(`
    select installation::text,checked_at,strategy,samples
    from bez_endpoint_reports where account_id=$1 order by checked_at desc limit 20
  `,[accountId]);
  const devices=await pool.query(`
    select installation::text,state,last_seen,last_seen>now()-interval '5 minutes' as online
    from bez_device_status where account_id=$1 and last_seen>now()-interval '30 days'
    order by last_seen desc limit 20
  `,[accountId]);
  const support=await pool.query(`
    select d.device_id,d.installation::text,d.device_state,d.last_seen,d.consent_until,
           d.lease_until>now() and d.consent_until>now() as available,
           (select jsonb_build_object('action',r.action,'result',r.result,'claimed',r.claimed_at is not null,
             'expired',r.expires_at<=now(),'createdAt',r.created_at)
             from bez_support_requests r where r.account_id=d.account_id and r.device_id=d.device_id
             order by r.created_at desc limit 1) as last_request
    from bez_support_devices d where d.account_id=$1 and d.last_seen>now()-interval '7 days'
    order by d.last_seen desc limit 20
  `,[accountId]);
  return {reports:reports.rows,devices:devices.rows,support:support.rows};
}

const deviceText = {
  ru: {
    architecture: {arm64:"ARM64",x64:"x64"}, platform: {macos:"macOS",windows:"Windows",linux:"Linux"},
    version: "Версия", outdated: "отстаёт, вышла", seen: "Последняя связь", error: "Последняя ошибка", noError: "Ошибок не было", noErrorReports: "Об ошибках эта версия не сообщает", mode: "режим",
    problems: {
      "no-internet":"не было интернета","no-exit":"серверы VPN не отвечали","chosen-exit":"выбранный сервер не отвечал",
      path:"сайты через этот режим не открывались",engine:"служба VPN не запустилась","mode-failed":"режим не включился",
    },
    time: (value: Date) => value.toLocaleString("ru-RU",{timeZone:"Europe/Moscow",dateStyle:"short",timeStyle:"short"})+" МСК",
  },
  en: {
    architecture: {arm64:"ARM64",x64:"x64"}, platform: {macos:"macOS",windows:"Windows",linux:"Linux"},
    version: "Version", outdated: "outdated, latest is", seen: "Last seen", error: "Last error", noError: "No errors", noErrorReports: "This version does not report errors", mode: "mode",
    problems: {
      "no-internet":"there was no internet","no-exit":"VPN servers did not answer","chosen-exit":"the chosen server did not answer",
      path:"sites did not open in this mode",engine:"the VPN service did not start","mode-failed":"the mode did not switch on",
    },
    time: (value: Date) => value.toISOString().slice(0,16).replace("T"," ")+" UTC",
  },
} as const;

/** True when the first dotted version is lower than the second. */
export function olderVersion(installed: string, latest: string): boolean {
  const parts = (value: string) => value.split(".").map(Number);
  const [left, right] = [parts(installed), parts(latest)];
  const index = [0,1,2,3].find(position => (left[position] ?? 0) !== (right[position] ?? 0));
  return index !== undefined && (left[index] ?? 0) < (right[index] ?? 0);
}

/** What a person reads about one device: its system, version, last contact and last failure. */
export function deviceSummary(state: z.infer<typeof deviceStateSchema>, lastSeen: Date, locale: "ru"|"en", latest: string) {
  const text = deviceText[locale];
  return {
    system: [text.platform[state.platform], ...(state.arch ? [text.architecture[state.arch]] : [])].join(" "),
    version: text.version+" "+state.version+(olderVersion(state.version,latest) ? " ("+text.outdated+" "+latest+")" : ""),
    seen: text.seen+": "+text.time(lastSeen),
    error: state.lastError
      ? text.error+": "+text.problems[state.lastError.code]+", "+text.mode+" "+state.lastError.mode+", "+text.time(new Date(state.lastError.at))
      // A client that names its processor also reports failures; older ones report neither.
      : state.arch ? text.noError : text.noErrorReports,
  };
}

export type BezDeviceReports = Awaited<ReturnType<typeof getBezDeviceReports>>;
export function bezDeviceReportsCard(accountId:string,data?:BezDeviceReports,locale:"ru"|"en"="ru"):string {
  if(!data) return "";
  const text = locale === "en" ? {
    noMeasurement: "not measured", running: "Xray running", stopped: "Xray stopped",
    recentHeartbeat: "Recent heartbeat", stale: "No recent data",
    strategy: "Strategy", diagnostics: "Diagnostics", device: "Device",
    route: "Group / route", latency: "Latency", speed: "Speed", response: "Response",
    milliseconds: "ms", megabits: "Mbps", yes: "Yes", no: "No",
    send: "Send action", supportUntil: "Remote support allowed until", supportUnavailable: "Remote support unavailable",
    lastAction: "Last action", expired: "expired, result unknown", claimed: "accepted by client", pending: "pending",
    title: "BezVPN diagnostics and support",
    introduction: "Results of recent local checks, not browsing history. The last report time does not indicate that a device is online.",
    noDevices: "No recent device status.", noReports: "No reports yet, or telemetry is disabled.",
    supportTitle: "Remote support", supportConsent: "Requires local consent from the device owner. Only built-in BezVPN operations are allowed.",
    noSessions: "No active support sessions.",
  } : {
    noMeasurement: "нет замера", running: "Xray запущен", stopped: "Xray остановлен",
    recentHeartbeat: "Недавний heartbeat", stale: "Нет свежих данных",
    strategy: "Стратегия", diagnostics: "Диагностика", device: "Устройство",
    route: "Группа / маршрут", latency: "Задержка", speed: "Скорость", response: "Ответ",
    milliseconds: "мс", megabits: "Мбит/с", yes: "Да", no: "Нет",
    send: "Отправить действие", supportUntil: "Удалённая помощь разрешена до", supportUnavailable: "Удалённая помощь недоступна",
    lastAction: "Последнее действие", expired: "истекло, результат неизвестен", claimed: "принято клиентом", pending: "ожидает",
    title: "Диагностика и помощь BezVPN",
    introduction: "Данные последних локальных проверок, не история сайтов. Время последнего отчёта не является признаком онлайн.",
    noDevices: "Нет свежего статуса устройств.", noReports: "Отчётов пока нет или телеметрия выключена.",
    supportTitle: "Удалённая помощь", supportConsent: "Только с локального согласия владельца устройства. Разрешены штатные операции BezVPN.",
    noSessions: "Нет активных сеансов помощи.",
  };
  const englishActions: Record<keyof typeof BEZ_SUPPORT,string> = {
  "check": "Check routes",
  "repair": "Set up automatically",
  "update": "Update configuration",
  "connection-http": "Global HTTP",
  "connection-socks": "Global SOCKS",
  "connection-smart-dns": "Smart DNS",
  "connection-vpn": "VPN",
  "profile-smart": "Smart profile",
  "profile-full": "Full profile",
  "auto-speed": "Auto Speed",
  "auto-ping": "Auto Ping",
  "auto-balanced": "Auto"
};
  const esc=(v:unknown)=>escapeHtml(String(v??""));
  const fmt=(v:unknown,unit:string)=>typeof v==="number"&&Number.isFinite(v)?esc(v.toFixed(1))+" "+unit:text.noMeasurement;
  const devicesHtml=data.devices.map(row=>{
    const state=deviceStateSchema.safeParse(row.state);
    if(!state.success)return "";
    const d=state.data, summary=deviceSummary(d,new Date(row.last_seen),locale,BEZ_CLIENT_VERSION);
    return '<div class="link-item"><strong>'+esc(summary.system)+' · '+esc(String(row.installation).slice(0,8))+'</strong>'+
      '<p>'+esc(summary.version)+' · '+esc(d.profile)+' / '+esc(d.connection)+' · '+(d.running?text.running:text.stopped)+'</p>'+
      '<p>'+(row.online?text.recentHeartbeat:text.stale)+' · '+esc(summary.seen)+'</p>'+
      '<p>'+esc(summary.error)+'</p>'+
      '<p>'+text.strategy+': '+esc(d.strategy||"unknown")+' · '+text.diagnostics+': '+esc(d.diagnostics?.status||"unknown")+'</p>'+
      (d.activeRoutes||[]).map(route=>'<div>'+esc(route.group)+': '+esc(route.endpoint)+'</div>').join("")+'</div>';
  }).join("");
  const reportHtml=data.reports.map(row=>{
    const samples=Array.isArray(row.samples)?row.samples:[];
    return '<div class="link-item"><strong>'+text.device+' '+esc(String(row.installation).slice(0,8))+'</strong><p>'+esc(new Date(row.checked_at).toISOString())+' · '+esc(row.strategy)+'</p>'+
      '<table><thead><tr><th>'+text.route+'</th><th>'+text.latency+'</th><th>'+text.speed+'</th><th>'+text.response+'</th></tr></thead><tbody>'+
      samples.slice(0,128).map((s:any)=>'<tr><td>'+esc(s.group)+' / '+esc(s.endpoint)+'</td><td>'+fmt(s.latencyMs,text.milliseconds)+'</td><td>'+fmt(s.speedMbps,text.megabits)+'</td><td>'+(s.reachable===true?text.yes:text.no)+'</td></tr>').join("")+
      '</tbody></table></div>';
  }).join("");
  const supportHtml=data.support.map(row=>{
    const state=deviceStateSchema.safeParse(row.device_state);
    const s=state.success?state.data:null;
    const last=row.last_request;
    const form=row.available===true&&/^[a-f0-9]{64}$/.test(row.device_id)&&accountSchema.safeParse(accountId).success?
      '<form method="post" action="/api/admin/users/'+esc(accountId)+'/bez-support/'+esc(row.device_id)+'"><select name="action">'+(s&&s.platform!=="linux"?supportActionsFor(s.platform):[]).map(a=>'<option value="'+a+'">'+esc(locale === "en" ? englishActions[a] : BEZ_SUPPORT[a].label)+'</option>').join("")+'</select> <button class="btn btn-primary btn-sm" type="submit">'+text.send+'</button></form>':'';
    return '<div class="link-item"><strong>'+text.device+' '+esc(String(row.installation).slice(0,8))+'</strong><p>'+esc(s?.platform)+' · '+esc(s?.version)+' · '+esc(s?.profile)+' / '+esc(s?.connection)+'</p><p>'+
      (row.available===true?text.supportUntil+' '+esc(new Date(row.consent_until).toISOString()):text.supportUnavailable)+'</p>'+
      (last?'<p>'+text.lastAction+': '+esc(last.action)+' · '+esc(last.result||(last.expired?text.expired:last.claimed?text.claimed:text.pending))+'</p>':'')+form+'</div>';
  }).join("");
  return '<div class="card"><div class="card-header"><h3>'+text.title+'</h3></div><p>'+text.introduction+'</p>'+
    (devicesHtml||'<p>'+text.noDevices+'</p>')+(reportHtml||'<p>'+text.noReports+'</p>')+'<h4>'+text.supportTitle+'</h4><p>'+text.supportConsent+'</p>'+
    (supportHtml||'<p>'+text.noSessions+'</p>')+'</div>';
}
