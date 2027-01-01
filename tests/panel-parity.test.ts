// Synthetic HTTP answers captured once from e98a5657, before retiring Fastify.
// Only the greeting and unordered neighbours are normalized (see ask and settled).
// The two native Smart DNS answers also include the intended cross-region failover candidates.
import { checkCatalog } from "./service-catalog-admin.test.js";
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createServer, type AddressInfo } from "node:net";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { parse as parseYaml } from "yaml";
import { postgresAvailable, withPostgres } from "./fixtures/isolated-postgres.js";

const binary = process.env.BEZ_PANEL_BINARY;
const base = "https://panel.example.test", key = "machine-key-of-the-fixture", uuid = "11111111-2222-4333-8444-555555555555";
const freePort = async () => {
  const server = createServer().listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;
  await new Promise(resolve => server.close(resolve));
  return port;
};
const reality = { public_key: "a".repeat(43), short_id: "0123abcd" };
const node = (id: string, kind: string, address: string, port: number, rest: object = {}) =>
  ({ id, label: `🇩🇪 ${id}`, kind, address, port, public_catalog: true, sni: address, ...rest });
const query = (type: string, host: string, rest: object = {}) =>
  ({ query: { type, security: "tls", sni: host, host, path: "/way", fp: "firefox", ...rest } });
/** One server of every kind and role that the panel knows. */
const nodes = [
  node("smart-de-relay", "vless-reality", "smart.runet.example.com", 443, { ...reality, relay_entry: true, exit_vps_id: "vpn2", sni: "ya.ru" }),
  node("full-de-relay", "vless-reality", "full.runet.example.com", 444, { ...reality, relay_entry: true, exit_vps_id: "vpn2", sni: "ya.ru" }),
  node("smart-us-relay", "vless-reality", "runet.example.com", 445, { ...reality, relay_entry: true, exit_vps_id: "vusa", flow: "xtls-rprx-vision" }),
  node("full-us-relay", "vless-reality", "runet.example.com", 446, { ...reality, relay_entry: true, exit_vps_id: "vusa", label: "США & <полный>" }),
  node("fi-helsinki-relay", "vless-reality", "fi-vpn.example.com", 447, { ...reality, relay_entry: true, exit_vps_id: "finland" }),
  node("smart-de-relay-mobile", "vless-reality", "smart.runet.example.com", 8443, { ...reality, relay_entry: true }),
  node("de-hysteria2", "hysteria2", "192.0.2.16", 24444, { exit_vps_id: "vpn2" }),
  node("us-hysteria2", "hysteria2", "192.0.2.10", 24443, { exit_vps_id: "vusa" }),
  node("de-httpupgrade", "vless-httpupgrade", "vpn2.example.com", 443, { ...query("httpupgrade", "vpn2.example.com"), subscription_pinned: true }),
  node("us-reality", "vless-reality", "vusa.example.com", 23443, { ...reality, subscription_pinned: true, exit_vps_id: "vusa" }),
  node("de-cdn", "vless-ws", "cdn.example.net", 443, { ...query("ws", "cdn.example.net"), subscription_pinned: true }),
  node("us-cdn", "vless-ws", "us-cdn.example.net", 443, query("ws", "us-cdn.example.net", { alpn: "http/1.1" })),
  node("de-xhttp-h2", "vless-xhttp", "vpn2.example.com", 8444, query("xhttp", "vpn2.example.com", { alpn: "h2", mode: "auto" })),
  node("de-grpc", "vless-grpc", "vpn2.example.com", 8445, query("grpc", "vpn2.example.com", { serviceName: "way" })),
  node("fi-direct", "vless-reality", "192.0.2.16", 448, { ...reality, public_catalog: false }),
];

/** Where two answers part, one line for a place. */
function apart(before: unknown, after: unknown, at = ""): string[] {
  if (JSON.stringify(before) === JSON.stringify(after)) return [];
  const inside = (value: unknown): value is object => typeof value === "object" && value !== null;
  if (inside(before) && inside(after) && Array.isArray(before) === Array.isArray(after)) {
    const [a, b] = [before, after] as Record<string, unknown>[];
    return [...new Set([...Object.keys(a!), ...Object.keys(b!)])].flatMap(name => apart(a![name], b![name], `${at}.${name}`));
  }
  const short = (value: unknown) => (JSON.stringify(value) ?? "nothing").slice(0, 260);
  return [`${at}: ${short(before)} -> ${short(after)}`];
}
/** Neighbours with one destination may stand in any order. */
function settled(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(settled);
  if (typeof value !== "object" || value === null) return value;
  const rules = (value as { rules?: unknown }).rules;
  if (Array.isArray(rules) && rules.some(rule => rule?.ruleTag)) {
    const runs: { to: string; names: string[] }[] = [];
    for (const { ruleTag, domain, ...rest } of rules) {
      const to = JSON.stringify([rest, String(ruleTag ?? "").replace(/\d+$/, ""), !domain]), last = runs.at(-1);
      if (last?.to === to && domain) last.names.push(...domain); else runs.push({ to, names: [...domain ?? []] });
    }
    return { ...value, rules: runs.map(run => ({ ...run, names: run.names.sort() })) };
  }
  return Object.fromEntries(Object.entries(value).map(([name, inner]) => [name, settled(inner)]));
}
/** A text of any format as data, a wrapped one unwrapped. */
function readable(text: string): unknown {
  try { return settled(JSON.parse(text)); } catch { /* not JSON */ }
  if (text.includes("Clash.Meta")) return { notes: text.split("\n").filter(line => line.startsWith("#")), settings: parseYaml(text) };
  if (/^[A-Za-z0-9+/=]{40,}$/.test(text)) return readable(Buffer.from(text, "base64").toString());
  if (text.startsWith("<?xml")) return text.replace(/>\s+</g, "><").trim();
  return text.split("\n").map(line => line.startsWith("happ://routing/onadd/") ? JSON.parse(Buffer.from(line.slice(21), "base64").toString()) : line);
}

async function until(ready: () => Promise<boolean>, child: ChildProcess, log: () => string) {
  for (let left = 120; left; left--) {
    if (child.exitCode !== null) break;
    if (await ready().catch(() => false)) return;
    await new Promise(resolve => setTimeout(resolve, 125));
  }
  throw new Error(`a server did not start\n${log()}`);
}

test("Rust HTTP subscriptions, authenticated client routes and catalog forms", { skip: !binary || !postgresAvailable, timeout: 90000 }, async () => {
  const folder = await mkdtemp(path.join(tmpdir(), "panel-parity-")), children: ChildProcess[] = [];
  const infra = JSON.parse(await readFile("config/infrastructure.example.json", "utf8"));
  infra.app.publicBaseUrl = base; infra.app.happProviderCode = "provider";
  infra.routing.controlDirectCidrs = ["203.0.113.7/32"]; infra.routing.subscriptionDirectDomains = ["example.test"];
  infra.catalog.additionalDeclaredExits = [{ id: "else", publicIp: "203.0.113.99", countryCode: "SE" }];
  await writeFile(path.join(folder, "ru-domains.json"), JSON.stringify({ domains: ["domain:ru.example.test"] }));
  const secure = { server_configs: { "regional-relays": {}, ru: {}, de: {}, us: {}, fi: {} }, defaults: { fingerprint: "firefox", flow: "xtls-rprx-vision", sni: "ya.ru" }, nodes, happ: { provider_code: "provider" } };
  await writeFile(path.join(folder, "infra.json"), JSON.stringify(infra), { mode: 0o600 });
  await writeFile(path.join(folder, "secure.json"), JSON.stringify(secure), { mode: 0o600 });
  process.env.VPN_PANEL_INFRA_CONFIG = path.join(folder, "infra.json");
  const { DEFAULT_SMART_DNS_POLICY } = await import("../src/smart-dns-policy.js");
  await writeFile(path.join(folder, "policy.json"), JSON.stringify(DEFAULT_SMART_DNS_POLICY));
  try {
    await withPostgres(async pool => { try {
      // The panel's own tool makes the tables and takes the servers from the secure file.
      const address = pool.options as { host: string; port: number; user: string; database: string };
      const url = `postgres://${address.user}@${address.host}:${address.port}/${address.database}`;
      const migrate = () => {
        const done = spawnSync(path.join(path.dirname(path.resolve(binary!)), "bp-data"), ["migrate"], {
          encoding: "utf8", timeout: 30000, env: { PATH: process.env.PATH, HOME: folder, DATABASE_URL: url, BEZ_PANEL_DATABASE_URL: url,
            VPN_PANEL_INFRA_CONFIG: path.join(folder, "infra.json"), VPN_PANEL_SECURE_CONFIG: path.join(folder, "secure.json") },
        });
        assert.equal(done.status, 0, done.stderr);
      };
      migrate();
      await pool.query(`insert into accounts(id,login,display_name,password_hash,role,routing_enabled) values (50,'first','Имя','none','user',false),(51,'second','Second','none','user',true)`);
      await pool.query(`update accounts set endpoint_scope='working' where id=51`);
      await pool.query(`insert into vpn_clients(id,account_id,xray_uuid) values (60,50,$1),(61,51,'99999999-2222-4333-8444-555555555555')`, [uuid]);
      await pool.query(`insert into subscription_tokens(client_id,token) values (60,'token-first'),(61,'token-second')`);
      await pool.query(`insert into smart_dns_clients(account_id,client_id) values (50,'First_DNS')`);
      // Again: the servers are given to the accounts that are there now.
      migrate();
      await pool.query(`insert into accounts(id,login,display_name,password_hash,role) values (52,'fixture-admin','Admin','none','admin')`);
      await pool.query(`insert into sessions(id,account_id,expires_at) values ('fixture',52,now()+interval '5 minutes')`);
      await pool.query(`insert into happ_installs(account_id,install_code) values (50,'fixture-install')`);
      const catalogFile = path.join(folder, "catalog.json");
      const shared = {
        PATH: process.env.PATH, HOME: folder, VPN_PANEL_INFRA_CONFIG: path.join(folder, "infra.json"), VPN_PANEL_SECURE_CONFIG: path.join(folder, "secure.json"),
        VPN_PANEL_HEALTH_API_KEY: key, MACOS_CONFIG_TOKEN: key, VPN_PANEL_SMART_DNS_POLICY: path.join(folder, "policy.json"),
        VPN_PANEL_SERVICE_CATALOG: catalogFile,
        VPN_PANEL_BEZ_RECOMMENDATIONS_PATH: path.join(folder, "recommendations.json"),
      };
      const start = (program: string, args: string[], env: object) => {
        const child = spawn(program, args, { env: { ...shared, ...env }, stdio: ["ignore", "pipe", "pipe"] });
        let text = ""; for (const stream of [child.stdout, child.stderr]) stream.on("data", part => { text = (text + part).slice(-6000); });
        children.push(child); return { child, log: () => text };
      };
      const newPort = await freePort();
      const expected = JSON.parse(await readFile("tests/fixtures/panel-http.json", "utf8"));
      const answers = (at: number) => async () => (await fetch(`http://127.0.0.1:${at}/sub/token-first/plain`, { signal: AbortSignal.timeout(3000) })).status === 200;
      const newer = start(path.resolve(binary!), [folder, String(newPort), base], { BEZ_PANEL_DATABASE_URL: url, BEZ_BOOTSTRAP_DIR: folder, BEZ_CLIENT_VERSION: "1.5.0", BEZ_DESKTOP_INSTALLERS_DIR: folder });
      await until(answers(newPort), newer.child, newer.log);
      // An ID is drawn at the first question; these two are drawn already.
      await pool.query(`insert into shared_policies(account_id,id) values (50,'F1RST0000001'),(51,'SEC0ND000002')`);

      // The servers are in the database now. What the checks saw of them decides their order.
      for (const [index, id] of nodes.map(item => item.id).entries()) {
        if (index % 5 === 4) continue;
        await pool.query(`insert into endpoint_health(endpoint_id,latency_ms,pass_count,fail_count,checked_at) values ($1,$2,$3,$4,now()-$5::int*interval '1 minute')`,
          [id, 90 + index * 37 % 200, index % 3 ? 4 : 0, index % 3 ? index % 2 : 5, index === 7 ? 100000 : index]);
        for (let run = 0; run < 4; run++) for (const [type, stage, payload] of [
          ["endpoint_finished", null, { eligible: (index + run) % 4 !== 0 }],
          ["stage_finished", "telegram", { ok: true, latencyMs: 60 + (index * 53 + run * 7) % 240 }],
        ] as const) await pool.query(
          `insert into vpn_test_events(event_id,run_id,sequence,event_timestamp,event_type,profile,target_id,network_class,endpoint_id,stage,payload)
           values ($1,$2,$3,now()-interval '1 hour',$4,'fixture',$5,'home',$6,$7,$8)`,
          [`${id}-${run}-${type}`, `${id}-${run}`, stage ? 1 : 2, type, run % 2 ? "external-mac" : "lan-server44", id, stage, payload]);
      }

      const ask = async (at: number, question: string, headers: Record<string, string>) => {
        const reply = await fetch(`http://127.0.0.1:${at}${question}`, { headers, redirect: "manual", signal: AbortSignal.timeout(10000) });
        const text = await reply.text(), type = (reply.headers.get("content-type") ?? "").replace(/\s/g, "").toLowerCase().replace("json;charset=utf-8", "json");
        // A greeting is drawn anew for every answer; the rest is promised to the clients.
        const kept = [...reply.headers].filter(([name]) => !["date", "connection", "keep-alive", "content-length", "content-type", "transfer-encoding", "vary", "www-authenticate"].includes(name))
          .map(([name, value]) => [name, name === "announce" ? "a greeting" : value]);
        return { status: reply.status, type, headers: Object.fromEntries(kept), body: readable(text) };
      };
      const formats = ["plain", "v2ray", "happ", "happ-json", "happ-json?target=external-mac", "sing-box", "sing-box?mode=all", "clash", "clash?mode=all", "xray-json", "smart-dns.mobileconfig", "smart-dns.mobileconfig?mode=smart"];
      const client = ["client-policy", "client-policy?schema=2", "client-xray-config?mode=smart", "client-xray-config?mode=all", "client-xray-config?mode=ru", "client-xray-config"];
      const questions = ["token-first", "token-second", "no-such-token"].flatMap(token => [
        ...formats.map(format => [`/sub/${token}/${format}`, ""]), [`/api/user/macos-config?token=${token}`, ""],
        ...client.map(page => [`/api/user/${page}`, token])]) as [string, string][];
      const different: string[] = [];
      assert.equal(expected.length, questions.length);
      for (const [index, [question, token]] of questions.entries()) {
        const headers = { "user-agent": "Happ/3.0", "x-hwid": "device-one", ...token && { authorization: `Bearer ${token}` } };
        const [before, after] = [expected[index], await ask(newPort, question, headers)];
// Two equal refusals would prove nothing.
        if (`${question}${token}`.includes("token-first")) assert.equal(after.status, question.endsWith("xray-config") ? 400 : 200, question);
        const places = apart(before, after);
        if (places.length) different.push([`${question} ${token}: ${places.length}`, ...places.slice(0, Number(process.env.PARITY_PLACES ?? 12))].join("\n  "));
      }

      assert.equal(different.length, 0, `${different.length} of ${questions.length} answers differ\n\n${different.join("\n\n")}`);
      const origin = `http://127.0.0.1:${newPort}`;
      await checkCatalog(origin, catalogFile);
      const sub = (format: string) => fetch(`${origin}/sub/token-first/${format}`, { headers: { hwid: format } });
      for (const format of ["clash?mode=bad", "sing-box?mode=wrong", "happ-json?target=unknown"]) {
        assert.equal((await sub(format)).status, 400, format);
      }
      const valid = ["clash", "sing-box", "happ", "v2ray", "happ-json?target=external-wireless-android", "happ-json?target=lan-server44"];
      for (const format of valid) assert.equal((await sub(format)).status, 200, format);
      const devices = await pool.query(`select hwid from happ_hwids where account_id=50`);
      assert.deepEqual(devices.rows.map(row => row.hwid).sort(), [...valid].sort());
      await pool.query(`delete from client_profiles where client_id=60`);
      for (const format of ["clash", "sing-box"]) assert.equal((await sub(format)).status, 503, format);
    } finally {
      // The database waits for its clients to leave.
      for (const child of children) if (child.exitCode === null) { child.kill("SIGKILL"); await once(child, "exit"); }
    } });
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});
