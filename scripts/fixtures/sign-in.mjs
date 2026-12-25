// "Sign in on the site" from the button of the client to its servers, then the
// extension for closed sites, both in a real Chrome. The panel and the installed client are the real programs; only
// the profile of the site is made here, and nothing leaves this machine.
// Protects: the password is typed only on the site, who has just typed it is
// asked nothing more, and a link from any other page still asks first; the
// extension that the client lays out loads in Chrome and really hears the client.
// Started by ../test-sign-in.sh: pg_virtualenv node sign-in.mjs PANEL FOLDER CHROME,
// where FOLDER has the key and the certificate of the site.
import { execFileSync, spawn } from "node:child_process";
import { scryptSync } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";

const [panelProgram, work, chrome] = process.argv.slice(2);
const { env } = process;
if (!env.PGSYSCONFDIR?.includes("pg_virtualenv.")) throw Error("run it with pg_virtualenv");
const saved = path.join(env.HOME, ".local/share/bezvpn/native-client.json");
const port = 8443, host = `vpn.localhost:${port}`, site = `https://${host}`, client = "http://127.0.0.1:28110";
const token = "DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL", password = "right password";
const check = (fact, told) => { if (!fact) throw Error(told); console.log("ok:", told); };
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
async function until(told, seconds, ask) {
  let last;
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(200)) {
    try { const answer = await ask(); if (answer) { console.log("ok:", told); return answer; } }
    catch (error) { last = error; }
  }
  throw Error(`${told}: not in ${seconds} s${last ? `, ${last.message}` : ""}`);
}
function start(name, program, args, extra = {}, pipes = []) {
  const log = fs.openSync(path.join(work, `${name}.log`), "w");
  return spawn(program, args, { stdio: ["ignore", log, log, ...pipes], env: { ...env, ...extra } });
}
const heard = name => { try { return fs.readFileSync(path.join(work, `${name}.log`), "utf8"); } catch { return ""; } };
const sql = text => execFileSync("psql", ["-XAtq", "-v", "ON_ERROR_STOP=1", "-c", text], { encoding: "utf8" }).trim();

function database() {
  const invites = /BEZ_INVITES_SQL = `(.+?)`/s.exec(fs.readFileSync(new URL("../../src/bez-invites.ts", import.meta.url), "utf8"))[1];
  const salt = "a".repeat(32), hash = scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString("hex");
  sql(`create table accounts(id bigint primary key,login text,password_hash text,role text,enabled boolean,display_name text default 'Demo',created_at timestamptz default now());
    insert into accounts values(1,'friend','scrypt$${salt}$${hash}','user',true);
    create table sessions(id text primary key,account_id bigint references accounts,expires_at timestamptz);
    create table vpn_clients(id bigint,account_id bigint,enabled boolean);
    insert into vpn_clients values(1,1,true);
    create table smart_dns_clients(account_id bigint,client_id text,enabled boolean);
    create table subscription_tokens(client_id bigint,token text,enabled boolean,created_at timestamptz,last_used_at timestamptz);
    insert into subscription_tokens values(1,'${token}',true,now(),null);
    ${invites}`);
}
function panel() {
  const { PGUSER, PGPASSWORD, PGPORT } = env;
  return start("panel", panelProgram, [work, "0", site], {
    BEZ_PANEL_DATABASE_URL: `postgres://${PGUSER}:${encodeURIComponent(PGPASSWORD)}@127.0.0.1:${PGPORT}/postgres`,
    BEZ_DESKTOP_INSTALLERS_DIR: work, BEZ_BOOTSTRAP_DIR: work, BEZ_CLIENT_VERSION: "1.5.0",
  });
}
// In front of the panel, as nginx is: HTTPS, and the profile from the other part
// of the server.
async function front(address) {
  const loopback = { listen: "127.0.0.1" };
  const profile = { log: { loglevel: "warning" },
    inbounds: [{ tag: "socks", ...loopback, port: 10808, protocol: "socks", settings: { auth: "noauth" } },
      { tag: "http", ...loopback, port: 10809, protocol: "http", settings: {} },
      { tag: "bez-api", ...loopback, port: 28111, protocol: "dokodemo-door", settings: { address: "127.0.0.1" } }],
    api: { tag: "bez-api", services: ["RoutingService"] },
    outbounds: [{ tag: "direct", protocol: "freedom", settings: {} }, { tag: "block", protocol: "blackhole", settings: {} }],
    routing: { domainStrategy: "AsIs", balancers: [], rules: [{ type: "field", inboundTag: ["bez-api"], outboundTag: "bez-api" }] } };
  const own = { "/api/user/client-xray-config": profile, "/api/user/client-policy": { schema: 2, bezRecommendations: null } };
  const [name, panelPort] = address.split(":"), asked = [];
  https.createServer({ key: fs.readFileSync(`${work}/site.key`), cert: fs.readFileSync(`${work}/site.pem`) }, (request, response) => {
    const { pathname } = new URL(request.url, site);
    asked.push(`${request.method} ${pathname}`);
    if (own[pathname]) {
      const allowed = request.headers.authorization === `Bearer ${token}`;
      return response.writeHead(allowed ? 200 : 401, { "content-type": "application/json" }).end(JSON.stringify(allowed ? own[pathname] : {}));
    }
    const onward = http.request({ host: name, port: panelPort, method: request.method, path: request.url, headers: request.headers }, answer => {
      response.writeHead(answer.statusCode, answer.headers);
      answer.pipe(response);
    });
    onward.on("error", () => response.writeHead(502).end());
    request.pipe(onward);
  }).listen(port, "127.0.0.1");
  return asked;
}

// Chrome without a library: one tab over the two pipes of its debugging protocol,
// since only those may load an extension.
function startChrome() {
  const profile = path.join(work, "chrome"), told = path.join(env.HOME, ".config/google-chrome/NativeMessagingHosts");
  // A profile that is debugged cannot be the ordinary one, so it is led to the
  // place where the client has told Chrome about itself.
  for (const folder of [told, profile]) fs.mkdirSync(folder, { recursive: true });
  fs.symlinkSync(told, path.join(profile, "NativeMessagingHosts"));
  return start("chrome", chrome, ["--headless=new", "--no-sandbox", "--no-first-run", "--ignore-certificate-errors",
    // Chrome treats a site of the Internet that leads to this computer otherwise
    // than two pages of one computer.
    `--ip-address-space-overrides=127.0.0.1:${port}=public`,
    "--remote-debugging-pipe", "--enable-unsafe-extension-debugging", `--user-data-dir=${profile}`, "about:blank"], {}, ["pipe", "pipe"]);
}
async function browser(child) {
  const [, , , toChrome, fromChrome] = child.stdio, waiting = new Map(), questions = [];
  let last = 0, tab, rest = "";
  const call = (method, params = {}, sessionId = undefined) => new Promise((resolve, reject) => {
    waiting.set(++last, { resolve, reject });
    toChrome.write(`${JSON.stringify({ id: last, method, params, sessionId })}\0`);
  });
  const send = (method, params) => call(method, params, tab);
  child.on("exit", () => waiting.forEach(({ reject }) => reject(Error("Chrome is gone"))));
  toChrome.on("error", () => {});
  fromChrome.setEncoding("utf8").on("data", text => {
    const messages = (rest + text).split("\0");
    rest = messages.pop();
    for (const { id, result, error, method, params } of messages.map(message => JSON.parse(message))) {
      if (method === "Page.javascriptDialogOpening") {
        questions.push(params.message);
        send("Page.handleJavaScriptDialog", { accept: true });
      }
      const wait = waiting.get(id);
      waiting.delete(id);
      if (error) wait?.reject(Error(error.message)); else wait?.resolve(result);
    }
  });
  const { targetInfos } = await call("Target.getTargets");
  const { targetId } = targetInfos.find(target => target.type === "page") ?? await call("Target.createTarget", { url: "about:blank" });
  tab = (await call("Target.attachToTarget", { targetId, flatten: true })).sessionId;
  await send("Page.enable");
  const ask = async expression => {
    const { result, exceptionDetails } = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true, userGesture: true });
    if (exceptionDetails) throw Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  };
  return { questions, ask, load: folder => call("Extensions.loadUnpacked", { path: folder }), open: url => send("Page.navigate", { url }), picture: async name => {
    const { data } = await send("Page.captureScreenshot");
    fs.writeFileSync(path.join(work, `${name}.png`), Buffer.from(data, "base64"));
  } };
}
const shown = selector => `Boolean(document.querySelector(${JSON.stringify(selector)})?.checkVisibility())`;
const press = selector => `document.querySelector(${JSON.stringify(selector)}).click()`;
const type = (selector, text) => `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(text)}`;

database();
const running = [panel(), startChrome()];
try {
  const asked = await front(await until("the panel answers", 20, () => /^127\.0\.0\.1:\d+$/m.exec(heard("panel"))?.[0]));
  const account = () => JSON.parse(fs.readFileSync(saved, "utf8"));
  check((await fetch(client)).ok && !fs.existsSync(saved), "the client is installed and knows no site");

  const browserState = async () => (await (await fetch(`${client}/api/v1/state`)).json()).browserRecovery;
  const { ask, open, load, questions, picture } = await browser(running[1]);
  const notice = () => ask(`document.getElementById("source-notice").textContent`);
  const signIn = word => ask(`${type("[name=login]", "friend")}; ${type("[name=password]", word)}; ${press("[type=submit]")}`);
  await open(`${client}/#sources`);
  await until("the client offers to sign in on the site", 15, () => ask(shown("#site-login-form")));
  await picture("1-client");
  check(!await ask(`Boolean(document.querySelector("[type=password]"))`), "the client asks for no password");
  await ask(`${type("#site-login-site", host)}; ${press("#site-login-form [type=submit]")}`);
  await until("the site asks for the login", 15, () => ask(`location.origin === ${JSON.stringify(site)} && ${shown("[name=password]")}`));
  await picture("2-site");
  await signIn("wrong");
  await until("a wrong password is told in words", 15, () => ask(`document.body.innerText.includes("Логин или пароль не подошли")`));
  await signIn(password);
  await until("the client is back and has the subscription", 40, async () => account().configToken === token && await ask(`location.origin === ${JSON.stringify(client)}`));
  console.log(await until("the page tells it", 15, notice));
  await picture("3-back");
  check(!questions.length, `nothing more was asked ${questions}`);
  check(!await ask(`location.hash.includes("join")`), "the link does not stay in the address");
  check(sql("select count(*) from bez_invites where used_at is not null") === "1", "one link was made and used");

  await open(`${site}/connect`);
  await until("who comes by themselves is asked on the site", 15, () => ask(shown("#connect")));
  await ask(press("#connect"));
  await until("and once more in the client, with the name of the site", 15, () => questions.some(question => question.includes(host)));
  await until("the client answers that it is connected", 20, async () => (await notice()).includes("уже подключён"));
  check(account().configToken === token, "the subscription is the same");
  check(asked.includes("GET /api/user/client-xray-config"), "the servers came from the site");
  console.log("Signed in through a real browser");

  const extension = () => ask(`${shown("#browser-recovery-section")} && document.getElementById("browser-registration-status").textContent`);
  await open(`${client}/#browser-recovery-section`);
  await until("the client offers its extension", 20, async () => await extension() === "Расширение не установлено" && ask(`!document.getElementById("browser-link").disabled`));
  await ask(press("#browser-link"));
  await until("the files alone are not called an installed extension", 20, async () => String(await extension()).startsWith("Осталось добавить"));
  const { folder } = await browserState();
  const manifest = path.join(env.HOME, ".config/google-chrome/NativeMessagingHosts/com.bezrabotnyi.bez.recovery.json");
  const { id } = await load(folder), { allowed_origins: allowed } = JSON.parse(fs.readFileSync(manifest, "utf8"));
  check(allowed.includes(`chrome-extension://${id}/`), "Chrome loads the folder as the extension that the client expects");
  await until("the extension has spoken to the client, and the page tells it", 40, async () => await extension() === "Расширение работает");
  await ask(`document.getElementById("browser-recovery-section").scrollIntoView()`);
  await picture("4-extension");
} catch (error) {
  console.error("FAILED:", error.message);
  const known = await fetch("http://127.0.0.1:28110/api/v1/state").then(answer => answer.json()).catch(String);
  console.error("--- the client says about Chrome\n", JSON.stringify(known.browserRecovery ?? known).slice(0, 3000));
  for (const name of ["panel", "chrome"]) console.error(`--- ${name}\n${heard(name).slice(-3000)}`);
  process.exitCode = 1;
} finally {
  for (const child of running) child.kill();
  process.exit();
}
