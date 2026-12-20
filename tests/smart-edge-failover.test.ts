import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, mkdir, readFile, writeFile, rm, access, readdir } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { once } from "node:events";
import { plannerBinary } from "./helpers/bez-plan.ts";

const script = path.join(process.cwd(), "deploy/router/transparent-smart-edge/failover.sh");
const regions = { world: "125", fi: "126", us: "127", de: "128", ru: "130" };

const mock = String.raw`
import json, os, pathlib, sys
r = pathlib.Path(os.environ['FAILOVER_TEST_ROOT'])
command, *args = sys.argv[1:]
with (r/'calls').open('a') as f: f.write(json.dumps([command, *args])+'\n')
def load(p): return json.loads(p.read_text())
def cfg(package):
 p=r/'config'/package
 pending=r/(package+'.pending')
 return load(pending if pending.exists() else p)
if command=='date':
 if args==['+%s']:
  clock=r/'clock'; now=int(clock.read_text()) if clock.exists() else 1800000000
  clock.write_text(str(now+10)); print(now); sys.exit(0)
 os.execv('/bin/date',['date',*args])
if command=='probe':
 p=r/'egress' if len(args)>1 and args[1]=='egress' and (r/'egress').exists() else r/'health'
 sys.exit(0 if load(p)[args[0]] else 1)
if command=='nslookup':
 print((r/'dns-answer').read_text()); sys.exit(0)
if command=='nc': sys.exit(0)
if command=='curl':
 evidence=r/'tls-witness'
 if evidence.exists():
  print(evidence.read_text(),end=''); sys.exit(0)
 print('200',end=''); sys.exit(0)
if command=='uci':
 args=[a for a in args if a!='-q']
 op, *rest=args
 if op=='changes':
  if (r/(rest[0]+'.pending')).exists(): print('pending')
  sys.exit(0)
 if op in ('commit','revert'):
  pending=r/(rest[0]+'.pending')
  if pending.exists():
   if op=='commit': (r/'config'/rest[0]).write_text(pending.read_text())
   pending.unlink()
  sys.exit(0)
 key=rest[0].split('=',1)[0]; package=key.split('.',1)[0]
 c=cfg(package)
 if op=='get':
  if key not in c: sys.exit(1)
  print(c[key]); sys.exit(0)
 if op=='delete':
  if key not in c: sys.exit(1)
  del c[key]
 else: c[key]=rest[0].split('=',1)[1]
 (r/(package+'.pending')).write_text(json.dumps(c))
elif command=='ip':
 if 'show' in args: print((r/'route').read_text().strip())
 elif 'del' in args: (r/'route').write_text('')
 else:
  values=args[args.index('replace')+1:args.index('table')]
  if 'dev' not in values: values+=['dev','br-lan']
  (r/'route').write_text(' '.join(values)+'\n')
elif command=='fw4':
 fail=r/('fail-'+args[0])
 if fail.exists(): fail.unlink(); sys.exit(1)
elif command=='nft':
 c=cfg('firewall')
 print('dnat ip to '+c['firewall.vpn_panel_transparent_https.dest_ip']+':'+c['firewall.vpn_panel_transparent_https.dest_port'])
elif command=='dnsmasq': pass
else: sys.exit(2)
`;

async function fixture(t: { after: (fn: () => Promise<void>) => void }) {
  const root = await mkdtemp(path.join(os.tmpdir(), "smart-edge-failover-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const dir of ["bin", "config", "init.d"]) await mkdir(path.join(root, dir));
  const program = path.join(root, "mock.py");
  await writeFile(program, mock);
  for (const command of ["uci", "ip", "fw4", "nft", "probe", "dnsmasq", "curl", "nc", "nslookup", "date"]) {
    const destination = path.join(root, command === "dnsmasq" ? "init.d" : "bin", command);
    await writeFile(destination, `#!/bin/sh\nexec python3 "$FAILOVER_TEST_ROOT/mock.py" ${command} "$@"\n`, { mode: 0o700 });
  }
  const firewall: Record<string, string> = {
    "firewall.general_wan_https.dest_ip": "10.77.0.11",
    "firewall.general_wan_https.dest_port": "443",
  };
  function section(name: string, port: string) {
    firewall[`firewall.${name}`] = "redirect";
    firewall[`firewall.${name}.dest_ip`] = "10.77.0.12";
    firewall[`firewall.${name}.dest_port`] = port;
    firewall[`firewall.${name}.src_dip`] = "203.0.113.1";
    firewall[`firewall.${name}.src_dport`] = port;
  }
  for (const suffix of ["", "_return"]) section(`vpn_panel_transparent_https${suffix}`, "443");
  section("vpn_panel_public_smart_edge_https", "443");
  for (const [region, suffix] of Object.entries(regions)) {
    section(`vpn_panel_haos_${region}_proxy`, `3${suffix}`);
    section(`vpn_panel_haos_${region}_proxy_return`, `3${suffix}`);
    section(`vpn_panel_public_${region}_proxy`, `13${suffix}`);
  }
  const dhcp = { "dhcp.@dnsmasq[0].server": "10.77.0.12 10.77.0.40#2053", "dhcp.@dnsmasq[0].allservers": "1", "dhcp.@dnsmasq[0].noresolv": "1", "dhcp.@dnsmasq[0].rebind_protection": "1" };
  await writeFile(path.join(root, "config/firewall"), JSON.stringify(firewall));
  await writeFile(path.join(root, "config/dhcp"), JSON.stringify(dhcp));
  await writeFile(path.join(root, "route"), "default via 10.77.0.12 dev br-lan\n");
  async function health(primary: boolean, backup: boolean) {
    await writeFile(path.join(root, "health"), JSON.stringify({ primary, backup }));
  }
  await health(true, true);
  let probeCommand = `${root}/bin/probe`;
  let plannerCommand = plannerBinary();
  async function realProbes(answer: string) {
    probeCommand = "";
    await writeFile(path.join(root, "dns-answer"), answer);
  }
  function run(...args: string[]) {
    return spawnSync("sh", [script, ...args], { encoding: "utf8", env: {
      ...process.env,
      PATH: `${root}/bin:${process.env.PATH}`,
      FAILOVER_TEST_ROOT: root,
      SMART_EDGE_FAILOVER_CONFIG_DIR: `${root}/config`,
      SMART_EDGE_FAILOVER_INITD_DIR: `${root}/init.d`,
      SMART_EDGE_FAILOVER_STATE_DIR: `${root}/state`,
      SMART_EDGE_FAILOVER_BACKUP_ROOT: `${root}/backups`,
      SMART_EDGE_FAILOVER_PROBE_COMMAND: probeCommand,
      BEZ_PLAN_BIN: plannerCommand,
      BEZ_PLAN_ADAPTER: path.join(process.cwd(), "deploy/shared/bez-plan-adapter.sh"),
    } });
  }
  function success(...args: string[]) {
    const result = run(...args);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    return result.stdout;
  }
  async function read(name: string) { return JSON.parse(await readFile(path.join(root, name), "utf8")); }
  async function calls(): Promise<string[][]> { return (await readFile(path.join(root, "calls"), "utf8")).trim().split("\n").map((line) => JSON.parse(line)); }
  return { root, firewall, dhcp, run, success, health, realProbes, read, calls,
    planner(command: string) { plannerCommand = command; } };
}

test("failed active backup returns to measured primary after two rounds", async (t) => {
  const f = await fixture(t);
  f.success("--force", "backup");
  await f.health(true, false);
  f.success("--once");
  assert.match(f.success("--status"), /^active=backup\n/);
  f.success("--once");
  assert.match(f.success("--status"), /^active=primary\n/);
});

test("shared egress outage cannot accumulate backup to primary recovery", async (t) => {
  const f = await fixture(t);
  f.success("--force", "backup");
  await writeFile(path.join(f.root, "egress"), JSON.stringify({ primary: false, backup: false }));
  for (let i = 0; i < 13; i++) f.success("--once");
  assert.match(f.success("--status"), /^active=backup\n/);
});

test("async planner children do not inherit the Smart Edge cycle lock", async (t) => {
  const f = await fixture(t);
  const wrapped = path.join(f.root, "bin", "checked-planner");
  await writeFile(path.join(f.root, "real-planner"), plannerBinary());
  await writeFile(wrapped, String.raw`#!/bin/sh
if ( : >&9 ) 2>/dev/null; then probe=open; else probe=closed; fi
printf '%s
' "$probe" >> "$FAILOVER_TEST_ROOT/planner-lock-fds"
exec "$(cat "$FAILOVER_TEST_ROOT/real-planner")" "$@"
`, { mode: 0o700 });
  f.planner(wrapped);
  f.success("--once");
  const descriptors = (await readFile(path.join(f.root, "planner-lock-fds"), "utf8")).trim().split("\n");
  assert.ok(descriptors.length >= 1);
  assert.deepEqual(descriptors, descriptors.map(() => "closed"));
});

test("missing planner preserves routes and never falls back to shell policy", async (t) => {
  const f = await fixture(t);
  f.planner(path.join(f.root, "missing-planner"));
  assert.equal(f.run("--force", "backup").status, 1);
  assert.deepEqual(await f.read("config/firewall"), f.firewall);
});

test("failed planner state reservation withholds the switch", async (t) => {
  const f = await fixture(t);
  await mkdir(path.join(f.root, "state/planner.json"), { recursive: true });
  assert.equal(f.run("--force", "backup").status, 1);
  assert.deepEqual(await f.read("config/firewall"), f.firewall);
});

test("two failed primary cycles switch paths without DNS reload; twelve healthy cycles restore", async (t) => {
  const f = await fixture(t);
  await f.health(false, true);
  f.success("--once");
  assert.deepEqual(await f.read("config/firewall"), f.firewall);
  f.success("--once");
  const backup = await f.read("config/firewall");
  assert.equal(backup["firewall.vpn_panel_transparent_https.dest_port"], "2443");
  for (const [region, suffix] of Object.entries(regions)) {
    for (const ending of ["", "_return"]) {
      assert.equal(backup[`firewall.vpn_panel_haos_${region}_proxy${ending}.dest_ip`], "10.77.0.40");
      assert.equal(backup[`firewall.vpn_panel_haos_${region}_proxy${ending}.dest_port`], `23${suffix}`);
    }
    assert.equal(backup[`firewall.vpn_panel_public_${region}_proxy.dest_port`], `63${suffix}`);
  }
  assert.deepEqual(await f.read("config/dhcp"), f.dhcp);
  for (const [key, value] of Object.entries(f.firewall)) {
    if (!key.endsWith(".dest_ip") && !key.endsWith(".dest_port") || key.includes("general_wan")) assert.equal(backup[key], value);
  }
  await f.health(true, true);
  for (let i = 0; i < 11; i++) f.success("--once");
  assert.match(f.success("--status"), /^active=backup\n/);
  f.success("--once");
  assert.deepEqual(await f.read("config/firewall"), f.firewall);
  assert.deepEqual(await f.read("config/dhcp"), f.dhcp);
  const calls = await f.calls();
  assert.ok(!calls.some((c) => c[0] === "dnsmasq" || c.includes("restart") || c.includes("flush") || c.includes("conntrack")));
});

test("shared foreign outage does not trigger a gateway change", async (t) => {
  const f = await fixture(t);
  await f.health(true, true);
  await writeFile(path.join(f.root, "egress"), JSON.stringify({ primary: false, backup: false }));
  for (let i = 0; i < 3; i++) f.success("--once");
  assert.deepEqual(await f.read("config/firewall"), f.firewall);
  assert.ok(!(await f.calls()).some((c) => c[0] === "dnsmasq" || c.includes("reload")));
});

test("only primary egress failure selects the healthy backup", async (t) => {
  const f = await fixture(t);
  await f.health(true, true);
  await writeFile(path.join(f.root, "egress"), JSON.stringify({ primary: false, backup: true }));
  f.success("--once"); f.success("--once");
  assert.match(f.success("--status"), /^active=backup\n/);
  assert.deepEqual(await f.read("config/dhcp"), f.dhcp);
  assert.ok(!(await f.calls()).some((c) => c[0] === "dnsmasq"));
});

test("both gateways down preserves routing and does not reload anything", async (t) => {
  const f = await fixture(t);
  await f.health(false, false);
  f.success("--once"); f.success("--once"); f.success("--once");
  assert.deepEqual(await f.read("config/firewall"), f.firewall);
  assert.ok(!(await f.calls()).some((c) => c.includes("set") || c.includes("commit") || c.includes("reload")));
});

test("dry-run forced switch performs no config, state, lock or snapshot writes", async (t) => {
  const f = await fixture(t);
  f.success("--force", "backup", "--dry-run");
  assert.deepEqual(await f.read("config/firewall"), f.firewall);
  assert.deepEqual(await f.read("config/dhcp"), f.dhcp);
  await assert.rejects(access(path.join(f.root, "state")));
  await assert.rejects(access(path.join(f.root, "backups")));
  assert.ok(!(await f.calls()).some((c) => c.includes("set") || c.includes("delete") || c.includes("commit") || c.includes("reload")));
});

test("failed firewall reload rolls back config, DNS and table100 without changing active state", async (t) => {
  const f = await fixture(t);
  await writeFile(path.join(f.root, "fail-reload"), "1");
  assert.equal(f.run("--force", "backup").status, 1);
  assert.deepEqual(await f.read("config/firewall"), f.firewall);
  assert.deepEqual(await f.read("config/dhcp"), f.dhcp);
  assert.equal(await readFile(path.join(f.root, "route"), "utf8"), "default via 10.77.0.12 dev br-lan\n");
  assert.match(f.success("--status"), /^active=primary\n/);
  await assert.rejects(access(path.join(f.root, "state/state")));
});

test("force requires healthy target; existing UCI pending changes block mutation", async (t) => {
  const f = await fixture(t);
  await f.health(true, false);
  assert.equal(f.run("--force", "backup").status, 1);
  await f.health(true, true);
  await writeFile(path.join(f.root, "firewall.pending"), JSON.stringify(f.firewall));
  assert.equal(f.run("--force", "backup").status, 1);
  assert.deepEqual(await f.read("config/firewall"), f.firewall);
  assert.ok(!(await f.calls()).some((c) => c.includes("set") || c.includes("commit") || c.includes("revert")));
});

test("explicit restore recovers initial snapshot", async (t) => {
  const f = await fixture(t);
  f.success("--force", "backup");
  f.success("--restore", path.join(f.root, "backups/initial"));
  assert.deepEqual(await f.read("config/firewall"), f.firewall);
  assert.deepEqual(await f.read("config/dhcp"), f.dhcp);
  assert.match(f.success("--status"), /^active=primary\n/);
});

test("healthy unchanged target repairs recreated dynamic fields once, then avoids redundant reloads", async (t) => {
  const f = await fixture(t);
  f.success("--force", "backup");
  await f.health(false, true);
  const config = await f.read("config/firewall");
  config["firewall.vpn_panel_public_de_proxy.dest_ip"] = "10.77.0.12";
  config["firewall.vpn_panel_public_de_proxy.dest_port"] = "13128";
  await writeFile(path.join(f.root, "config/firewall"), JSON.stringify(config));
  f.success("--once");
  const repaired = await f.read("config/firewall");
  assert.equal(repaired["firewall.vpn_panel_public_de_proxy.dest_ip"], "10.77.0.40");
  assert.equal(repaired["firewall.vpn_panel_public_de_proxy.dest_port"], "63128");
  const reloads = (await f.calls()).filter((c) => c[0] === "fw4" && c[1] === "reload").length;
  f.success("--once");
  assert.equal((await f.calls()).filter((c) => c[0] === "fw4" && c[1] === "reload").length, reloads);
});

test("DNS health requires a real A answer even when the edge listener is reachable", async (t) => {
  const f = await fixture(t);
  const server = "Server:\t10.77.0.40:2053\nAddress:\t10.77.0.40:2053\n";
  await f.realProbes(`${server}\nName:\texample.com\nAddress: 104.20.23.154\n`);
  f.success("--force", "backup", "--dry-run");
  assert.ok((await f.calls()).some((call) => call[0] === "nc"));
  for (const failed of [server, ...["NXDOMAIN", "SERVFAIL", "REFUSED"].map((status) => `${server}\n** server can't find example.com: ${status}\n`)]) {
    await f.realProbes(failed);
    assert.equal(f.run("--force", "backup", "--dry-run").status, 1);
  }
  assert.deepEqual(await f.read("config/firewall"), f.firewall);
});

test("switches and restore preserve the independent Telegram route", async (t) => {
  const f = await fixture(t);
  const route = "default via 10.77.0.12 dev br-lan\n";
  f.success("--force", "backup");
  assert.equal(await readFile(path.join(f.root, "route"), "utf8"), route);
  const reloads = (await f.calls()).filter((c) => c[0] === "fw4" && c[1] === "reload").length;
  await f.health(false, true);
  f.success("--once");
  assert.equal((await f.calls()).filter((c) => c[0] === "fw4" && c[1] === "reload").length, reloads);
  f.success("--restore", path.join(f.root, "backups/initial"));
  assert.equal(await readFile(path.join(f.root, "route"), "utf8"), route);
});

test("status distinguishes checking from switching without reading staged UCI", async (t) => {
  const f = await fixture(t);
  await mkdir(path.join(f.root, "state"));
  const lock = path.join(f.root, "state/lock");
  await writeFile(lock, "");
  const owner = spawn("flock", ["-x", lock, "sh", "-c", "printf 'locked\\n'; exec cat"], {
    stdio: ["pipe", "pipe", "pipe"],
  });
  try {
    await once(owner.stdout!, "data");
    const staged = { ...f.firewall, "firewall.vpn_panel_transparent_https.dest_ip": "10.77.0.40" };
    await writeFile(path.join(f.root, "firewall.pending"), JSON.stringify(staged));
    await writeFile(path.join(f.root, "state/status"), "primary checking\n");
    assert.equal(f.success("--status"), "active=primary\nphase=checking\n");
    await writeFile(path.join(f.root, "state/status"), "primary switching\n");
    assert.equal(f.success("--status"), "active=transition\nphase=switching\nlast_active=primary\n");
    await assert.rejects(access(path.join(f.root, "calls")));
    assert.deepEqual(await f.read("config/firewall"), f.firewall);
  } finally {
    owner.stdin!.end();
    await once(owner, "close");
  }
});


test("successful and rolled-back switches retain their exact cause and probe evidence", async (t) => {
  const f = await fixture(t);
  await f.health(true,true);
  await writeFile(path.join(f.root,"egress"),JSON.stringify({primary:false,backup:true}));
  f.success("--once"); f.success("--once");
  const dir=path.join(f.root,"backups/transactions");
  const [first]=await readdir(dir);
  const decision=await readFile(path.join(dir,first,"decision"),"utf8");
  assert.match(decision,/reason=primary-egress-failure/);
  assert.match(decision,/from=primary/);
  assert.match(decision,/to=backup/);
  assert.match(decision,/primary_local=1/);
  assert.match(decision,/primary_egress=0/);
  assert.equal((await readFile(path.join(dir,first,"outcome"),"utf8")).trim(),"committed");
  await f.health(true,true);
  await writeFile(path.join(f.root,"egress"),JSON.stringify({primary:true,backup:true}));
  await writeFile(path.join(f.root,"fail-reload"),"1");
  assert.equal(f.run("--force","primary").status,1);
  const dirs=await readdir(dir);
  const second=dirs.find((x)=>x!==first)!;
  assert.match(await readFile(path.join(dir,second,"decision"),"utf8"),/reason=manual-force/);
  assert.equal((await readFile(path.join(dir,second,"outcome"),"utf8")).trim(),"rolled-back");
  assert.match(f.success("--status"),/^active=backup/);
});

test("opt-in TLS witness rejects DNS-only, old-edge and unverified evidence before commit", async (t) => {
  const f = await fixture(t);
  await f.health(false, true); // no requirement for the failed worker to answer
  for (const evidence of ["200", "200 10.77.0.12 443 0", "200 10.77.0.40 2443 20"]) {
    await writeFile(path.join(f.root, "tls-witness"), evidence);
    const result = f.run("--force", "backup", "--verify-candidate-tls");
    assert.notEqual(result.status, 0, "route was committed without candidate TLS evidence");
    assert.deepEqual(await f.read("config/firewall"), f.firewall);
    assert.deepEqual(await f.read("config/dhcp"), f.dhcp);
    assert.match(result.stderr, /candidate TLS witness failed/);
  }
  await writeFile(path.join(f.root, "tls-witness"), "200 10.77.0.40 2443 0");
  f.success("--force", "backup", "--verify-candidate-tls");
  const firewall = await f.read("config/firewall");
  assert.equal(firewall["firewall.vpn_panel_transparent_https.dest_ip"], "10.77.0.40");
  const calls = await f.calls();
  const witness = calls.findLastIndex(call => call[0] === "curl");
  assert.ok(witness > 0);
  assert.ok(calls.slice(0, witness).some(call => call[0] === "fw4" && call[1] === "reload"));
  assert.equal(calls[witness][1], "--disable");
  assert.ok(calls[witness].includes("discord.com:443:10.77.0.40:2443"));
  assert.ok(!calls[witness].some(arg => ["-k", "--insecure"].includes(arg)));
});
