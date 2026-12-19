import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFile, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { plannerBinary } from "./helpers/bez-plan.ts";

const root = process.cwd();
const policyRevision = "3".repeat(64);
const mock = String.raw`
import json,os,pathlib,re,shlex,shutil,stat,subprocess,sys
r=pathlib.Path(os.environ['ROUTER_UPDATE_TEST_ROOT'])
command,*args=sys.argv[1:]
with (r/'calls').open('a') as f:f.write(json.dumps([command,*args])+'\n')
def translate(value):
 return re.sub(r'(?<![A-Za-z0-9_])/(?:tmp|root|usr|etc|var)(?![A-Za-z0-9_.-])',lambda m:str(r)+m[0],value)
def strip_options(args):
 while args and args[0].startswith('-'):
  args=args[2:] if args[0] in ('-o','-p') else args[1:]
 return args
def service(value=None):
 p=r/'running'
 if value is not None:p.write_text('1' if value else '0')
 return p.read_text()=='1'
if command=='ssh':
 args=strip_options(args);host=args.pop(0)
 if host in ('root@10.77.0.12','vpnuser@10.77.0.40'):
  revision=(r/'consumer-revision').read_text().strip()
  print(json.dumps({'appliedPolicyRevision':revision}));sys.exit(0)
 assert host=='root@10.77.0.10',host
 # OpenSSH sends a joined command string, not an argv-preserving RPC.
 remote_args=shlex.split(' '.join(args))
 if remote_args[:2]==['sh','-s']:
  args=remote_args
  script=sys.stdin.read();args=[translate(x) for x in args]
  if os.environ.get('ROUTER_UPDATE_TRACE')=='1':args.insert(1,'-x')
  sys.exit(subprocess.run(args,input=translate(script),text=True).returncode)
 sys.exit(subprocess.run(['sh','-c',translate(' '.join(args))]).returncode)
if command=='scp':
 args=strip_options(args);target=args.pop().split(':',1)[1]
 target=pathlib.Path(translate(target));assert target.is_relative_to(r)
 for name in args:
  source=pathlib.Path(name);shutil.copy2(source,target/source.name)
 if (r/'change-on-upload').exists():
  (r/'usr/sbin/telegram-transparent-lane').write_text('#!/bin/sh\n# newer owner\n')
 sys.exit(0)
if command=='mv':
 result=subprocess.run(['/bin/mv',*args]).returncode
 if result==0 and (r/'fail-after-init-rename').exists() and '/etc/init.d/telegram-transparent-lane' in args[-1]:
  (r/'fail-after-init-rename').unlink();sys.exit(1)
 sys.exit(result)
if command=='cp':
 # A malformed-state red fixture must never leave a blocked FIFO child.
 source=pathlib.Path(args[-2])
 if source.exists() and stat.S_ISFIFO(source.stat().st_mode):sys.exit(9)
 if (r/'fail-rollback-copy').exists() and args[-2].endswith('/controller') and '/usr/sbin/' in args[-1]:
  (r/'fail-rollback-copy').unlink();sys.exit(1)
 os.execv('/bin/cp',['cp',*args])
if command=='jsonfilter':
 source=pathlib.Path(args[args.index('-i')+1]).read_text() if '-i' in args else sys.stdin.read()
 obj=json.loads(source);expr=args[args.index('-e')+1]
 if expr.startswith('@.*.instances.*.'):
  field=expr.split('.')[-1]
  for app in obj.values():
   for instance in app.get('instances',{}).values():
    if field=='running':print(str(instance['running']).lower())
    elif field.startswith('command['):print(instance['command'][int(field[-2])])
    else:sys.exit(2)
 elif expr=='@.families[*]':
  print('\n'.join(obj['families']))
 else:
  value=obj[expr[2:]]
  print(json.dumps(value,separators=(',',':')) if isinstance(value,(dict,list)) else str(value))
 sys.exit(0)
if command=='ubus':
 assert args[:2]==['call','service']
 name=json.loads(args[3])['name']
 if args[2]=='delete':service(False);print('{}')
 elif args[2]=='list':print(json.dumps({name:{'instances':{'instance1':{'running':service(),'command':[str(r/'usr/sbin'/name),'--watchdog' if name=='telegram-transparent-lane' else '--watch']}}}}))
 else:sys.exit(2)
 sys.exit(0)
if command=='rc.common':
 action=args[-1]
 if action=='enabled':sys.exit(0)
 if action=='status':sys.exit(0 if service() else 1)
 if action=='start':
  if (r/'fail-start').exists():
   (r/'fail-start').unlink()
   if (r/'later-on-failure').exists():
    (r/'usr/sbin/telegram-transparent-lane').write_text('#!/bin/sh\n# later owner after start failure\n')
   sys.exit(1)
  service(True);sys.exit(0)
 if action in ('stop','restart','reload'):
  (r/'bad-stop-called').write_text(action);sys.exit(2)
 sys.exit(2)
if command=='ip':
 if args in (['-4','route','show','table','100'],['route','show','table','100']):print((r/'routes').read_text(),end='');sys.exit(0)
 if args in (['-4','rule','show'],['rule','show']):print('1000: from all fwmark 0x1/0xff lookup 100');sys.exit(0)
 sys.exit(2)
if command=='uci':
 args=[x for x in args if x!='-q']
 if args[0]=='changes':sys.exit(0)
 values={'firewall.vpn_panel_transparent_https.dest_ip':'10.77.0.40',
 'firewall.vpn_panel_transparent_https.dest_port':'2443',
 'dhcp.@dnsmasq[0].server':'10.77.0.12 10.77.0.40#2053',
 'dhcp.@dnsmasq[0].allservers':'1','dhcp.@dnsmasq[0].noresolv':'1'}
 if args[0]=='get':print(values[args[1]]);sys.exit(0)
 sys.exit(2)
if command=='nft':
 assert args==['list','table','inet','fw4'];print('dnat ip to 10.77.0.40:2443');sys.exit(0)
if command=='fw4':sys.exit(0 if args==['check'] else 2)
if command=='flock':
 if len(args)!=2 or args[0] not in ('-n','-u') or not args[1].isdigit():sys.exit(2)
 os.execv(os.environ['ROUTER_UPDATE_REAL_FLOCK'],['flock',*args])
if command in ('curl','nc','nslookup'):sys.exit(0)
sys.exit(2)
`;

async function fixture(t: { after: (fn: () => Promise<void>) => void }) {
  const dir = await mkdtemp(path.join(os.tmpdir(), "router-controller-release-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  for (const suffix of ["bin", "usr/bin", "usr/sbin", "usr/lib/vpn-panel", "etc/init.d", "etc/config", "var/lock", "var/run/vpn-panel-telegram-lane", "var/run/vpn-panel-smart-edge-failover", "root", "tmp"]) {
    await mkdir(path.join(dir, suffix), { recursive: true });
  }
  await writeFile(path.join(dir, "mock.py"), mock);
  for (const command of ["ssh", "scp", "mv", "cp", "jsonfilter", "ubus", "ip", "uci", "nft", "fw4", "curl", "nc", "nslookup", "flock"]) {
    await writeFile(path.join(dir, "bin", command), `#!/bin/sh\nexec python3 "$ROUTER_UPDATE_TEST_ROOT/mock.py" ${command} "$@"\n`, { mode: 0o700 });
  }
  await writeFile(path.join(dir, "etc/rc.common"), '#!/bin/sh\nexec python3 "$ROUTER_UPDATE_TEST_ROOT/mock.py" rc.common "$@"\n', { mode: 0o700 });
  const native = plannerBinary();
  const version = spawnSync(native, ["engine-version", "--json"], { encoding: "utf8", timeout: 5_000 });
  assert.equal(version.status, 0, version.stderr);
  const revision = String(JSON.parse(version.stdout).source_revision);
  await copyFile(native, path.join(dir, "usr/bin/bez-plan"));
  await copyFile(path.join(root, "deploy/shared/bez-plan-adapter.sh"), path.join(dir, "usr/lib/vpn-panel/plan-adapter.sh"));
  await copyFile(path.join(root, "deploy/router/dhcp/smart-dns-pool.sh"), path.join(dir, "usr/lib/vpn-panel-smart-dns-pool.sh"));
  const oldScript = '#!/bin/sh\n# previous reviewed controller\n';
  const oldInit = '#!/bin/sh /etc/rc.common\nstop_service() { /usr/sbin/telegram-transparent-lane --rollback; }\n';
  for (const name of ["telegram-transparent-lane", "smart-edge-failover"]) {
    await writeFile(path.join(dir, "usr/sbin", name), oldScript, { mode: 0o755 });
    await writeFile(path.join(dir, "etc/init.d", name), oldInit, { mode: 0o755 });
  }
  await writeFile(path.join(dir, "etc/init.d/dnsmasq"), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  await writeFile(path.join(dir, "usr/sbin/public-ingress-failover"), 'public ingress stays unchanged\n', { mode: 0o755 });
  await writeFile(path.join(dir, "etc/config/firewall"), 'existing TLS backup and public ingress rules\n');
  await writeFile(path.join(dir, "etc/config/dhcp"), 'existing dual DNS\n');
  await writeFile(path.join(dir, "routes"), 'default via 10.77.0.12 dev br-lan\n10.77.0.0/24 dev br-lan scope link\n');
  await writeFile(path.join(dir, "consumer-revision"), policyRevision);
  await writeFile(path.join(dir, "running"), '1');
  const realFlock = spawnSync("sh", ["-c", "command -v flock"], { encoding: "utf8", timeout: 2_000 });
  assert.equal(realFlock.status, 0, realFlock.stderr);
  const env = { ...process.env, PATH: `${dir}/bin:${process.env.PATH}`, TMPDIR: `${dir}/tmp`, ROUTER_UPDATE_TEST_ROOT: dir,
    ROUTER_UPDATE_REAL_FLOCK: realFlock.stdout.trim(),
    BEZ_PLAN_DEPLOY_REVISION: /^[0-9a-f]{40}$/.test(revision) ? revision : "0".repeat(40),
    TELEGRAM_TPROXY_LIVE_APPROVED: "1", SMART_EDGE_POLICY_REVISION: policyRevision };
  const run = (kind = "telegram", overrides: Record<string, string> = {}) => spawnSync("bash", [path.join(root, "scripts", kind === "telegram" ? "deploy-telegram-transparent-lane.sh" : "deploy-smart-edge-failover.sh"), "--update-controller"], {
    encoding: "utf8", timeout: 30_000, env: { ...env, ...overrides },
  });
  const calls = async (): Promise<string[][]> => {
    const text = await readFile(path.join(dir, "calls"), "utf8").catch(() => "");
    return text.trim() ? text.trim().split("\n").map(line => JSON.parse(line)) : [];
  };
  return { dir, run, calls, oldScript, oldInit, revision, tagged: /^[0-9a-f]{40}$/.test(revision) };
}

async function preserved(dir: string) {
  assert.equal(await readFile(path.join(dir, "etc/config/firewall"), "utf8"), 'existing TLS backup and public ingress rules\n');
  assert.equal(await readFile(path.join(dir, "etc/config/dhcp"), "utf8"), 'existing dual DNS\n');
  assert.equal(await readFile(path.join(dir, "usr/sbin/public-ingress-failover"), "utf8"), 'public ingress stays unchanged\n');
  assert.equal(await readFile(path.join(dir, "routes"), "utf8"), 'default via 10.77.0.12 dev br-lan\n10.77.0.0/24 dev br-lan scope link\n');
}

test("Telegram controller-only update admits real source and preserves HAOS routes without invoking old stop hooks", async t => {
  const f = await fixture(t); const result = f.run();
  if (!f.tagged) { assert.notEqual(result.status, 0); return; }
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.deepEqual(await readFile(path.join(f.dir, "usr/sbin/telegram-transparent-lane")), await readFile(path.join(root, "deploy/router/telegram-transparent-lane.sh")));
  await preserved(f.dir);
  assert.equal(await readFile(path.join(f.dir, "running"), "utf8"), '1');
  assert.ok(!(await f.calls()).some(call => call.join(' ').includes('server-88')));
  assert.ok(!(await f.calls()).some(call => call[0] === 'rc.common' && ['stop','restart','reload'].includes(call.at(-1)!)));
});

type ControllerResult = {
  status: number | null;
  signal: string | null;
  error?: NodeJS.ErrnoException;
  stdout: string | null;
  stderr: string | null;
};

function controllerFailure(result: ControllerResult, calls: readonly string[][]): string {
  const commands = calls.slice(-16).map(call => (call[0] ?? "?").slice(0, 40)).join(", ");
  return [
    `status=${result.status} signal=${result.signal ?? "none"} error=${result.error?.code ?? "none"}`,
    `recent commands: ${commands || "none recorded"}`,
    `stdout tail: ${(result.stdout ?? "").slice(-1800)}`,
    `stderr tail: ${(result.stderr ?? "").slice(-1800)}`,
  ].join("\n");
}

test("controller fixture diagnostics report transport failure and bounded command trace", () => {
  const err = Object.assign(new Error("spawnSync bash ETIMEDOUT"), { code: "ETIMEDOUT" });
  const result = { status: null, signal: "SIGTERM", error: err, stdout: "x".repeat(8192) + "last-out", stderr: "Terminated" };
  const report = controllerFailure(result, [["ssh", "test-private-argument"], ["flock"]]);
  assert.match(report, /status=null signal=SIGTERM error=ETIMEDOUT/);
  assert.match(report, /last-out/);
  assert.match(report, /Terminated/);
  assert.match(report, /recent commands: ssh, flock/);
  assert.ok(!report.includes("test-private-argument"));
  assert.ok(report.length < 5000);
});

test("SmartEdge controller-only update preserves dual DNS, current TLS and public ingress while checking both policy consumers", async t => {
  const f = await fixture(t); const result = f.run("smart-edge");
  if (!f.tagged) { assert.notEqual(result.status, 0); return; }
  if (result.status !== 0) {
    const trace = await f.calls().catch(() => []);
    assert.fail(controllerFailure(result, trace));
  }
  assert.deepEqual(await readFile(path.join(f.dir, "usr/sbin/smart-edge-failover")), await readFile(path.join(root, "deploy/router/transparent-smart-edge/failover.sh")));
  await preserved(f.dir);
  const calls = await f.calls();
  for (const host of ['root@10.77.0.12','vpnuser@10.77.0.40']) assert.ok(calls.filter(call => call.includes(host)).length >= 2);
  assert.ok(!calls.some(call => call[0] === 'fw4' && call.includes('reload')));
});

test("wrong planner revision refuses a controller update before stopping its process", async t => {
  const f = await fixture(t); const result = f.run("telegram", { BEZ_PLAN_DEPLOY_REVISION: f.revision === "1".repeat(40) ? "2".repeat(40) : "1".repeat(40) });
  assert.notEqual(result.status, 0);
  assert.equal(await readFile(path.join(f.dir, "usr/sbin/telegram-transparent-lane"), "utf8"), f.oldScript);
  assert.ok(!(await f.calls()).some(call => call[0] === 'ubus' && call.includes('delete')));
});

test("controller changed during upload wins CAS and is never overwritten", async t => {
  const f = await fixture(t); await writeFile(path.join(f.dir, "change-on-upload"), '1');
  const result = f.run(); assert.notEqual(result.status, 0);
  if (!f.tagged) return;
  assert.equal(await readFile(path.join(f.dir, "usr/sbin/telegram-transparent-lane"), "utf8"), '#!/bin/sh\n# newer owner\n');
  assert.ok(!(await f.calls()).some(call => call[0] === 'ubus' && call.includes('delete')));
});

test("failed startup restores only owned controller artifacts and resumes through the reviewed safe init", async t => {
  const f = await fixture(t); await writeFile(path.join(f.dir, "fail-start"), '1');
  const result = f.run(); assert.notEqual(result.status, 0);
  assert.equal(await readFile(path.join(f.dir, "usr/sbin/telegram-transparent-lane"), "utf8"), f.oldScript);
  assert.equal(await readFile(path.join(f.dir, "etc/init.d/telegram-transparent-lane"), "utf8"), f.oldInit);
  assert.equal(await readFile(path.join(f.dir, "running"), "utf8"), '1');
  await preserved(f.dir);
  if (f.tagged) assert.ok((await f.calls()).filter(call => call[0] === 'rc.common' && call.at(-1) === 'start').length >= 2);
});

test("rollback preserves a later controller owner after a startup failure", async t => {
  const f = await fixture(t); await writeFile(path.join(f.dir, "fail-start"), '1'); await writeFile(path.join(f.dir, "later-on-failure"), '1');
  const result = f.run(); assert.notEqual(result.status, 0);
  if (!f.tagged) return;
  assert.equal(await readFile(path.join(f.dir, "usr/sbin/telegram-transparent-lane"), "utf8"), '#!/bin/sh\n# later owner after start failure\n');
});

test("an error after init rename restores its exact captured bytes without stopping the old process", async t => {
  const f = await fixture(t); await writeFile(path.join(f.dir, "fail-after-init-rename"), '1');
  const result = f.run(); assert.notEqual(result.status, 0);
  assert.equal(await readFile(path.join(f.dir, "etc/init.d/telegram-transparent-lane"), "utf8"), f.oldInit);
  assert.equal(await readFile(path.join(f.dir, "usr/sbin/telegram-transparent-lane"), "utf8"), f.oldScript);
  assert.equal(await readFile(path.join(f.dir, "running"), "utf8"), '1');
  assert.ok(!(await f.calls()).some(call => call[0] === 'ubus' && call.includes('delete')));
  if (f.tagged) await assert.rejects(readFile(path.join(f.dir, "fail-after-init-rename")), /ENOENT/);
});

test("failed rollback storage leaves a stopped reviewed state instead of restarting the rejected new controller", async t => {
  const f = await fixture(t); await writeFile(path.join(f.dir, "fail-start"), '1'); await writeFile(path.join(f.dir, "fail-rollback-copy"), '1');
  const result = f.run(); assert.notEqual(result.status, 0);
  if (!f.tagged) return;
  assert.equal(await readFile(path.join(f.dir, "running"), "utf8"), '0');
  assert.equal((await f.calls()).filter(call => call[0] === 'rc.common' && call.at(-1) === 'start').length, 1);
  assert.match(result.stderr, /stopped-for-review/);
  await preserved(f.dir);
});

test("a FIFO state path is refused before controller stop or any state-copy attempt", async t => {
  const f = await fixture(t);
  const fifo = path.join(f.dir, "var/run/vpn-panel-telegram-lane/planner.json");
  const made = spawnSync("mkfifo", [fifo], { encoding: "utf8", timeout: 2_000 });
  assert.equal(made.status, 0, made.stderr);
  const result = f.run(); assert.notEqual(result.status, 0);
  assert.equal(await readFile(path.join(f.dir, "usr/sbin/telegram-transparent-lane"), "utf8"), f.oldScript);
  assert.equal(await readFile(path.join(f.dir, "running"), "utf8"), '1');
  const calls = await f.calls();
  assert.ok(!calls.some(call => call[0] === 'cp' && call.includes(fifo)));
  assert.ok(!calls.some(call => call[0] === 'ubus' && call.includes('delete')));
});

test("SmartEdge keeps the authenticated applied-policy revision gate in controller-only mode", async t => {
  const f = await fixture(t); await writeFile(path.join(f.dir, "consumer-revision"), '4'.repeat(64));
  const result = f.run("smart-edge"); assert.notEqual(result.status, 0);
  assert.equal(await readFile(path.join(f.dir, "usr/sbin/smart-edge-failover"), "utf8"), f.oldScript);
  assert.ok(!(await f.calls()).some(call => call[0] === 'scp' || (call[0] === 'ubus' && call.includes('delete'))));
});

test("wrong current table100 gateway and symlink controller both refuse adoption", async t => {
  const f = await fixture(t); await writeFile(path.join(f.dir, "routes"), 'default via 192.168.2.88 dev br-lan\n');
  const first = f.run(); assert.notEqual(first.status, 0);
  await writeFile(path.join(f.dir, "routes"), 'default via 10.77.0.12 dev br-lan\n10.77.0.0/24 dev br-lan scope link\n');
  await rm(path.join(f.dir, "usr/sbin/telegram-transparent-lane"));
  await symlink(path.join(f.dir, "usr/sbin/smart-edge-failover"), path.join(f.dir, "usr/sbin/telegram-transparent-lane"));
  const second = f.run(); assert.notEqual(second.status, 0);
  assert.ok(!(await f.calls()).some(call => call[0] === 'ubus' && call.includes('delete')));
});
