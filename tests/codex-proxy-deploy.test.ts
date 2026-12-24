import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { plannerBinary } from "./helpers/bez-plan.ts";

const script = path.join(process.cwd(), "scripts/deploy-codex-proxy-autoheal.sh");
const mock = String.raw`
import hashlib,json,os,pathlib,shlex,shutil,subprocess,sys,time,uuid
r=pathlib.Path(os.environ['CODEX_DEPLOY_TEST_ROOT'])
command,*args=sys.argv[1:]
with (r/'calls').open('a') as f:f.write(json.dumps([command,*args])+'\n')
if command=='ssh':
 while args and args[0].startswith('-'):
  args=args[2:] if args[0]=='-o' else args[1:]
 command=shlex.split(args[1]);assert command[0]=='sudo';command=command[1:]
 sys.exit(subprocess.run(command,stdin=sys.stdin).returncode)
if command=='scp':
 while args and args[0].startswith('-'):
  args=args[2:] if args[0]=='-o' else args[1:]
 target=pathlib.Path(args[-1].split(':',1)[1]);assert target.is_relative_to(r)
 for name in args[:-1]:
  source=pathlib.Path(name);destination=target/source.name if target.is_dir() else target
  shutil.copy2(source,destination)
 if (r/'change-on-upload').exists() and target.name=='bez-plan':
  (r/'installed/bez-plan').write_text('newer owner artifact\n')
 sys.exit(0)
if command=='install':
 filtered=[];i=0
 while i<len(args):
  if args[i] in ('-o','-g'):i+=2
  else:filtered.append(args[i]);i+=1
 os.execv('/usr/bin/install',['install',*filtered])
if command=='chown':sys.exit(0)
if command=='systemd-analyze':sys.exit(0)
if command=='logger' or command=='retry-sleep':sys.exit(0)
if command=='journalctl':
 mode=(r/'observation-case').read_text() if (r/'observation-case').exists() else 'healthy'
 if mode=='healthy_hung_journal':time.sleep(10)
 if (r/'journal.json').exists():print((r/'journal.json').read_text())
 sys.exit(0)
if command=='curl':
 mode=(r/'observation-case').read_text() if (r/'observation-case').exists() else 'healthy'
 if mode.startswith('healthy') or mode=='late_failure':print('401',end='');sys.exit(0)
 print('000',end='');sys.exit(28)
if command=='systemctl':
 state_file=r/'unit-state';state=json.loads(state_file.read_text()) if state_file.exists() else {}
 op=args[0];unit=args[-1]
 mode=(r/'observation-case').read_text() if (r/'observation-case').exists() else 'healthy'
 if op=='show':
  if '--value' in args:
   if '--property=MainPID' in args:print(424243 if (r/'pid-changed').exists() else 424242)
   elif '--property=LoadState' in args:print('loaded' if (r/'systemd'/unit).exists() else 'not-found')
   else:print(state.get(unit,{}).get('InvocationID',''))
  else:
   for value in args:
    if value.startswith('--property='):
     key=value.split('=',1)[1];print(key+'='+str(state.get(unit,{}).get(key,'')))
  sys.exit(0)
 if op=='is-enabled':
  ok=state.get(unit,{}).get('enabled',False);print('enabled' if ok else 'disabled');sys.exit(0 if ok else 1)
 if op=='is-active':
  ok=state.get(unit,{}).get('active',unit=='sing-box' and mode!='local_failure')
  if '--quiet' not in args:print('active' if ok else 'inactive')
  sys.exit(0 if ok else 3)
 if op=='start' and unit=='codex-proxy-autoheal.service' and (r/'fail-start').exists():
  (r/'fail-start').unlink();sys.exit(1)
 if op=='stop' and not (r/'systemd'/unit).exists():sys.exit(5)
 if op=='start' and unit=='codex-proxy-autoheal.service' and (r/'systemd'/unit).exists():
  env=dict(os.environ);env['INVOCATION_ID']=uuid.uuid4().hex
  for line in (r/'systemd'/unit).read_text().splitlines():
   if line.startswith('Environment='):
    key,value=line.removeprefix('Environment=').split('=',1);env[key]=value
  if mode=='planner_error':env['BEZ_PLAN_BIN']=str(r/'missing-planner')
  if mode=='planner_malformed':
   invalid=r/'malformed-planner';invalid.write_text('#!/bin/sh\nprintf "not-json\\n"\n');invalid.chmod(0o700)
   env['BEZ_PLAN_BIN']=str(invalid)
  if mode=='local_failure':
   (r/'state').mkdir(mode=0o700,exist_ok=True)
   (r/'state/state').write_text('status=degraded\nlast_repair='+str(int(time.time()))+'\n')
  result=subprocess.run(['bash',str(r/'lib/codex-proxy-autoheal.sh')],env=env,text=True,capture_output=True)
  sys.stdout.write(result.stdout);sys.stderr.write(result.stderr)
  status_path=pathlib.Path(env.get('CODEX_PROXY_AUTOHEAL_STATUS_FILE',str(r/'state/status.json')))
  if status_path.exists():
   original=status_path.read_bytes();data=json.loads(original)
   assert 'codex_proxy_observation_sha256='+hashlib.sha256(original).hexdigest() in result.stdout.splitlines()
   if mode=='stale':
    for key in ('started_at_ms','observed_at_ms','completed_at_ms'):data[key]-=180000
   if mode=='future':data['completed_at_ms']+=180000
   if mode=='wrong_source':data['source_revision']='f'*40
   if mode=='wrong_invocation':data['invocation_id']='a'*32
   if mode=='local_unknown':data['local_ok']=None
   if mode=='wrong_plan':data['plan']['reason']='repair_cooldown'
   if mode in ('malformed','stale','future','wrong_source','wrong_invocation','local_unknown','wrong_plan'):
    status_path.write_text('{broken' if mode=='malformed' else json.dumps(data))
   marker='codex_proxy_observation_sha256='+hashlib.sha256(status_path.read_bytes()).hexdigest()
   if mode!='healthy_missing_journal':
    (r/'journal.json').write_text(json.dumps({'MESSAGE':marker,
     '_SYSTEMD_UNIT':'another.service' if mode=='healthy_wrong_journal' else unit,
     '_SYSTEMD_INVOCATION_ID':env['INVOCATION_ID'],
     '_BOOT_ID':'f'*32 if mode=='healthy_wrong_boot' else pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip().replace('-',''),
     '__REALTIME_TIMESTAMP':str(time.time_ns()//1000)}))
  if mode=='changed_pid':(r/'pid-changed').write_text('1')
  rc=1 if mode=='late_failure' else result.returncode
  state=json.loads(state_file.read_text()) if state_file.exists() else {}
  value=state.setdefault(unit,{})
  value.update({'InvocationID':('b'*32 if mode=='healthy_other_invocation' else '') if rc==0 else env['INVOCATION_ID'],'ExecMainCode':'0' if rc==0 else '1','ExecMainStatus':str(rc),
   'Result':'success' if rc==0 else 'exit-code','ActiveState':'inactive' if rc==0 else 'failed',
   'SubState':'dead' if rc==0 else 'failed','active':False})
  state_file.write_text(json.dumps(state));sys.exit(0 if rc==0 else 1)
 if op in ('enable','disable','start','stop'):
  value=state.setdefault(unit,{})
  if op in ('enable','disable'):value['enabled']=op=='enable'
  if op in ('start','stop') or '--now' in args:value['active']=op in ('enable','start')
  state_file.write_text(json.dumps(state))
 sys.exit(0)
sys.exit(2)
`;

async function fixture(t: { after: (fn: () => Promise<void>) => void }) {
  const root = await mkdtemp(path.join(os.tmpdir(), "codex-planner-deploy-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const dir of ["bin", "installed", "systemd", "lib", "state"]) await mkdir(path.join(root, dir), { mode: 0o700 });
  await writeFile(path.join(root, "mock.py"), mock);
  for (const command of ["ssh", "scp", "install", "chown", "systemctl", "systemd-analyze", "curl", "logger", "retry-sleep", "journalctl"]) {
    await writeFile(path.join(root, "bin", command), `#!/bin/sh\nexec python3 "$CODEX_DEPLOY_TEST_ROOT/mock.py" ${command} "$@"\n`, { mode: 0o700 });
  }
  const native = plannerBinary();
  const version = spawnSync(native, ["engine-version", "--json"], { encoding: "utf8", timeout: 5_000 });
  assert.equal(version.status, 0, version.stderr);
  const revision = String(JSON.parse(version.stdout).source_revision);
  const env = {
    ...process.env, PATH: `${root}/bin:${process.env.PATH}`, CODEX_DEPLOY_TEST_ROOT: root,
    CODEX_PROXY_AUTOHEAL_REMOTE: "owned-fixture", CODEX_PROXY_AUTOHEAL_LIVE_APPROVED: "1",
    CODEX_PROXY_AUTOHEAL_SYSTEMD_DIR: `${root}/systemd`, CODEX_PROXY_AUTOHEAL_LIB_DIR: `${root}/lib`,
    CODEX_PROXY_AUTOHEAL_RECEIPT_ROOT: `${root}/receipts`, CODEX_PROXY_AUTOHEAL_STAGE_ROOT: `${root}/stage`,
    CODEX_PROXY_AUTOHEAL_RECEIPT_ID: "owned-case", BEZ_PLAN_DEPLOY_BIN: native,
    BEZ_PLAN_DEPLOY_REVISION: /^[0-9a-f]{40}$/.test(revision) ? revision : "0000000000000000000000000000000000000000",
    BEZ_PLAN_INSTALL_PATH: `${root}/installed/bez-plan`, BEZ_PLAN_HELPER_INSTALL_PATH: `${root}/installed/plan-adapter.sh`,
    BEZ_PLAN_INSTALL_LOCK: `${root}/engine-install.lock`,
    CODEX_PROXY_AUTOHEAL_STATE_DIR: `${root}/state`,
    CODEX_PROXY_AUTOHEAL_CURL: `${root}/bin/curl`,
    CODEX_PROXY_AUTOHEAL_SLEEP: `${root}/bin/retry-sleep`,
    CODEX_PROXY_AUTOHEAL_RETRY_DELAY_SECONDS: "0",
  };
  // Exercise private receipt creation even when the enclosing CI uses 0077.
  const run = (args = ["apply"], overrides: Record<string, string> = {}) => spawnSync("bash", ["-c", 'umask 022; exec bash "$@"', "owned-deploy", script, ...args], {
    encoding: "utf8", timeout: 150_000, env: { ...env, ...overrides },
  });
  const calls = async (): Promise<string[][]> => (await readFile(path.join(root, "calls"), "utf8")).trim().split("\n").map(line => JSON.parse(line));
  return { root, run, calls, revision, tagged: /^[0-9a-f]{40}$/.test(revision), native };
}

test("native source admission precedes timer activation and preserves an unknown build", async t => {
  const f = await fixture(t);
  const result = f.run();
  if (!f.tagged) {
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /source admission failed/);
    assert.ok(!(await f.calls()).some(c => c[0] === "systemctl" && c.includes("enable")));
    return;
  }
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.deepEqual(await readFile(path.join(f.root, "installed/bez-plan")), await readFile(f.native));
  const receipt = JSON.parse(await readFile(path.join(f.root, "receipts/owned-case/engine-version-installed.json"), "utf8"));
  assert.equal(receipt.source_revision, f.revision);
  const acceptance = JSON.parse(await readFile(path.join(f.root, "receipts/owned-case/acceptance.json"), "utf8"));
  assert.equal(acceptance.acceptance, "healthy");
  const unitReadback = await readFile(path.join(f.root, "receipts/owned-case/controller-unit.properties"), "utf8");
  assert.match(unitReadback, /^InvocationID=$/m);
  assert.match(unitReadback, /^ExecMainCode=0$/m);
  const journal = JSON.parse(await readFile(path.join(f.root, "receipts/owned-case/controller-journal.json"), "utf8"));
  assert.equal(journal._SYSTEMD_INVOCATION_ID, acceptance.invocation_id);
  assert.equal(journal.MESSAGE, `codex_proxy_observation_sha256=${acceptance.observation_sha256}`);
  assert.ok((await f.calls()).some(c => c[0] === "systemctl" && c.includes("enable") && c.includes("codex-proxy-autoheal.timer")));
});

async function localProxy(t: { after: (fn: () => void) => void }): Promise<string> {
  const listener = createServer(socket => socket.end());
  await new Promise<void>((resolve, reject) => {
    listener.once("error", reject);
    listener.listen(0, "127.0.0.1", resolve);
  });
  t.after(() => listener.close());
  const address = listener.address();
  assert.ok(address && typeof address === "object");
  return `http://127.0.0.1:${address.port}`;
}

test("fresh source-bound upstream-only hold installs as degraded and preserves the proxy PID", async t => {
  const f = await fixture(t);
  const proxy = await localProxy(t);
  await writeFile(path.join(f.root, "observation-case"), "upstream_only");
  const result = f.run(["apply"], { CODEX_PROXY_AUTOHEAL_PROXY_URL: proxy });
  if (!f.tagged) {
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /source admission failed/);
    return;
  }
  assert.equal(result.status, 0, result.stdout + result.stderr);
  const accepted = JSON.parse(await readFile(path.join(f.root, "receipts/owned-case/acceptance.json"), "utf8"));
  assert.equal(accepted.acceptance, "degraded_upstream_only");
  assert.equal(accepted.source_revision, f.revision);
  assert.equal(accepted.service_start_exit, 1);
  assert.equal(accepted.controller_exit, 1);
  assert.equal(accepted.target_main_pid, 424242);
  assert.equal((await stat(path.join(f.root, "receipts/owned-case"))).mode & 0o777, 0o700);
  assert.equal(accepted.observation.plan.reason, "upstream_unavailable_local_healthy");
  assert.equal(await readFile(path.join(f.root, "receipts/owned-case/controller-start.exit"), "utf8"), "1\n");
  assert.match(await readFile(path.join(f.root, "state/state"), "utf8"), /^status=degraded$/m);
  const calls = await f.calls();
  assert.ok(!calls.some(c => c[0] === "systemctl" && ["start", "stop", "restart"].includes(c[1]) && c.includes("sing-box")));
  const start = calls.findIndex(c => c[0] === "systemctl" && c[1] === "start" && c.includes("codex-proxy-autoheal.service"));
  const enable = calls.findIndex(c => c[0] === "systemctl" && c[1] === "enable" && c.includes("codex-proxy-autoheal.timer"));
  assert.ok(start >= 0 && enable > start);
});

for (const mode of ["planner_error", "planner_malformed", "local_failure", "stale", "future", "wrong_source", "wrong_invocation", "malformed", "local_unknown", "wrong_plan", "changed_pid", "late_failure", "healthy_missing_journal", "healthy_wrong_journal", "healthy_wrong_boot", "healthy_other_invocation", "healthy_hung_journal"]) {
  test(`controller admission rolls back ${mode} while retaining the target process`, async t => {
    const f = await fixture(t);
    const proxy = await localProxy(t);
    await writeFile(path.join(f.root, "installed/bez-plan"), "previous artifact\n");
    await writeFile(path.join(f.root, "installed/plan-adapter.sh"), "previous helper\n");
    await writeFile(path.join(f.root, "observation-case"), mode);
    await writeFile(path.join(f.root, "unit-state"), JSON.stringify({
      "codex-proxy-autoheal.timer": { enabled: true, active: true },
      "codex-proxy-autoheal.service": { enabled: false, active: false },
    }));
    const result = f.run(["apply"], { CODEX_PROXY_AUTOHEAL_PROXY_URL: proxy });
    assert.notEqual(result.status, 0, result.stdout + result.stderr);
    assert.equal(await readFile(path.join(f.root, "installed/bez-plan"), "utf8"), "previous artifact\n");
    assert.equal(await readFile(path.join(f.root, "installed/plan-adapter.sh"), "utf8"), "previous helper\n");
    const states = JSON.parse(await readFile(path.join(f.root, "unit-state"), "utf8"));
    assert.equal(states["codex-proxy-autoheal.timer"].enabled, true);
    assert.equal(states["codex-proxy-autoheal.timer"].active, true);
    assert.equal(states["codex-proxy-autoheal.service"].active, false);
    assert.ok(!(await f.calls()).some(c => c[0] === "systemctl" && ["start", "stop", "restart"].includes(c[1]) && c.includes("sing-box")));
    await assert.rejects(readFile(path.join(f.root, "receipts/owned-case/acceptance.json")));
  });
}

test("wrong native source revision withholds activation and existing files", async t => {
  const f = await fixture(t);
  await writeFile(path.join(f.root, "installed/bez-plan"), "previous artifact\n");
  const wrong = f.revision === "1111111111111111111111111111111111111111" ? "2222222222222222222222222222222222222222" : "1111111111111111111111111111111111111111";
  const result = f.run(["apply"], { BEZ_PLAN_DEPLOY_REVISION: wrong });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /source admission failed/);
  assert.equal(await readFile(path.join(f.root, "installed/bez-plan"), "utf8"), "previous artifact\n");
  assert.ok(!(await f.calls()).some(c => c[0] === "systemctl" && c.includes("enable")));
});

test("a concurrent shared artifact change wins the installation CAS", async t => {
  const f = await fixture(t);
  await writeFile(path.join(f.root, "installed/bez-plan"), "previous artifact\n");
  await writeFile(path.join(f.root, "change-on-upload"), "1");
  const result = f.run();
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /changed during staging/);
  assert.equal(await readFile(path.join(f.root, "installed/bez-plan"), "utf8"), "newer owner artifact\n");
  assert.ok(!(await f.calls()).some(c => c[0] === "systemctl" && c.includes("enable")));
});

test("activation failure restores captured engine and helper artifacts", async t => {
  const f = await fixture(t);
  await writeFile(path.join(f.root, "installed/bez-plan"), "previous artifact\n");
  await writeFile(path.join(f.root, "installed/plan-adapter.sh"), "previous helper\n");
  await writeFile(path.join(f.root, "fail-start"), "1");
  const result = f.run();
  assert.notEqual(result.status, 0);
  assert.equal(await readFile(path.join(f.root, "installed/bez-plan"), "utf8"), "previous artifact\n");
  assert.equal(await readFile(path.join(f.root, "installed/plan-adapter.sh"), "utf8"), "previous helper\n");
  if (f.tagged) assert.ok((await f.calls()).some(c => c[0] === "systemctl" && c.includes("start") && c.includes("codex-proxy-autoheal.service")));
  else assert.match(result.stderr, /source admission failed/);
});

test("receipt rollback preserves a later shared planner installation", async t => {
  const f = await fixture(t);
  const installed = f.run();
  if (!f.tagged) {
    assert.notEqual(installed.status, 0);
    assert.match(installed.stderr, /source admission failed/);
    return;
  }
  assert.equal(installed.status, 0, installed.stdout + installed.stderr);
  await writeFile(path.join(f.root, "installed/bez-plan"), "later owner artifact\n");
  const result = f.run(["rollback", path.join(f.root, "receipts/owned-case")]);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stderr, /Preserving newer shared artifact/);
  assert.equal(await readFile(path.join(f.root, "installed/bez-plan"), "utf8"), "later owner artifact\n");
});
