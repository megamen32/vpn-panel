import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { plannerBinary } from "./helpers/bez-plan.ts";

const script = path.join(process.cwd(), "scripts/deploy-codex-proxy-autoheal.sh");
const mock = String.raw`
import json,os,pathlib,shlex,shutil,subprocess,sys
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
if command=='systemctl':
 state_file=r/'unit-state';state=json.loads(state_file.read_text()) if state_file.exists() else {}
 op=args[0];unit=args[-1]
 if op=='is-enabled':
  ok=state.get(unit,{}).get('enabled',False);print('enabled' if ok else 'disabled');sys.exit(0 if ok else 1)
 if op=='is-active':
  ok=state.get(unit,{}).get('active',False)
  if '--quiet' not in args:print('active' if ok else 'inactive')
  sys.exit(0 if ok else 3)
 if op=='start' and unit=='codex-proxy-autoheal.service' and (r/'fail-start').exists():
  (r/'fail-start').unlink();sys.exit(1)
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
  for (const dir of ["bin", "installed", "systemd", "lib"]) await mkdir(path.join(root, dir));
  await writeFile(path.join(root, "mock.py"), mock);
  for (const command of ["ssh", "scp", "install", "chown", "systemctl", "systemd-analyze"]) {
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
  };
  const run = (args = ["apply"], overrides: Record<string, string> = {}) => spawnSync("bash", [script, ...args], {
    encoding: "utf8", timeout: 25_000, env: { ...env, ...overrides },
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
  assert.ok((await f.calls()).some(c => c[0] === "systemctl" && c.includes("enable") && c.includes("codex-proxy-autoheal.timer")));
});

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
