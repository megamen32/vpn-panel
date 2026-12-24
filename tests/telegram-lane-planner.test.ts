import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, mkdir, readFile, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { plannerBinary } from "./helpers/bez-plan.ts";

const script = path.join(process.cwd(), "deploy/router/telegram-transparent-lane.sh");
const mock = String.raw`
import json, os, pathlib, sys, time
r=pathlib.Path(os.environ['TELEGRAM_PLANNER_TEST_ROOT'])
command,*args=sys.argv[1:]
with (r/'calls').open('a') as f:f.write(json.dumps([command,*args])+'\n')
health=json.loads((r/'health').read_text())
if command=='date':
 if args==['+%s']:
  clock=r/'clock';now=int(clock.read_text()) if clock.exists() else 1800000000
  clock.write_text(str(now+10));print(now);sys.exit(0)
 os.execv('/bin/date',['date',*args])
if command=='nc':
 if health.get('hang'):
  (r/'nc-pid').write_text(str(os.getpid()))
  time.sleep(30)
  (r/'nc-completed').write_text('completed')
 sys.exit(0 if health['edge'] else 1)
mutating=(command=='ip' and ('replace' in args or 'add' in args)) or (command=='ipset' and args[0] in ('create','add')) or (command=='iptables' and '-A' in args)
if mutating:
 state=json.loads((r/'state/planner.json').read_text())
 if state['last_attempt_ms'] is None:sys.exit(3)
if command=='ipset':
 if args[0]=='save':
  if health['policy']:
   for cidr in os.environ['TELEGRAM_PLANNER_TEST_CIDRS'].split():print('add telegram_v4 '+cidr)
  sys.exit(0)
 if args[0]=='list':sys.exit(0 if health.get('configured',True) else 1)
 sys.exit(0)
if command in ('iptables','ip6tables'):
 if '-C' in args:sys.exit(0 if health['policy'] else 1)
 sys.exit(0)
if command=='ip':
 if args==['rule','show']:
  if health['policy']:print('1000: from all fwmark 0x1/0xff lookup 100')
 elif args==['route','show','table','100']:
  if health['policy']:print('default via 10.77.0.12 dev br-lan\n10.77.0.0/24 dev br-lan scope link')
 elif 'replace' in args and 'default' in args:
  health['policy']=True;(r/'health').write_text(json.dumps(health))
 sys.exit(0)
sys.exit(2)
`;

// One repair starts about a hundred short mock processes, which took a loaded
// CI runner more than seven seconds. The limit only has to stay below the
// thirty seconds that a hung probe would sleep if nothing stopped it.
const ROUND_LIMIT_MS = 25_000;

async function fixture(t: { after: (fn: () => Promise<void>) => void }) {
  const root = await mkdtemp(path.join(os.tmpdir(), "telegram-lane-planner-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, "bin"));
  await writeFile(path.join(root, "mock.py"), mock);
  for (const command of ["date", "nc", "ipset", "iptables", "ip6tables", "ip"]) {
    await writeFile(path.join(root, "bin", command), `#!/bin/sh\nexec python3 "$TELEGRAM_PLANNER_TEST_ROOT/mock.py" ${command} "$@"\n`, { mode: 0o700 });
  }
  const source = await readFile(script, "utf8");
  const cidrs = source.match(/^ipv4="([^"]+)"/m)![1];
  await writeFile(path.join(root, "health"), JSON.stringify({ edge: true, policy: false }));
  let planner = plannerBinary();
  const run = () => spawnSync("sh", [script, "--watchdog-once"], { encoding: "utf8", timeout: ROUND_LIMIT_MS, env: {
    ...process.env, PATH: `${root}/bin:${process.env.PATH}`, TELEGRAM_PLANNER_TEST_ROOT: root,
    TELEGRAM_PLANNER_TEST_CIDRS: cidrs, TELEGRAM_TPROXY_STATE_DIR: `${root}/state`,
    BEZ_PLAN_BIN: planner, BEZ_PLAN_ADAPTER: path.join(process.cwd(), "deploy/shared/bez-plan-adapter.sh"),
  } });
  const calls = async (): Promise<string[][]> => (await readFile(path.join(root, "calls"), "utf8")).trim().split("\n").filter(Boolean).map(line => JSON.parse(line));
  const health = async (value: object) => writeFile(path.join(root, "health"), JSON.stringify(value));
  return { root, run, calls, health, planner(value: string) { planner = value; } };
}
const writes = (calls: string[][]) => calls.filter(c =>
  (c[0] === "ip" && ["replace", "add", "del", "flush"].some(v => c.includes(v))) ||
  (c[0] === "ipset" && ["create", "add", "destroy"].includes(c[1])) ||
  ((c[0] === "iptables" || c[0] === "ip6tables") && ["-A", "-D"].some(v => c.includes(v))));

test("Telegram drift repair reserves Rust state before touching policy and then remains stable", async t => {
  const f = await fixture(t);
  const first = f.run();
  assert.equal(first.status, 0, first.stdout + first.stderr);
  const before = writes(await f.calls());
  assert.ok(before.some(c => c.join(" ") === "ip route replace default via 10.77.0.12 dev br-lan table 100"));
  const second = f.run();
  assert.equal(second.status, 0, second.stdout + second.stderr);
  assert.deepEqual(writes(await f.calls()), before);
});

test("Telegram edge outage preserves existing steering even when policy readback is incomplete", async t => {
  const f = await fixture(t);
  await f.health({ edge: false, policy: false });
  const result = f.run();
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.deepEqual(writes(await f.calls()), []);
  assert.match(result.stderr, /leaving Telegram steering unchanged/);
});

test("Telegram planner unavailability has no legacy repair fallback", async t => {
  const f = await fixture(t);
  f.planner(path.join(f.root, "missing-planner"));
  const result = f.run();
  assert.equal(result.status, 1);
  assert.deepEqual(writes(await f.calls()), []);
});

test("Telegram failed reservation prevents policy mutations", async t => {
  const f = await fixture(t);
  await mkdir(path.join(f.root, "state/planner.json"), { recursive: true });
  const result = f.run();
  assert.equal(result.status, 1);
  await assert.rejects(readFile(path.join(f.root, "calls")));
});

test("Telegram local listener timeout is bounded and preserves steering", async t => {
  const f = await fixture(t);
  await f.health({ edge: false, policy: false, hang: true });
  // The round limit bounds the whole fixture. The real
  // probe must terminate its own thirty-second child, without timing the
  // unrelated Rust and Python startup work performed by the rest of the round.
  const result = f.run();
  assert.equal(result.error, undefined);
  assert.equal(result.signal, null);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  const probePid = Number(await readFile(path.join(f.root, "nc-pid"), "utf8"));
  assert.ok(Number.isSafeInteger(probePid) && probePid > 0);
  await assert.rejects(readFile(path.join(f.root, "nc-completed")), { code: "ENOENT" });
  assert.throws(() => process.kill(probePid, 0), { code: "ESRCH" });
  assert.deepEqual(writes(await f.calls()), []);
});
