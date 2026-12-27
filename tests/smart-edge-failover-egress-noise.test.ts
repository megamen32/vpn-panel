import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, mkdir, readFile, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { plannerBinary } from "./helpers/bez-plan.ts";

const script = path.join(process.cwd(), "deploy/router/transparent-smart-edge/failover.sh");
const regions = { world: "125", fi: "126", us: "127", de: "128", ru: "130" };

// The gateway comparison on the router used a single egress probe per
// gateway. That probe is noisy: the Smart Edge tunnels terminate on a shared
// foreign exit, so a probe can lose its connection while the gateway itself
// is fine. Measured 2026-11-09 on the live router, consecutive egress probes
// failed in 11 of 40 runs for the standby and 1 of 20 for the primary.
//
// With one noisy probe per gateway, a single unlucky cycle set the verdict
// for the whole gateway, and the controller switched the LAN gateway back
// and forth every few minutes. The gateway decision must tolerate transient
// probe loss instead of acting on one sample.
//
// The mock below drives the controller through its existing probe seam and
// can make an egress probe fail a given number of times before it succeeds.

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
 if 'egress' in args:
  state=load(r/'egress')
  target=[a for a in args if a!='egress'][0]
  left=r/('egress-fail-'+target)
  if left.exists():
   remaining=int(left.read_text())
   if remaining>0:
    left.write_text(str(remaining-1))
    sys.exit(1)
  sys.exit(0 if state[target] else 1)
 p=r/'health'
 sys.exit(0 if load(p)[args[0]] else 1)
if command=='nslookup':
 print((r/'dns-answer').read_text()); sys.exit(0)
if command=='nc': sys.exit(0)
if command=='curl':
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
  const root = await mkdtemp(path.join(os.tmpdir(), "smart-edge-egress-noise-"));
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
  const dhcp = {
    "dhcp.@dnsmasq[0].server": "10.77.0.12 192.168.2.254#2053",
    "dhcp.@dnsmasq[0].allservers": "1",
    "dhcp.@dnsmasq[0].noresolv": "1",
    "dhcp.@dnsmasq[0].rebind_protection": "1",
  };
  await writeFile(path.join(root, "config/firewall"), JSON.stringify(firewall));
  await writeFile(path.join(root, "config/dhcp"), JSON.stringify(dhcp));
  await writeFile(path.join(root, "route"), "default via 10.77.0.12 dev br-lan\n");
  await writeFile(path.join(root, "health"), JSON.stringify({ primary: true, backup: true }));
  await writeFile(path.join(root, "egress"), JSON.stringify({ primary: true, backup: true }));
  const probeCommand = `${root}/bin/probe`;
  function run(...args: string[]) {
    return spawnSync("sh", [script, ...args], {
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${root}/bin:${process.env.PATH}`,
        FAILOVER_TEST_ROOT: root,
        SMART_EDGE_FAILOVER_CONFIG_DIR: `${root}/config`,
        SMART_EDGE_FAILOVER_INITD_DIR: `${root}/init.d`,
        SMART_EDGE_FAILOVER_STATE_DIR: `${root}/state`,
        SMART_EDGE_FAILOVER_BACKUP_ROOT: `${root}/backups`,
        SMART_EDGE_FAILOVER_PROBE_COMMAND: probeCommand,
        BEZ_PLAN_BIN: plannerBinary(),
        BEZ_PLAN_ADAPTER: path.join(process.cwd(), "deploy/shared/bez-plan-adapter.sh"),
      },
    });
  }
  function success(...args: string[]) {
    const result = run(...args);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    return result.stdout;
  }
  async function read(name: string) {
    return JSON.parse(await readFile(path.join(root, name), "utf8"));
  }
  async function calls(): Promise<string[][]> {
    const raw = (await readFile(path.join(root, "calls"), "utf8")).trim();
    return raw.split("\n").filter(Boolean).map((line) => JSON.parse(line));
  }
  /** Make the next `count` egress probes of `target` fail. */
  async function failEgressProbes(target: string, count: number) {
    await writeFile(path.join(root, `egress-fail-${target}`), String(count));
  }
  /** The shared foreign exit is down: both gateways lose egress. */
  async function egress(flags: { primary: boolean; backup: boolean }) {
    await writeFile(path.join(root, "egress"), JSON.stringify(flags));
  }
  return { root, firewall, dhcp, run, success, read, calls, failEgressProbes, egress };
}

test("consecutive lost egress probes do not switch the gateway", async (t) => {
  const f = await fixture(t);
  // Two consecutive probes of the active gateway lose their connection while
  // the gateway itself is fine. With one probe per cycle this was enough to
  // move the LAN gateway, because the controller read a single sample as the
  // verdict for the whole gateway.
  await f.failEgressProbes("primary", 2);
  f.success("--once");
  f.success("--once");
  assert.match(f.success("--status"), /^active=primary\n/);
});

test("a gateway whose egress always fails is replaced", async (t) => {
  const f = await fixture(t);
  // The primary egress is genuinely dead, not a single dropped connection.
  await f.egress({ primary: false, backup: true });
  f.success("--once");
  f.success("--once");
  assert.match(f.success("--status"), /^active=backup\n/);
});

test("a shared foreign outage does not switch the gateway", async (t) => {
  const f = await fixture(t);
  await f.egress({ primary: false, backup: false });
  for (let i = 0; i < 3; i++) f.success("--once");
  assert.match(f.success("--status"), /^active=primary\n/);
  assert.deepEqual(await f.read("config/dhcp"), f.dhcp);
  assert.ok(!(await f.calls()).some((c: string[]) => c.includes("reload")));
});
