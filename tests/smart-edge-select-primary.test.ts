import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const root = process.cwd();
const script = path.join(root, "scripts/smart-edge-deploy.mjs");

type CanaryMode = "edge" | "foreign" | "fail";

async function harness(ip: string) {
  const dir = await mkdtemp(path.join(os.tmpdir(), "smart-edge-canary-"));
  const bin = path.join(dir, "bin");
  await mkdir(bin, { recursive: true });

  // The canary asks httpbin.org for the exit address. The target host may
  // answer with its own address (a real edge), with somebody else's address
  // (the request bypassed the edge) or not answer at all (the host is not an
  // edge at all — a plain Reality endpoint refuses any other SNI).
  const curl = path.join(bin, "curl");
  await writeFile(
    curl,
    `#!/bin/sh
printf "%s\\n" "$@" >> "$FAKE_CANARY_LOG"
case "$FAKE_CANARY_MODE" in
  fail) echo "curl: (35) SSL connect error" >&2; exit 35 ;;
  foreign) echo '{"origin":"198.51.100.7"}' ;;
  *) echo '{"origin":"${ip}"}' ;;
esac
`,
  );
  await chmod(curl, 0o755);

  // A login shell would reset PATH and could execute the real curl/sudo.
  // Admit only the known local fixture mutation script; a canary must use
  // literal argv, not shell interpolation. No test may reach a real service.
  const bash = path.join(bin, "bash");
  await writeFile(bash, `#!/bin/sh
[ "$#" -eq 2 ] && [ "$1" = "-lc" ] || exit 98
case "$2" in
  "set -euo pipefail"*) exec /bin/bash -c "$2" ;;
  *) echo "unexpected shell command in canary fixture" >&2; exit 98 ;;
esac
`);
  await chmod(bash, 0o755);

  // sudo: run the command as the test user instead of needing root. "sudo"
  // itself is the script name here, so the arguments start at the command.
  const sudo = path.join(bin, "sudo");
  await writeFile(sudo, '#!/bin/sh\nexec "$@"\n');
  await chmod(sudo, 0o755);

  // systemctl: the gateway restart must never touch the real service.
  const systemctl = path.join(bin, "systemctl");
  await writeFile(systemctl, "#!/bin/sh\nexit 0\n");
  await chmod(systemctl, 0o755);

  const smartDnsConfig = path.join(dir, "smartdns-config.json");
  await writeFile(
    smartDnsConfig,
    JSON.stringify({ edgeProfiles: { public: { ipv4: "203.0.113.1" } } }, null, 2),
  );
  const stateFile = path.join(dir, "state.json");
  const targetsFile = path.join(dir, "targets.json");
  await writeFile(
    targetsFile,
    JSON.stringify([
      {
        id: "fake-edge",
        label: "fake edge",
        publicIp: ip,
        sshHost: "fake",
        sshUser: "root",
        sshPort: 22,
        specialRoutes: [],
        ownSni: [],
        ownBackend: "127.0.0.1:8444",
        edgeBackend: "127.0.0.1:9443",
      },
    ]),
  );
  const secureFile = path.join(dir, "secure.json");
  await writeFile(secureFile, JSON.stringify({ vps_list: [] }));

  return { dir, bin, smartDnsConfig, stateFile, targetsFile, secureFile, canaryLog: path.join(dir, "canary.log") };
}

function selectPrimary(h: Awaited<ReturnType<typeof harness>>, mode: CanaryMode) {
  return spawnSync(process.execPath, [script, "select-primary", "fake-edge"], {
    cwd: root,
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: `${h.bin}:${process.env.PATH}`,
      FAKE_CANARY_MODE: mode,
      FAKE_CANARY_LOG: h.canaryLog,
      VPN_PANEL_SMART_EDGE_TARGETS: h.targetsFile,
      VPN_PANEL_SMART_EDGE_STATE: h.stateFile,
      VPN_PANEL_SECURE_CONFIG: h.secureFile,
      VPN_PANEL_SMART_DNS_CONFIG: h.smartDnsConfig,
      VPN_PANEL_SMART_DNS_SERVICE: "smart-dns.service",
      VPN_PANEL_SMART_DNS_HOST: "localhost",
    },
  });
}

function expectedCanaryArguments(ip: string) {
  return ["-4", "-fsS", "--max-time", "20", "--resolve", `httpbin.org:443:${ip}`, "https://httpbin.org/ip"];
}

async function canaryCalls(h: Awaited<ReturnType<typeof harness>>) {
  return (await readFile(h.canaryLog, "utf8")).trim().split("\n");
}

test("select-primary refuses a target that does not answer the canary", async () => {
  const h = await harness("192.0.2.10");
  const res = selectPrimary(h, "fail");

  assert.notEqual(res.status, 0, "select-primary must fail when the canary cannot be answered");
  assert.match(res.stderr, /edge canary failed for fake-edge/);
  const args = expectedCanaryArguments("192.0.2.10");
  assert.deepEqual(await canaryCalls(h), [...args, ...args]);

  const config = JSON.parse(await readFile(h.smartDnsConfig, "utf8"));
  assert.equal(config.edgeProfiles.public.ipv4, "203.0.113.1", "the gateway config must stay untouched");
});

test("select-primary refuses a target whose answer carries a foreign exit address", async () => {
  const h = await harness("192.0.2.10");
  const res = selectPrimary(h, "foreign");

  assert.notEqual(res.status, 0, "select-primary must fail when the exit address is not the target");
  assert.match(res.stderr, /edge canary failed for fake-edge/);
  const args = expectedCanaryArguments("192.0.2.10");
  assert.deepEqual(await canaryCalls(h), [...args, ...args]);

  const config = JSON.parse(await readFile(h.smartDnsConfig, "utf8"));
  assert.equal(config.edgeProfiles.public.ipv4, "203.0.113.1", "the gateway config must stay untouched");
});

test("select-primary switches the public edge when the canary proves the target", async () => {
  const ip = "192.0.2.10";
  const h = await harness(ip);
  const res = selectPrimary(h, "edge");

  assert.equal(res.status, 0, res.stderr);
  assert.deepEqual(await canaryCalls(h), expectedCanaryArguments(ip));

  const config = JSON.parse(await readFile(h.smartDnsConfig, "utf8"));
  assert.equal(config.edgeProfiles.public.ipv4, ip);
  assert.deepEqual(config.edgeProfiles.public.ipv4s, [ip]);

  const state = JSON.parse(await readFile(h.stateFile, "utf8"));
  assert.equal(state.activeEdgeId, "fake-edge");
  assert.equal(state.lastPrimaryIp, ip);
  assert.match(state.lastCanary, new RegExp(ip));
});

test("the canary runs before the gateway config is rewritten", async () => {
  const source = await readFile(script, "utf8");

  // A target that cannot serve the edge must never reach the point where the
  // DNS synthesis starts pointing every client at it.
  const canaryAt = source.indexOf("const canary = edgeCanary(t);");
  const rewriteAt = source.indexOf("smartDnsCommand(`set -euo pipefail");
  assert.ok(canaryAt > 0, "select-primary must run the edge canary");
  assert.ok(rewriteAt > 0, "select-primary must rewrite the gateway config");
  assert.ok(canaryAt < rewriteAt, "the canary must run before the gateway config is rewritten");
});
