import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { execFile } from "node:child_process";

const execFileAsync = promisify(execFile);
const root = process.cwd();
const script = join(root, "scripts/router-haproxy-watchdog.sh");

async function fixture() {
  await mkdir(join(root, ".tmp"), { recursive: true });
  const dir = await mkdtemp(join(root, ".tmp", "router-haproxy-watchdog-test."));
  const bin = join(dir, "bin");
  await mkdir(bin);
  const calls = join(dir, "calls.log");
  const router = join(dir, "router.running");

  await writeFile(join(bin, "ssh"), `#!/bin/sh
echo "ssh $*" >> "$CALLS"
case "$*" in
  *"/etc/init.d/haproxy status"*) [ -f "$ROUTER_RUNNING" ] ;;
  *"/etc/init.d/haproxy restart"*) : > "$ROUTER_RUNNING" ;;
  *) exit 0 ;;
esac
`);
  await writeFile(join(bin, "curl"), `#!/bin/sh
echo "curl $*" >> "$CALLS"
[ -f "$ROUTER_RUNNING" ] && [ ! -f "$ROUTER_RUNNING.route-failed" ]
`);
  await writeFile(join(bin, "notify-producer"), `#!/bin/sh
echo "notify $*" >> "$CALLS"
`);
  await Promise.all(["ssh", "curl", "notify-producer"].map((name) => chmod(join(bin, name), 0o755)));

  return {
    dir,
    calls,
    router,
    env: {
      ...process.env,
      PATH: `${bin}:${process.env.PATH}`,
      CALLS: calls,
      ROUTER_RUNNING: router,
      STATE_FILE: join(dir, "state"),
      SSH_BIN: join(bin, "ssh"),
      CURL_BIN: join(bin, "curl"),
      NOTIFY_BIN: join(bin, "notify-producer"),
      NOTICEPLACE_URL: "http://127.0.0.1:8091",
      NOTICEPLACE_HEALTH_TOKEN: "test-token",
      NOW: "20260901T031500Z",
    },
  };
}

test("healthy router HAProxy is checked without restart or alert", async () => {
  const f = await fixture();
  try {
    await writeFile(f.router, "running\n");
    await execFileAsync(script, ["--once"], { env: f.env });
    const calls = await readFile(f.calls, "utf8");
    assert.match(calls, /haproxy status/);
    assert.match(calls, /curl .*--resolve chatgpt\.com:443:10\.77\.0\.10/);
    assert.doesNotMatch(calls, /haproxy restart|notify /);
    assert.equal(await readFile(f.env.STATE_FILE, "utf8"), "healthy\n");
  } finally {
    await rm(f.dir, { recursive: true, force: true });
  }
});

test("an external route outage does not restart a running HAProxy", async () => {
  const f = await fixture();
  try {
    await writeFile(f.router, "running\n");
    await writeFile(f.router + ".route-failed", "down\n");
    await assert.rejects(execFileAsync(script, ["--once"], { env: f.env }));
    const calls = await readFile(f.calls, "utf8");
    assert.doesNotMatch(calls, /haproxy restart/);
  } finally {
    await rm(f.dir, { recursive: true, force: true });
  }
});

test("dead router HAProxy is restarted and emits one outage plus recovery", async () => {
  const f = await fixture();
  try {
    await execFileAsync(script, ["--once"], { env: f.env });
    const calls = await readFile(f.calls, "utf8");
    assert.match(calls, /haproxy -c -f \/etc\/haproxy\.cfg/);
    assert.match(calls, /haproxy restart/);
    assert.match(calls, /notify .*--severity critical .*--dedupe-key router-haproxy:lan-smart-edge/);
    assert.match(calls, /notify .*--dedupe-key router-haproxy:lan-smart-edge .*--resolve/);
    assert.equal((calls.match(/--severity critical/g) ?? []).length, 1);
    assert.equal(calls.split("\n").filter((line) => line.startsWith("notify ") && /(?:^|\s)--resolve(?:\s|$)/.test(line)).length, 1);
    assert.equal(await readFile(f.env.STATE_FILE, "utf8"), "healthy\n");
  } finally {
    await rm(f.dir, { recursive: true, force: true });
  }
});

test("systemd timer checks every 30 seconds and reuses the existing NoticePlace secret", async () => {
  const [service, timer] = await Promise.all([
    readFile("deploy/server-100/systemd/router-haproxy-watchdog.service", "utf8"),
    readFile("deploy/server-100/systemd/router-haproxy-watchdog.timer", "utf8"),
  ]);
  assert.match(service, /^EnvironmentFile=\/etc\/health-incident-monitor\.env$/m);
  assert.match(service, /^ExecStart=\/usr\/local\/sbin\/router-haproxy-watchdog --once$/m);
  assert.match(timer, /^OnUnitActiveSec=30s$/m);
  assert.match(timer, /^AccuracySec=1s$/m);
});
