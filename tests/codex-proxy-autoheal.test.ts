import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { createServer } from "node:net";
import test from "node:test";
import { plannerBinary } from "./helpers/bez-plan.ts";

const root = path.resolve(new URL("..", import.meta.url).pathname);
const artifacts = path.join(root, "deploy/server-44/codex-proxy-autoheal");
const probeScript = path.join(artifacts, "codex-proxy-autoheal.sh");

async function makeExecutable(file: string, body: string) {
  await writeFile(file, body);
  await chmod(file, 0o755);
}

async function createHarness(name: string, failures: number) {
  const tempRoot = await mkdir(path.join(root, ".tmp"), { recursive: true })
    .then(() => mkdtemp(path.join(root, ".tmp", "codex-proxy-autoheal-" + name + "-")));
  const bin = path.join(tempRoot, "bin");
  const state = path.join(tempRoot, "state");
  await Promise.all([mkdir(bin), mkdir(state, { mode: 0o700 })]);
  const curlLog = path.join(tempRoot, "curl.log");
  const systemctlLog = path.join(tempRoot, "systemctl.log");
  const logger = path.join(bin, "logger");
  const systemctl = path.join(bin, "systemctl");
  const curl = path.join(bin, "curl");
  const sleep = path.join(bin, "retry-sleep");
  const flock = path.join(bin, "flock");
  await Promise.all([
    makeExecutable(logger, "#!/usr/bin/env bash\nexit 0\n"),
    makeExecutable(sleep, "#!/usr/bin/env bash\nexit 0\n"),
    makeExecutable(flock, "#!/usr/bin/env bash\nexit 0\n"),
    makeExecutable(
      systemctl,
      "#!/usr/bin/env bash\n" +
        "printf '%s\\n' \"$*\" >> \"" + systemctlLog + "\"\n" +
        "if [[ $1 == show ]]; then echo 424242; exit 0; fi\n" +
        "if [[ $1 == is-active && $2 != --quiet ]]; then\n" +
        "  echo \"${CODEX_TEST_UNIT_STATE:-inactive}\"\n" +
        "  [[ ${CODEX_TEST_UNIT_STATE:-inactive} == active ]]\n" +
        "fi\n",
    ),
    makeExecutable(
      curl,
      "#!/usr/bin/env bash\n" +
        "count=0\n" +
        "if [[ -f \"" + curlLog + "\" ]]; then count=$(wc -l < \"" + curlLog + "\"); fi\n" +
        "printf 'probe\\n' >> \"" + curlLog + "\"\n" +
        "if (( count < " + failures + " )); then\n" +
        "  printf '000'\n" +
        "  exit 28\n" +
        "fi\n" +
        "printf '401'\n",
    ),
  ]);
  return { tempRoot, state, curl, logger, systemctl, sleep, curlLog, systemctlLog };
}

function runHarness(harness: Awaited<ReturnType<typeof createHarness>>, overrides: Record<string, string> = {}) {
  return spawnSync("bash", [probeScript], {
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: path.join(harness.tempRoot, "bin") + ":" + process.env.PATH,
      CODEX_PROXY_AUTOHEAL_STATE_DIR: harness.state,
      CODEX_PROXY_AUTOHEAL_CURL: harness.curl,
      CODEX_PROXY_AUTOHEAL_LOGGER: harness.logger,
      CODEX_PROXY_AUTOHEAL_SYSTEMCTL: harness.systemctl,
      CODEX_PROXY_AUTOHEAL_SLEEP: harness.sleep,
      CODEX_PROXY_AUTOHEAL_RETRY_DELAY_SECONDS: "0",
      CODEX_PROXY_AUTOHEAL_REPAIR_COOLDOWN_SECONDS: "900",
      BEZ_PLAN_BIN: plannerBinary(),
      BEZ_PLAN_ADAPTER: path.join(root, "deploy/shared/bez-plan-adapter.sh"),
      ...overrides,
    },
  });
}

test("Codex proxy autoheal units use a bounded persistent five-minute timer", async () => {
  const [service, timer, deploy] = await Promise.all([
    readFile(path.join(artifacts, "codex-proxy-autoheal.service"), "utf8"),
    readFile(path.join(artifacts, "codex-proxy-autoheal.timer"), "utf8"),
    readFile(path.join(root, "scripts/deploy-codex-proxy-autoheal.sh"), "utf8"),
  ]);
  assert.match(service, /^Type=oneshot$/m);
  assert.match(service, /^After=network-online\.target$/m);
  assert.match(service, /^Environment=CODEX_PROXY_AUTOHEAL_SERVICE=sing-box$/m);
  assert.match(service, /^TimeoutStartSec=2min$/m);
  assert.match(timer, /^OnUnitActiveSec=5min$/m);
  assert.match(timer, /^Persistent=true$/m);
  assert.match(timer, /^WantedBy=timers\.target$/m);
  assert.match(deploy, /CODEX_PROXY_AUTOHEAL_LIVE_APPROVED/);
  assert.match(deploy, /ExecStart=\/bin\/true/);
  assert.match(deploy, /systemd-analyze verify/);
  assert.match(deploy, /codex-proxy-autoheal-rendered\.service/);
  assert.match(deploy, /codex-proxy-autoheal-verify/);
  assert.match(deploy, /rollback receipt/);
});

test("healthy OpenAI proxy canary does not restart sing-box", async () => {
  const harness = await createHarness("healthy", 0);
  try {
    const result = runHarness(harness);
    assert.equal(result.status, 0, result.stderr);
    const systemctlCalls = await readFile(harness.systemctlLog, "utf8").catch(() => "");
    assert.match(systemctlCalls, /^show --property=MainPID --value sing-box$/m);
    assert.doesNotMatch(systemctlCalls, /^restart /m);
    assert.match(await readFile(path.join(harness.state, "state"), "utf8"), /^status=healthy$/m);
  } finally {
    await rm(harness.tempRoot, { recursive: true, force: true });
  }
});

test("two failed proxy probes restart sing-box and verify recovery", async () => {
  const harness = await createHarness("recovery", 2);
  try {
    const result = runHarness(harness);
    assert.equal(result.status, 0, result.stderr);
    assert.match(await readFile(harness.systemctlLog, "utf8"), /^restart sing-box$/m);
    assert.match(await readFile(path.join(harness.state, "state"), "utf8"), /^status=repaired$/m);
    assert.equal((await readFile(harness.curlLog, "utf8")).trim().split("\n").length, 3);
  } finally {
    await rm(harness.tempRoot, { recursive: true, force: true });
  }
});

test("a target service override repairs the Xray proxy pool member", async () => {
  const harness = await createHarness("xray", 2);
  try {
    const result = runHarness(harness, { CODEX_PROXY_AUTOHEAL_SERVICE: "xray" });
    assert.equal(result.status, 0, result.stderr);
    assert.match(await readFile(harness.systemctlLog, "utf8"), /^restart xray$/m);
  } finally {
    await rm(harness.tempRoot, { recursive: true, force: true });
  }
});

test("an upstream outage preserves an active proxy that accepts local connections", async () => {
  const harness = await createHarness("upstream", 99);
  const listener = createServer(socket => socket.end());
  try {
    await new Promise<void>((resolve, reject) => {
      listener.once("error", reject);
      listener.listen(0, "127.0.0.1", resolve);
    });
    const address = listener.address();
    assert.ok(address && typeof address === "object");
    const result = runHarness(harness, {
      CODEX_TEST_UNIT_STATE: "active",
      CODEX_PROXY_AUTOHEAL_PROXY_URL: "http://127.0.0.1:" + address.port,
    });
    assert.equal(result.status, 1, result.stderr);
    assert.doesNotMatch(await readFile(harness.systemctlLog, "utf8"), /^restart /m);
    assert.match(await readFile(path.join(harness.state, "state"), "utf8"), /^status=degraded$/m);
    const observation = JSON.parse(await readFile(path.join(harness.state, "status.json"), "utf8"));
    assert.equal(observation.exit_code, 1);
    assert.equal(observation.outcome, "degraded");
    assert.equal(observation.plan.reason, "upstream_unavailable_local_healthy");
    assert.equal(observation.local_ok, true);
    assert.equal(observation.upstream_ok, false);
    assert.equal(observation.target_main_pid, 424242);
  } finally {
    listener.close();
    await rm(harness.tempRoot, { recursive: true, force: true });
  }
});

test("a refused active unit's loopback port permits a bounded repair", async () => {
  const harness = await createHarness("refused", 2);
  const listener = createServer();
  try {
    await new Promise<void>((resolve, reject) => {
      listener.once("error", reject);
      listener.listen(0, "127.0.0.1", resolve);
    });
    const address = listener.address();
    assert.ok(address && typeof address === "object");
    await new Promise<void>(resolve => listener.close(() => resolve()));
    const result = runHarness(harness, {
      CODEX_TEST_UNIT_STATE: "active",
      CODEX_PROXY_AUTOHEAL_PROXY_URL: "http://127.0.0.1:" + address.port,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.match(await readFile(harness.systemctlLog, "utf8"), /^restart sing-box$/m);
    assert.match(await readFile(path.join(harness.state, "state"), "utf8"), /^status=repaired$/m);
  } finally {
    await rm(harness.tempRoot, { recursive: true, force: true });
  }
});

test("repair cooldown prevents repeated restarts during an upstream outage", async () => {
  const harness = await createHarness("cooldown", 99);
  try {
    await writeFile(
      path.join(harness.state, "state"),
      "status=failed\nlast_repair=" + Math.floor(Date.now() / 1000) + "\nchecked_at=test\n",
    );
    const result = runHarness(harness);
    assert.equal(result.status, 1);
    const systemctlCalls = await readFile(harness.systemctlLog, "utf8").catch(() => "");
    assert.doesNotMatch(systemctlCalls, /^restart /m);
    assert.match(await readFile(path.join(harness.state, "state"), "utf8"), /^status=degraded$/m);
  } finally {
    await rm(harness.tempRoot, { recursive: true, force: true });
  }
});

test("planner unavailable preserves the Codex proxy without a legacy restart fallback", async () => {
  const harness = await createHarness("planner-missing", 2);
  try {
    const result = runHarness(harness, { BEZ_PLAN_BIN: path.join(harness.tempRoot, "missing-planner") });
    assert.equal(result.status, 1);
    const calls = await readFile(harness.systemctlLog, "utf8").catch(() => "");
    assert.doesNotMatch(calls, /^restart /m);
  } finally { await rm(harness.tempRoot, { recursive: true, force: true }); }
});

test("directory reservation cannot authorize a Codex proxy restart", async () => {
  const harness = await createHarness("planner-state-directory", 2);
  try {
    await mkdir(path.join(harness.state, "planner.json"));
    const result = runHarness(harness);
    assert.equal(result.status, 1);
    const calls = await readFile(harness.systemctlLog, "utf8").catch(() => "");
    assert.doesNotMatch(calls, /^restart /m);
  } finally { await rm(harness.tempRoot, { recursive: true, force: true }); }
});

test("legacy cooldown is imported into opaque Rust state before any possible restart", async () => {
  const harness = await createHarness("planner-cooldown-import", 99);
  try {
    const previous = Math.floor(Date.now() / 1000);
    await writeFile(path.join(harness.state, "state"), `status=failed\nlast_repair=${previous}\nchecked_at=test\n`);
    assert.equal(runHarness(harness).status, 1);
    const state = JSON.parse(await readFile(path.join(harness.state, "planner.json"), "utf8"));
    assert.equal(state.last_attempt_ms, previous * 1000);
    assert.doesNotMatch(await readFile(harness.systemctlLog, "utf8").catch(() => ""), /^restart /m);
  } finally { await rm(harness.tempRoot, { recursive: true, force: true }); }
});
