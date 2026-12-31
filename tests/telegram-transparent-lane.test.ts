import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import test from "node:test";

test("deploy-all exposes validation-only Telegram lane without a live target", async () => {
  const [packageJson, deployAll] = await Promise.all([
    readFile(new URL("../package.json", import.meta.url), "utf8"),
    readFile(new URL("../scripts/deploy-all.sh", import.meta.url), "utf8"),
  ]);
  const scripts = (JSON.parse(packageJson) as { scripts: Record<string, string> }).scripts;
  assert.match(scripts["validate:telegram-lane"], /BEZ_PANEL_BIN.* render-deploy telegram-validation$/);
  assert.match(scripts["render:telegram-lane-candidate"], /BEZ_PANEL_BIN.* render-deploy telegram-candidate$/);
  assert.match(deployAll, /render-deploy telegram-validation/);
  assert.doesNotMatch(deployAll, /deploy_telegram_transparent_lane/);
});

test("OpenWrt Telegram lane deploy script remains dry-run-only with rollback primitives", async () => {
  const script = await readFile(new URL("../deploy/router/telegram-transparent-lane.sh", import.meta.url), "utf8");
  assert.match(script, /--dry-run/);
  assert.match(script, /ipset/);
  assert.match(script, /LEGACY_GITHUB_SET4="github_v4"/);
  assert.doesNotMatch(script, /185\.199\.108\.0\/22/);
  assert.match(script, /ip rule/);
  assert.match(script, /rollback/);
  assert.match(script, /LIVE_APPLY=0/);
  assert.doesNotMatch(script, /systemctl .*xray/);
});

test("router watchdog probes the real Telegram DC port instead of a proxy-only CONNECT", async () => {
  const script = await readFile(new URL("../deploy/router/telegram-dc-failover.sh", import.meta.url), "utf8");
  assert.match(script, /HEALTH_IP=149\.154\.167\.51/);
  assert.match(script, /HEALTH_PORT=80/);
  assert.match(script, /nc "\$HEALTH_IP" "\$HEALTH_PORT"/);
});

test("transparent lane deploy exposes a portable edge contract", async () => {
  const script = await readFile(new URL("../scripts/deploy-telegram-transparent-lane.sh", import.meta.url), "utf8");
  assert.match(script, /TELEGRAM_EDGE_SSH/);
  assert.match(script, /TELEGRAM_EDGE_CONFIG/);
  assert.match(script, /TELEGRAM_BASE_CONFIG/);
  assert.match(script, /TELEGRAM_EDGE_POLICY/);
});

test("Telegram lane watchdog is procd-supervised and retries a failed startup", async () => {
  const [lane, init] = await Promise.all([
    readFile(new URL("../deploy/router/telegram-transparent-lane.sh", import.meta.url), "utf8"),
    readFile(new URL("../deploy/router/telegram-transparent-lane.init", import.meta.url), "utf8"),
  ]);

  assert.doesNotMatch(init, /port_open \|\|/);
  assert.doesNotMatch(init, /nohup/);
  assert.match(init, /USE_PROCD=1/);
  assert.match(init, /procd_set_param command "\$SCRIPT" --watchdog/);
  assert.match(init, /procd_set_param respawn/);
  assert.match(init, /stop_service\(\)/);
  assert.match(lane, /probe_edge\(\)/);
  assert.match(lane, /if probe_edge; then/);
  assert.match(lane, /if lane_active; then policy_ok=true/);
  assert.match(lane, /bez_plan_call local_repair/);
  assert.match(lane, /repair:router_telegram_lane/);
  assert.match(lane, /LIVE_APPLY=1 apply/);
  assert.match(lane, /lane_configured\(\)/);
  assert.match(lane, /\[ "\$edge_ok" = false \] && lane_configured/);
  assert.match(lane, /leaving Telegram steering unchanged/);
  assert.match(lane, /flock -n 9/);
  assert.match(lane, /kill -KILL "\$probe_pid"/);
});

test("Telegram lane init gives procd the watchdog command and respawn policy", () => {
  const initPath = fileURLToPath(new URL("../deploy/router/telegram-transparent-lane.init", import.meta.url));
  const output = execFileSync(
    "sh",
    [
      "-c",
      `
        procd_open_instance() { printf 'open\\n'; }
        procd_set_param() { printf 'param'; for value in "$@"; do printf ' %s' "$value"; done; printf '\\n'; }
        procd_close_instance() { printf 'close\\n'; }
        . "$1"
        start_service
      `,
      "sh",
      initPath,
    ],
    { encoding: "utf8" },
  );

  assert.match(output, /^open$/m);
  assert.match(output, /^param command \/usr\/sbin\/telegram-transparent-lane --watchdog$/m);
  assert.match(output, /^param respawn 3600 5 5$/m);
  assert.match(output, /^close$/m);
});

test("server-100 Telegram self-heal bounds every remote command", async () => {
  const script = await readFile(new URL("../scripts/telegram-lane-self-heal.sh", import.meta.url), "utf8");
  assert.match(script, /router_command_timeout=.*10/);
  assert.match(script, /ssh_command_timeout=.*15/);
  assert.match(script, /restart_command_timeout=.*30/);
  assert.match(script, /timeout "\$router_command_timeout" ssh/);
  assert.match(script, /timeout "\$ssh_command_timeout" ssh -p "\$haos_ssh_port"/);
  assert.match(script, /timeout "\$restart_command_timeout" ssh -p "\$haos_ssh_port"/);
});
