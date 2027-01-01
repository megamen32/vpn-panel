import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import path from "node:path";
import { server88FixtureInputs } from "./fixtures/server88-config.js";

const generatorUrl = new URL("../rust/bez-panel-server/src/deploy_cli.rs", import.meta.url);

test("server-88 generator does not unconditionally add the Telegram TPROXY inbound", async () => {
  const source = await readFile(generatorUrl, "utf8");

  assert.match(source, /telegram::candidate\(doc, [^\n]+\s*\} else \{\s*doc\s*\}/);
});

test("the router Telegram failover keeps its health check", async () => {
  const [failover, init] = await Promise.all([
    readFile(path.join(process.cwd(), "deploy/router/telegram-dc-failover.sh"), "utf8"),
    readFile(path.join(process.cwd(), "deploy/router/telegram-dc-failover.init"), "utf8"),
  ]);

  assert.match(failover, /PRIMARY=10\.77\.0\.41/);
  assert.match(failover, /BACKUP=10\.77\.0\.40/);
  assert.match(failover, /PORT=12555/);
  assert.match(failover, /HEALTH_TABLE=101/);
  assert.match(failover, /iptables -t mangle -A OUTPUT/);
  assert.match(failover, /nc "\$HEALTH_IP" "\$HEALTH_PORT"/);
  assert.match(failover, /CONNECT telegram\.org:443 HTTP\/1\.1/);
  assert.match(failover, /LEGACY_GITHUB_SET4=github_v4/);
  assert.doesNotMatch(failover, /185\.199\.108\.0\/22/);
  assert.match(failover, /probe_proxy_outbound "\$target" \|\| return 1/);
  assert.match(init, /start_service\(\) \{ :; \}/);
  assert.match(init, /stop_service\(\) \{ :; \}/);
});

test("repository deploy target is dry-run by default and explicitly approval-gated", async () => {
  const [packageJson, script] = await Promise.all([
    readFile(path.join(process.cwd(), "package.json"), "utf8"),
    readFile(path.join(process.cwd(), "scripts/deploy-telegram-transparent-lane.sh"), "utf8"),
  ]);
  const scripts = (JSON.parse(packageJson) as { scripts: Record<string, string> }).scripts;
  assert.equal(scripts["deploy:telegram-lane"], "bash scripts/deploy-telegram-transparent-lane.sh");
  assert.match(script, /--dry-run/);
  assert.match(script, /TELEGRAM_TPROXY_LIVE_APPROVED/);
  assert.match(script, /--rollback/);
  assert.match(script, /telegram-transparent-lane\.init/);
  assert.match(script, /systemctl restart telegram-transparent-policy\.service/);
});
