import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm, readFile } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const worker = String.raw`
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import fastify from "fastify";
const expected = JSON.parse(process.env.VPN_PANEL_TEST_CONTROL_CIDRS);
const directory = process.env.VPN_PANEL_TEST_DIRECTORY;
const { BEZ_CONTROL_DIRECT_CIDRS, BEZ_CONTROL_DIRECT_CIDR } = await import("./src/routing-rules.ts");
const { macosXraySubscription } = await import("./src/subscriptions.ts");
const { normalizeSmartDnsPolicy } = await import("./src/smart-dns-policy.ts");
const { routingRulesEditor } = await import("./src/routing-rules-editor.ts");
const { bezMacInstallerScript } = await import("./src/macos-installer.ts");
const { registerMacosRoutes } = await import("./src/macos-api.ts");
assert.deepEqual(BEZ_CONTROL_DIRECT_CIDRS, expected);
assert.equal(BEZ_CONTROL_DIRECT_CIDR, expected[0] ?? "");

const uuid = ["00000000", "0000", "4000", "8000", "000000000001"].join("-");
const endpoint = {
  id: "de-httpupgrade", label: "Configured test exit", kind: "vless-httpupgrade",
  address: "192.0.2.228", port: 443, profile_id: "de-httpupgrade", enabled: true, sort_order: 0,
  config: { query: { type: "httpupgrade", security: "tls", host: "exit.config.example", sni: "exit.config.example" } },
};
const bundle = {
  accountId: "1", clientId: "2", displayName: "Config Test", login: "config-test",
  xrayUuid: uuid, token: "config-fixture-token", endpoints: [endpoint],
};
const secure = { defaults: {}, nodes: [], server_configs: {} };
const policy = normalizeSmartDnsPolicy({});
function checkControlRules(rules) {
  const protectedRules = rules.filter(rule => rule.ruleTag === "bez-control-direct");
  assert.equal(protectedRules.length, expected.length ? 1 : 0);
  if (expected.length) {
    assert.deepEqual(protectedRules[0].ip, expected);
    assert.equal(protectedRules[0].outboundTag, "direct");
  }
}
for (const mode of ["smart", "all", "ru"]) {
  const config = macosXraySubscription(bundle, secure, policy, mode);
  checkControlRules(config.routing.rules);
  if (expected.length) assert.equal(config.routing.rules[0].ruleTag, "bez-control-direct");
}
const html = routingRulesEditor({ rules: [] });
assert.equal((html.match(/data-system-route data-domain=/g) ?? []).length, expected.length);
for (const cidr of expected) assert.ok(html.includes('data-domain="' + cidr + '"'));

const script = bezMacInstallerScript("https://panel.config.example", bundle.token);
execFileSync("bash", ["-n"], { input: script });
const osExclusions = script.match(/"route_exclude_address":(\[[^\]\n]*\])/);
assert.ok(osExclusions);
assert.deepEqual(JSON.parse(osExclusions[1]), expected);
const block = script.match(/materialize_config\(\) \{[\s\S]*?<<'PY'\n([\s\S]*?)\nPY\n/);
assert.ok(block);
writeFileSync(join(directory, "materialize.py"), block[1]);
writeFileSync(join(directory, "base"), JSON.stringify({
  inbounds: [], outbounds: [{ tag: "direct", protocol: "freedom" }, { tag: "a", protocol: "vless" }],
  routing: { balancers: [{ tag: "bez-de", selector: ["a"] }], rules: [
    { ruleTag: "bez-control-direct", type: "field", ip: ["198.51.100.228/32"], outboundTag: "direct" },
    { type: "field", network: "tcp,udp", balancerTag: "bez-de" },
  ] },
}));
writeFileSync(join(directory, "endpoint"), "auto");
execFileSync("python3", ["materialize.py", "base", "heal", "custom", "endpoint", "29111", "0", "active"], { cwd: directory });
checkControlRules(JSON.parse(readFileSync(join(directory, "active"), "utf8")).routing.rules);

const pool = { async query(sql) {
  if (sql.includes("from subscription_tokens")) return { rows: [{
    account_id: "1", client_id: "2", display_name: bundle.displayName, login: bundle.login,
    xray_uuid: uuid, token: bundle.token,
  }] };
  return { rows: [endpoint] };
} };
const app = fastify();
registerMacosRoutes(app, { baseUrl: "https://panel.config.example", pool, secure, loadPolicy: async () => policy });
try {
  const response = await app.inject({ method: "GET", url: "/api/user/client-policy", headers: { authorization: "Bearer " + bundle.token } });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(JSON.parse(response.body).protectedDirectCidrs, expected);
} finally { await app.close(); }
console.log("configured-control-routing-ok");
`;

for (const controlCidrs of [[], ["192.0.2.230/32"], ["192.0.2.230/32", "198.51.100.230/32"]]) {
  test("configured control routing preserves " + controlCidrs.length + " protected addresses across consumers", async () => {
    const directory = await mkdtemp(join(tmpdir(), "vpn-panel-control-routing-"));
    const config = JSON.parse(await readFile(new URL("../config/infrastructure.example.json", import.meta.url), "utf8"));
    config.routing.controlDirectCidrs = controlCidrs;
    const file = join(directory, "infrastructure.json");
    try {
      await writeFile(file, JSON.stringify(config), { mode: 0o600 });
      const output = execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", worker], {
        cwd: fileURLToPath(new URL("../", import.meta.url)),
        env: {
          ...process.env, VPN_PANEL_INFRA_CONFIG: file, VPN_PANEL_TEST_DIRECTORY: directory,
          VPN_PANEL_TEST_CONTROL_CIDRS: JSON.stringify(controlCidrs),
        },
        encoding: "utf8", timeout: 20_000,
      });
      assert.equal(output.trim(), "configured-control-routing-ok");
    } finally { await rm(directory, { recursive: true, force: true }); }
  });
}
