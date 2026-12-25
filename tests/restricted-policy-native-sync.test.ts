import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const initial = JSON.stringify({ rules: [
  { id: "manual:demo", text: "direct.example", match: "suffix", through: ["direct"], conditions: ["internalDns"] },
  { id: "restricted:obsolete", text: "obsolete.example", match: "suffix", through: ["vpn2"], conditions: ["internalDns"] },
  { id: "default:demo", text: "testing.example", match: "suffix", through: ["direct"], conditions: ["internalDns"] },
] });
function run(planner: string) {
  const temp = mkdtempSync(join(tmpdir(), "bez-restricted-policy-"));
  const file = join(temp, "policy.json");
  try {
    writeFileSync(file, initial);
    const result = spawnSync(process.execPath, ["--import", "tsx", "src/cli/sync-restricted-services-policy.ts"], {
      encoding: "utf8", env: { ...process.env, VPN_PANEL_SMART_DNS_POLICY: file,
        VPN_PANEL_INFRA_CONFIG: resolve("config/infrastructure.example.json"),
        VPN_PANEL_RESTRICTED_SERVICES_CATALOG: resolve("vpn-testing/restricted-services.json"),
        VPN_PANEL_RESTRICTED_POLICY_PLANNER: planner },
    });
    return { result, output: readFileSync(file, "utf8") };
  } finally { rmSync(temp, { recursive: true, force: true }); }
}

test("actual policy sync fails before touching its file when explicit Rust selection is missing", () => {
  const { result, output } = run(resolve("missing-restricted-policy-planner"));
  assert.equal(result.status, 1, result.stderr);
  assert.equal(output, initial);
});

const binary = process.env.BEZ_RESTRICTED_POLICY_BIN;
test("canonical catalog projection produces the same file and revision through both CLI paths", { skip: !binary }, () => {
  const plans = ["", binary!].map((planner) => {
    const { result, output } = run(planner);
    assert.equal(result.status, 0, result.stderr);
    const { updatedAt: _, ...plan } = JSON.parse(output);
    assert.ok(plan.rules.some((rule: { id: string }) => rule.id === "manual:demo"));
    assert.ok(plan.rules.some((rule: { id: string }) => rule.id.startsWith("restricted:")));
    assert.ok(!plan.rules.some((rule: { id: string }) => rule.id === "restricted:obsolete"));
    return plan;
  });
  assert.deepEqual(plans[1], plans[0]);
});
