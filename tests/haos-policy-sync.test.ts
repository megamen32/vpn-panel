import assert from "node:assert/strict";
import test from "node:test";
import { applyHaosSmartDnsPolicy, syncHaosSmartDnsPolicy } from "../src/haos-policy-sync.js";

test("a failing HAOS apply reports the problem instead of throwing", async () => {
  const previous = process.env.VPN_PANEL_HAOS_POLICY_SCRIPT;
  process.env.VPN_PANEL_HAOS_POLICY_SCRIPT = "/nonexistent/deploy-haos-transparent-smart-edge.sh";
  try {
    const result = await applyHaosSmartDnsPolicy();

    assert.equal(result.ok, false);
    assert.ok(result.output.length > 0);
  } finally {
    if (previous === undefined) delete process.env.VPN_PANEL_HAOS_POLICY_SCRIPT;
    else process.env.VPN_PANEL_HAOS_POLICY_SCRIPT = previous;
  }
});

test("the background sync never throws into the caller", () => {
  const previousScript = process.env.VPN_PANEL_HAOS_POLICY_SCRIPT;
  const previousSwitch = process.env.VPN_PANEL_HAOS_POLICY_SYNC;
  process.env.VPN_PANEL_HAOS_POLICY_SCRIPT = "/nonexistent/deploy-haos-transparent-smart-edge.sh";
  process.env.VPN_PANEL_HAOS_POLICY_SYNC = "0";
  try {
    assert.doesNotThrow(() => syncHaosSmartDnsPolicy());
  } finally {
    if (previousScript === undefined) delete process.env.VPN_PANEL_HAOS_POLICY_SCRIPT;
    else process.env.VPN_PANEL_HAOS_POLICY_SCRIPT = previousScript;
    if (previousSwitch === undefined) delete process.env.VPN_PANEL_HAOS_POLICY_SYNC;
    else process.env.VPN_PANEL_HAOS_POLICY_SYNC = previousSwitch;
  }
});
