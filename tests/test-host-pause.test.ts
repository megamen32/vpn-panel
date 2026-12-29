import assert from "node:assert/strict";
import test from "node:test";
import { testDashboardPage } from "../src/test-dashboard.js";

test("Test Center renders a persistent pause control for each test host", () => {
  const html = testDashboardPage({
    endpoints: [],
    health: [],
    scores: [],
    testTargets: [{
      id: "external-wireless-android",
      label: "Android 4G · server-100",
      runner: "android-adb",
      mode: "android",
      engine: "xray",
      enabled: true,
    }],
  });

  assert.match(html, /id="test-target-pause-external-wireless-android"/);
  assert.match(html, /onclick="setTestTargetEnabled\('external-wireless-android', false\)"/);
  assert.match(html, /\/api\/admin\/endpoint-health\/targets\//);
  assert.match(html, /selectedTestEndpoints/);
  assert.match(html, /endpoints: selectedTestEndpoints\(\)/);
});
