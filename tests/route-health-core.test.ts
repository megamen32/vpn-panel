import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { macosBezWebUiPython } from "../src/macos-installer.js";

test("Mac embeds the shared history module once", () => {
  const core = readFileSync(new URL("../deploy/haos/transparent-smart-edge-addon/rootfs/usr/lib/bez/route_health_core.py", import.meta.url), "utf8");
  const installed = macosBezWebUiPython(JSON.stringify("https://example.invalid"), JSON.stringify("dummy"));
  assert.ok(installed.includes(core));
  assert.equal(installed.indexOf(core), installed.lastIndexOf(core));
});

// Headless service decisions now run through bez-domain::openai. The real CLI
// acceptance is in shared-autoheal-adapters.test.ts, including mature history,
// failure confirmation, unknown observations, and a verified promotion rollback.
