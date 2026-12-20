import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const read = path => readFileSync(new URL("../" + path, import.meta.url), "utf8");
test("full package install is restricted to the exact disposable hosted lane", () => {
  const flow = read(".github/workflows/bez-macos-watchdog-package.yml");
  assert.match(flow, /branches: \['acceptance\/macos-watchdog-package'\]/);
  assert.match(flow, /github\.event\.repository\.private == false/);
  assert.match(flow, /macos-15-intel/);
  assert.match(flow, /macos-15\]/);
  assert.match(flow, /build-desktop-installers\.mjs/);
  const check = read("scripts/check-macos-watchdog-package.sh");
  assert.match(check, /RUNNER_ENVIRONMENT.*github-hosted/);
  assert.match(check, /\/usr\/sbin\/installer -pkg "\$pkg" -target \/(\n|$)/);
  assert.match(check, /sudo -n "\$helper" native-watchdog-enroll/);
  assert.match(check, /missing trusted component: \$support\/native-watchdog-enrollment\.enabled/);
  assert.match(check, /package acceptance failed: %s/);
  assert.doesNotMatch(check, /route (add|delete)|networksetup -set|launchctl bootstrap/);
});
