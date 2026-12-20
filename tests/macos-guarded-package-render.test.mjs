import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";

test("the compiled macOS installer renders executable guarded-scope validation", async () => {
  const { macosPackagePostinstall } = await import("../dist/macos-installer.js");
  const shell = macosPackagePostinstall();
  const result = spawnSync("/bin/bash", ["-n"], { input: shell, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  assert.match(shell, /local scope/);
  assert.match(shell, /awk -F: 'NR==2 \{print \$2\}'/);
  assert.match(shell, /"\$\(\(227 \+ uid_bytes\)\)"/);
  assert.doesNotMatch(shell, /$\{first##|\$\{#proxy_uid\}/);
});
