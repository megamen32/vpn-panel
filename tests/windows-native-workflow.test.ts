import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";

test("Windows capture and tray gates select real Cargo test targets", { timeout: 35_000 }, () => {
  const root = process.cwd();
  const workflow = readFileSync(path.join(root, ".github/workflows/bez-native-windows.yml"), "utf8");
  const filters = ["native_cli::process_capture::tests", "registration::tests"];
  const commands = filters.map((filter) => {
    const matches = workflow.split("\n").filter((line) => /\bcargo test\b/.test(line) && line.includes(filter));
    assert.equal(matches.length, 1, `one actual Cargo command must run ${filter}`);
    assert.match(matches[0], /(?:^|\s)-p\s+bez-agent(?:\s|$)/);
    return matches[0];
  });
  const result = spawnSync("cargo", [
    "metadata", "--format-version", "1", "--no-deps", "--locked", "--offline",
    "--manifest-path", path.join(root, "rust/bez-autoheal/Cargo.toml"),
  ], { cwd: root, encoding: "utf8", timeout: 30_000, maxBuffer: 1024 * 1024 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const agent = JSON.parse(result.stdout).packages.find((pkg) => pkg.name === "bez-agent");
  assert.ok(agent, "the native agent package must exist");
  for (const command of commands) {
    const library = /(?:^|\s)--lib(?:\s|$)/.test(command);
    const binary = command.match(/(?:^|\s)--bin(?:\s+|=)([\w-]+)(?:\s|$)/)?.[1];
    assert.notEqual(library, Boolean(binary), "each native suite must select exactly one Cargo target");
    const selected = agent.targets.find((target) => library
      ? target.kind.includes("lib")
      : target.kind.includes("bin") && target.name === binary);
    assert.ok(selected, `Cargo does not declare the selected ${library ? "library" : binary} test target`);
    assert.equal(selected.test, true, "the selected Cargo target must admit tests");
    assert.ok(existsSync(selected.src_path), "the Cargo target source must exist");
  }
});
