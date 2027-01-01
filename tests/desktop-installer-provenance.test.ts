import test from "node:test";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

test("public installer provenance is bound to real Git objects and the canonical exporter", { timeout: 60000 }, () => {
  execFileSync("python3", ["-B", "tests/test_desktop_source_provenance.py"], {
    cwd: fileURLToPath(new URL("../", import.meta.url)), stdio: "pipe", timeout: 55000,
  });
});
