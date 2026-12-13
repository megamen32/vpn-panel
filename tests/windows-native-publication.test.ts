import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

test("Windows native publication binds acceptance and preserves digest-CAS rollback", { skip: process.platform !== "linux", timeout: 30_000 }, () => {
  execFileSync("python3", ["-B", "tests/test_windows_native_publication.py"], {
    cwd: fileURLToPath(new URL("../", import.meta.url)), stdio: "pipe", timeout: 25_000,
  });
});
