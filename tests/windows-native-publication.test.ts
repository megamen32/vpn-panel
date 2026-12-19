import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statfsSync } from "node:fs";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

const tmpfsMagic = 0x01021994;
function fixtureScratch() {
  // Only test the owned file/ZIP and rename/CAS model here, not physical
  // crash durability. Keep real fsync calls on Linux's in-memory filesystem.
  const parent = "/dev/shm";
  assert.equal(statfsSync(parent).type, tmpfsMagic, "publication model scratch must use tmpfs");
  return mkdtempSync(join(parent, "bez-windows-publication-"));
}

test("Windows publication model gets isolated in-memory scratch", {skip: process.platform !== "linux"}, () => {
  const scratch = fixtureScratch();
  try {
    assert.equal(statfsSync(scratch).type, tmpfsMagic);
  } finally {
    rmSync(scratch, {recursive: true, force: true});
  }
});

test("Windows native publication binds acceptance and preserves digest-CAS rollback", { skip: process.platform !== "linux", timeout: 30_000 }, () => {
  const scratch = fixtureScratch();
  try {
    execFileSync("python3", ["-B", "tests/test_windows_native_publication.py"], {
      cwd: fileURLToPath(new URL("../", import.meta.url)), stdio: "pipe", timeout: 25_000,
      env: { ...process.env, TMPDIR: scratch },
    });
  } finally {
    rmSync(scratch, {recursive: true, force: true});
  }
});
