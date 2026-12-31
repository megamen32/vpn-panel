import assert from "node:assert/strict";
import {execFileSync, spawnSync} from "node:child_process";
import {mkdir, mkdtemp, readdir, rm, writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import test from "node:test";

const builder = fileURLToPath(new URL("../scripts/build-desktop-installers.mjs", import.meta.url));

test("an unsuccessful macOS package build leaves no private workspace", async () => {
  const temp = await mkdtemp(join(tmpdir(), "bez-installer-test-"));
  try {
    const root = join(temp, "src");
    const out = join(temp, "out");
    const scratch = join(temp, "tmp");
    await mkdir(join(root, "dist"), {recursive: true});
    await mkdir(scratch);
    await writeFile(join(root, "package.json"), '{"type":"module"}');
    await writeFile(join(root, "dist", "bez-version.js"), 'export const BEZ_CLIENT_VERSION = "1.2.3";');
    const git = (...args) => execFileSync("git", args, {cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"]});
    git("init");
    git("add", ".");
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
      "-c", "core.hooksPath=/dev/null", "commit", "-m", "Build fixture");
    const commit = git("rev-parse", "HEAD").trim();

    const result = spawnSync(process.execPath, [builder, "--root", root, "--out", out,
      "--platform", "macos-x64", "--commit", commit], {
      encoding: "utf8", env: {...process.env, TMPDIR: scratch, TMP: scratch, TEMP: scratch},
    });
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, process.platform === "darwin" ? /dependencies\.json/ : /Apple's native toolchain/);
    assert.deepEqual(await readdir(out), ["1.2.3"]);
    assert.deepEqual(await readdir(scratch), []);
  } finally {
    await rm(temp, {recursive: true, force: true});
  }
});
