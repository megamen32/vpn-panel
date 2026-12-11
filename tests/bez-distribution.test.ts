import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile, readFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { renderBezDistribution, writeDistributionDirectory, checkDistributionDirectory } from "../scripts/render-bez-distribution.mjs";

const release = {
  schema: "bez.release.v1",
  source: { repository: "megamen32/vpn-panel", commit: "a".repeat(40) },
  version: "1.2.0",
  artifacts: { "dist/server.js": { sha256: "b".repeat(64), bytes: 123 } },
  privateMetadata: { token: "must-not-be-published", config: { password: "private-value" } },
};

test("distribution derives its version and source identity from the canonical release", async () => {
  const files = await renderBezDistribution(release);
  const manifest = JSON.parse(files["distribution.json"]);
  assert.equal(manifest.version, release.version);
  assert.deepEqual(manifest.source, {
    ...release.source,
    url: "https://github.com/megamen32/vpn-panel/commit/" + release.source.commit,
  });
  assert.equal(manifest.panel.login, "https://vpn.example.com/login");
  assert.equal(manifest.panel.account, "https://vpn.example.com/account");
  assert.equal(manifest.installers.macos.requiresPersonalToken, true);
  assert.equal(manifest.installers.windows.requiresPersonalToken, true);
  assert.match(files["README.md"], /1\.2\.0/);
  assert.match(files["README.md"], /Источники|Исходники/);
  const output = Object.values(files).join("\n");
  assert.ok(!output.includes("must-not-be-published"));
  assert.ok(!output.includes("private-value"));
  assert.ok(!output.includes("dist/server.js"));
  assert.ok(!output.includes("curl -fsSL"));
  assert.ok(!output.includes("bootstrap"));
});

test("distribution rejects untrusted source identity and malformed version before writing", async () => {
  await assert.rejects(renderBezDistribution({ ...release, schema: "other" }));
  await assert.rejects(renderBezDistribution({ ...release, source: { ...release.source, repository: "other/repo" } }));
  await assert.rejects(renderBezDistribution({ ...release, source: { ...release.source, commit: "main" } }));
  await assert.rejects(renderBezDistribution({ ...release, version: "1.2.0\nextra" }));
});

test("distribution guard detects independent executable UI and stale generated files", async () => {
  const directory = await mkdtemp(join(tmpdir(), "bez-distribution-"));
  try {
    const files = await renderBezDistribution(release);
    await mkdir(join(directory, ".git"));
    await writeDistributionDirectory(directory, files);
    await checkDistributionDirectory(directory, files);
    assert.equal(await readFile(join(directory, "README.md"), "utf8"), files["README.md"]);
    await writeFile(join(directory, "web-ui.py"), "raise RuntimeError('independent UI')\n");
    await assert.rejects(checkDistributionDirectory(directory, files), /unsupported files: web-ui\.py/);
    await assert.rejects(writeDistributionDirectory(directory, files), /independent legacy files/);
    await rm(join(directory, "web-ui.py"));
    await writeFile(join(directory, "README.md"), "manual edit\n");
    await assert.rejects(checkDistributionDirectory(directory, files), /stale: README\.md/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
