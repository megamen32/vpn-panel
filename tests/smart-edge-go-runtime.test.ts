import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import test from "node:test";

test("canonical Smart Edge deploy installs the Go runtime without privilege expansion", async () => {
  const deploy = await readFile(new URL("../scripts/smart-edge-deploy.mjs", import.meta.url), "utf8");
  const unit = await readFile(new URL("../infra/smart-edge/smart-edge.service", import.meta.url), "utf8");
  const makefile = await readFile(new URL("../scripts/smartedge-go/Makefile", import.meta.url), "utf8");

  assert.match(deploy, /path\.join\(ROOT, 'scripts', 'smartedge-go'\)/);
  assert.match(deploy, /CGO_ENABLED/);
  assert.match(deploy, /\/usr\/local\/bin\/smart-edge/);
  assert.doesNotMatch(deploy, /smart-edge\.py/);

  assert.match(unit, /^User=nobody$/m);
  assert.match(unit, /^Group=nogroup$/m);
  assert.match(unit, /^ExecStart=\/usr\/local\/bin\/smart-edge$/m);
  assert.doesNotMatch(unit, /python3/);
  assert.doesNotMatch(makefile, /deploy-edge|\bscp\b|\bssh\b/);
  await assert.rejects(
    readFile(new URL("../scripts/smartedge-go/smart-edge.service", import.meta.url)),
    { code: "ENOENT" },
  );
});
