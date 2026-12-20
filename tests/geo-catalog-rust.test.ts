import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, truncate, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { inspectGeoCatalog } from "../src/geo-catalog.js";
import { DEFAULT_SMART_DNS_POLICY } from "../src/smart-dns-policy.js";
import { plannerBinary } from "./helpers/bez-plan.js";

test("the panel geo catalog uses the real Rust projection when configured", async (t) => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "bez-geo-parity-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const time = "2026-01-02T03:04:05.000Z";
  const project = (planner?: string) => inspectGeoCatalog(
    [{ ...DEFAULT_SMART_DNS_POLICY.rules[0], text: "GEOSITE:Custom_TAG" }],
    directory + "/",
    { planner, now: () => time },
  );

  await writeFile(path.join(directory, "geoip.dat"), "");
  await truncate(path.join(directory, "geoip.dat"), 1280);
  await mkdir(path.join(directory, "geosite.dat"));
  await writeFile(path.join(directory, "😀"), "");
  await writeFile(path.join(directory, "\uE000"), "");

  await assert.rejects(project(path.join(directory, "missing-planner")), /geo catalog planner/);
  const legacy = await project();
  assert.equal(legacy.generatedAt, time);
  assert.equal(legacy.assets[0].size, "1.3 KiB");
  assert.equal(legacy.assets[1].exists, false);
  assert.deepEqual(legacy.assets[1].tags, ["category-ru", "custom_tag", "ru-inside"]);
  assert.deepEqual(legacy.availableFiles, ["geoip.dat", "geosite.dat", "😀", "\uE000"]);
  assert.deepEqual(await project(plannerBinary()), legacy);
});

test("the panel's environment selects Rust with its unchanged call site", async (t) => {
  const variable = "VPN_PANEL_GEO_CATALOG_PLANNER";
  const previous = process.env[variable];
  const directory = await mkdtemp(path.join(os.tmpdir(), "bez-geo-config-"));
  t.after(() => {
    if (previous === undefined) delete process.env[variable];
    else process.env[variable] = previous;
    return rm(directory, { recursive: true, force: true });
  });
  process.env[variable] = plannerBinary();
  const report = await inspectGeoCatalog([], directory);
  assert.deepEqual(report.assets.map((item) => item.exists), [false, false]);
  process.env[variable] = path.join(directory, "missing-planner");
  await assert.rejects(inspectGeoCatalog([], directory), /geo catalog planner/);
});
