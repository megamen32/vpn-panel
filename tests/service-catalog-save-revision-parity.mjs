// Black-box parity with the current Node catalog saver; only disposable files.
import assert from "node:assert/strict";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { saveServiceCatalog, ServiceCatalogRevisionConflictError } from "../src/service-catalog.ts";

const binary = process.argv[2];
assert.ok(binary, "pass the exact native planner binary");
const root = await mkdtemp(join(tmpdir(), "bez-catalog-save-oracle-"));
const stamp = "2026-07-20T13:02:50.000Z";
const cases = [
  ["first missing", null, stamp, true, stamp],
  ["unexpected missing", null, stamp, false, stamp],
  ["exact existing", stamp, stamp, false, stamp],
  ["stale revision", stamp, "stale", false, stamp],
  ["bootstrap race", stamp, stamp, true, stamp],
  ["clock behind", "2026-07-20T13:02:51.998Z", "2026-07-20T13:02:51.998Z", false, stamp],
  ["date-only", "2026-07-21", "2026-07-21", false, stamp],
  ["no milliseconds", "2026-07-21T12:15:00Z", "2026-07-21T12:15:00Z", false, stamp],
  ["leap day", "2024-02-29T23:59:59.999Z", "2024-02-29T23:59:59.999Z", false, "2024-02-28T00:00:00.000Z"],
  ["enter leap day", "2024-02-28T23:59:59.999Z", "2024-02-28T23:59:59.999Z", false, "2024-02-28T00:00:00.000Z"],
  ["century nonleap", "2100-02-28T23:59:59.999Z", "2100-02-28T23:59:59.999Z", false, stamp],
  ["year carry", "2026-12-31T23:59:59.999Z", "2026-12-31T23:59:59.999Z", false, stamp],
  ["clock ahead", stamp, stamp, false, "2026-07-21T00:00:00.000Z"],
  ["epoch bootstrap", null, stamp, true, "1970-01-01T00:00:00.000Z"],
];
const catalog = (updatedAt) => ({schemaVersion:2, updatedAt, description:"fixture", services:[]});
try {
  for (const [i,[name,currentRevision,expectedRevision,allowMissingExpectedRevision,now]] of cases.entries()) {
    const file = join(root, String(i) + ".json");
    if (currentRevision !== null) await writeFile(file, JSON.stringify(catalog(currentRevision)));
    let expected;
    const originalNow = Date.now;
    Date.now = () => Date.parse(now);
    try {
      const saved = await saveServiceCatalog(catalog(stamp), file, {expectedRevision,allowMissingExpectedRevision});
      expected = {status:"ready",updatedAt:saved.updatedAt};
    } catch (error) {
      if (!(error instanceof ServiceCatalogRevisionConflictError)) throw error;
      expected = {status:"conflict",currentRevision:error.currentRevision ?? null};
      if (currentRevision !== null) assert.equal(JSON.parse(await readFile(file,"utf8")).updatedAt, currentRevision);
    } finally { Date.now = originalNow; }
    const result = spawnSync(binary, ["service-catalog-save-revision","--json"], {
      input:JSON.stringify({currentRevision,expectedRevision,allowMissingExpectedRevision,now}),
      encoding:"utf8"
    });
    assert.equal(result.status, 0, name + ": " + result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), expected, name);
  }
  for(const [name, input] of [
    ["unsupported revision", {currentRevision:"2026/07/21",expectedRevision:"2026/07/21",allowMissingExpectedRevision:false,now:stamp}],
    ["invalid calendar", {currentRevision:"2026-02-29",expectedRevision:"2026-02-29",allowMissingExpectedRevision:false,now:stamp}],
    ["overflow", {currentRevision:"9999-12-31T23:59:59.999Z",expectedRevision:"9999-12-31T23:59:59.999Z",allowMissingExpectedRevision:false,now:stamp}],
    ["missing observation", {expectedRevision:stamp,allowMissingExpectedRevision:true,now:stamp}],
    ["unsupported now", {currentRevision:null,expectedRevision:stamp,allowMissingExpectedRevision:true,now:"2026-07-20"}],
  ]) {
    const result=spawnSync(binary,["service-catalog-save-revision","--json"],{input:JSON.stringify(input),encoding:"utf8"});
    assert.notEqual(result.status,0,name);
    assert.equal(result.stdout,"",name);
  }
  console.log(`Node/Rust revision parity: ${cases.length} matched + 5 fail-closed cases`);
} finally { await rm(root,{recursive:true,force:true}); }
