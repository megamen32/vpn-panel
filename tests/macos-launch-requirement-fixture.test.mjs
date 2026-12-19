import {test} from "node:test";
import assert from "node:assert/strict";
import {parseReceipt} from "../scripts/check-macos-launch-requirement.mjs";

test("requires both positive controls and both crossed denials; parse failures do not count",()=>{
  const text="match-a:ran\nmatch-b:ran\ncross-a:denied\ncross-b:denied\n";
  assert.doesNotThrow(()=>parseReceipt(text));
  for (const bad of [text.replace("cross-a:denied","cross-a:ran"),text.replace("match-a:ran",""),text+text,""]) {
    assert.throws(()=>parseReceipt(bad),/incomplete/);
  }
});

test("direct-launch fixture only runs on explicit dispatch or the exact dedicated push ref",async()=>{
  const {readFile}=await import("node:fs/promises");
  const source=await readFile(new URL("../.github/workflows/bez-native-macos.yml",import.meta.url),"utf8");
  const step=source.split("      - name: Probe public macOS direct-launch constraints (compatibility only)\n")[1]?.split("      - name: ")[0]??"";
  const condition=(step.match(/^        if: (.+)$/m)??[])[1];
  assert.equal(condition,"(github.event_name == 'workflow_dispatch' && inputs.launch_requirement_fixture) || (github.event_name == 'push' && github.ref == 'refs/heads/acceptance/macos-launch-constraint')");
  assert.match(source,/if: github\.event\.repository\.private == false/);
  assert.match(source,/launch_requirement_fixture:\n\s+description: Run disposable launch-constraint API fixture\n\s+type: boolean\n\s+default: false/);
});

test("uses exactly one codesign CDHash field, not a candidate or ambiguous digest", async()=>{
  const {parseCodeDirectoryHash}=await import("../scripts/check-macos-launch-requirement.mjs");
  const good="ab".repeat(20);
  assert.equal(parseCodeDirectoryHash("Identifier=fixture\nCDHash="+good+"\n"),good);
  for (const bad of ["", "CandidateCDHash="+good, "CDHash=abc", "CDHash="+good+"\nCDHash="+good]) {
    assert.throws(()=>parseCodeDirectoryHash(bad),/exact CDHash/);
  }
});

test("failed launch reports only bounded case receipts, not crash output",async()=>{
  const {caseDiagnostics}=await import("../scripts/check-macos-launch-requirement.mjs");
  const line="fixture-case=cross-a started=true status=0 marker=true terminal=exit";
  assert.equal(caseDiagnostics("backtrace\n"+line+"\nuntrusted fixture-case=oops\n"),line);
  assert.equal(caseDiagnostics("unexpected output"),"");
});

test("every direct-launch fixture source change selects the native workflow", async()=>{
  const {readFile}=await import("node:fs/promises");
  const source=await readFile(new URL("../.github/workflows/bez-native-macos.yml",import.meta.url),"utf8");
  const paths=source.split("    paths:\n")[1]?.split("  workflow_dispatch:")[0]??"";
  for (const path of [
    "scripts/check-macos-launch-requirement.mjs",
    "scripts/desktop/MacLaunchRequirementFixture.swift",
    "tests/macos-launch-requirement-fixture.test.mjs",
  ]) assert.ok(paths.split("\n").includes(`      - '${path}'`),path);
});

test("keeps disk identity controls separate from runtime results and rejects unknown denials",async()=>{
  const {caseDiagnostics, parseReceipt}=await import("../scripts/check-macos-launch-requirement.mjs");
  const disk="fixture-disk=cross-a verdict=mismatch";
  const runtime="fixture-case=cross-a started=false status=none marker=false terminal=run-error verdict=unknown";
  assert.equal(caseDiagnostics("backtrace\n"+disk+"\n"+runtime+"\n"),disk+"\n"+runtime);
  assert.throws(()=>parseReceipt("match-a:ran\nmatch-b:ran\ncross-a:unknown\ncross-b:denied\n"),/unexpected/);
  const {readFile}=await import("node:fs/promises");
  const swift=await readFile(new URL("../scripts/desktop/MacLaunchRequirementFixture.swift",import.meta.url),"utf8");
  assert.match(swift,/SecStaticCodeCheckValidity\(/);
  assert.match(swift,/errSecCSReqFailed/);
  assert.match(swift,/fixtureCase in cases/);
});
