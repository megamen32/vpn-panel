import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { parsePeerReceipt } from "../scripts/check-macos-attested-peer.mjs";

const good = "match-a:allow:1\nmatch-b:allow:1\ncross-a:deny:0\ncross-b:deny:0\n";
test("only both matching effects and both explicit denials qualify", () => {
  assert.doesNotThrow(() => parsePeerReceipt(good));
  for (const bad of [good.replace("deny:0", "unknown:0"), good.replace("deny:0", "allow:1"), good.replace("deny:0", "deny:1"), good + good, ""]) {
    assert.throws(() => parsePeerReceipt(bad), /peer fixture/);
  }
});
test("native peer effect uses kernel-issued audit token and dynamic code validity only", async () => {
  const src = await readFile(new URL("../scripts/desktop/MacAttestedPeerFixture.c", import.meta.url), "utf8");
  assert.match(src, /getsockopt\(peer, SOL_LOCAL, LOCAL_PEERTOKEN/);
  assert.match(src, /SecCodeCopyGuestWithAttributes\(NULL/);
  assert.match(src, /SecCodeCheckValidity\(guest, kSecCSDefaultFlags, requirement\)/);
  assert.match(src, /verdict == ALLOW \? 1 : 0/);
  assert.doesNotMatch(src, /kSecGuestAttributePid|SecStaticCode|LOCAL_PEERPID/);
});
test("attested peer CI has a dedicated public-only matrix without replacing pre-exec acceptance",async()=>{
  const yaml=await readFile(new URL("../.github/workflows/bez-macos-attested-peer.yml",import.meta.url),"utf8");
  assert.match(yaml,/branches: \['acceptance\/macos-attested-peer'\]/);
  assert.match(yaml,/if: github\.event\.repository\.private == false/);
  assert.match(yaml,/runner: macos-15-intel/);
  assert.match(yaml,/runner: macos-15/);
  assert.match(yaml,/node scripts\/check-macos-attested-peer\.mjs/);
  assert.doesNotMatch(yaml,/continue-on-error|launch_requirement_fixture|publish|upload-release/);
});
test("reports the exact failed tool phase and bounded stderr",async()=>{
  const {nativeToolFailure}=await import("../scripts/check-macos-attested-peer.mjs");
  const err=nativeToolFailure("compile","/usr/bin/xcrun",{
    status:1,stderr:"/tmp/bez-peer-ABC/fixture.c:42: error: compile failed\n"+ "x".repeat(9000)
  },"/tmp/bez-peer-ABC");
  assert.match(err.message,/compile \(\/usr\/bin\/xcrun\).*exit=1/);
  assert.match(err.message,/<fixture>\/fixture.c:42: error: compile failed/);
  assert.ok(err.message.length<2300);
  assert.match(nativeToolFailure("sign","/usr/bin/codesign",{error:new Error("timed out")}).message,/sign.*timed out/);
});
