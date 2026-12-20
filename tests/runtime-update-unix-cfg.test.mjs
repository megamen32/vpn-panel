import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {test} from "node:test";

test("ordinary Windows compiles the generic interruption test without importing the Unix consumer fence",()=>{
  const text=readFileSync(new URL("../rust/bez-autoheal/crates/bez-platform/src/runtime_update.rs",import.meta.url),"utf8");
  assert.match(text,/#\[cfg\(unix\)\]\s*pub fn with_committed_current/);
  const testBody=text.split("    #[test]\n    fn actual_interrupted_activation_recovers_without_synthesizing_a_journal()")[1]?.split("\n    #[")[0];
  assert.ok(testBody);
  assert.equal((testBody.match(/#\[cfg\(unix\)\]\s*assert!\(\s*with_committed_current/g)||[]).length,2);
  assert.equal((testBody.match(/with_committed_current\(/g)||[]).length,2);
  assert.match(testBody,/recover_interrupted_with/);
  assert.match(testBody,/install_bundle\(/);
});
