import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import {macosPrivilegeSetupShell} from "../src/macos-privileges.js";

test("legacy Tailscale capability exception identifies the exact trusted pre-feature helper",()=>{
  const shell=macosPrivilegeSetupShell("",[]);
  const body=shell.match(/cat > "\$stage\/helper" <<'BEZ_HELPER'\n([\s\S]*?)\nBEZ_HELPER/)?.[1];
  assert.ok(body);
  // Frozen output of the last pre-feature generator, before substituting the
  // installing account UID. Reconstructing it from today's helper is invalid
  // after unrelated changes to the helper's commands or guards.
  const legacy=readFileSync(new URL("./fixtures/macos-pre-tailscale-helper.txt",import.meta.url),"utf8");
  const rust=readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/native_cli/tailscale.rs",import.meta.url),"utf8");
  const expected=rust.split("const LEGACY_HELPER_SHA256:")[1]?.match(/"([a-f0-9]{64})"/)?.[1];
  const digest=(script:string)=>createHash("sha256").update(script.trimEnd()+"\n").digest("hex");
  assert.match(expected ?? "",/^[a-f0-9]{64}$/);
  assert.equal(digest(legacy),expected);
  assert.notEqual(digest(body),expected,"new helper failures must not use a legacy exception");
  assert.notEqual(digest(legacy+"\necho changed"),expected,"unknown helper is not a proven legacy capability");
});
