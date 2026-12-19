import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
const read=name=>readFileSync(new URL("../"+name,import.meta.url),"utf8");
test("guarded receipt records the fixed installed DNS preimage before effects and compares the same generation",()=>{
  const adapter=read("rust/bez-autoheal/crates/bez-agent/src/bin/native_xray/macos.rs");
  const swift=read("src/macos-smart-dns.ts");
  assert.match(swift,/func watchdogDnsPreimage/);
  assert.match(adapter,/\["watchdog-preimage"\]/);
  assert.match(adapter,/receipt\.exact_dns_scope/);
  assert.match(adapter,/"activationPermitted":false/);
  assert.doesNotMatch(swift.slice(swift.indexOf("func watchdogDnsPreimage"),swift.indexOf("func configure")),/SCPreferencesApplyChanges|SCPreferencesCommitChanges/);
});
