import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {test} from "node:test";

const read=(path)=>readFileSync(new URL("../"+path,import.meta.url),"utf8");
test("WinINet transport checks canonical global mode, not the legacy transport label",()=>{
 const smoke=read("scripts/test-windows-native-transport.ps1");
 const web=read("rust/bez-autoheal/crates/bez-agent/src/web.rs");
 const legacy=read("rust/bez-autoheal/crates/bez-agent/src/web/native.rs");
 assert.match(legacy,/"global" => payload\["transport"\]/);
 assert.match(web,/Get, "\/api\/v1\/state"\) => match desktop_state/);
 const readback=smoke.split("$result.httpConnectPassed=$true")[1].split("$result.systemProxyReadbackPassed=$true")[0];
 assert.match(readback,/Invoke-RestMethod -Uri 'http:\/\/127\.0\.0\.1:28110\/api\/v1\/state' -TimeoutSec 10 -NoProxy/);
 assert.match(readback,/\$status\.connection -ceq 'global' -and \$status\.proxyManaged -eq \$true/);
 assert.match(readback,/\$journal\.applied\.server -ceq/);
 assert.match(smoke,/\$result\.systemProxyConsumerPassed=\$true/);
 assert.match(smoke,/\$result\.proxyRestored=\$true/);
});
