import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {test} from "node:test";
const file=(path)=>readFileSync(new URL("../"+path,import.meta.url),"utf8");
test("production and native verification share the wide Windows Shell Link path",()=>{
 const product=file("rust/bez-autoheal/crates/bez-agent/src/runtime_cli/windows.rs");
 const assertion=file("scripts/test-windows-native-installer.ps1");
 const workflow=file(".github/workflows/bez-native-windows.yml");
 assert.match(product,/include_bytes!\("windows-shortcut\.ps1"\)/);
 assert.match(product,/\[BezShellLink\]::Save/);
 assert.doesNotMatch(product,/WScript\.Shell/);
 assert.match(assertion,/\[BezShellLink\]::Read\(\$shortcut\)/);
 assert.match(assertion,/OrdinalIgnoreCase\.Equals\(\$launcher,\(Get-InstallerPathKey \$ExpectedLauncher\)\)/);
 assert.match(workflow,/windows-shortcut-powershell51\.ps1/);
});
