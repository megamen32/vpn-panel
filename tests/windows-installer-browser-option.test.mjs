import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {test} from "node:test";
import {windowsInstallerSource} from "../scripts/build-desktop-installers.mjs";

const source=(name)=>readFileSync(new URL("../scripts/"+name,import.meta.url),"utf8");
test("functional acceptance opts out of browser launch through the real NSIS package",()=>{
 const packageScript=windowsInstallerSource({artifact:"out/Bez.exe",script:"stage/setup.ps1",core:"stage/core.ps1",payload:"stage/native"});
 assert.match(packageScript,/\$\{GetParameters\} \$4\nStrCpy \$5 ""\nStrCmp \$4 "\/NOOPENBROWSER" 0 \+2\nStrCpy \$5 "-NoOpenBrowser"\nExecWait [^\n]+ \$5' \$1/);
 const setup=source("desktop/bez-setup.ps1.in");
 assert.match(setup,/param\([^\n]*\[switch\]\$NoOpenBrowser\)/);
 assert.match(setup,/Install-Client \$grant[\s\S]*?if\(-not \$NoOpenBrowser\)\{Start-Process 'http:\/\/127\.0\.0\.1:28110\/'\}/);
 const ui=source("fixtures/windows-native-installer-ui.ps1");
 assert.match(ui,/StartInfo\.ArgumentList\.Add\('\/NOOPENBROWSER'\)/);
 assert.doesNotMatch(ui,/Browser cleanup:|ownedBrowserProcessesStopped/);
});
