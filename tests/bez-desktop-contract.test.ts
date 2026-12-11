import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BEZ_DESKTOP_CONTRACT, bezDesktopPythonSupport, bezDesktopPowerShellSupport } from "../src/bez-desktop-contract.js";
import { bezWindowsInstallerScript } from "../src/windows-installer.js";

const macState = {
  running: true, connection: "global", transport: "socks", clientVersion: "fixture-version",
  routing: { mode: "smart", default: "direct" }, statusLabel: "Fixture status",
  capabilities: {
    profiles: ["smart", "full", "except-ru", "custom"],
    connections: ["off", "local", "global", "vpn", "smart-dns"], transports: ["http", "socks"],
    actions: Object.keys(BEZ_DESKTOP_CONTRACT.actions),
  },
  endpoint: { selected: "fixture-a", strategy: "leastping", candidates: [{ id: "fixture-a", label: "Endpoint A" }] },
  hosts: { targets: [{ id: "fixture-edge", label: "Edge", checked: false }], groups: [{ id: "openai", label: "OpenAI", checked: true }] },
  network: { label: "Fixture network" }, update: { automatic: false },
};
const windowsState = {
  ...macState, transport: "http",
  capabilities: { profiles: ["smart", "full"], connections: ["off", "local", "global"], transports: [], actions: ["profile", "connection", "update", "upgrade", "check", "route-check", "hosts-target", "off"] },
  hosts: { targets: [{ id: "fixture-edge", label: "Edge", checked: false }], groups: [] },
};
const payloads: unknown[] = [
  {action:"profile",value:"full"}, {action:"connection",value:"global",transport:"socks"},
  {action:"hosts-group",value:"openai",enabled:false}, {action:"route-check",value:"mcp.example.com"},
  {action:"endpoint",value:"fixture-a"}, {action:"auto-update",value:true},
  {action:"route-check",value:"example.com;Write-Host injected"}, {action:"route-check",value:"https://example.com"},
  {action:"profile",value:"unsupported"}, {action:"connection",value:"vpn",transport:"socks"},
  {action:"hosts-group",value:"openai",enabled:"false"}, {action:"unknown"}, {action:"PROFILE",value:"full"},
  {action:"off",value:null}, {action:"off",enabled:false}, {action:"off",extra:"ignored"}, null,
  {action:"profile",value:"FULL"}, {action:"connection",value:"global",transport:"SOCKS"},
  {Action:"profile",value:"full"}, {action:"profile",value:1},
  {action:"off",confirmation:"profile-cache"}, {action:"profile",value:"full",confirmation:true},
  {action:"hosts-target",value:"off",confirmation:"hosts-unverified"},
  {action:"profile",value:"full",confirmation:"unknown"},
];
const fixtures = [macState, windowsState, {...macState,running:false,connection:"off"}];

function pythonResult(): any[] {
  const body = "import json,sys\n" + bezDesktopPythonSupport() + String.raw`
inputs=json.load(sys.stdin)
print(json.dumps([{"menu":bez_desktop_menu(s),"errors":[bez_desktop_action_error(s,p) for p in inputs["payloads"]]} for s in inputs["states"]],ensure_ascii=False))
`;
  const r=spawnSync(process.env.PYTHON || "python3",["-c",body],{input:JSON.stringify({states:fixtures,payloads}),encoding:"utf8"});
  assert.equal(r.status,0,r.stderr); return JSON.parse(r.stdout);
}
function flatten(nodes: any[]): any[] { return nodes.flatMap(node => [node,...flatten(node.children || [])]); }

test("shared menu preserves platform capabilities, checked state and action payloads",()=>{
  const rows=pythonResult();
  const mac=flatten(rows[0].menu),win=flatten(rows[1].menu),off=flatten(rows[2].menu);
  assert.equal(mac.find(n=>n.id==="connection-transport:socks").checked,true);
  assert.deepEqual(mac.find(n=>n.id==="connection-transport:socks").payload,{action:"connection",value:"global",transport:"socks"});
  assert.deepEqual(mac.find(n=>n.id==="hosts-group:openai").payload,{action:"hosts-group",value:"openai",enabled:false});
  assert.equal(win.find(n=>n.id==="profile:smart").checked,true);
  assert.equal(win.some(n=>["profile:custom","connection-mode:vpn","endpoint","hosts-group:openai"].includes(n.id)),false);
  assert.equal(off.some(n=>n.id==="check"),false);
  assert.equal(off.some(n=>n.id==="connection-transport:http"),false);
  assert.equal(off.some(n=>n.id==="connection-transport:socks"),false);
  assert.equal(off.find(n=>n.id==="endpoint-item:fixture-a").enabled,false);
  assert.equal(rows[0].errors[3],null);
  assert.equal(rows[0].errors[6],"invalid_hostname");
  assert.equal(rows[0].errors[7],"invalid_hostname");
  assert.equal(rows[0].errors[12],"unknown_action");
  assert.equal(rows[1].errors[1],"invalid_transport");
  assert.equal(rows[2].errors[4],"not_running");
  assert.ok(rows[0].errors.slice(6).every((value:unknown)=>typeof value==="string"));
});

const pwsh = process.env.BEZ_PWSH || (process.platform === "win32" ? "powershell.exe" : "/usr/bin/pwsh");
const available = process.platform === "win32" || existsSync(pwsh);
test("PowerShell and Python execute the same contract for menus and action validation",{skip:!available},()=>{
  const dir=mkdtempSync(join(tmpdir(),"bez-contract-"));
  try {
    const input=join(dir,"fixture.json"),script=join(dir,"contract.ps1");
    writeFileSync(input,JSON.stringify({states:fixtures,payloads}));
    writeFileSync(script,bezDesktopPowerShellSupport()+String.raw`
$ErrorActionPreference='Stop'
$inputs=Get-Content -LiteralPath $args[0] -Raw | ConvertFrom-Json
$results=@()
foreach($state in $inputs.states) {
  $errors=@()
  foreach($payload in $inputs.payloads) { $errors+=,(Get-BezDesktopActionError $state $payload) }
  $results+=@{menu=@(Get-BezDesktopMenu $state);errors=$errors}
}
ConvertTo-Json -InputObject $results -Depth 32 -Compress
`);
    const r=spawnSync(pwsh,["-NoLogo","-NoProfile","-NonInteractive","-File",script,input],{encoding:"utf8",timeout:30_000});
    assert.equal(r.status,0,r.stderr);
    assert.deepEqual(JSON.parse(r.stdout.trim()),pythonResult());
  } finally {rmSync(dir,{recursive:true,force:true});}
});

test("generated Windows client parses in PowerShell",{skip:!available},()=>{
  const dir=mkdtempSync(join(tmpdir(),"bez-parser-"));
  try {
    const script=join(dir,"bez.ps1"),parser=join(dir,"parse.ps1");
    writeFileSync(script,bezWindowsInstallerScript("https://vpn.example.invalid","fixture-token"));
    writeFileSync(parser,"$tokens=$null; $errors=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($args[0],[ref]$tokens,[ref]$errors); if($errors.Count){$errors | ForEach-Object {Write-Output $_.Message};exit 1}");
    const r=spawnSync(pwsh,["-NoLogo","-NoProfile","-NonInteractive","-File",parser,script],{encoding:"utf8",timeout:30_000});
    assert.equal(r.status,0,r.stdout+r.stderr);
  } finally {rmSync(dir,{recursive:true,force:true});}
});
