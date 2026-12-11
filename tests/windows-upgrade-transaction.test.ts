import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { windowsDesktopPowerShell } from "../src/windows-desktop.js";

const pwsh=process.env.BEZ_PWSH || (process.platform==="win32"?"powershell.exe":"/usr/bin/pwsh");
const available=process.platform==="win32" || existsSync(pwsh);
const candidate=`# Bez rootless Windows client
$BaseUrl = 'https://example.test'
$ConfigToken = 'fixture-token'
$BezClientVersion = '9.9.9'
function Install-Bez {}
function Install-Cli {}
function New-BezInstallCheckpoint {}
function Restore-BezInstallCheckpoint {}
function Restart-BezInstallUi {}
function Start-WebServe {}
`;
function upgradeFixture(options:{candidate?:string;fail?:boolean}={}) {
  const root=mkdtempSync(join(tmpdir(),"bez-upgrade-"));
  try {
    const source=join(root,"source.ps1"),download=join(root,"candidate.ps1"),fixture=join(root,"fixture.ps1");
    writeFileSync(source,windowsDesktopPowerShell());writeFileSync(download,options.candidate??candidate);
    writeFileSync(fixture,String.raw`param([string]$Source,[string]$Candidate,[string]$Scratch,[string]$Fail)
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw $errors[0].Message}
foreach($statement in $ast.EndBlock.Statements){if($statement -is [Management.Automation.Language.FunctionDefinitionAst]){. ([scriptblock]::Create($statement.Extent.Text))}}
$BinDir=Join-Path $Scratch 'bin';[void][IO.Directory]::CreateDirectory($BinDir)
$CliPath=Join-Path $BinDir 'bez.ps1';[IO.File]::WriteAllText($CliPath,'previous-cli')
$BaseUrl='https://example.test';$ConfigToken='fixture-token';$BezClientVersion='1.3.0'
$script:Runs=0;$script:Before=$null;$script:Redirects=$null
function Write-Host {}
function Invoke-WebRequest {
 param([switch]$UseBasicParsing,$Uri,$Headers,$OutFile,$TimeoutSec,$MaximumRedirection)
 $script:Redirects=$MaximumRedirection
 Copy-Item -LiteralPath $Candidate -Destination $OutFile
}
function Invoke-BezUpgradeInstaller([string]$Path){
 $script:Runs++;$script:Before=[IO.File]::ReadAllText($CliPath)
 if(-not (Test-Path -LiteralPath $Path)){throw 'candidate was removed before install'}
 if($Fail -eq 'yes'){throw 'injected transaction failure'}
 [IO.File]::WriteAllText($CliPath,'upgraded-by-transaction')
}
function Start-Process {throw 'unsafe asynchronous replacement path was used'}
try {Upgrade-Bez} catch {$caught=$_.Exception.Message}
@{runs=$script:Runs;before=$script:Before;cli=[IO.File]::ReadAllText($CliPath);error=$caught;redirects=$script:Redirects;remaining=@(Get-ChildItem -LiteralPath $BinDir -Filter '.bez-upgrade-*').Count;legacyBackup=(Test-Path -LiteralPath ($CliPath+'.previous'))}|ConvertTo-Json -Depth 10 -Compress
`);
    const run=spawnSync(pwsh,["-NoProfile","-NonInteractive","-File",fixture,source,download,root,options.fail?"yes":"no"],{encoding:"utf8",timeout:15000});
    assert.equal(run.status,0,run.stderr||run.stdout);
    return JSON.parse(run.stdout);
  } finally {rmSync(root,{recursive:true,force:true})}
}
test("upgrade installs the downloaded version through its transaction before replacing the CLI",{skip:!available},()=>{
  const r=upgradeFixture();
  assert.equal(r.error,null);
  assert.equal(r.runs,1);
  assert.equal(r.before,"previous-cli");
  assert.equal(r.cli,"upgraded-by-transaction");
  assert.equal(r.redirects,0);
  assert.equal(r.remaining,0);
  assert.equal(r.legacyBackup,false);
});
test("failed upgrade leaves the current CLI intact and cleans the staged installer",{skip:!available},()=>{
  const r=upgradeFixture({fail:true});
  assert.match(r.error,/injected transaction failure/);
  assert.equal(r.runs,1);
  assert.equal(r.cli,"previous-cli");
  assert.equal(r.remaining,0);
  assert.equal(r.legacyBackup,false);
});
test("upgrade refuses a legacy installer without rollback functions",{skip:!available},()=>{
  const r=upgradeFixture({candidate:candidate.replace("function Restore-BezInstallCheckpoint {}","")});
  assert.equal(r.runs,0);
  assert.match(r.error,/transactional installer/);
  assert.equal(r.cli,"previous-cli");
  assert.equal(r.remaining,0);
});
test("upgrade refuses a candidate for a different account",{skip:!available},()=>{
  const r=upgradeFixture({candidate:candidate.replace("fixture-token","different-account")});
  assert.equal(r.runs,0);
  assert.match(r.error,/ConfigToken.*does not match/);
  assert.equal(r.cli,"previous-cli");
  assert.equal(r.remaining,0);
});
