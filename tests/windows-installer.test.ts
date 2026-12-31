import { windowsDesktopPowerShell } from "../src/windows-desktop.js";
import { BEZ_DASHBOARD_HTML } from "../src/bez-web-ui.js";
import test from "node:test";
import assert from "node:assert/strict";
import { bezWindowsInstallerCommand, bezWindowsInstallerScript } from "../src/windows-installer.js";
import { BEZ_DESKTOP_CONTRACT } from "../src/bez-desktop-contract.js";
import { getBezHostsTargets, BEZ_HOSTS_DOMAINS } from "../src/bez-hosts.js";
import { MACOS_CONFIG_TOKEN } from "../src/macos-token.js";

// The token of the account the bootstrap is generated for.
const CLIENT_TOKEN = "client-token";

test("bez windows bootstrap installs a rootless Xray user-proxy CLI", () => {
  const script = bezWindowsInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  for (const command of ["install", "update", "smart", "all", "off", "status", "logs", "proxy", "unproxy", "web", "web-serve"]) {
    assert.match(script, new RegExp(`'${command}'`));
  }
  assert.ok(script.includes("$BaseUrl = 'https://vpn.example.com'"));
  assert.ok(script.includes(`$ConfigToken = '${CLIENT_TOKEN}'`));
  // The panel capability token must never travel into a bootstrap script.
  assert.ok(!script.includes(MACOS_CONFIG_TOKEN));
  assert.match(script, /LOCALAPPDATA/);
  assert.match(script, /BezVPN/);
  assert.match(script, /install\/bez-windows/);
  assert.match(script, /client-xray-config\?mode=/);
  assert.match(script, /Authorization = 'Bearer '/);
  assert.match(script, /CurrentVersion\\Run/);
  assert.match(script, /CurrentVersion\\Internet Settings/);
  assert.match(script, /Get-FileHash -Path \$zip -Algorithm SHA256/);
  assert.match(script, /Expand-Archive/);
  assert.match(script, /run -test -config/);
  assert.match(script, /AMD64.*Xray-windows-64\.zip/);
  assert.match(script, /ARM64.*Xray-windows-arm64-v8a\.zip/);
  assert.match(script, /InternetSetOption/);
  assert.match(script, /Stop-Process/);
  assert.match(script, /bez-daemon\.ps1/);
  assert.match(script, /28108/);
  assert.match(script, /28109/);
  assert.doesNotMatch(script, /schtasks|Register-ScheduledTask/);
  assert.doesNotMatch(script, /HKLM:/);
  assert.match(script, /Set-BezHosts/);
  assert.match(script, /-Verb RunAs/);
  assert.match(script, /function Install-BezSmartDnsRuntime/);
  assert.match(script, /'smart-dns-setup' \{[^\n]*Install-BezSmartDnsRuntime/);
  const installBody=script.match(/function Install-Bez \{([\s\S]*?)\nfunction /)![1];
  assert.doesNotMatch(installBody, /Install-BezSmartDnsRuntime|Ensure-BezSmartDnsRuntime|RegisterTaskDefinition/);
  assert.match(installBody, /Set-Content -LiteralPath \$ConnectionPath -Value 'global'/);
});

test("bez web dashboard mirrors the macOS local dashboard core", () => {
  const script = bezWindowsInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  assert.match(script, /TcpListener/);
  assert.match(script, /\$WebPort = 28110/);
  assert.match(script, /BezVPN-Web/);
  assert.match(script, /'\/api\/status'/);
  assert.match(script, /'\/api\/profile'/);
  assert.match(script, /'\/api\/off'/);
  assert.match(script, /'\/api\/update'/);
  assert.match(script, /'\/api\/check'/);
  assert.match(script, /'\/proxy\.pac'/);
  assert.match(script, /x-bez-csrf/);
  assert.match(script, /FromBase64String\(\$DashboardHtmlB64\)/);
  assert.match(script, /https:\/\/t\.me\//);
  assert.match(script, /application\/x-ns-proxy-autoconfig/);
  const blob = script.match(/\$DashboardHtmlB64 = '([A-Za-z0-9+/=]+)'/);
  assert.ok(blob, "dashboard html base64 blob present");
  const html = Buffer.from(blob[1], "base64").toString("utf8");
  assert.match(html, /<html lang="ru">/);
  assert.match(html, /X-Bez-CSRF/);
  assert.match(html, /__BEZ_CSRF__/);
  assert.equal(html, BEZ_DASHBOARD_HTML);
  assert.match(html, /\/api\/v1\/state/);
  assert.match(html, /\/api\/v1\/actions/);
  assert.match(html, /csrf_mismatch/);
  assert.match(html, /\/api\/v1\/session/);
  assert.match(html, /hosts-preview/);
  const contractBlob = script.match(/\$BezDesktopContract = .*FromBase64String\('([A-Za-z0-9+/=]+)'\)/);
  assert.ok(contractBlob);
  assert.deepEqual(JSON.parse(Buffer.from(contractBlob[1], "base64").toString("utf8")), BEZ_DESKTOP_CONTRACT);
  const hostsBlob = script.match(/\$BezHostsPolicy = .*FromBase64String\('([A-Za-z0-9+/=]+)'\)/);
  assert.ok(hostsBlob);
  const hosts = JSON.parse(Buffer.from(hostsBlob[1], "base64").toString("utf8"));
  assert.deepEqual(hosts.targets, getBezHostsTargets().map(({ id, label }) => ({ id, label })));
  assert.deepEqual(hosts.domains, BEZ_HOSTS_DOMAINS);
  assert.match(script, /Get-BezHostsPreview/);
  assert.match(script, /Get-BezHostsAddress/);
  assert.doesNotMatch(Buffer.from(hostsBlob[1], "base64").toString("utf8"), /192\\.0\\.2\\./);
  assert.ok(!html.includes("`"), "dashboard js must avoid backticks");
});

test("bez windows script is plain ASCII without PowerShell escape hazards", () => {
  const script = bezWindowsInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  for (const character of script) {
    assert.ok(character.charCodeAt(0) < 128, `non-ascii character: ${JSON.stringify(character)}`);
  }
  assert.ok(!script.includes("`"), "backtick is a PowerShell escape hazard");
  assert.ok(!script.includes("${"), "dollar-brace would break the generator template");
  assert.ok(script.endsWith("\n"));
});

test("bez windows script strips trailing slashes and quotes from the base URL", () => {
  const script = bezWindowsInstallerScript("https://vpn.example.com///", CLIENT_TOKEN);
  assert.ok(script.includes("$BaseUrl = 'https://vpn.example.com'"));
  assert.ok(!script.includes(" bez.ps1'''"));
});

test("Bez Windows installs a native system tray with quick controls", () => {
  const script = bezWindowsInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  assert.match(script, /(?:System\.)?Windows\.Forms\.NotifyIcon/);
  assert.match(script, /Start-BezTray/);
  assert.match(script, /tray-serve/);
  const desktop = windowsDesktopPowerShell();
  const tray = desktop.slice(desktop.indexOf("function Start-BezTray"));
  assert.match(tray, /\/api\/v1\/state/);
  assert.match(tray, /\/api\/v1\/actions/);
  assert.match(tray, /Add-BezTrayNodes/);
  assert.doesNotMatch(tray, /Get-Mode|Get-BezDesktopState|Invoke-BezCli|Get-CimInstance|Test-LocalPort|Enable Smart/);
  assert.match(tray, /SendAsync/);
});


test("Windows bootstrap authenticates the persisted CLI and keeps the calling shell alive", () => {
  const script = bezWindowsInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  assert.match(script, /Authorization=\('Bearer '\+\$ConfigToken\)/);
  assert.match(script, /if \(-not \$PSScriptRoot\) \{ Install-Bez; return \}/);
  assert.match(script, /\$env:Path = \$Dir \+ ';' \+ \$env:Path/);
  assert.match(bezWindowsInstallerCommand("https://vpn.example.com", CLIENT_TOKEN), /\| iex$/);
  assert.ok(!script.includes("-File', $PSCommandPath"));
  assert.ok(!script.includes("-File',$PSCommandPath"));
});

test("Turning Windows Bez off preserves installation and startup must succeed before changing proxy", () => {
  const script = bezWindowsInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const installed = script.slice(script.indexOf("function Test-Installed"), script.indexOf("function Get-Mode"));
  assert.match(installed, /Test-Path \$XrayBin/);
  assert.match(installed, /Test-Path \$ConfigPath/);
  assert.doesNotMatch(installed, /RunKey/);
  assert.doesNotMatch(script, /\[void\]\(Wait-Proxy\)/);
});

test("Windows tray uses a single-instance mutex and the persistent quoted CLI path", () => {
  const script = bezWindowsInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  assert.match(script, /function Ensure-Tray/);
  assert.match(script, /(?:System\.)?Threading\.Mutex/);
  assert.match(script, /AbandonedMutexException/);
  assert.match(script, /\$mutex\.ReleaseMutex\(\)/);
  assert.match(script, /\$mutex\.Dispose\(\)/);
  assert.match(script, /'-STA'.*'\-File', \('"' \+ \$CliPath \+ '"'\), 'tray-serve'/);
});

test("Windows installer command quotes a personal token as a PowerShell literal", () => {
  const command = bezWindowsInstallerCommand("https://vpn.example.com/", "it's-a-token");
  assert.ok(command.includes("Authorization='Bearer it''s-a-token'"));
});
