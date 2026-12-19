import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";
import { createConnection } from "node:net";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { bezWindowsInstallerScript } from "../src/windows-installer.js";
import { BEZ_CLIENT_VERSION } from "../src/bez-version.js";

const pwsh = process.env.BEZ_PWSH || (process.platform === "win32" ? "powershell.exe" : "/usr/bin/pwsh");
const available = process.platform === "win32" || existsSync(pwsh);

async function request(port: number, raw: string, fragment = false) {
  const bytes = Buffer.from(raw, "utf8");
  const response = await new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    const socket = createConnection({ host: "127.0.0.1", port });
    socket.setTimeout(4_000, () => socket.destroy(new Error("HTTP response timed out")));
    socket.on("data", chunk => chunks.push(chunk));
    socket.once("error", reject);
    socket.once("end", () => resolve(Buffer.concat(chunks)));
    socket.once("connect", () => {
      socket.setNoDelay(true);
      void (async () => {
        if (!fragment) { socket.write(bytes); return; }
        for (let offset = 0; offset < bytes.length; offset += 7) {
          if (socket.destroyed) return;
          socket.write(bytes.subarray(offset, offset + 7));
          await delay(2);
        }
      })().catch(error => socket.destroy(error));
    });
  });
  const boundary = response.indexOf("\r\n\r\n");
  assert.ok(boundary >= 0, "server must return an HTTP response instead of resetting the connection");
  const headers = response.subarray(0, boundary).toString("ascii");
  const body = response.subarray(boundary + 4);
  const length = headers.match(/\r\nContent-Length: (\d+)/i);
  assert.ok(length, headers);
  assert.equal(body.length, Number(length[1]), "Content-Length must count UTF-8 bytes");
  assert.match(headers, /^HTTP\/1\.1 200 OK\r\n/);
  return { headers, body };
}

test("Windows dashboard serves real TCP requests with the .NET Framework String API and survives idle preconnects", {
  skip: !available, timeout: 30_000,
}, async () => {
  const directory = mkdtempSync(join(tmpdir(), "bez-windows-http-"));
  const bootstrap = join(directory, "bez.ps1");
  const harness = join(directory, "server.ps1");
  writeFileSync(bootstrap, bezWindowsInstallerScript("https://vpn.example.com", "http-fixture-token"));
  // Restore the Framework overload family in Core CI. Four char arguments select
  // its unsupported vararg overload, as they do in Windows PowerShell 5.1.
  // All parsing, socket I/O and response generation below are the generated code.
  writeFileSync(harness, String.raw`param([string]$Bootstrap,[string]$Scratch)
$ErrorActionPreference='Stop'
Add-Type @'
public static class BezFrameworkString {
  public static string Concat(object a, object b) { return string.Concat(a,b); }
  public static string Concat(string a, string b) { return string.Concat(a,b); }
  public static string Concat(object a, object b, object c, object d, __arglist) {
    return string.Concat(new object[] {a,b,c,d});
  }
  public static string Concat(string a, string b, string c, string d) { return string.Concat(a,b,c,d); }
  public static string Concat(params object[] values) { return string.Concat(values); }
}
'@
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Bootstrap,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'generated bootstrap must parse'}
foreach($statement in $ast.EndBlock.Statements){
  if($statement -is [Management.Automation.Language.FunctionDefinitionAst]){
    $definition=$statement.Extent.Text -replace '\[(?:System\.)?String\]::Concat','[BezFrameworkString]::Concat'
    if($statement.Name -eq 'Start-WebServe'){
      # Let the same listener bind port 0. Carry its actual port into the
      # unchanged generated Host check and readiness message.
      $needle='$listener.Start()'
      if(-not $definition.Contains($needle)){throw 'generated listener must bind before announcing readiness'}
      $definition=$definition.Replace($needle,$needle+'; $script:WebPort=$listener.LocalEndpoint.Port')
    }
    . ([scriptblock]::Create($definition))
  }elseif($statement -is [Management.Automation.Language.AssignmentStatementAst] -and
          $statement.Left -is [Management.Automation.Language.VariableExpressionAst] -and
          $statement.Left.VariablePath.UserPath -in @('BezDesktopContract','BezHostsPolicy','BezClientVersion','BezWindowsProxyPorts','DashboardHtmlB64')){
    . ([scriptblock]::Create($statement.Extent.Text))
  }
}
$WebPort=0;$AppDir=$Scratch;$ConfigPath=Join-Path $Scratch 'missing-config.json'
$env:SystemRoot=$Scratch
function Test-BezOwnedXray{return $false}
function Test-BezManagedProxy{return $false}
# Keep native SmartDNS inventory outside this HTTP transport fixture.
function Get-BezSmartDnsState {return @{state='not-installed';running=$false;installed=$false}}
function Get-Mode{return 'smart'}
function Invoke-BezDesktopAction($Payload){return @{ok=$true;action=$Payload.action}}
Start-WebServe
`);
  const child = spawn(pwsh, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", harness, bootstrap, directory], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  const exited = new Promise<void>(resolve => child.once("close", () => resolve()));
  child.stdout.on("data", chunk => { output += chunk.toString(); });
  child.stderr.on("data", chunk => { output += chunk.toString(); });
  try {
    const port = await new Promise<number>((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error("server did not start: " + output)), 15_000);
      child.once("error", error => { clearTimeout(timeout); reject(error); });
      child.once("exit", code => { clearTimeout(timeout); reject(new Error("server exited: " + code + "\n" + output)); });
      child.stdout.on("data", () => {
        const match = /bez web: listening on http:\/\/127\.0\.0\.1:(\d+)\//.exec(output);
        const bound = Number(match?.[1]);
        if (bound > 0 && bound <= 65_535) {
          clearTimeout(timeout); resolve(bound);
        }
      });
    });
    const get = (path: string) => "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n";
    const home = await request(port, get("/"));
    assert.match(home.headers, /Content-Type: text\/html; charset=utf-8/);
    assert.match(home.body.toString("utf8"), /<!doctype html>/i);
    assert.match(home.body.toString("utf8"), /<html lang="ru">/);
    assert.ok(!home.body.includes(Buffer.from("__BEZ_CSRF__")));

    const session = JSON.parse((await request(port, get("/api/v1/session"), true)).body.toString("utf8"));
    assert.match(session.csrfToken, /^[a-f0-9]{32}$/);
    const state = JSON.parse((await request(port, get("/api/v1/state"))).body.toString("utf8"));
    assert.equal(state.clientVersion, BEZ_CLIENT_VERSION);
    assert.equal(state.schema, "bez.desktop.state.v1");

    const action = '{"action":"off"}';
    const post = "POST /api/v1/actions HTTP/1.1\r\nHost: 127.0.0.1:" + port +
      "\r\nX-Bez-CSRF: " + session.csrfToken + "\r\nContent-Type: application/json\r\nContent-Length: " +
      Buffer.byteLength(action) + "\r\nConnection: close\r\n\r\n" + action;
    assert.deepEqual(JSON.parse((await request(port, post, true)).body.toString("utf8")), { ok: true, action: "off" });

    const idle = createConnection({ host: "127.0.0.1", port });
    idle.on("error", () => {}); // The server may reset an expired empty connection.
    try {
      await new Promise<void>((resolve, reject) => {
        idle.once("connect", resolve);
        idle.once("error", reject);
      });
      await delay(50); // Let the actual serial server accept the empty browser connection.
      const recovery = await request(port, get("/"));
      assert.match(recovery.body.toString("utf8"), /<!doctype html>/i);
    } finally {
      idle.destroy();
    }
  } catch (error) {
    throw new Error(String(error) + "\nPowerShell server output:\n" + output, { cause: error });
  } finally {
    child.kill();
    await exited;
    rmSync(directory, { recursive: true, force: true });
  }
});
