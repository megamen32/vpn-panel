import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { macosNetworkControlSwift } from "../src/macos-network-control.js";

// The fixture build injects a fake network backend. It may write only private
// temporary files and signal its own fixture children, never system settings.
async function run(command: string, args: string[], timeout: number) {
  return await new Promise<{ code: number | null; stdout: string; stderr: string; bounded: boolean }>((resolve, reject) => {
    const child = spawn(command, args, { detached: true, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "", stderr = "", bounded = false;
    const stop = () => {
      bounded = true;
      if (child.pid) {
        try { process.kill(-child.pid, "SIGKILL"); } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ESRCH") reject(error);
        }
      }
    };
    const timer = setTimeout(stop, timeout);
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
      if (stdout.length + stderr.length > 1_048_576) stop();
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
      if (stdout.length + stderr.length > 1_048_576) stop();
    });
    child.once("error", (error) => { clearTimeout(timer); reject(error); });
    child.once("close", (code) => { clearTimeout(timer); resolve({ code, stdout, stderr, bounded }); });
  });
}

test("durable root proxy native transactions preserve ownership and stop bounded workers", {
  skip: process.platform !== "darwin" ? "requires the macOS Swift compiler" :
    process.getuid?.() === 0 ? "native fixtures must run as an ordinary user" : false,
  timeout: 125_000,
}, async () => {
  const directory = mkdtempSync(join(tmpdir(), "bez-root-proxy-native-"));
  try {
    const source = join(directory, "BezNetworkControl.swift"), binary = join(directory, "fixtures");
    writeFileSync(source, macosNetworkControlSwift.trimEnd() + "\n", { mode: 0o600 });
    const compile = await run("/usr/bin/xcrun", ["swiftc", "-Onone", "-D", "BEZ_NETWORK_CONTROL_FIXTURES", source, "-o", binary], 90_000);
    assert.equal(compile.bounded, false, compile.stderr);
    assert.equal(compile.code, 0, compile.stderr);
    const result = await run(binary, ["--self-test"], 25_000);
    assert.equal(result.bounded, false, result.stderr);
    assert.equal(result.code, 0, result.stderr);
    const receipt = JSON.parse(result.stdout.trim());
    assert.equal(receipt.ok, true);
    assert.ok(receipt.groups >= 22);
    assert.equal(receipt.systemMutations, 0);
    assert.equal(receipt.rootPathsWritten, 0);
    assert.equal(receipt.fixtureChildStops, 4);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
