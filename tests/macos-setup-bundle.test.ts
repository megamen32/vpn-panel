import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { access } from "node:fs/promises";
import { spawnSync } from "node:child_process";

const setupPath = new URL("../scripts/macos-bundle/setup", import.meta.url).pathname;

test("macOS bundle setup exposes safe install and uninstall commands", async () => {
  await access(setupPath);
  const script = await readFile(setupPath, "utf8");
  const tools = await readFile(`${setupPath.slice(0, setupPath.lastIndexOf("/"))}/vpn_tools.py`, "utf8");

  assert.equal(spawnSync("bash", ["-n", setupPath]).status, 0);
  assert.match(script, /install\)/);
  assert.match(script, /uninstall\)/);
  assert.match(script, /root|рут/i);
  assert.match(script, /network|системн.*настрой/i);
  assert.doesNotMatch(script, /install-sing-box/);
  const builder = await readFile(new URL('../scripts/build-desktop-installers.mjs', import.meta.url), 'utf8');
  const mac = builder.slice(builder.indexOf('if(process.platform!=="darwin")'));
  assert.match(mac, /download\(pins.xray/);
  // Clients of 1.5 refuse a version without this file.
  assert.match(mac, /path\.join\(runtime,"sing-box"\)/);
  assert.doesNotMatch(script, /networksetup\s+-set|scutil\s+--set|route\s+add/);
  assert.doesNotMatch(script, /\r/);
  assert.doesNotMatch(tools, /\r/);
  assert.match(tools, /urllib\.request/);
  assert.match(tools, /urlopen\(/);
  assert.match(tools, /darwin/i);
});
