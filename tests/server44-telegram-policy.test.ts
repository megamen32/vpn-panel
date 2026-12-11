import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const script = new URL("../deploy/server-44/xray-lan-edge/telegram-transparent-policy.sh", import.meta.url);

async function applyPolicy(moduleFailure = false) {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vpn44-policy-"));
  const log = path.join(dir, "commands");
  try {
    for (const name of ["modprobe", "ip", "nft"]) {
      await writeFile(path.join(dir, name), `#!/bin/sh\necho '${name}' "$@" >> "$POLICY_LOG"\n${name === "modprobe" && moduleFailure ? "exit 42" : "exit 0"}\n`, { mode: 0o755 });
    }
    const result = spawnSync("sh", [script.pathname, "--apply"], {
      encoding: "utf8", env: { ...process.env, PATH: `${dir}:/usr/bin:/bin`, POLICY_LOG: log },
    });
    return { result, commands: (await readFile(log, "utf8")).trim().split("\n") };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("44 TPROXY loads kernel support and preserves a unicast LAN reverse path", async () => {
  const { result, commands } = await applyPolicy();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(commands[0], "modprobe nft_tproxy");
  const lan = commands.indexOf("ip route replace 10.77.0.0/24 dev enp5s0 scope link table 100");
  const local = commands.indexOf("ip route replace local 0.0.0.0/0 dev lo table 100");
  assert.ok(lan >= 0 && local > lan, "LAN source route must exist before local catch-all");
  assert.match(commands.at(-1)!, /^nft -f /);
});

test("missing TPROXY module fails before changing any routing", async () => {
  const { result, commands } = await applyPolicy(true);
  assert.equal(result.status, 42);
  assert.deepEqual(commands, ["modprobe nft_tproxy"]);
});
