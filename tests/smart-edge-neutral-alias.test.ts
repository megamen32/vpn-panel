import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import { DEFAULT_SMART_EDGE_TARGETS } from "../src/smart-edge-config.js";

test("vpn2 neutral alias renders to HTTPS without changing existing routes", async () => {
  const target = DEFAULT_SMART_EDGE_TARGETS.find((item) => item.id === "vpn2");
  assert.ok(target);
  const alias = "vd.example.com";
  const previousNames = ["vpn2.example.com", "cdn.example.net", "cdn2.example.net"];
  assert.deepEqual(target.ownSni, [...previousNames, alias]);
  assert.notEqual(target.ownBackend, target.edgeBackend);

  const dir = await mkdtemp(path.join(tmpdir(), "smart-edge-neutral-"));
  try {
    const targetsFile = path.join(dir, "targets.json");
    const render = async (ownSni: string[]) => {
      await writeFile(targetsFile, JSON.stringify([{ ...target, ownSni }]));
      return execFileSync(process.execPath, ["scripts/smart-edge-deploy.mjs", "render", "vpn2"], {
        cwd: process.cwd(), encoding: "utf8",
        env: { ...process.env, VPN_PANEL_SMART_EDGE_TARGETS: targetsFile, VPN_PANEL_SECURE_CONFIG: path.join(dir, "absent.json") },
      });
    };
    const baseline = await render(previousNames);
    const rendered = await render(target.ownSni);
    const aliasLine = /^\s*vd\.example\.com\s+own_https_backend;\n/m;
    const defaultRendered = execFileSync(process.execPath, ["scripts/smart-edge-deploy.mjs", "render", "vpn2"], { cwd: process.cwd(), encoding: "utf8", env: { ...process.env, VPN_PANEL_SMART_EDGE_TARGETS: path.join(dir, "absent-targets.json"), VPN_PANEL_SECURE_CONFIG: path.join(dir, "absent.json") } });
    assert.match(defaultRendered, aliasLine);
    assert.match(rendered, aliasLine);
    assert.equal(rendered.replace(aliasLine, ""), baseline);
    for (const name of previousNames) {
      assert.match(rendered, new RegExp(`^\\s*${name.replaceAll(".", "\\.")}\\s+own_https_backend;`, "m"));
    }
    assert.match(rendered, /default\s+smart_edge_backend;/);
    assert.match(rendered, /upstream own_https_backend \{ server 127\.0\.0\.1:8444; \}/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
