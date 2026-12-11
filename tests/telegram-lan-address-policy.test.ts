import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import test from "node:test";

const root = new URL("../", import.meta.url);
const read = (name: string) => readFileSync(new URL(name, root), "utf8");

test("LAN Telegram policy is generated consistently from the reviewed address catalog", () => {
  execFileSync("python3", ["scripts/render-telegram-lan-policy.py", "--check"], {
    cwd: fileURLToPath(root), stdio: "pipe",
  });
});

test("observed LAN endpoints survive generation in both active targets and are individually monitored", () => {
  const catalog = JSON.parse(read("deploy/server-88/telegram-transparent-lane.json"));
  const observed = catalog.ipSet.lanObservedIpv4;
  assert.ok(Array.isArray(observed) && observed.length >= 2);
  assert.ok(observed.some((x: { cidr: string }) => x.cidr === "194.221.250.50/32"));
  assert.ok(observed.some((x: { cidr: string }) => x.cidr === "95.161.64.100/32"));
  const router = read("deploy/router/telegram-transparent-lane.sh");
  const edge = read("deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin/telegram-tproxy-policy.sh");
  const monitor = read("scripts/telegram-lane-check.sh");
  for (const endpoint of observed) {
    assert.match(endpoint.cidr, /\/32$/);
    for (const artifact of [router, edge]) {
      assert.ok(artifact.includes(endpoint.cidr), endpoint.cidr);
    }
    assert.ok(monitor.includes(endpoint.cidr.split("/")[0]), endpoint.cidr);
    assert.ok(endpoint.evidence);
  }
});
