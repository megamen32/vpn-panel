import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";

import { DEFAULT_SMART_EDGE_TARGETS } from "../src/smart-edge-config.js";

// `tg.example.com` has a public A record pointing at vpn2's own address
// (192.0.2.15). Incident `inc_4fa1420049dc4df493910cb5d375e593`
// (fleet-health:vpn2:load, 2026-11-02) was exactly this: the name was absent
// from the nginx stream map, so it fell through to `default` -> smart-edge,
// which resolved it back to vpn2 and dialled its own :443. nginx handed the
// connection back to smart-edge, and the loop ran at ~28 000 connections per
// minute, pinning the single vCPU at 88-98 % and leaving the name unanswered.
//
// Both halves must stay in place: an explicit route for the name, and the
// self-loop refusal inside smart-edge itself.
test("vpn2 routes tg.example.com explicitly instead of letting it reach smart-edge", () => {
  const vpn2 = DEFAULT_SMART_EDGE_TARGETS.find((target) => target.id === "vpn2");
  assert.ok(vpn2, "vpn2 target must exist");

  const route = vpn2.specialRoutes.find((item) => item.sni === "tg.example.com");
  assert.ok(route, "tg.example.com must have an explicit stream route on vpn2");
  assert.equal(route.backend, "127.0.0.1:8447");

  // The route must not be the smart-edge default backend: that backend dials
  // the resolved address, which for this name is vpn2 itself.
  assert.notEqual(route.backend, vpn2.edgeBackend);

  // A name that resolves to this host must never be served by the default
  // backend, so it must not appear in ownSni either (ownSni is served by the
  // local nginx HTTPS vhost, which is safe).
  assert.ok(!vpn2.ownSni.includes("tg.example.com"));
});

test("the deploy script renders the tg.example.com route into the stream map", async () => {
  const script = await readFile(
    path.join(process.cwd(), "scripts", "smart-edge-deploy.mjs"),
    "utf8",
  );
  assert.match(script, /sni: 'tg\.example\.com', backend: '127\.0\.0\.1:8447'/);
});

test("the vpn2 TProxy front exists in the repository and terminates TLS for the name", async () => {
  const https = await readFile(
    path.join(process.cwd(), "deploy", "vpn2", "nginx", "tproxy-https.conf"),
    "utf8",
  );
  assert.match(https, /listen 127\.0\.0\.1:8447 ssl http2;/);
  assert.match(https, /server_name tg\.example\.com;/);
  assert.match(https, /proxy_pass http:\/\/127\.0\.0\.1:8080;/);

  // The map and log_format belong to the http context, so they live in a
  // separate conf.d file; without it nginx -t fails on an unknown variable.
  const context = await readFile(
    path.join(process.cwd(), "deploy", "vpn2", "nginx", "00-tproxy-http.conf"),
    "utf8",
  );
  assert.match(context, /map \$http_upgrade \$tproxy_connection_upgrade/);
  assert.match(context, /log_format tproxy_minimal/);
});

test("smart-edge refuses to dial a resolved address that is the host itself", async () => {
  const source = await readFile(
    path.join(process.cwd(), "scripts", "smartedge-go", "main.go"),
    "utf8",
  );
  assert.match(source, /refusing self-loop to/);
  assert.match(source, /isLocalDestination\(ip\)/);
});

test("the self-loop guard survives an address change", async () => {
  // The guard used to read a list of the host's own addresses captured once
  // at startup. On 2026-11-01 vpn2's public address changed while the edge
  // process had been running since 2026-09-16, so the snapshot still held
  // the old address, the name that resolves to the host's own new address
  // passed the guard, and the edge dialled its own :443 forever.
  const source = await readFile(
    path.join(process.cwd(), "scripts", "smartedge-go", "main.go"),
    "utf8",
  );
  // The address list must be refreshed rather than captured once.
  assert.match(source, /refreshLocalIPs/);
  assert.match(source, /localIPRefreshInterval/);
  // And a miss must be decided by the kernel, which is always current.
  assert.match(source, /kernelRoutesLocally/);
  assert.doesNotMatch(source, /localIPSet\s*=\s*discoverLocalIPs\(\)/);
});
