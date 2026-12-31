import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";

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
