import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("unified SmartDNS keeps LAN DNS separate from the public plain-DNS listener", async () => {
  const source = await readFile("scripts/deploy-smartdns-unified.sh", "utf8");
  assert.match(source, /\.udpListen = \{host:"10\.77\.0\.11", port:53, profile:"local"\}/);
  assert.match(source, /\.publicDnsListen = \{host:"10\.77\.0\.11", port:5354, profile:"public"\}/);
  assert.match(source, /del\(\.staticA\["bezrabotny\.com"\]\)/);
  assert.match(source, /\.staticA\["example\.com"\] = \["192\.0\.2\.17"\]/);
  assert.match(source, /\.staticA\["vpn2\.example\.com"\] = \["192\.0\.2\.15"\]/);
  assert.match(source, /\.staticA\["vusa\.example\.com"\] = \["192\.0\.2\.10"\]/);
  assert.match(source, /\.staticASuffix\["example\.com"\] = \["192\.0\.2\.17"\]/);
  assert.match(source, /\.staticAExclude = \["vpn2\.example\.com", "vusa\.example\.com"\]/);
  assert.match(source, /SmartDNS Public UDP/);
  assert.match(source, /SmartDNS Public TCP/);
});

test("OpenWrt exposes only WAN port 53 and preserves named usage counters", async () => {
  const source = await readFile("deploy/router/public-smartdns.sh", "utf8");
  assert.match(source, /public_smartdns_udp/);
  assert.match(source, /public_smartdns_tcp/);
  assert.match(source, /src_dport=53/);
  assert.match(source, /server_ip="10\.77\.0\.11"/);
  assert.match(source, /server_port="5354"/);
  assert.match(source, /rate="200\/second"/);
  assert.match(source, /public-smartdns --usage/);
  assert.match(source, /--dry-run/);
  assert.match(source, /--rollback/);
});
