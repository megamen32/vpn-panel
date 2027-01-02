import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("unified SmartDNS keeps LAN DNS separate from the public plain-DNS listener", async () => {
  const source = await readFile("scripts/deploy-smartdns-unified.sh", "utf8");
  assert.match(source, /\.udpListen = \{host:"10\.77\.0\.11", port:53, profile:"local"\}/);
  assert.match(source, /\.publicDnsListen = \{host:"10\.77\.0\.11", port:5354, profile:"public"\}/);
  assert.match(source, /SmartDNS Public UDP/);
  assert.match(source, /SmartDNS Public TCP/);
});

test("unified SmartDNS projects and verifies all static A exclusions from operator data", async () => {
  const script = await readFile("scripts/deploy-smartdns-unified.sh", "utf8");
  const fixture = "config/smartdns-static-a.example.json";
  const data = JSON.parse(await readFile(fixture, "utf8"));
  const projection = script.match(/  \$static_a\[0\] as \$static[^]*?\| \.staticAExclude = \$static\.staticAExclude/)?.[0];
  const verification = script.match(/  and \.staticA == \$static_a\[0\]\.staticA\n  and \.staticAExclude == \$static_a\[0\]\.staticAExclude/)?.[0];
  assert.ok(projection && verification);
  const jq = (filter: string, input: unknown) =>
    JSON.parse(execFileSync("jq", ["--slurpfile", "static_a", fixture, filter], {
      input: JSON.stringify(input), encoding: "utf8",
    }));

  const original = {
    staticA: {},
    staticAExclude: data.staticAExclude.slice(0, 2),
    staticASuffix: { "example.com": ["192.0.2.17"] },
  };
  const migrated = jq(projection, original);
  assert.equal(data.staticAExclude.length, 3);
  assert.deepEqual(migrated, { ...original, ...data });
  assert.equal(jq(`true ${verification}`, migrated), true);
  assert.equal(jq(`true ${verification}`, { ...migrated, staticAExclude: original.staticAExclude }), false);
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
