import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { server88FixtureInputs } from "./fixtures/server88-config.js";

test("SmartDNS and all-target deploys keep the router edge", async () => {
  const [source, deployAll] = await Promise.all([
    readFile(new URL("../scripts/deploy-smartdns-unified.sh", import.meta.url), "utf8"),
    readFile(new URL("../scripts/deploy-all.sh", import.meta.url), "utf8"),
  ]);
  assert.doesNotMatch(source, /restricted-services|catalog_vusa|antigravity/i);
  assert.match(source, /\.sync\.token \| type == "string" and length > 0/);
  assert.match(source, /LAN_SMART_EDGE_IP:-10\.77\.0\.10/);
  assert.match(source, /edgeProfiles\.local\.ipv4 == \$lan_smart_edge_ip/);
  assert.match(source, /\.rules \| type == "array"/);
  assert.match(source, /del\(\.directDomains, \.directSuffixes, \.proxyDomains, \.proxySuffixes/);
  assert.match(deployAll, /VPN2_PROXY_CREDENTIALS_FILE/);
  assert.match(deployAll, /VPN2_PROXY_PASSWORD/);
});
