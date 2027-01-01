import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { checkSmartDnsRoute, DEFAULT_SMART_DNS_POLICY } from "../src/smart-dns-policy.js";
test("route checker explains DNS, LAN and VPN decisions", () => {
  const result = checkSmartDnsRoute("https://api.telegram.org/path", DEFAULT_SMART_DNS_POLICY);
  assert.equal(result.dimensions.internalDns, "proxy");
  assert.equal(result.dimensions.externalDns, "proxy");
  assert.equal(result.dimensions.lan, "proxy");
  assert.equal(result.dimensions.vpn, "vusa");
  assert.equal(result.vpnMatched, "api.telegram.org");
});
