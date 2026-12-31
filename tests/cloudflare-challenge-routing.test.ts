import assert from "node:assert/strict";
import test from "node:test";
import { renderOpenWrtAddressRules } from "../src/openwrt-smart-dns.js";
import { checkSmartDnsRoute, DEFAULT_SMART_DNS_POLICY } from "../src/smart-dns-policy.js";


test("Cloudflare stays direct for VPN routing while DNS policy remains unchanged", () => {
  for (const hostname of ["www.cloudflare.com", "challenges.cloudflare.com", "a.nel.cloudflare.com"]) {
    const route = checkSmartDnsRoute(hostname, DEFAULT_SMART_DNS_POLICY);
    assert.equal(route.vpnRoute, "direct", hostname);
    assert.equal(route.localRoute, "direct", hostname);
    assert.equal(route.publicRoute, "proxy", hostname);
  }
});


test("Cloudflare DoH keeps its existing VPN route", () => {
  const route = checkSmartDnsRoute("cloudflare-dns.com", DEFAULT_SMART_DNS_POLICY);
  assert.notEqual(route.vpnRoute, "direct");
  assert.equal(route.publicRoute, "proxy");
});
