import assert from "node:assert/strict";
import test from "node:test";
import { checkSmartDnsRoute, DEFAULT_SMART_DNS_POLICY, normalizeSmartDnsPolicy } from "../src/smart-dns-policy.js";

test("MiniMax AI uses the verified edge path in the default policy", () => {
  const route = checkSmartDnsRoute("account.minimax.io", DEFAULT_SMART_DNS_POLICY);
  assert.equal(route.localRoute, "proxy");
  assert.equal(route.publicRoute, "proxy");
  assert.equal(checkSmartDnsRoute("account.minimax.com", DEFAULT_SMART_DNS_POLICY).localRoute, "direct");
});

test("MiniMax routing remains an editable ordinary rule", () => {
  const policy = normalizeSmartDnsPolicy({rules:[{
    id:"owner-minimax-direct",text:"minimax.io",match:"suffix",through:["direct"],
    conditions:["internalDns","externalDns","vpn"],
  }]});
  assert.equal(checkSmartDnsRoute("account.minimax.io", policy).localRoute, "direct");
});
