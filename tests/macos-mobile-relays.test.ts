import assert from "node:assert/strict";
import test from "node:test";
import { macosXraySubscription, type ClientBundle } from "../src/subscriptions.js";
import { embeddedBezPublication } from "../src/bez-recommended-policy.js";
import type { Endpoint } from "../src/types.js";
import type { SecureConfig } from "../src/secure-config.js";
import type { SmartDnsPolicy } from "../src/smart-dns-policy.js";

const secure: SecureConfig = {
  defaults: { fingerprint: "chrome", flow: "xtls-rprx-vision", sni: "ya.ru", domain_strategy: "IPIfNonMatch" },
  nodes: [],
  server_configs: {},
};

function relay(id: string, fingerprint = "safari"): Endpoint {
  return {
    id,
    label: id,
    kind: "vless-reality",
    address: "192.0.2.17",
    port: 443,
    profile_id: id,
    enabled: true,
    sort_order: 0,
    config: { public_key: "relay-key", short_id: "relay-id", sni: `${id}.runet.example.com`, fingerprint },
  };
}

const bundle: ClientBundle = {
  accountId: "account",
  clientId: "client",
  displayName: "Mac test",
  login: "mac-test",
  xrayUuid: "uuid",
  token: "token",
  endpoints: [
    relay("us-reality", "chrome"),
    relay("fi-helsinki-relay", "chrome"),
    relay("smart-de-relay-mobile"),
    relay("full-us-relay-mobile"),
  ],
};

const policy: SmartDnsPolicy = {
  rules: [
    { id: "de", text: "openai.com", match: "suffix", through: ["vpn2"], conditions: ["vpn"] },
    { id: "us", text: "telegram.org", match: "suffix", through: ["vusa"], conditions: ["vpn"] },
  ],
};

type Routing = {
  rules: Array<{domain?: string[]; ip?: string[]; network?: string; balancerTag?: string; outboundTag?: string}>;
  balancers: Array<{tag: string; selector: string[]; fallbackTag: string}>;
};

function routeForHost(routing: Routing, host: string): string | undefined {
  const rule = routing.rules.find((candidate) => {
    if (candidate.ip?.length) return false;
    if (candidate.domain?.length) return candidate.domain.some((selector) =>
      selector.startsWith("full:") ? host === selector.slice(5)
        : selector.startsWith("domain:") && (host === selector.slice(7) || host.endsWith("." + selector.slice(7))));
    return candidate.network === "tcp,udp";
  });
  return rule?.balancerTag ?? rule?.outboundTag;
}

function publicationWithEquivalentGroup(country: "auto" | "us" = "auto") {
  const publication = structuredClone(embeddedBezPublication());
  const preset = publication.groups.find((group) => group.id === "bez-ai-us");
  assert.ok(preset);
  assert.equal(preset.country, "auto");
  // These tests can request a country explicitly without coupling the fixture
  // to the preset's default automatic selection.
  preset.country = country;
  const ordinary = {...preset, id: "research", name: "Research", domains: ["research.example", "research.google.com"]};
  delete ordinary.routingTag;
  publication.groups.push(ordinary);
  return {publication, preset, ordinary};
}

function assertMainUsesFinlandAndGermany(routing: Routing) {
  const main = routing.balancers.find((balancer) => balancer.tag === "bez-de");
  assert.deepEqual(main?.selector, ["fi-helsinki-relay", "smart-de-relay-mobile"]);
  assert.equal(main?.fallbackTag, "fi-helsinki-relay");
  assert.equal(routeForHost(routing, "ordinary.example"), "direct");
}

function assertGoogleUserExceptions(routing: Routing) {
  // The merged Google Search/direct policy predates ordinary groups. Its
  // domain suffixes intentionally override AI and equivalent user groups.
  for (const host of ["google.com", "www.google.com", "google.ru", "gemini.google.com", "research.google.com"]) {
    assert.equal(routeForHost(routing, host), "direct", host);
  }
  assert.equal(routing.rules.find((rule) => rule.ip?.includes("8.8.8.8"))?.outboundTag, "direct");
}

test("macOS Smart Auto retains Finland and Germany for selected VPN traffic", () => {
  const generated = macosXraySubscription(bundle, secure, policy, "smart");
  const outbounds = generated.outbounds as Array<Record<string, unknown>>;
  const tags = outbounds.filter((outbound) => outbound.protocol === "vless").map((outbound) => String(outbound.tag));
  assert.deepEqual(tags, ["us-reality", "fi-helsinki-relay", "smart-de-relay-mobile", "full-us-relay-mobile"]);

  const balancers = generated.routing as { balancers: Array<Record<string, unknown>> };
  assert.deepEqual(balancers.balancers.find((balancer) => balancer.tag === "bez-de")?.selector, ["fi-helsinki-relay", "smart-de-relay-mobile"]);
  assert.equal(balancers.balancers.some((balancer) => (balancer.selector as string[]).includes("smart-us-relay")), false);

  const mobile = outbounds.find((outbound) => outbound.tag === "smart-de-relay-mobile");
  const reality = (mobile?.streamSettings as Record<string, unknown>).realitySettings as Record<string, unknown>;
  assert.equal(reality.fingerprint, "safari");
});

test("AI preset and equivalent groups default to automatic country selection", () => {
  const {publication, preset, ordinary} = publicationWithEquivalentGroup();
  assert.equal(preset.country, "auto");
  assert.equal(ordinary.country, "auto");
  // Mobile relays are intentionally excluded from automatic selection. Supply
  // canonical automatic relays for each country covered by this scenario.
  const automaticBundle = {...bundle, endpoints: [
    ...bundle.endpoints, relay("smart-de-relay"), relay("smart-us-relay"),
  ]};
  const generated = macosXraySubscription(automaticBundle, secure, policy, "smart", publication);
  const routing = generated.routing as Routing;
  const ai = routing.balancers.find((balancer) => balancer.tag === "bez-ai-us");
  const user = routing.balancers.find((balancer) => balancer.tag === "bez-user-research");
  assert.ok(ai);
  assert.ok(user);
  // The historical preset ID must not narrow automatic groups to US routes.
  assert.deepEqual(ai.selector, ["fi-helsinki-relay", "smart-de-relay", "smart-us-relay"]);
  assert.equal(ai.fallbackTag, "fi-helsinki-relay");
  assert.deepEqual(user.selector, ai.selector);
  assert.equal(user.fallbackTag, ai.fallbackTag);
  assert.equal(routeForHost(routing, "openai.com"), "bez-ai-us");
  assert.equal(routeForHost(routing, "research.example"), "bez-user-research");
  assertGoogleUserExceptions(routing);
});

test("AI preset and ordinary groups share country fallback and preserve explicit direct exceptions", () => {
  const {publication} = publicationWithEquivalentGroup("us");
  const generated = macosXraySubscription(bundle, secure, policy, "smart", publication);
  const routing = generated.routing as Routing;
  const target = (name: string) => routing.rules.find((r) => r.domain?.includes("domain:" + name))?.balancerTag;
  assert.equal(target("openai.com"), "bez-ai-us");
  assert.equal(target("gemini.google.com"), "bez-ai-us");
  assert.equal(target("generativelanguage.googleapis.com"), "bez-ai-us");
  assert.equal(target("research.example"), "bez-user-research");
  assert.equal(target("research.google.com"), "bez-user-research");
  assert.equal(routeForHost(routing, "openai.com"), "bez-ai-us");
  assert.equal(routeForHost(routing, "generativelanguage.googleapis.com"), "bez-ai-us");
  assert.equal(routeForHost(routing, "research.example"), "bez-user-research");
  assertMainUsesFinlandAndGermany(routing);
  assertGoogleUserExceptions(routing);

  const ai = routing.balancers.find((balancer) => balancer.tag === "bez-ai-us");
  const ordinary = routing.balancers.find((balancer) => balancer.tag === "bez-user-research");
  // Existing custom groups already used the first preferred-country route as
  // their fallback. The AI preset follows that same contract, including the
  // configured fallback when leastPing cannot select a healthy candidate.
  assert.deepEqual(ai?.selector, ["us-reality", "full-us-relay-mobile"]);
  assert.equal(ai?.fallbackTag, "us-reality");
  assert.deepEqual(ordinary?.selector, ai?.selector);
  assert.equal(ordinary?.fallbackTag, ai?.fallbackTag);
});

test("enabled groups use the main reserve when their preferred country has no eligible route", () => {
  const {publication} = publicationWithEquivalentGroup("us");
  const withoutUs = {...bundle, endpoints: bundle.endpoints.filter((endpoint) =>
    endpoint.id !== "us-reality" && endpoint.id !== "full-us-relay-mobile")};
  const generated = macosXraySubscription(withoutUs, secure, policy, "smart", publication);
  const routing = generated.routing as Routing;
  assertMainUsesFinlandAndGermany(routing);
  for (const tag of ["bez-ai-us", "bez-user-research"]) {
    const group = routing.balancers.find((balancer) => balancer.tag === tag);
    assert.deepEqual(group?.selector, ["fi-helsinki-relay", "smart-de-relay-mobile"]);
    assert.equal(group?.fallbackTag, "fi-helsinki-relay");
  }
  assert.equal(routeForHost(routing, "openai.com"), "bez-ai-us");
  assert.equal(routeForHost(routing, "research.example"), "bez-user-research");
});

for (const action of ["disabled", "deleted"] as const) {
  test(action + " preset scopes retain VPN while removed custom domains inherit Smart", () => {
    const {publication, preset, ordinary} = publicationWithEquivalentGroup();
    if (action === "disabled") {
      preset.enabled = false;
      ordinary.enabled = false;
    } else {
      publication.groups = publication.groups.filter((group) =>
        group.id !== preset.id && group.id !== ordinary.id);
    }
    const generated = macosXraySubscription(bundle, secure, policy, "smart", publication);
    const routing = generated.routing as Routing;
    assertMainUsesFinlandAndGermany(routing);
    assertGoogleUserExceptions(routing);
    for (const host of ["openai.com", "generativelanguage.googleapis.com"]) {
      assert.equal(routeForHost(routing, host), "bez-de", host);
    }
    assert.equal(routeForHost(routing, "research.example"), action === "deleted" ? "direct" : "bez-de");
    for (const tag of ["bez-ai-us", "bez-user-research"]) {
      assert.equal(routing.balancers.some((balancer) => balancer.tag === tag), false, tag);
    }
  });
}


test("the main VPN group never falls back to a US endpoint when FI and DE are absent", () => {
  const generated = macosXraySubscription({ ...bundle, endpoints: [relay("us-reality")] }, secure, policy, "smart");
  const routing = generated.routing as { balancers: Array<{tag:string; selector:string[]; fallbackTag:string}> };
  const general = routing.balancers.find((b) => b.tag === "bez-de");
  assert.deepEqual(general?.selector, ["block"]);
  assert.equal(general?.fallbackTag, "block");
});

test("Germany HY2 direct precedes its relay and Finland stays independently selectable", () => {
  const endpoints = ["de-hysteria2", "fi-hysteria2", "de-hysteria2-direct"].map(id => ({
    ...relay(id), kind: "hysteria2" as const, port: id === "de-hysteria2" ? 24444 : 24443,
  }));
  const tags = (entries: Endpoint[]) => {
    const generated = macosXraySubscription({ ...bundle, endpoints: entries }, secure, policy, "smart");
    return (generated.outbounds as Array<{ protocol: string; tag: string }>)
      .filter(outbound => outbound.protocol === "hysteria").map(outbound => outbound.tag);
  };
  assert.deepEqual(tags(endpoints), ["de-hysteria2-direct", "fi-hysteria2", "de-hysteria2"]);
  assert.deepEqual(tags(endpoints.slice(0, 2)), ["fi-hysteria2", "de-hysteria2"]);
});
