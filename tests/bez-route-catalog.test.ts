import test from "node:test";
import assert from "node:assert/strict";
import { useInfrastructureFixture } from "./infrastructure-fixture.js";
useInfrastructureFixture((config) => {
  const fixtureIps = { finland: "192.0.2.232", vpn2: "198.51.100.232", vusa: "203.0.113.232" };
  for (const entry of config.vpsRegistry) {
    if (entry.id in fixtureIps) entry.publicIp = fixtureIps[entry.id as keyof typeof fixtureIps];
    if (entry.id === "vusa") entry.aliases = ["fixture-us"];
  }
  config.catalog.additionalDeclaredExits = [
    { id: "fixture-external-tcp", countryCode: "US", publicIp: "203.0.113.233" },
  ];
});
const { buildRouteCatalog } = await import("../src/bez-route-catalog.js");
import type { ClientBundle } from "../src/subscriptions.js";
import type { Endpoint } from "../src/types.js";

const endpoint = (id: string, config: Record<string, unknown> = {}, overrides: Partial<Endpoint> = {}): Endpoint => ({
  id, label: id, kind: "hysteria2", address: "192.0.2.232", port: 24444,
  profile_id: id, enabled: true, sort_order: 0,
  config: { public_catalog: true, ...config }, ...overrides,
});
const bundle = (endpoints: Endpoint[]): ClientBundle => ({
  accountId: "owner", clientId: "device", displayName: "Owner", login: "owner",
  xrayUuid: "credential-must-not-leak", token: "token-must-not-leak", endpoints,
});

test("route catalog separates a Finnish entry from its explicitly declared German exit", () => {
  const catalog = buildRouteCatalog(bundle([endpoint("renamed-route", { exit_vps_id: "vpn2", relay_entry: true })]));
  assert.equal(catalog.schema, 1);
  assert.match(catalog.revision, /^[a-f0-9]{64}$/);
  assert.equal(catalog.routes.length, 1);
  assert.deepEqual(catalog.routes[0], {
    id: "renamed-route", label: "renamed-route", transport: "hysteria2",
    entry: { address: "192.0.2.232", port: 24444, vpsId: "finland" },
    declared: {
      exitVpsId: "vpn2", exitCountry: "DE", expectedExitIpv4: ["198.51.100.232"],
      expectedExitIpv6: [], relay: true, protocolScope: "tcp-primary",
    },
  });
});

test("catalog does not infer a country from route names, entry IP, or partial VPS aliases", () => {
  const catalog = buildRouteCatalog(bundle([
    endpoint("us-fast-but-unknown"),
    endpoint("de-pretend", { exit_vps_id: "vpn2-unrelated" }),
    endpoint("known-alias", { exit_vps_id: "fixture-us", relay_entry: false }, { address: "203.0.113.232" }),
  ]));
  const unknown = catalog.routes.find(route => route.id === "us-fast-but-unknown")!;
  assert.equal(unknown.declared.exitVpsId, null);
  assert.equal(unknown.declared.exitCountry, null);
  assert.deepEqual(unknown.declared.expectedExitIpv4, []);
  assert.equal(unknown.declared.relay, null);
  assert.equal(catalog.routes.find(route => route.id === "de-pretend")!.declared.exitCountry, null);
  assert.equal(catalog.routes.find(route => route.id === "known-alias")!.declared.exitCountry, "US");
});

test("catalog exports only enabled assigned routes and never carries administrative configuration", () => {
  const catalog = buildRouteCatalog(bundle([
    endpoint("allowed", {
      exit_vps_id: "vusa", relay_entry: false, password: "admin-password",
      private_key: "admin-key", public_key: "transport-key", query: { password: "nested-password" },
    }),
    endpoint("disabled", { exit_vps_id: "vpn2" }, { enabled: false }),
    endpoint("private", { public_catalog: false, exit_vps_id: "finland" }),
  ]));
  assert.deepEqual(catalog.routes.map(route => route.id), ["allowed"]);
  const json = JSON.stringify(catalog);
  for (const hidden of ["credential-must-not-leak", "token-must-not-leak", "admin-password", "admin-key", "transport-key", "nested-password", "sshHost", "xrayConfigPath", "clientId", "observed", "checkedAt"]) {
    assert.ok(!json.includes(hidden), hidden + " must not appear in client metadata");
  }
});

test("catalog revision is deterministic and changes when route topology changes", () => {
  const first = endpoint("a", { exit_vps_id: "vpn2" });
  const second = endpoint("b", { exit_vps_id: "vusa" });
  const catalog = buildRouteCatalog(bundle([first, second]));
  assert.deepEqual(buildRouteCatalog(bundle([second, first])), catalog);
  const changedExit = buildRouteCatalog(bundle([{ ...first, config: { ...first.config, exit_vps_id: "vusa" } }, second]));
  assert.notEqual(changedExit.revision, catalog.revision);
  assert.notEqual(buildRouteCatalog(bundle([{ ...first, address: "198.51.100.8" }, second])).revision, catalog.revision);
  assert.notEqual(buildRouteCatalog(bundle([{ ...first, port: 443 }, second])).revision, catalog.revision);
});

test("duplicate route identities cannot silently authorize ambiguous metadata", () => {
  assert.throws(() => buildRouteCatalog(bundle([
    endpoint("duplicate", { exit_vps_id: "vpn2" }),
    endpoint("duplicate", { exit_vps_id: "vusa" }),
  ])), /duplicate/i);
});

test("split relay metadata describes the configured alternate US TCP exit without claiming VUSA or UDP", () => {
  const catalog=buildRouteCatalog(bundle([endpoint("full-us-relay",{exit_vps_id:"fixture-external-tcp",relay_entry:true})]));
  assert.deepEqual(catalog.routes[0].declared,{
    exitVpsId:"fixture-external-tcp",exitCountry:"US",
    expectedExitIpv4:["203.0.113.233"],expectedExitIpv6:[],relay:true,protocolScope:"tcp-primary",
  });
});
