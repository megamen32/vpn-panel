import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

import { buildServiceCatalogActivationPlan } from "../src/service-catalog-activation-plan.js";
import { compileServiceCatalog } from "../src/service-catalog-compiler.js";
import type { ServiceCatalog, ServiceDefinition, ServiceRouteTo, ServiceTargetCapability } from "../src/service-catalog.js";
import { plannerBinary } from "./helpers/bez-plan.js";

const targets: ServiceTargetCapability[] = [
  { id: "vpn2", publicDnsEdge: true, lanEgress: true, lanBalancerTag: "edge" },
  { id: "vusa", publicDnsEdge: true, lanEgress: true, lanBalancerTag: "us", dedicatedPublicDnsProfile: "vusa" },
  { id: "eu", publicDnsEdge: true, lanEgress: true, lanBalancerTag: "eu" },
];
const route = (ids: string[], onNoHealthyTarget: "servfail" | "direct" = "servfail"): ServiceRouteTo =>
  ({ kind: "vps-pool", allowedVpsIds: ids, onNoHealthyTarget });
const service = (id: string, value: string, workIn: ServiceDefinition["workIn"], routeTo: ServiceRouteTo,
  match: "exact" | "suffix" = "suffix", enabled?: boolean): ServiceDefinition =>
  ({ id, label: id, workIn, routeTo, domains: [{ match, value }], ...(enabled === undefined ? {} : { enabled }) });
const direct = { kind: "direct" } as const;

const fixtures = [
  { name: "ready bindings, disabled rows, sort order and scope deduplication", activePublicDnsEdgeId: "vpn2", services: [
    service("inactive", "disabled.example", "both", route(["eu"]), "suffix", false),
    service("short", "example.net", "both", direct),
    service("long", "much.longer.example.net", "both", direct),
    service("exact", "specific.example.net", "both", direct, "exact"),
    service("lan-egress", "lan-egress.example", "lan-only", route(["eu"])),
    service("public-edge", "public-edge.example", "both", route(["vpn2"])),
    service("dedicated", "dedicated.example", "both", route(["vusa"])),
  ] },
  { name: "blocked diagnostics preserve precedence and suppress route count", activePublicDnsEdgeId: "vpn2", services: [
    service("multi", "multi.example", "both", route(["vusa", "vpn2"])),
    service("external", "external.example", "external", route(["vusa", "vpn2"], "direct"), "exact"),
    service("fallback", "fallback.example", "both", route(["vusa", "vpn2"], "direct"), "exact"),
    service("exact-pool", "exact-pool.example", "both", route(["vpn2"]), "exact"),
    service("inactive-edge", "inactive-edge.example", "both", route(["eu"])),
  ] },
  { name: "no active public edge leaves the named dedicated profile available", activePublicDnsEdgeId: null, services: [
    service("dedicated", "dedicated.example", "both", route(["vusa"])),
  ] },
];
for (const fixture of fixtures) {
  test("native catalog plan matches production TypeScript: " + fixture.name, () => {
    const catalog: ServiceCatalog = { schemaVersion: 2, updatedAt: "2026-07-20T13:02:50.000Z",
      description: "Isolated parity", services: fixture.services };
    const environment = { targets, activePublicDnsEdgeId: fixture.activePublicDnsEdgeId };
    const actual = spawnSync(plannerBinary(), ["service-catalog-plan", "--json"], {
      input: JSON.stringify({ catalog, environment }), encoding: "utf8", timeout: 5000,
    });
    assert.equal(actual.status, 0, actual.stderr);
    assert.deepEqual(JSON.parse(actual.stdout), {
      compiled: compileServiceCatalog(catalog, environment),
      activationPlan: buildServiceCatalogActivationPlan(catalog, environment),
    });
  });
}
