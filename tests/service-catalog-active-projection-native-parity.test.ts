import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { loadActiveServiceCatalogProjection } from "../src/service-catalog-active-projection.js";
import { plannerBinary } from "./helpers/bez-plan.js";

const lan = { kind: "proxy", targetId: "vpn2", balancerTag: "local" };
const external = { kind: "proxy", targetId: "vpn2", profileId: "public" };
const direct = { kind: "direct" };
const routed = { serviceId: "example", match: "suffix", domain: "a.example", lan, external };
const fixtures = [
  ["canonical sorted projection", { domains: [
    routed,
    { ...routed, domain: "long.example", external: { ...external, profileId: "vusa" } },
    { serviceId: "direct", match: "exact", domain: "a.example", external: direct },
  ] }],
  ["empty projection", { domains: [] }],
  ["valid ECMAScript non-whitespace revision", { sourceCatalogRevision: "revision\u0085one" }],
  ["BOM is noncanonical", { sourceCatalogRevision: "revision\ufeffone" }],
  ["active edge cannot be null", { activePublicDnsEdgeId: null }],
  ["schema must be one", { schemaVersion: 2 }],
  ["top-level extras rejected", { extra: true }],
  ["global duplicate domain", { domains: [routed, { ...routed, serviceId: "other" }] }],
  ["exact LAN proxy", { domains: [{ ...routed, match: "exact" }] }],
  ["external-only proxy", { domains: [{ ...routed, lan: undefined }] }],
  ["mixed target bindings", { domains: [{ ...routed, external: { ...external, targetId: "vusa" } }] }],
  ["external direct with LAN proxy", { domains: [{ ...routed, external: direct }] }],
  ["unsupported route fields", { domains: [{ ...routed, lan: { ...lan, profileId: "public" } }] }],
  ["missing external profile", { domains: [{ ...routed, external: { ...external, profileId: undefined } }] }],
  ["nonempty binding IDs", { domains: [{ ...routed, lan: { ...lan, balancerTag: " " } }] }],
] as const;
for (const [name, patch] of fixtures) {
  test("native active projection matches the config loader: " + name, async () => {
    const dir = await mkdtemp(join(tmpdir(), "bez-projection-parity-"));
    const input = JSON.stringify({ schemaVersion: 1, sourceCatalogRevision: "revision-1",
      activePublicDnsEdgeId: "vusa", domains: [routed], ...patch });
    try {
      const file = join(dir, "projection.json");
      await writeFile(file, input);
      const old = await loadActiveServiceCatalogProjection(file).then(
        projection => ({ ok: true as const, projection }),
        (error: Error) => ({ ok: false as const, message: error.message }),
      );
      const actual = spawnSync(plannerBinary(), ["service-catalog-projection", "--json"], {
        input, encoding: "utf8", timeout: 5000,
      });
      if (old.ok) {
        assert.equal(actual.status, 0, actual.stderr);
        assert.deepEqual(JSON.parse(actual.stdout), old.projection);
      } else {
        assert.equal(actual.status, 2);
        assert.equal(actual.stdout, "");
        assert.equal(actual.stderr.trimEnd(), "bez-plan: " + old.message);
      }
    } finally { await rm(dir, { recursive: true, force: true }); }
  });
}
