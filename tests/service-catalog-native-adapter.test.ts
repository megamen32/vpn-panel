import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { buildServiceCatalogActivationPlan } from "../src/service-catalog-activation-plan.js";
import { planServiceCatalogActivation } from "../src/service-catalog-native-adapter.js";
import type { ServiceCatalog } from "../src/service-catalog.js";
import { plannerBinary } from "./helpers/bez-plan.js";

const catalog: ServiceCatalog = {
  schemaVersion: 2, updatedAt: "2026-07-20T13:02:50.000Z", description: "Isolated parity",
  services: [{
    id: "edge", label: "Edge", workIn: "both",
    domains: [{ match: "suffix", value: "edge.example" }],
    routeTo: { kind: "vps-pool", allowedVpsIds: ["vpn2"], onNoHealthyTarget: "servfail" },
  }],
};
const targets = [{ id: "vpn2", publicDnsEdge: true, lanEgress: true, lanBalancerTag: "edge" }];
const ready = { activePublicDnsEdgeId: "vpn2", targets };
const blocked = { activePublicDnsEdgeId: null, targets };

test("configured planner uses real Rust for ready and blocked activation previews", async () => {
  for (const environment of [ready, blocked]) {
    assert.deepEqual(await planServiceCatalogActivation(catalog, environment, plannerBinary()),
      buildServiceCatalogActivationPlan(catalog, environment));
  }
});

test("only undefined planner configuration keeps the compatibility implementation", async () => {
  assert.deepEqual(await planServiceCatalogActivation(catalog, ready),
    buildServiceCatalogActivationPlan(catalog, ready));
  await assert.rejects(planServiceCatalogActivation(catalog, ready, ""), /absolute executable path/);
  const dir = await mkdtemp(join(tmpdir(), "bez-service-activation-adapter-"));
  try {
    await assert.rejects(planServiceCatalogActivation(catalog, ready, join(dir, "missing-planner")),
      /native service catalog planner failed/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("configured planner preserves admission errors", async () => {
  const invalid = { ...catalog, updatedAt: "not-an-iso-date" };
  await assert.rejects(planServiceCatalogActivation(invalid, ready, "/nonexistent-planner"),
    /updatedAt must be an ISO date or timestamp/);
  await assert.rejects(planServiceCatalogActivation(catalog, { ...ready, targets: [] }, "/nonexistent-planner"),
    /service edge references unknown VPS vpn2/);
});

test("stale native responses are rejected and the process inherits no panel environment", { skip: process.platform === "win32" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "bez-service-stale-preview-"));
  const key = "BEZ_CATALOG_ADAPTER_TEST_SENTINEL";
  const previous = process.env[key];
  process.env[key] = "not-for-the-planner";
  try {
    const binary = join(dir, "test-planner");
    const plan = { ...buildServiceCatalogActivationPlan(catalog, ready), draftRevision: "old" };
    await writeFile(binary, "#!/bin/sh\n[ -z \"$BEZ_CATALOG_ADAPTER_TEST_SENTINEL\" ] || exit 23\ncat >/dev/null\ncat <<'EOF'\n" +
      JSON.stringify({ activationPlan: plan }) + "\nEOF\n", { mode: 0o700 });
    await assert.rejects(planServiceCatalogActivation(catalog, ready, binary),
      /invalid native service catalog activation plan/);
  } finally {
    if (previous === undefined) delete process.env[key]; else process.env[key] = previous;
    await rm(dir, { recursive: true, force: true });
  }
});
