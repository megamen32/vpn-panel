import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { serviceCatalogEditor, type ServiceCatalogEditorInput } from "../src/service-catalog-ui.js";

const planner = process.env.BEZ_SERVICE_CATALOG_UI_TEST_PLANNER_BIN;
const base: ServiceCatalogEditorInput = {
  catalog: { schemaVersion: 2, updatedAt: "test&'<", description: "unused", services: [] },
  targets: [
    { id: "lan", publicDnsEdge: false, lanEgress: true, lanBalancerTag: "edge" },
    { id: "external", publicDnsEdge: true, lanEgress: false },
    { id: "neither<&\"", publicDnsEdge: false, lanEgress: false, lanBalancerTag: "" },
    { id: "both", publicDnsEdge: true, lanEgress: true, lanBalancerTag: "edge" },
  ],
  saveAction: "/api/admin/service-catalog",
};
const direct: ServiceCatalogEditorInput["catalog"]["services"][number] = {
  id: "direct", label: "Прямой & <script> ' \"", enabled: false,
  domains: [{ match: "exact", value: "x<&'.example" }],
  workIn: "external", routeTo: { kind: "direct" },
};
const pool = (workIn: typeof direct.workIn, fallback: "direct" | "servfail") => ({
  ...direct, id: workIn, enabled: true, workIn, domains: [],
  routeTo: { kind: "vps-pool" as const, allowedVpsIds: ["lan", "both", "neither<&\""],
    onNoHealthyTarget: fallback },
});

test("native service catalog editor is byte-identical to current TS for real SSR inputs", { skip: !planner }, () => {
  for (const input of [
    base,
    { ...base, catalog: { ...base.catalog, services: [direct, pool("both", "direct")] } },
    { ...base, targets: [], saveAction: "/save?<q=\"&'",
      catalog: { ...base.catalog, services: [pool("lan-only", "servfail"), pool("external", "direct")] } },
  ]) {
    const rendered = spawnSync(planner!, ["service-catalog-editor", "--json"], {
      input: JSON.stringify(input), encoding: "utf8", timeout: 5000,
    });
    assert.equal(rendered.status, 0, rendered.stderr || rendered.error?.message);
    assert.equal(rendered.stdout, serviceCatalogEditor(input));
  }
});
