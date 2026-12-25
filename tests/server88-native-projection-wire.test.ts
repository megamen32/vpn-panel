import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import { loadActiveServiceCatalogForLan, loadActiveServiceCatalogProjection } from "../src/service-catalog-active-projection.js";
import { renderServer88Config } from "../src/server88-config.js";
import { server88FixtureInputs } from "./fixtures/server88-config.js";
import { plannerBinary } from "./helpers/bez-plan.js";

const project = fileURLToPath(new URL("../", import.meta.url));
const projection = {
  schemaVersion: 1, sourceCatalogRevision: "active-revision", activePublicDnsEdgeId: "vusa",
  domains: [
    { serviceId: "active-service", match: "suffix", domain: "active.example.test",
      lan: { kind: "proxy", targetId: "de", balancerTag: "proxy" } },
    { serviceId: "direct-service", match: "exact", domain: "direct.example.test",
      lan: { kind: "direct" } },
  ],
};

test("the supported loader and server88 renderer preserve native fixture output", async () => {
  const dir = await mkdtemp(join(tmpdir(), "bez-projection-render-wire-"));
  try {
    const file = join(dir, "projection.json");
    await writeFile(file, JSON.stringify(projection));
    const legacy = await loadActiveServiceCatalogProjection(file, {});
    const native = await loadActiveServiceCatalogProjection(file, { plannerBinary: plannerBinary() });
    assert.deepEqual(native, legacy);
    const { base, regional } = server88FixtureInputs();
    const rendered = renderServer88Config(base, regional, { serviceCatalog: native });
    assert.deepEqual(rendered, renderServer88Config(base, regional, { serviceCatalog: legacy }));
    assert.ok(rendered.routing.rules.some((rule) =>
      rule.comment === "vpn-panel:service-catalog-lan" && rule.domain?.includes("domain:active.example.test")));
    await writeFile(file, JSON.stringify({ ...projection, activePublicDnsEdgeId: null }));
    await assert.rejects(loadActiveServiceCatalogProjection(file, { plannerBinary: plannerBinary() }),
      /native active service catalog projection failed/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("selection of a missing planner fails, while only a missing projection is absent", async () => {
  const dir = await mkdtemp(join(tmpdir(), "bez-projection-missing-planner-"));
  try {
    const file = join(dir, "projection.json");
    const plannerBinary = join(dir, "missing-engine");
    assert.equal(await loadActiveServiceCatalogProjection(file, { plannerBinary }), null);
    await writeFile(file, JSON.stringify(projection));
    await assert.rejects(loadActiveServiceCatalogProjection(file, { plannerBinary }),
      /native active service catalog projection failed/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("the production generator rejects a missing selected engine before opening config or DB", async () => {
  const dir = await mkdtemp(join(tmpdir(), "bez-projection-generator-cli-"));
  try {
    const file = join(dir, "projection.json");
    await writeFile(file, JSON.stringify(projection));
    const result = spawnSync(process.execPath, ["--import", "tsx", "src/cli/_gen-server88-config.ts"], {
      cwd: project, encoding: "utf8", timeout: 10000, env: {
        PATH: process.env.PATH,
        HOME: dir,
        DOTENV_CONFIG_PATH: join(dir, "no-dotenv"),
        VPN_PANEL_INFRA_CONFIG: join(project, "config/infrastructure.example.json"),
        VPN_PANEL_SERVICE_CATALOG_ACTIVE_PROJECTION: file,
        BEZ_SERVICE_CATALOG_PROJECTION_BIN: join(dir, "missing-engine"),
      },
    });
    assert.equal(result.status, 1, result.stderr);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /native active service catalog projection failed/);
    assert.doesNotMatch(result.stderr, /DATABASE_URL is required/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("the selected native catalog path emits and applies its prepared LAN rule sequence", async () => {
  const request = {
    ...projection,
    domains: [...projection.domains,
      { serviceId: "longer", match: "suffix", domain: "child.active.example.test",
        lan: { kind: "proxy", targetId: "de", balancerTag: "proxy" } }],
  };
  const child = spawnSync(plannerBinary(), ["service-catalog-projection", "--json", "--with-lan-rules"], {
    input: JSON.stringify(request), encoding: "utf8", timeout: 5000,
  });
  assert.equal(child.status, 0, child.stderr);
  const expected = [
    { domainRule: "domain:child.active.example.test", balancerTag: "proxy" },
    { domainRule: "domain:active.example.test", balancerTag: "proxy" },
  ];
  assert.deepEqual(JSON.parse(child.stdout).lanRules, expected);

  const dir = await mkdtemp(join(tmpdir(), "bez-projection-lan-render-"));
  try {
    const file = join(dir, "projection.json");
    await writeFile(file, JSON.stringify(request));
    const native = await loadActiveServiceCatalogForLan(file, { plannerBinary: plannerBinary() });
    const legacy = await loadActiveServiceCatalogForLan(file, {});
    assert.deepEqual(native.lanRules, expected);
    assert.deepEqual(native.projection, legacy.projection);
    const { base, regional } = server88FixtureInputs();
    const render = (catalog: typeof native) => renderServer88Config(base, regional, {
      serviceCatalog: catalog.projection, serviceCatalogLanRules: catalog.lanRules,
    });
    const config = render(native);
    assert.equal(JSON.stringify(config), JSON.stringify(render(legacy)));
    assert.deepEqual(config.routing.rules.filter(({ comment }) => comment === "vpn-panel:service-catalog-lan")
      .map(({ domain }) => domain?.[0]), expected.map(({ domainRule }) => domainRule));
    await writeFile(file, JSON.stringify({
      ...request, domains: [{ ...request.domains[0], lan: { kind: "proxy", targetId: "de", balancerTag: "missing-local" } }],
    }));
    const unavailable = await loadActiveServiceCatalogForLan(file, { plannerBinary: plannerBinary() });
    assert.throws(() => render(unavailable),
      /LAN config is missing the missing-local balancer/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
