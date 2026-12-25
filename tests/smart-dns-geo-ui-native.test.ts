import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import type { GeoCatalog } from "../src/geo-catalog.js";
import type { SmartDnsPolicy } from "../src/smart-dns-policy.js";

const runner = process.env.BEZ_PANEL_SMART_DNS_TEST_BIN;
const policy: SmartDnsPolicy = {
  defaultRoute: "proxy", localDefaultRoute: "direct", directSuffixes: ["test"],
  directDomains: [], proxySuffixes: [], proxyDomains: [], localProxySuffixes: [],
  localProxyDomains: [], updatedAt: "2026-01-01T00:00:00Z",
};

test("native composed GeoIP/GeoSite status and notices match the actual admin page", { skip: !runner }, async (t) => {
  const prior = process.env.VPN_PANEL_INFRA_CONFIG;
  t.after(() => {
    if (prior === undefined) delete process.env.VPN_PANEL_INFRA_CONFIG;
    else process.env.VPN_PANEL_INFRA_CONFIG = prior;
  });
  process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(new URL("../config/infrastructure.example.json", import.meta.url));
  const { smartDnsPage } = await import("../src/pages.js");
  const sample: GeoCatalog = {
    directory: "/fixture/<dir>&", generatedAt: "<time>",
    assets: [
      { kind: "geoip", file: "geoip.dat", path: "/fixture/geoip.dat", exists: true, bytes: 42, size: "42 B",
        tags: ["ru", "test<&"], usedTags: ["ru"] },
      { kind: "geosite", file: "geosite.dat", path: "/fixture/geosite.dat", exists: false, bytes: 0, size: "not found",
        tags: [], usedTags: [] },
    ],
    availableFiles: ["geoip.dat", "test&.dat"],
  };
  const notices = { error: "Check failed <x>", edgeMessage: "Edge ack & note", edgeError: "Edge failure 'more'" };
  for (const geoCatalog of [undefined, sample, { ...sample, assets: [], availableFiles: [] }]) {
    const expected = smartDnsPage({ policy, geoCatalog, ...notices });
    const native = spawnSync(runner!, ["smart-dns-sections", "--json"], { input: JSON.stringify({ geoCatalog, ...notices }),
      encoding: "utf8", timeout: 5000 });
    assert.equal(native.status, 0, native.stderr);
    const sections = JSON.parse(native.stdout);
    assert.equal(sections.geoCatalog, expected.match(/<details class="card" id="geo-catalog"[\s\S]*?<\/details>/)?.[0] ?? "");
    const expectedNotices = [...expected.matchAll(/<div class="card" style="border-color:var\(--(?:error|success)\);color:var\(--(?:error|success)\)">[^<]*<\/div>/g)].map((m) => m[0]);
    assert.deepEqual(sections.notices, expectedNotices);
    assert.ok(sections.routeCheck.includes("Check a URL or domain"));
  }
  const malformed = spawnSync(runner!, ["smart-dns-sections", "--json"], { input: JSON.stringify({ geoCatalog: { assets: [] } }),
    encoding: "utf8", timeout: 5000 });
  assert.notEqual(malformed.status, 0);
  assert.equal(malformed.stdout, "");
});
