import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { renderServer88Config } from "../src/server88-config.js";
import { server88FixtureInputs } from "./fixtures/server88-config.js";

test("server-88 generator consumes only the durable active projection after LAN lanes", async () => {
  const [source, assembler] = await Promise.all([
    readFile(new URL("../src/cli/_gen-server88-config.ts", import.meta.url), "utf8"),
    readFile(new URL("../src/server88-config.ts", import.meta.url), "utf8"),
  ]);
  assert.match(source, /const \{ projection: activeProjection, lanRules \}\s*=\s*await loadActiveServiceCatalogForLan\(\)/);
  assert.match(source, /renderServer88Config\(base, regional,[\s\S]*serviceCatalog: activeProjection/);
  assert.doesNotMatch(source + assembler, /loadServiceCatalog|loadRestrictedServicesCatalog|restricted-services/);
  const { base, regional } = server88FixtureInputs();
  const generated = renderServer88Config(base, regional, { serviceCatalog: {
    schemaVersion: 1, sourceCatalogRevision: "active-revision", activePublicDnsEdgeId: null,
    domains: [{ serviceId: "active-service", match: "suffix", domain: "active.example.test", lan: { kind: "proxy", targetId: "de", balancerTag: "proxy" } }],
  } });
  assert.deepEqual(generated.routing.balancers.find((item) => item.tag === "proxy")?.selector, ["de-xhttp-h2", "de-grpc"]);
  const projected = generated.routing.rules.findIndex((rule) => rule.comment === "vpn-panel:service-catalog-lan");
  const generic = generated.routing.rules.findIndex((rule) => !rule.domain?.length && rule.inboundTag?.includes("in-lan-smart-tls"));
  assert.ok(projected >= 0 && projected < generic);
  assert.deepEqual(generated.routing.rules[projected].domain, ["domain:active.example.test"]);
  assert.equal(generated.routing.rules[projected].balancerTag, "proxy");
  const inactive = renderServer88Config(base, regional);
  assert.equal(inactive.routing.rules.some((rule) => rule.comment === "vpn-panel:service-catalog-lan"), false);
});

test("SmartDNS and all-target deploys keep the router edge and server-44 policy coupled", async () => {
  const [source, deployAll] = await Promise.all([
    readFile(new URL("../scripts/deploy-smartdns-unified.sh", import.meta.url), "utf8"),
    readFile(new URL("../scripts/deploy-all.sh", import.meta.url), "utf8"),
  ]);
  assert.doesNotMatch(source, /restricted-services|catalog_vusa|antigravity/i);
  assert.match(source, /\.sync\.token \| type == "string" and length > 0/);
  assert.match(source, /LAN_SMART_EDGE_IP:-10\.77\.0\.10/);
  assert.match(source, /edgeProfiles\.local\.ipv4 == \$lan_smart_edge_ip/);
  assert.match(source, /\.rules \| type == "array"/);
  assert.match(source, /del\(\.directDomains, \.directSuffixes, \.proxyDomains, \.proxySuffixes/);
  assert.match(deployAll, /deploy-server44-lan-smart-edge\.sh/);
  assert.match(deployAll, /VPN2_PROXY_CREDENTIALS_FILE/);
  assert.match(deployAll, /VPN2_PROXY_PASSWORD/);
});
