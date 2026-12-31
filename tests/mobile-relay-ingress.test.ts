type SmartEdgeTarget = any;
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { readFile } from "node:fs/promises";
import test from "node:test";

const deMobileRelayRoutes = [
  { sni: "smart-de.runet.example.com", backend: "192.0.2.17:443", label: "Mobile Smart DE relay" },
  { sni: "full-de.runet.example.com", backend: "192.0.2.17:443", label: "Mobile Full DE relay" },
];

const usMobileRelayRoutes = [
  { sni: "smart-us.runet.example.com", backend: "192.0.2.17:443", label: "Mobile Smart US relay" },
  { sni: "full-us.runet.example.com", backend: "192.0.2.17:443", label: "Mobile Full US relay" },
];

const mobileRelayIds = [
  "smart-de-relay-mobile",
  "full-de-relay-mobile",
  "smart-us-relay-mobile",
  "full-us-relay-mobile",
];

test("regional relay migration creates Safari mobile variants on the stable primary ingress", async () => {
  const { transformSecure } = await import("./fixtures/relay-projection.js");
  const template = { address: "example.invalid", port: 443, public_key: "public", short_id: "short" };
  const raw = {
    nodes: [
      { ...template, id: "smart-de-relay", label: "Smart DE", sni: "smart-de.runet.example.com", fingerprint: "chrome" },
      { ...template, id: "us-reality" },
      { ...template, id: "de-xhttp" },
      { ...template, id: "de-httpupgrade" },
      { ...template, id: "de-direct-ws" },
      { ...template, id: "de-grpc" },
      { ...template, id: "de-cdn" },
      { ...template, id: "de-cdn2" },
    ],
    server_configs: {
      ru: { server_names: [] },
      "regional-relays": { fi_relay_uuid: "relay-client", fi_public_key: "public", fi_short_id: "short" },
    },
  };

  const transformed = transformSecure(raw);
  const mobileNodes = transformed.nodes.filter((node) => mobileRelayIds.includes(node.id));
  assert.deepEqual(mobileNodes.map((node) => ({
    id: node.id,
    address: node.address,
    port: node.port,
    sni: node.sni,
    fingerprint: node.fingerprint,
  })), [
    { id: "smart-de-relay-mobile", address: "192.0.2.17", port: 443, sni: "smart-de.runet.example.com", fingerprint: "safari" },
    { id: "full-de-relay-mobile", address: "192.0.2.17", port: 443, sni: "full-de.runet.example.com", fingerprint: "safari" },
    { id: "smart-us-relay-mobile", address: "192.0.2.17", port: 443, sni: "smart-us.runet.example.com", fingerprint: "safari" },
    { id: "full-us-relay-mobile", address: "192.0.2.17", port: 443, sni: "full-us.runet.example.com", fingerprint: "safari" },
  ]);
  assert.equal(transformed.nodes.find((node) => node.id === "smart-de-relay")?.address, "192.0.2.17");
  const finland = transformed.nodes.find((node) => node.id === "fi-helsinki-relay");
  assert.deepEqual(
    finland && { address: finland.address, port: finland.port, sni: finland.sni, publicCatalog: finland.public_catalog },
    { address: "192.0.2.17", port: 443, sni: "fi.runet.example.com", publicCatalog: true },
  );
  assert.equal(transformed.nodes.filter((node) => node.id === "fi-helsinki-relay").length, 1);
  assert.equal((transformed.server_configs["regional-relays"] as { fi_relay_uuid?: string }).fi_relay_uuid, "relay-client");
});
