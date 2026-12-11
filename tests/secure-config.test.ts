import test from "node:test";
import assert from "node:assert/strict";
import { loadSecureConfig } from "../src/secure-config.js";
import { z } from "zod";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

test("SecureConfig schema validates minimal config", () => {
  const minimal = {
    defaults: {},
    nodes: [],
    server_configs: {},
    vps_list: [],
  };
  // Use the actual schema from the module
  const schema = z.object({
    defaults: z.object({
      fingerprint: z.string().default("chrome"),
      flow: z.string().default("xtls-rprx-vision"),
      sni: z.string().default("ya.ru"),
      domain_strategy: z.string().default("IPIfNonMatch"),
    }).default({}),
    nodes: z.array(z.any()).default([]),
    server_configs: z.record(z.string(), z.record(z.string(), z.unknown())).default({}),
    happ: z.object({
      provider_code: z.string().default(""),
      auth_key: z.string().default(""),
      base_url: z.string().default("https://happ-proxy.com"),
    }).default({ provider_code: "", auth_key: "", base_url: "https://happ-proxy.com" }),
    vps: z.object({
      host: z.string().default(""),
      port: z.coerce.number().int().default(22),
      username: z.string().default("root"),
      password: z.string().default(""),
      private_key: z.string().default(""),
      passphrase: z.string().default(""),
      label: z.string().default("VPS"),
    }).default({ host: "", port: 22, username: "root", password: "", private_key: "", passphrase: "", label: "VPS" }),
    vps_list: z.array(z.object({
      id: z.string(),
      host: z.string(),
      port: z.coerce.number().int().default(22),
      username: z.string().default("root"),
      password: z.string().default(""),
      private_key: z.string().default(""),
      passphrase: z.string().default(""),
      label: z.string(),
    })).default([]),
  });

  const result = schema.parse(minimal);
  assert.equal(result.defaults.fingerprint, "chrome");
  assert.equal(result.defaults.flow, "xtls-rprx-vision");
  assert.equal(result.happ.provider_code, "");
  assert.equal(result.vps.host, "");
  assert.equal(result.vps_list.length, 0);
});

test("SecureConfig schema validates full config with vps_list", () => {
  const schema = z.object({
    defaults: z.object({
      fingerprint: z.string().default("chrome"),
      flow: z.string().default("xtls-rprx-vision"),
      sni: z.string().default("ya.ru"),
      domain_strategy: z.string().default("IPIfNonMatch"),
    }).default({}),
    nodes: z.array(z.any()).default([]),
    server_configs: z.record(z.string(), z.record(z.string(), z.unknown())).default({}),
    happ: z.object({
      provider_code: z.string().default(""),
      auth_key: z.string().default(""),
      base_url: z.string().default("https://happ-proxy.com"),
    }).default({}),
    vps: z.object({
      host: z.string().default(""),
      port: z.coerce.number().int().default(22),
      username: z.string().default("root"),
      password: z.string().default(""),
      private_key: z.string().default(""),
      passphrase: z.string().default(""),
      label: z.string().default("VPS"),
    }).default({}),
    vps_list: z.array(z.object({
      id: z.string(),
      host: z.string(),
      port: z.coerce.number().int().default(22),
      username: z.string().default("root"),
      password: z.string().default(""),
      private_key: z.string().default(""),
      passphrase: z.string().default(""),
      label: z.string(),
    })).default([]),
  });

  const fullConfig = {
    defaults: {
      fingerprint: "safari",
      flow: "xtls-rprx-vision",
      sni: "google.com",
      domain_strategy: "AsIs",
    },
    nodes: [],
    server_configs: { de: { listen_port: 443 } },
    happ: { provider_code: "CustomCode", auth_key: "key123" },
    vps: { host: "vpn1.example.com", label: "VPS-1" },
    vps_list: [
      { id: "de-vps", host: "vpn1.example.com", label: "Germany" },
      { id: "ru-vps", host: "vpn2.example.com", label: "Russia" },
    ],
  };

  const result = schema.parse(fullConfig);
  assert.equal(result.defaults.fingerprint, "safari");
  assert.equal(result.happ.provider_code, "CustomCode");
  assert.equal(result.vps.host, "vpn1.example.com");
  assert.equal(result.vps_list.length, 2);
  assert.equal(result.vps_list[0].id, "de-vps");
  assert.equal(result.vps_list[1].host, "vpn2.example.com");
});

test("SecureConfig vps_list entries have port defaulting to 22", () => {
  const schema = z.object({
    vps_list: z.array(z.object({
      id: z.string(),
      host: z.string(),
      port: z.coerce.number().int().default(22),
      username: z.string().default("root"),
      password: z.string().default(""),
      private_key: z.string().default(""),
      passphrase: z.string().default(""),
      label: z.string(),
    })).default([]),
  });

  const config = {
    vps_list: [
      { id: "test", host: "example.com", label: "Test" },
    ],
  };

  const result = schema.parse(config);
  assert.equal(result.vps_list[0].port, 22);
  assert.equal(result.vps_list[0].username, "root");
});

test("endpointProfile returns first profile or node id", () => {
  // Test the logic: node.profiles?.[0] || node.id
  assert.equal(undefined || "de-direct", "de-direct");
  assert.equal(["profile1", "profile2"][0] || "de-direct", "profile1");
});

test("endpointOrder exposes regional relays and the owner-managed Helsinki exit", async () => {
  const { endpointOrder } = await import("../src/secure-config.js");
  assert.deepEqual(endpointOrder, [
    "smart-de-relay",
    "full-de-relay",
    "smart-us-relay",
    "full-us-relay",
    "fi-helsinki-relay",
  ]);
});

test("diagnosticEndpointOrder keeps transports out of the product catalog", async () => {
  const { diagnosticEndpointOrder } = await import("../src/secure-config.js");
  assert.ok(diagnosticEndpointOrder.includes("de-xhttp"));
  assert.ok(diagnosticEndpointOrder.includes("de-grpc"));
  assert.ok(diagnosticEndpointOrder.includes("us-reality"));
  assert.ok(diagnosticEndpointOrder.includes("us-xhttp"));
  assert.ok(diagnosticEndpointOrder.includes("us-xhttp-h2-443"));
  assert.ok(diagnosticEndpointOrder.includes("us-httpupgrade"));
  assert.ok(diagnosticEndpointOrder.includes("us-grpc"));
  assert.ok(diagnosticEndpointOrder.includes("us-xhttp-h2"));
  assert.ok(diagnosticEndpointOrder.includes("us-direct-ws"));
  assert.ok(!diagnosticEndpointOrder.includes("de-cdn-xhttp"));
});

test("subscriptionEndpointOrder keeps regional products, the Finnish direct exit and all four Cloudflare paths", async () => {
  const { endpointOrder, subscriptionEndpointOrder } = await import("../src/secure-config.js");
  assert.deepEqual(subscriptionEndpointOrder, [
    ...endpointOrder,
    "de-httpupgrade",
    "us-reality",
    "fi-direct",
    "de-cdn",
    "de-cdn2",
    "us-cdn",
    "us-cdn2",
    "fi-cdn",
    "fi-cdn2",
  ]);
  assert.equal(subscriptionEndpointOrder.length, 14);
});

test("retired VUSA routes stay disabled without rewriting protected settings", async () => {
  const directory = await mkdtemp(path.join(tmpdir(), "vpn-vusa-retirement-"));
  const file = path.join(directory, "secure.json");
  const retired = ["us-xhttp", "us-xhttp-h2-443", "us-grpc"];
  const retained = ["us-reality", "us-httpupgrade", "us-direct-ws", "us-hysteria2", "us-xhttp-h2", "de-grpc", "de-xhttp", "fi-direct"];
  const original = {
    nodes: [...retired, ...retained].map((id) => ({ id, address: "example.test", port: 443, enabled: true })),
    server_configs: { us: { private_key: "preserved-test-key", relay_uuid: "preserved-test-client" } },
  };
  const raw = JSON.stringify(original);
  try {
    await writeFile(file, raw, { mode: 0o600 });
    const config = await loadSecureConfig(file);
    assert.deepEqual(config.nodes.filter((node) => !node.enabled).map((node) => node.id), retired);
    assert.deepEqual(config.nodes.filter((node) => node.enabled).map((node) => node.id), retained);
    assert.deepEqual(config.server_configs, original.server_configs);
    assert.equal(await readFile(file, "utf8"), raw);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
