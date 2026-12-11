import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm, chmod, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { loadInfrastructureConfig } from "../src/infrastructure-config.js";

const examplePath = new URL("../config/infrastructure.example.json", import.meta.url);

test("infrastructure config accepts an independent deployment without source edits", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "vpn-infra-config-"));
  const file = path.join(dir, "infra.json");
  const config = JSON.parse(await readFile(examplePath, "utf8"));
  config.app.publicBaseUrl = "https://panel.operator.example";
  config.vpsRegistry[0].domain = "exit.operator.example";
  config.vpsRegistry[0].publicIp = "192.0.2.240";
  config.macosIpByHost = { "exit.operator.example": "192.0.2.240" };
  config.catalog.subscriptionEndpointOrder = ["operator-edge"];
  config.networkMap.routerAddress = "192.0.2.241";
  try {
    await writeFile(file, JSON.stringify(config), { mode: 0o600 });
    const parsed = loadInfrastructureConfig(file);
    assert.equal(parsed.app.publicBaseUrl, "https://panel.operator.example");
    assert.equal(parsed.vpsRegistry[0].domain, "exit.operator.example");
    assert.equal(parsed.vpsRegistry[0].publicIp, "192.0.2.240");
    assert.deepEqual(parsed.macosIpByHost, { "exit.operator.example": "192.0.2.240" });
    assert.deepEqual(parsed.catalog.subscriptionEndpointOrder, ["operator-edge"]);
    assert.equal(parsed.networkMap.routerAddress, "192.0.2.241");
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("an explicitly missing or malformed infrastructure file fails without echoing values", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "vpn-infra-fail-"));
  const file = path.join(dir, "infra.json");
  try {
    assert.throws(() => loadInfrastructureConfig(file), /infrastructure configuration/);
    await writeFile(file, '{"version": 1, "secret": "DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL"', { mode: 0o600 });
    assert.throws(() => loadInfrastructureConfig(file), (error: unknown) =>
      error instanceof Error && !error.message.includes("must-not-appear-in-error")
      && error.message.includes(file));
    await writeFile(file, JSON.stringify({ version: 99 }), { mode: 0o600 });
    assert.throws(() => loadInfrastructureConfig(file), /Invalid infrastructure configuration/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("configured private infrastructure files require owner-only permissions", async () => {
  if (process.platform === "win32") return;
  const dir = await mkdtemp(path.join(tmpdir(), "vpn-infra-permissions-"));
  const file = path.join(dir, "infra.json");
  try {
    await writeFile(file, await readFile(examplePath, "utf8"), { mode: 0o600 });
    await chmod(file, 0o644);
    assert.throws(() => loadInfrastructureConfig(file), /owner-only/);
    await chmod(file, 0o600);
    assert.equal(loadInfrastructureConfig(file).version, 1);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("duplicate endpoint identities fail instead of silently choosing one", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "vpn-infra-duplicate-"));
  const file = path.join(dir, "infra.json");
  const config = JSON.parse(await readFile(examplePath, "utf8"));
  config.vpsRegistry.push({ ...config.vpsRegistry[0] });
  try {
    await writeFile(file, JSON.stringify(config), { mode: 0o600 });
    assert.throws(() => loadInfrastructureConfig(file), /Invalid infrastructure configuration/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("real runtime consumers use a selected independent infrastructure file", async () => {
  const { execFileSync } = await import("node:child_process");
  const { fileURLToPath } = await import("node:url");
  const dir = await mkdtemp(path.join(tmpdir(), "vpn-infra-consumer-"));
  const file = path.join(dir, "infra.json");
  const config = JSON.parse(await readFile(examplePath, "utf8"));
  config.app.publicBaseUrl = "https://panel.operator.example";
  config.vpsRegistry[0].domain = "exit.operator.example";
  config.vpsRegistry[0].publicIp = "192.0.2.240";
  config.catalog.subscriptionEndpointOrder = ["operator-edge"];
  config.networkMap.routerAddress = "192.0.2.241";
  try {
    await writeFile(file, JSON.stringify(config), { mode: 0o600 });
    const output = execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", [
      'const {loadAppConfig}=await import("./src/config.ts");',
      'const {VPS_REGISTRY}=await import("./src/vps-registry.ts");',
      'const {subscriptionEndpointOrder}=await import("./src/secure-config.ts");',
      'const {DEFAULT_SMART_EDGE_TARGETS}=await import("./src/smart-edge-config.ts");',
      'console.log(JSON.stringify({base:loadAppConfig().publicBaseUrl,domain:VPS_REGISTRY[0].domain,ip:VPS_REGISTRY[0].publicIp,catalog:subscriptionEndpointOrder,targets:DEFAULT_SMART_EDGE_TARGETS.length}));',
    ].join("\n")], {
      cwd: fileURLToPath(new URL("../", import.meta.url)),
      env: { ...process.env, VPN_PANEL_INFRA_CONFIG: file, DATABASE_URL: "postgresql://localhost/config_test", VPN_PANEL_PUBLIC_BASE_URL: "" },
      encoding: "utf8", timeout: 15_000,
    });
    const actual = JSON.parse(output.trim());
    assert.equal(actual.base, "https://panel.operator.example");
    assert.equal(actual.domain, "exit.operator.example");
    assert.equal(actual.ip, "192.0.2.240");
    assert.deepEqual(actual.catalog, ["operator-edge"]);
    assert.equal(actual.targets, Object.keys(config.smartEdgePresets).length);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("shared native routing metadata survives Node schema validation", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "vpn-infra-routing-"));
  const file = path.join(dir, "infra.json");
  const config = JSON.parse(await readFile(examplePath, "utf8"));
  config.routing.controlDirectCidrs = ["192.0.2.0/24"];
  config.routing.additionalPrivilegeDirectCidrs = ["198.51.100.230/32"];
  config.routing.privateDnsSuffixes = ["internal.example"];
  config.routing.homeNetwork = {
    probeAddress: "192.0.2.1",
    cidr: "192.0.2.0/24",
    gateway: "192.0.2.2",
  };
  try {
    await writeFile(file, JSON.stringify(config), { mode: 0o600 });
    const parsed = loadInfrastructureConfig(file);
    assert.deepEqual(parsed.routing.controlDirectCidrs, ["192.0.2.0/24"]);
    assert.deepEqual(parsed.routing.additionalPrivilegeDirectCidrs, ["198.51.100.230/32"]);
    assert.deepEqual(parsed.routing.privateDnsSuffixes, ["internal.example"]);
    assert.deepEqual(parsed.routing.homeNetwork, config.routing.homeNetwork);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
