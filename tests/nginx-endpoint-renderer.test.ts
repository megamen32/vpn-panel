import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const rendererPath = new URL("../scripts/render-nginx-endpoints.mjs", import.meta.url).pathname;
const endpointProfile = (node: string) => new URL(`../deploy/public-ingress/nginx-endpoints/${node}.conf`, import.meta.url);
const recoveryMap = new URL("../deploy/public-ingress/nginx-endpoints/haos-recovery-public.map", import.meta.url);

test("endpoint renderer keeps co-located services on loopback and remote services on the LAN", () => {
  const result = spawnSync("node", [rendererPath, "--check"], { encoding: "utf8" });
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);

  const server100 = readFileSync(endpointProfile("server-100"), "utf8");
  const server88 = readFileSync(endpointProfile("server-88"), "utf8");
  const server44 = readFileSync(endpointProfile("server-44"), "utf8");

  assert.match(server100, /Target: server-100; listener profile: haproxy-loopback\./);
  assert.match(server88, /Target: server-88; listener profile: lan-canary\./);
  assert.match(server44, /Target: server-44; listener profile: lan-canary\./);
  assert.match(server88, /upstream svc_app \{\n    server 127\.0\.0\.1:8001;/);
  assert.match(server88, /upstream svc_console \{\n    server 127\.0\.0\.1:8003;/);
  // A service that may enter through one server only is named as unavailable elsewhere.
  assert.match(server100, /upstream svc_api \{\n    server 10\.77\.0\.40:8002;\n\}/);
  for (const profile of [server88, server44]) {
    assert.doesNotMatch(profile, /upstream svc_api/);
    assert.match(profile, /# api: unavailable/);
  }
  for (const profile of [server100, server44]) {
    assert.match(profile, /upstream svc_app \{\n    server 10\.77\.0\.41:8001;/);
  }
});

test("server-100 keeps its HAProxy source profile while the endpoint registry validates its canonical identity", () => {
  const topology = JSON.parse(readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8"));
  const server100 = topology.ingressServicePlacement.nodes["server-100"];

  assert.equal(server100.lanAddress, "10.77.0.11");
  assert.equal(server100.lanMacAddress, "02:00:00:00:00:01");
  assert.equal(server100.nginxListenerProfile, "haproxy-loopback");
});

test("HAOS recovery-Nginx map keeps public services direct and excludes managed services", () => {
  const map = readFileSync(recoveryMap, "utf8");
  const topology = JSON.parse(readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8"));
  const app = topology.ingressServicePlacement.services.find((service: any) => service.id === "app");
  assert.match(map, /^app\.example\.com http:\/\/10\.77\.0\.41:8001;$/m);
  assert.match(map, /^files\.example\.com http:\/\/10\.77\.0\.11:8006;$/m);
  assert.doesNotMatch(map, /console|team/);
  assert.deepEqual(app.health.expectedStatus, [200]);
});

function renderWithTopology(
  topology: unknown,
  outputDirectory = mkdtempSync(join(tmpdir(), "nginx-endpoints-")),
  action = "--check",
) {
  const directory = mkdtempSync(join(tmpdir(), "nginx-topology-"));
  const topologyPath = join(directory, "topology.json");
  writeFileSync(topologyPath, JSON.stringify(topology));
  return spawnSync("node", [rendererPath, action], {
    encoding: "utf8",
    env: { ...process.env, INGRESS_TOPOLOGY_PATH: topologyPath, INGRESS_ENDPOINT_OUTPUT_DIR: outputDirectory },
  });
}

test("declared replicas render all real endpoints and a named recovery upstream", () => {
  const topology = JSON.parse(readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8"));
  const service = topology.ingressServicePlacement.services.find((value: any) => value.id === "app");
  service.placements = ["server-100", "server-44", "server-88"];
  const output = mkdtempSync(join(tmpdir(), "nginx-real-replicas-"));
  const result = renderWithTopology(topology, output, "--write");
  assert.equal(result.status, 0, result.stderr);
  const profile = readFileSync(join(output, "server-100.conf"), "utf8");
  assert.match(profile, /server 127\.0\.0\.1:8001 max_fails=1 fail_timeout=3s;/);
  assert.match(profile, /server 10\.77\.0\.40:8001 max_fails=1 fail_timeout=3s;/);
  assert.match(profile, /server 10\.77\.0\.41:8001 max_fails=1 fail_timeout=3s;/);
  assert.match(readFileSync(join(output, "haos-recovery-public.map"), "utf8"), /^app\.example\.com http:\/\/svc_app;$/m);
  const recovery = readFileSync(join(output, "haos-recovery-upstreams.conf"), "utf8");
  assert.match(recovery, /upstream svc_app/);
  assert.match(recovery, /10\.77\.0\.11:8001/);
});

test("a topology-only nginx node receives an endpoint profile without renderer changes", () => {
  const topology = JSON.parse(readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8"));
  topology.ingressServicePlacement.lanCidrs.push("172.21.30.0/24");
  topology.ingressServicePlacement.nodes["server-77"] = {
    lanAddress: "172.21.30.77",
    lanMacAddress: "22:77:00:00:00:01",
    publicIngress: false,
    endpointConsumer: "nginx",
    nginxListenerProfile: "future-safe-profile",
  };
  topology.ingressServicePlacement.services
    .find((service: any) => service.id === "app")
    .allowedIngressNodes.push("server-77");
  const outputDirectory = mkdtempSync(join(tmpdir(), "nginx-endpoints-server77-"));

  const writeResult = renderWithTopology(topology, outputDirectory, "--write");
  assert.equal(writeResult.status, 0, `${writeResult.stdout}\n${writeResult.stderr}`);
  const server77 = readFileSync(join(outputDirectory, "server-77.conf"), "utf8");
  assert.match(server77, /Target: server-77; listener profile: future-safe-profile\./);
  assert.match(server77, /upstream svc_app \{\n    server 10\.77\.0\.41:8001;/);

  const checkResult = renderWithTopology(topology, outputDirectory);
  assert.equal(checkResult.status, 0, `${checkResult.stdout}\n${checkResult.stderr}`);
});

test("renderer rejects malformed topology rather than guessing placement", () => {
  const base = JSON.parse(readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8"));
  const invalidCases = [
    { mutate: (topology: any) => { topology.ingressServicePlacement.services[1].id = "app"; }, message: "duplicate service id" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.nodes["server-88"].lanAddress = "192.168.2.999"; }, message: "invalid LAN address" },
    { mutate: (topology: any) => { delete topology.ingressServicePlacement.nodes["server-88"].lanAddress; }, message: "invalid LAN address" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.nodes["server-44"].lanAddress = topology.ingressServicePlacement.nodes["server-88"].lanAddress; }, message: "duplicate LAN address" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.nodes["server_77"] = structuredClone(topology.ingressServicePlacement.nodes["server-88"]); }, message: "invalid node id" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.nodes["server-"] = structuredClone(topology.ingressServicePlacement.nodes["server-88"]); }, message: "invalid node id" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.nodes["a".repeat(64)] = structuredClone(topology.ingressServicePlacement.nodes["server-88"]); }, message: "invalid node id" },
    { mutate: (topology: any) => { delete topology.ingressServicePlacement.nodes["server-88"].endpointConsumer; }, message: "invalid endpointConsumer" },
    { mutate: (topology: any) => { delete topology.ingressServicePlacement.nodes["server-88"].nginxListenerProfile; }, message: "invalid nginxListenerProfile" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.nodes["server-88"].nginxListenerProfile = "../unsafe-profile"; }, message: "invalid nginxListenerProfile" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.nodes["server-88"].nginxListenerProfile = "unsafe-profile-"; }, message: "invalid nginxListenerProfile" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.nodes["server-88"].nginxListenerProfile = "a".repeat(64); }, message: "invalid nginxListenerProfile" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.nodes["server-88"].lanMacAddress = "AA:BB:CC:DD:EE:FF"; }, message: "invalid LAN MAC address" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.nodes["server-44"].lanMacAddress = topology.ingressServicePlacement.nodes["server-88"].lanMacAddress; }, message: "duplicate LAN MAC address" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.services[0].placements.push(topology.ingressServicePlacement.services[0].placements[0]); }, message: "distinct nonempty placements" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.services[0].allowedIngressNodes.push("missing-node"); }, message: "unknown node" },
    { mutate: (topology: any) => { topology.ingressServicePlacement.services.find((service: any) => service.id === "app").recoveryAuth = "cookie"; }, message: "recoveryAuth" },
  ];

  for (const invalid of invalidCases) {
    const topology = structuredClone(base);
    invalid.mutate(topology);
    const result = renderWithTopology(topology);
    assert.notEqual(result.status, 0, invalid.message);
    assert.match(`${result.stdout}\n${result.stderr}`, new RegExp(invalid.message));
  }
});

test("renderer reports stale generated endpoint profiles", () => {
  const outputDirectory = mkdtempSync(join(tmpdir(), "nginx-endpoints-stale-"));
  writeFileSync(join(outputDirectory, "server-100.conf"), "stale\n");
  const result = spawnSync("node", [rendererPath, "--check"], {
    encoding: "utf8",
    env: { ...process.env, INGRESS_ENDPOINT_OUTPUT_DIR: outputDirectory },
  });
  assert.notEqual(result.status, 0);
  assert.match(`${result.stdout}\n${result.stderr}`, /nginx endpoint profile is stale/);
});

test("renderer does not confuse the HAOS recovery-Nginx map with a standard upstream profile", () => {
  const outputDirectory = mkdtempSync(join(tmpdir(), "nginx-endpoints-haos-"));
  writeFileSync(join(outputDirectory, "haos.conf"), "stale\n");
  const result = spawnSync("node", [rendererPath, "--check"], {
    encoding: "utf8",
    env: { ...process.env, INGRESS_ENDPOINT_OUTPUT_DIR: outputDirectory },
  });
  assert.notEqual(result.status, 0);
  assert.match(`${result.stdout}\n${result.stderr}`, /haos\.conf/);
});

test("a service with one owner gets no recovery replica", () => {
  const topology = JSON.parse(readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8"));
  const service = topology.ingressServicePlacement.services.find((item: any) => item.id === "files");
  assert.deepEqual(service.placements, ["server-100"]);
  assert.equal(service.replicaMode, undefined);
  const output = mkdtempSync(join(tmpdir(), "one-owner-"));
  const result = renderWithTopology(topology, output, "--write");
  assert.equal(result.status, 0, result.stderr);
  const recovery = readFileSync(join(output, "haos-recovery-upstreams.conf"), "utf8");
  assert.doesNotMatch(recovery, /svc_files/);
  assert.doesNotMatch(recovery, /10\.77\.0\.40:8006/);
  assert.match(readFileSync(join(output, "haos-recovery-public.map"), "utf8"), /^files\.example\.com http:\/\/10\.77\.0\.11:8006;$/m);
});

test("renderer accepts a configured LAN CIDR independently of the bundled topology", () => {
  const topology = JSON.parse(readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8"));
  topology.ingressServicePlacement.lanCidrs = ["172.23.42.0/24"];
  Object.values(topology.ingressServicePlacement.nodes).forEach((node: any, index) => {
    node.lanAddress = `172.23.42.${index + 10}`;
  });
  const result = renderWithTopology(topology, undefined, "--write");
  assert.equal(result.status, 0, result.stderr);
});

test("renderer rejects addresses outside configured networks and malformed CIDRs", () => {
  const base = JSON.parse(readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8"));
  const outside = structuredClone(base);
  outside.ingressServicePlacement.nodes["server-88"].lanAddress = "203.0.113.200";
  const result = renderWithTopology(outside, undefined, "--write");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /invalid LAN address/);
  for (const range of ["10.1.0.0/33", "10.1.0.999/24", "10.1.0.1/24"]) {
    const invalid = structuredClone(base);
    invalid.ingressServicePlacement.lanCidrs = [range];
    const rejected = renderWithTopology(invalid, undefined, "--write");
    assert.notEqual(rejected.status, 0, range);
    assert.match(rejected.stderr, /lanCidrs/);
  }
});
