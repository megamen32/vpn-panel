import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
test('HAOS ordinary deployment preserves the separately owned Nginx placement',()=>{
 const s=readFileSync(new URL('../scripts/deploy-haos-recovery.sh',import.meta.url),'utf8');
 assert.match(s,/PORTABLE_POLICY=.*portable-placement\.json/);
 assert.match(s,/PORTABLE_RENDERER=.*portable_routes\.py/);
 assert.ok(s.indexOf('--placement "$PORTABLE_POLICY"')<s.indexOf('"$CONFIG_SOURCE" "$HAOS:/tmp/haproxy.cfg.pending"'));
 assert.match(s,/CONFIG_SOURCE="\$PORTABLE_CONFIG"/);
});

test('config-only HAOS deploy also retains the web owner overlay',()=>{
 const s=readFileSync(new URL('../scripts/deploy-haos-herder-mesh.py',import.meta.url),'utf8');
 assert.match(s,/portable-placement\.json/);
 assert.match(s,/owner\.merge_routes/);
 assert.ok(s.indexOf('owner.merge_routes')<s.indexOf("packet ="));
});


test("server100 localhost bridges are explicit, unique and rendered only on remote nodes", () => {
  const topology = JSON.parse(readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8"));
  const bridges = topology.ingressServicePlacement.services.filter((s: any) => s.bridgePort !== undefined);
  // The registry is intentionally extensible: do not pin the bridge count.
  for (const id of ["all-web", "happy-web", "translate-web"]) {
    assert.ok(bridges.some((service: any) => service.id === id), id);
  }
  assert.ok(bridges.length >= 3);
  assert.equal(new Set(bridges.map((s: any) => s.bridgePort)).size, bridges.length);
  const from = (node: string) => readFileSync(new URL("../deploy/public-ingress/nginx-endpoints/" + node + ".conf", import.meta.url), "utf8");
  for (const s of bridges) {
    assert.deepEqual(s.placements, ["server-100"]);
    assert.ok(s.bridgePort >= 13000 && s.bridgePort <= 13999);
    const name = "svc_" + s.id.replaceAll("-", "_");
    const expectedRemote = "upstream " + name + " {\n    server 10.77.0.11:" + s.bridgePort + ";";
    for (const node of ["server-44", "server-88"]) assert.ok(from(node).includes(expectedRemote), node + " " + name);
    assert.ok(from("server-100").includes("upstream " + name + " {\n    server 127.0.0.1:" + s.port + ";"));
  }
});

test("LAN-only bound backend remains reachable by its declared LAN IP", () => {
  const source = readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8");
  const topology = JSON.parse(source);
  const service = topology.ingressServicePlacement.services.find((x: any) => x.id === "crosshub-web");
  assert.equal(service.localBindMode, "lan");
  const config = (node: string) => readFileSync(new URL("../deploy/public-ingress/nginx-endpoints/" + node + ".conf", import.meta.url), "utf8");
  for (const node of ["server-44", "server-88", "server-100"]) {
    assert.ok(config(node).includes("upstream svc_crosshub_web {\n    server 10.77.0.41:30123;"));
  }
});

test("Arena uses existing direct LAN endpoint rather than a localhost bridge", () => {
  const topology = JSON.parse(readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8"));
  const service = topology.ingressServicePlacement.services.find((x: any) => x.id === "arena-web");
  assert.equal(service.bridgePort, undefined);
  const config = (node: string) => readFileSync(new URL("../deploy/public-ingress/nginx-endpoints/" + node + ".conf", import.meta.url), "utf8");
  assert.ok(config("server-44").includes("upstream svc_arena_web {\n    server 10.77.0.11:30124;"));
  assert.ok(config("server-88").includes("upstream svc_arena_web {\n    server 10.77.0.11:30124;"));
  assert.ok(config("server-100").includes("upstream svc_arena_web {\n    server 127.0.0.1:30124;"));
});

test("CompareAI and Bench share the existing direct-LAN application, not a TCP bridge", () => {
  const topology = JSON.parse(readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8"));
  const service = topology.ingressServicePlacement.services.find((s: any) => s.id === "compareai-web");
  assert.deepEqual(service.hostnames, ["compareai.example.com", "bench.example.net"]);
  assert.deepEqual(service.placements, ["server-100"]);
  assert.equal(service.bridgePort, undefined);
  for (const node of ["server-44", "server-88"]) {
    const output = readFileSync(new URL("../deploy/public-ingress/nginx-endpoints/" + node + ".conf", import.meta.url), "utf8");
    assert.ok(output.includes("upstream svc_compareai_web {\n    server 10.77.0.11:30276;"));
  }
});
