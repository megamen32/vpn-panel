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
  assert.ok(bridges.length >= 1);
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
  const service = topology.ingressServicePlacement.services.find((x: any) => x.id === "chat");
  assert.equal(service.localBindMode, "lan");
  const config = (node: string) => readFileSync(new URL("../deploy/public-ingress/nginx-endpoints/" + node + ".conf", import.meta.url), "utf8");
  for (const node of ["server-44", "server-88", "server-100"]) {
    assert.ok(config(node).includes("upstream svc_chat {\n    server 10.77.0.41:8009;"));
  }
});

test("a service without a bridge port uses its LAN endpoint rather than a localhost bridge", () => {
  const topology = JSON.parse(readFileSync(new URL("../deploy/public-ingress/topology.json", import.meta.url), "utf8"));
  const service = topology.ingressServicePlacement.services.find((x: any) => x.id === "shop");
  assert.equal(service.bridgePort, undefined);
  const config = (node: string) => readFileSync(new URL("../deploy/public-ingress/nginx-endpoints/" + node + ".conf", import.meta.url), "utf8");
  assert.ok(config("server-44").includes("upstream svc_shop {\n    server 10.77.0.11:8010;"));
  assert.ok(config("server-88").includes("upstream svc_shop {\n    server 10.77.0.11:8010;"));
  assert.ok(config("server-100").includes("upstream svc_shop {\n    server 127.0.0.1:8010;"));
});
