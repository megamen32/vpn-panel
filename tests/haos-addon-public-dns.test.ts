import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

// The public DNS lives on the HAOS edge, not on the panel host. The add-on
// must be able to serve it, and it must keep the LAN behaviour untouched
// while the public profile is switched off.

const addon = "deploy/haos/transparent-smart-edge-addon";

test("the add-on declares the public DNS profile as an option", async () => {
  const config = await readFile(`${addon}/config.yaml`, "utf8");

  assert.match(config, /public_dns_enabled: "bool"/);
  assert.match(config, /public_doh_port: "int\(1,65535\)"/);
  assert.match(config, /public_dot_port: "int\(1,65535\)"/);
  assert.match(config, /public_plain_port: "int\(1,65535\)"/);
  assert.match(config, /public_tls_cert_file: "str"/);
  assert.match(config, /public_tls_key_file: "str"/);

  // The public profile stays off until the public DoH/DoT moves over.
  assert.match(config, /public_dns_enabled: false/);
  assert.match(config, /public_doh_port: 18054/);
  assert.match(config, /public_dot_port: 18853/);
  assert.match(config, /public_plain_port: 5354/);
});

test("the add-on projects enabled and disabled public listeners without losing policy", async () => {
  const run = await readFile(`${addon}/rootfs/usr/bin/run.sh`, "utf8");
  assert.match(run, /project-smartdns-config\.py "\$CONFIG_PATH" "\$OPTIONS_PATH" "\$RUNTIME_CONFIG_PATH"/);
  function project(config: Record<string, unknown>, options: Record<string, unknown>) {
    return JSON.parse(execFileSync("python3", ["-c", `
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("projection", "${addon}/rootfs/usr/bin/project-smartdns-config.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
value = json.load(sys.stdin)
print(json.dumps(module.project(value["config"], value["options"])[1]))
`], { input: JSON.stringify({ config, options: { edge_ipv4: "203.0.113.1", lan_dns_peers: [], smartdns_sync_url: "http://panel.example.test/sync", ...options } }), encoding: "utf8" }));
  }
  const enabled = project({ rules: [{ suffix: "example.com" }], sync: { url: "old", token: "fixture" } }, {
    public_dns_enabled: true, dns_port: 53, public_tls_cert_file: "/test/cert", public_tls_key_file: "/test/key",
    edge_ipv4: "203.0.113.1", smartdns_sync_url: "http://10.77.0.11:30130/api/internal/smart-dns/clients",
  });
  assert.deepEqual(enabled.udpListen, { host: "0.0.0.0", port: 53, profile: "local" });
  assert.deepEqual(enabled.dohListen, { host: "0.0.0.0", port: 18053, profile: "local" });
  assert.deepEqual(enabled.publicDoHListen, { host: "0.0.0.0", port: 18054, profile: "public" });
  assert.deepEqual(enabled.dotListen, { host: "0.0.0.0", port: 18853, profile: "public" });
  assert.deepEqual(enabled.publicDnsListen, { host: "0.0.0.0", port: 5354, profile: "public" });
  assert.deepEqual(enabled.tls, { certFile: "/test/cert", keyFile: "/test/key" });
  assert.equal(enabled.sync.token, "fixture");
  assert.equal(enabled.sync.url, "http://10.77.0.11:30130/api/internal/smart-dns/clients");
  assert.deepEqual(enabled.edgeProfiles.local, { enabled: true, ipv4: "203.0.113.1", ttl: 60 });
  assert.deepEqual(enabled.rules, [{ suffix: "example.com" }]);

  const disabled = project(enabled, { public_dns_enabled: false });
  assert.deepEqual(disabled.dohListen, { host: "127.0.0.1", port: 18053, profile: "local" });
  for (const key of ["publicDoHListen", "dotListen", "publicDnsListen", "tls", "dohTls", "proxyProtocol"]) {
    assert.equal(disabled[key], undefined);
  }
});

test("target upstream projection is durable, atomic and rejects recursive DNS", () => {
  execFileSync("python3", ["tests/haos-runtime-projection.test.py"], { stdio: "pipe" });
});

test("the resolver can serve the public DoH over TLS and read the client behind the PROXY header", async () => {
  const main = await readFile(`${addon}/smartdns/main.go`, "utf8");
  const proxy = await readFile(`${addon}/smartdns/proxy_protocol.go`, "utf8");

  assert.match(main, /DoHTLS bool `json:"dohTls"`/);
  assert.match(main, /ProxyProtocol bool\s+`json:"proxyProtocol"`/);
  assert.match(main, /dohListener = &proxyProtocolListener\{Listener: dohListener\}/);
  // RFC 8484 asks a DoH server for HTTP/2, which ServeTLS negotiates.
  assert.match(main, /hs\.ServeTLS\(dohListener, cfg\.TLS\.CertFile, cfg\.TLS\.KeyFile\)/);

  // The public edge is a second listener: TLS and PROXY belong to it, so the
  // local listener keeps plain HTTP for the LAN and the panel API.
  assert.match(main, /PublicDoHListen\s+\*listenCfg\s+`json:"publicDoHListen,omitempty"`/);
  assert.match(main, /publicListener = &proxyProtocolListener\{Listener: publicListener\}/);
  assert.match(main, /phs\.ServeTLS\(publicListener, cfg\.TLS\.CertFile, cfg\.TLS\.KeyFile\)/);
  // Each listener answers with its own edge.
  assert.match(main, /func \(d \*dohServer\) listenerProfile\(\) string/);
  assert.match(main, /d\.rt\.resolveContext\(r\.Context\(\), query, clientID, "doh", requestClientIP\(r\), d\.listenerProfile\(\)\)/);

  assert.match(proxy, /func parseProxyHeader\(conn net\.Conn\)/);
  assert.match(proxy, /func \(c \*proxyConn\) RemoteAddr\(\) net\.Addr/);
});

test("the deploy passes the public DNS options to the supervisor", async () => {
  const deploy = await readFile("scripts/deploy-haos-transparent-smart-edge.sh", "utf8");

  assert.match(deploy, /"public_dns_enabled":false/);
  assert.match(deploy, /"public_doh_port":18054/);
  assert.match(deploy, /"public_dot_port":18853/);
  assert.match(deploy, /"public_plain_port":5354/);
});
