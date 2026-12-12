import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";

const topologyPath = new URL("../deploy/public-ingress/topology.json", import.meta.url);
const primaryConfigPath = new URL("../deploy/server-100/haproxy/public-ingress.cfg", import.meta.url);
const primaryDeployScriptPath = new URL("../scripts/deploy-server100-public-ingress.sh", import.meta.url);
const reserveConfigPath = new URL("../deploy/haos/recovery-haproxy/haproxy.cfg", import.meta.url);
const haosDeployScriptPath = new URL("../scripts/deploy-haos-recovery.sh", import.meta.url);
const regionalDeployScriptPath = new URL("../scripts/deploy-regional-relays.sh", import.meta.url);
const rendererPath = new URL("../scripts/render-public-ingress.mjs", import.meta.url).pathname;

test("public HTTPS ingress declares HAOS primary and server-100 reserve", () => {
  const topology = JSON.parse(readFileSync(topologyPath, "utf8"));

  assert.deepEqual(topology.policy, { primary: "haos", reserve: "server-100" });
  assert.equal(topology.publicHttps.listenPort, 443);
  assert.equal(topology.server100.defaultBackend, "127.0.0.1:8444");
  assert.equal(topology.haos.listenPort, 8443);
  assert.deepEqual(topology.router.redirectNames, ["srv100_https", "ha_https"]);
  assert.equal(topology.haos.configPath, "/data/haproxy.cfg");
  assert.equal(topology.haos.recoveryNginxMapPath, "/data/recovery-nginx-public.map");
  assert.equal(topology.haos.addonSlug, "local_bezrabotnyi_recovery_haproxy");
  assert.equal(topology.haos.container, "app_local_bezrabotnyi_recovery_haproxy");
});

test("router SSH ingress to HAOS follows the 22+host port scheme", () => {
  const topology = JSON.parse(readFileSync(topologyPath, "utf8"));

  assert.deepEqual(topology.router.sshIngress, {
    targetHost: "10.77.0.12",
    targetPort: 2228,
    redirects: [
      { name: "ssh101", srcDport: 22101 },
    ],
  });
});

test("router own SSH is not exposed on the WAN", () => {
  const topology = JSON.parse(readFileSync(topologyPath, "utf8"));

  assert.deepEqual(topology.router.sshHardening, {
    dropbear22Interface: "lan",
    wanDenyPort22: true,
    wanInstancePort: 22001,
    wanInstanceKeyOnly: true,
  });
});

test("both ingress configs implement the canonical Smart and Full route map", () => {
  const topology = JSON.parse(readFileSync(topologyPath, "utf8"));
  const primaryConfig = readFileSync(primaryConfigPath, "utf8");
  const reserveConfig = readFileSync(reserveConfigPath, "utf8");

  for (const route of topology.routes) {
    assert.match(primaryConfig, new RegExp(`req\\.ssl_sni -i ${route.sni.replaceAll(".", "\\.")}`));
    assert.ok(primaryConfig.includes(`server ${route.id} ${route.relayHost || topology.server100.relayHost}:${route.relayPort} check`));
    assert.match(reserveConfig, new RegExp(`req\\.ssl_sni -i ${route.sni.replaceAll(".", "\\.")}`));
    assert.ok(reserveConfig.includes(`server ${route.id} ${route.relayHost || topology.haos.relayHost}:${route.relayPort} check`));
  }
});

test("generated ingress route blocks match the topology source", () => {
  const result = spawnSync("node", [rendererPath, "--check"], { encoding: "utf8" });
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
});

test("HAOS keeps the OCX recovery route in the canonical render", () => {
  const topology = JSON.parse(readFileSync(topologyPath, "utf8"));
  const reserveConfig = readFileSync(reserveConfigPath, "utf8");
  const route = topology.recoveryDirectRoutes.find((item: any) => item.id === "ocx");

  assert.deepEqual(route, {
    id: "ocx",
    hostnames: ["ocx.example.com"],
    targetNode: "server-44",
    port: 10100,
    health: { path: "/readyz", host: "ocx.example.com", expectedStatus: [200] },
  });
  assert.match(reserveConfig, /acl sni_ocx req\.ssl_sni -i ocx\.example\.com/);
  const ocxSniSelection = reserveConfig.indexOf("use_backend be_local_tls if sni_ocx");
  const genericHttpsFallback = reserveConfig.indexOf("use_backend be_100_https if { nbsrv(be_100_https) gt 0 }");
  assert.ok(ocxSniSelection >= 0 && ocxSniSelection < genericHttpsFallback);
  assert.match(reserveConfig, /acl host_ocx hdr\(host\),field\(1,:\),lower -i ocx\.example\.com/);
  const ocxHttpSelection = reserveConfig.indexOf("use_backend be_ocx_http if host_ocx");
  const genericHttpFallback = reserveConfig.indexOf("default_backend be_100_http", reserveConfig.indexOf("frontend recovery_https_http"));
  assert.ok(ocxHttpSelection >= 0 && ocxHttpSelection < genericHttpFallback);
  assert.match(reserveConfig, /backend be_ocx_http[\s\S]*option httpchk[\s\S]*http-check send meth GET uri \/readyz ver HTTP\/1\.1 hdr Host ocx\.example\.com[\s\S]*http-check expect status 200[\s\S]*server ocx_hub 10\.77\.0\.40:10100 check/);
  assert.doesNotMatch(reserveConfig, /default_backend be_ocx_http/);
});

test("server-100 keeps Search on its HTTP/1.1-only PROXY-v2 listener", () => {
  const primaryConfig = readFileSync(primaryConfigPath, "utf8");

  assert.match(primaryConfig, /acl sni_search req\.ssl_sni -i search\.example\.com/);
  assert.match(primaryConfig, /use_backend be_search_http1 if sni_search/);
  assert.match(primaryConfig, /backend be_search_http1\s+server search_http1 127\.0\.0\.1:8445 send-proxy-v2 check/);
});

test("HAOS recovery-Nginx routes only explicitly declared anonymous services", () => {
  const topology = JSON.parse(readFileSync(topologyPath, "utf8"));
  const reserveConfig = readFileSync(reserveConfigPath, "utf8");
  const services = topology.ingressServicePlacement.services.filter((service: any) => service.allowedIngressNodes.includes("haos") && service.recoveryAuth === "anonymous");

  assert.deepEqual(services.map((service: any) => service.id), [
    "whisper", "gptadmin-node-api", "gptadmin-quorum-44", "gptadmin-quorum-88",
    "books", "download", "noticeplace", "omniroute",
  ]);
  assert.equal(services[0].recoveryAuth, "anonymous");
  assert.match(reserveConfig, /sni_recovery_whisper req\.ssl_sni -i whisper\.example\.com/);
  assert.match(reserveConfig, /host_recovery_whisper hdr\(host\),field\(1,:\),lower -i whisper\.example\.com/);
  assert.match(reserveConfig, /sni_recovery_books req\.ssl_sni -i books\.example\.com/);
  assert.match(reserveConfig, /host_recovery_download hdr\(host\),field\(1,:\),lower -i download\.example\.com/);
  assert.match(reserveConfig, /sni_recovery_noticeplace req\.ssl_sni -i notify\.example\.com/);
  assert.match(reserveConfig, /sni_recovery_gptadmin_node_api req\.ssl_sni -i mcp\.example\.com gptadminmcp\.example\.com/);
  assert.match(reserveConfig, /sni_recovery_gptadmin_quorum_44 req\.ssl_sni -i quorum44-node\.example\.com/);
  assert.match(reserveConfig, /sni_recovery_gptadmin_quorum_88 req\.ssl_sni -i quorum88-node\.example\.com/);
  assert.match(reserveConfig, /server recovery_nginx_public 127\.0\.0\.1:18081 check/);
  assert.doesNotMatch(reserveConfig.match(/^\s*acl sni_recovery_.+$/gm)?.join("\n") ?? "", /cockpit/);
});

test("HAOS recovery ACL keeps Cockpit 88 and 44 out of the NanoKVM backend", () => {
  const reserveConfig = readFileSync(reserveConfigPath, "utf8");
  const remote44Acl = reserveConfig.match(/^\s*acl host_remote44 .+$/m)?.[0] ?? "";
  const remote44SniAcl = reserveConfig.match(/^\s*acl sni_remote44 .+$/m)?.[0] ?? "";

  assert.match(remote44Acl, /remote44\.example\.com/);
  assert.match(remote44SniAcl, /remote44\.example\.com/);
  assert.doesNotMatch(remote44Acl, /(?:^|\s)(?:88|44|cockpit-b)\.example\.com/);
  assert.doesNotMatch(remote44SniAcl, /(?:^|\s)(?:88|44|cockpit-b)\.example\.com/);
  const remote44Selection = reserveConfig.indexOf("use_backend be_remote44_http if host_remote44");
  const cockpit88Selection = reserveConfig.indexOf("use_backend be_cockpit88_https if host_cockpit88");
  const cockpit44Selection = reserveConfig.indexOf("use_backend be_cockpit44_https if host_cockpit44");
  assert.ok(remote44Selection >= 0 && cockpit88Selection >= 0 && cockpit44Selection >= 0);
  assert.ok(remote44Selection < cockpit88Selection && remote44Selection < cockpit44Selection);
});

test("server-100 deploy preserves current Nginx ownership and delegates a reviewed reload", () => {
  const script = readFileSync(primaryDeployScriptPath, "utf8");
  const helper = readFileSync(new URL("../scripts/reload-server100-public-ingress.py", import.meta.url), "utf8");
  assert.match(script, /deploy\/public-ingress\/topology\.json/);
  assert.match(script, /127\.0\.0\.1:8444/);
  assert.ok(script.includes("reload-server100-public-ingress.py"));
  assert.ok(script.includes("--rollback"));
  assert.ok(helper.includes("live configuration changed (CAS)"));
  assert.ok(helper.includes('["systemctl", "reload", "haproxy.service"]'));
  assert.ok(helper.includes("new worker did not acquire the required listeners"));
  assert.ok(helper.includes("cannot prove ownership for rollback"));
  assert.doesNotMatch(script, /systemctl (?:restart|stop|enable)/);
  assert.doesNotMatch(script, /uci (set|commit)|\/etc\/init\.d\/firewall/);
  assert.doesNotMatch(script, /ha apps|10\.77\.0\.12/);
});

test("server-100 reload transaction and real HAProxy regression suite", () => {
  const result = spawnSync("python3", ["-m", "unittest", "discover", "-s", "tests", "-p", "test_reload_server100*.py"], {
    cwd: new URL("../", import.meta.url), encoding: "utf8", timeout: 60000,
  });
  assert.equal(result.status, 0, String(result.error ?? "") + result.stdout + result.stderr);
});

test("all HAOS writers reuse the canonical HAOS deploy", () => {
  const haosScript = readFileSync(haosDeployScriptPath, "utf8");
  const regionalScript = readFileSync(regionalDeployScriptPath, "utf8");

  assert.match(haosScript, /deploy\/public-ingress\/topology\.json/);
  assert.match(regionalScript, /deploy-haos-recovery\.sh/);
  assert.doesNotMatch(regionalScript, /docker cp .*haproxy-regional\.pending/);
  assert.doesNotMatch(regionalScript, /systemctl disable --now haproxy/);
});

test("HAOS deploy skips a rebuild when the canonical config is already live", () => {
  const script = readFileSync(haosDeployScriptPath, "utf8");
  assert.match(script, /cmp -s "\$CONFIG_PATH" \/tmp\/haproxy\.cfg\.pending/);
  assert.match(script, /HAOS recovery config is already current; certificates synced and rebuild skipped/);
});

test("HAOS config deploy never overwrites the infrastructure-owned addon entrypoint", () => {
  const topology = JSON.parse(readFileSync(topologyPath, "utf8"));
  const script = readFileSync(haosDeployScriptPath, "utf8");

  assert.equal("addonRunSource" in topology.haos, false);
  assert.doesNotMatch(script, /run\.sh\.pending/);
  assert.doesNotMatch(script, /ADDON_SOURCE/);
  assert.match(script, /-f "\$AUTH_PATH"/);
});

test("HAOS config deploy waits for the rebuilt addon instead of assuming a fixed startup time", () => {
  const script = readFileSync(haosDeployScriptPath, "utf8");

  assert.match(script, /for attempt in \$\(seq 1 120\)/);
  assert.match(script, /ha apps info "\$SLUG" --raw-json/);
  assert.match(script, /pgrep -a haproxy/);
  assert.match(script, /pgrep -a nginx/);
  assert.match(script, /nginx -t -c \/etc\/nginx\/recovery-nginx\.conf/);
  assert.match(script, /RECOVERY_PROBE_HOSTS/);
  assert.match(script, /for host in "\$\{recovery_probe_hosts\[@\]\}"/);
  assert.match(script, /-verify_hostname "\$host"/);
  assert.match(script, /recoveryNginxMapPath/);
  assert.match(script, /http:\/\/127\.0\.0\.1:8404\/stats/);
  assert.match(script, /-servername vpn\.example\.com/);
  assert.doesNotMatch(script, /-servername runet\.example\.com/);
});

test("server-100 routes UserIO through its dedicated PROXY-v2 listener", () => {
  const primaryConfig = readFileSync(primaryConfigPath, "utf8");

  assert.match(primaryConfig, /acl sni_msg req\.ssl_sni -i msg\.example\.com/);
  assert.match(primaryConfig, /use_backend be_msg_proxy if sni_msg/);
  assert.match(primaryConfig, /backend be_msg_proxy\s+server nginx_msg 127\.0\.0\.1:8448 send-proxy-v2 check/);
});

// The main website listener must preserve addresses just like UserIO/Search.
test("default HTTPS preserves client IP and existing live exceptions", () => {
  const cfg = readFileSync(primaryConfigPath, "utf8");
  assert.match(cfg, /server nginx_https 127\.0\.0\.1:8444 send-proxy-v2 check/);
  assert.match(cfg, /server dns_doh 127\.0\.0\.1:8449 send-proxy-v2 check/);
  assert.match(cfg, /use_backend be_gen if sni_gen/);
  assert.match(cfg, /use_backend be_fpd_test if sni_test_fpd/);
  assert.match(cfg, /sni_dns_doh_client req\.ssl_sni -m end \.dns\.example\.com/);
  assert.match(cfg, /timeout client 660s/);
  assert.match(cfg, /timeout server 660s/);
});

test("remote relay standbys are generated per route without replacing other routes", () => {
  const topology = JSON.parse(readFileSync(topologyPath, "utf8"));
  const primary = readFileSync(primaryConfigPath, "utf8");
  const reserve = readFileSync(reserveConfigPath, "utf8");
  for (const route of topology.routes) {
    if (!route.relayBackupHost) continue;
    assert.notEqual(route.relayHost, route.relayBackupHost);
    const expected = `server ${route.id}-backup ${route.relayBackupHost}:${route.relayPort} check inter 5s fall 2 rise 1 backup`;
    assert.ok(primary.includes(expected));
    assert.ok(reserve.includes(expected));
  }
});

test("HAOS primary routes special sites directly and keeps the default ingress isolated", () => {
  const primary = readFileSync(primaryConfigPath, "utf8"), edge = readFileSync(reserveConfigPath, "utf8");
  assert.match(primary, /bind 10\.77\.0\.11:14445 accept-proxy/);
  const targets = [
    ["search", "14245", true], ["tgb", "14247", false],
    ["fpd", "14278", true], ["gen", "14246", false],
    ["dns", "14249", true], ["msg", "14248", true],
  ] as const;
  for (const [name, port, proxy] of targets) {
    const route = `use_backend be_special_${name}`;
    assert.ok(edge.includes(route), `missing route ${name}`);
    assert.ok(edge.indexOf(route) < edge.indexOf("use_backend be_100_https if"), `default route precedes ${name}`);
    const block = edge.split(`backend be_special_${name}\n`)[1]?.split(/\nbackend |\n# END MANAGED/)[0] ?? "";
    assert.match(block, new RegExp(`server origin 10\\.77\\.0\\.11:${port} ${proxy ? "send-proxy-v2 " : ""}check`));
    if (!proxy) assert.doesNotMatch(block, /send-proxy-v2/);
  }
  assert.doesNotMatch(edge, /server special_tls 10\.77\.0\.11:14445/);
  assert.match(edge, /10\.77\.0\.11:14443 send-proxy-v2 check/);
  assert.ok(edge.indexOf("use_backend be_smart_us") < edge.indexOf("use_backend be_100_https if"));
  assert.match(edge, /timeout client 660s/);
});

test("physical server-100 MCP origin takes precedence over the hub wildcard", () => {
  const topology = JSON.parse(readFileSync(topologyPath, "utf8"));
  const route = topology.recoveryDirectRoutes.find((item: any) => item.id === "gptadmin100");
  assert.deepEqual(route.hostnames, ["s100-node.t.gptadmin.example.com"]);
  assert.equal(route.targetNode, "server-100");
  assert.equal(route.port, 9001);
  const edge = readFileSync(reserveConfigPath, "utf8");
  const sni = edge.indexOf("use_backend be_local_tls if sni_gptadmin100");
  assert.ok(sni >= 0 && sni < edge.indexOf("use_backend be_100_https if"));
  const httpStart = edge.indexOf("frontend recovery_https_http");
  const direct = edge.indexOf("use_backend be_gptadmin100_http if host_gptadmin100", httpStart);
  const wildcard = edge.indexOf("use_backend be_gptadmin_child if host_gptadmin_child", httpStart);
  assert.ok(direct > httpStart && direct < wildcard, "physical node must not re-enter the hub child route");
  assert.match(edge, /acl host_gptadmin100 hdr\(host\),field\(1,:\),lower -i s100-node\.t\.gptadmin\.example\.com/);
  assert.match(edge, /http-check send meth GET uri \/healthz ver HTTP\/1\.1 hdr Host s100-node\.t\.gptadmin\.example\.com/);
  assert.match(edge, /server gptadmin100_hub 10\.77\.0\.11:9001 check/);
  const front = edge.slice(httpStart, edge.indexOf("\nfrontend ", httpStart + 1));
  assert.match(front, /http-request set-header X-Forwarded-Proto https/);
  assert.match(front, /http-request set-header X-Forwarded-Host %\[req\.hdr\(host\)\]/);
  const hostRewrites = front.split("\n").map(line => line.trim()).filter(line => line.startsWith("http-request set-header Host "));
  assert.deepEqual(hostRewrites, ["http-request set-header Host 10.77.0.12:8123 if host_home"]);
  assert.doesNotMatch(front, /http-request (?:set-header|del-header) Authorization\b/);
});

test("GPTAdmin writer44 ingress keeps physical nodes exact and fails closed", () => {
  const topology = JSON.parse(readFileSync(topologyPath, "utf8"));
  const edge = readFileSync(reserveConfigPath, "utf8");
  const generic = edge.indexOf("use_backend be_100_https if { nbsrv(be_100_https) gt 0 }");
  const hub = edge.indexOf("use_backend be_local_tls if sni_gptadmin_child || sni_gptadmin_hub");
  assert.ok(hub >= 0 && hub < generic, "healthy100 must not intercept the current writer route");
  const httpStart = edge.indexOf("frontend recovery_https_http");
  const wildcard = edge.indexOf("use_backend be_gptadmin_child if host_gptadmin_child", httpStart);
  for (const id of ["gptadmin100", "gptadmin44", "gptadmin88"]) {
    const sni = edge.indexOf("use_backend be_local_tls if sni_" + id);
    const http = edge.indexOf("use_backend be_" + id + "_http if host_" + id, httpStart);
    assert.ok(sni >= 0 && sni < hub, id + " SNI must precede virtual children");
    assert.ok(http > httpStart && http < wildcard, id + " HTTP must precede virtual children");
    const physical = edge.split(`backend be_${id}_http\n`)[1]?.split(/\nbackend |\nfrontend /)[0] ?? "";
    assert.match(physical, /http-check expect rstatus \^\(200\|503\)\$/);
    assert.match(physical, /http-check expect hdr name content-type value -m beg application\/json/);
  }
  for (const name of ["be_gptadmin_child", "be_gptadmin_hub"]) {
    const block = edge.split("backend " + name + "\n")[1]?.split(/\nbackend |\nfrontend /)[0] ?? "";
    assert.match(block, /http-check send meth GET uri \/healthz ver HTTP\/1\.1 hdr Host mcp\.example\.com/);
    assert.match(block, /http-check expect status 200/);
    const servers = block.split("\n").map(line => line.trim()).filter(line => line.startsWith("server "));
    assert.deepEqual(servers, ["server writer44 10.77.0.40:9001 check inter 2s fall 2 rise 1"]);
  }
  const physical88 = topology.recoveryDirectRoutes.find((route: any) => route.id === "gptadmin88");
  assert.deepEqual(physical88.hostnames, ["s88-node.t.gptadmin.example.com"]);
  assert.equal(physical88.port, 9088);
  for (const id of ["gptadmin-mcp", "gptadmin-node-api"]) {
    const service = topology.ingressServicePlacement.services.find((item: any) => item.id === id);
    assert.deepEqual(service.placements, ["server-44"]);
    assert.equal(service.port, 9001);
  }
});

test("physical Mac GPTAdmin origins preserve their TLS path before virtual children", () => {
  const edge = readFileSync(reserveConfigPath, "utf8");
  const mac = edge.indexOf("use_backend be_100_https if sni_gptadmin_physical_mac");
  const hub = edge.indexOf("use_backend be_local_tls if sni_gptadmin_child || sni_gptadmin_hub");
  const generic = edge.indexOf("use_backend be_100_https if { nbsrv(be_100_https) gt 0 }");
  assert.ok(mac >= 0 && mac < hub && hub < generic);
  assert.match(edge, /^    acl sni_gptadmin_physical_mac req.ssl_sni -i node-mini\.t\.gptadmin\.example\.com node-intel\.t\.gptadmin\.example\.com$/m);
  assert.match(edge, /^    use_backend be_100_https if sni_gptadmin_physical_mac$/m);
});
