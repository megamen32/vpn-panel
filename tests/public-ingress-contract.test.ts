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

test("router own SSH is not exposed on the WAN", () => {
  const topology = JSON.parse(readFileSync(topologyPath, "utf8"));

  assert.deepEqual(topology.router.sshHardening, {
    dropbear22Interface: "lan",
    wanDenyPort22: true,
    wanInstancePort: 22023,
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

test("the entry sends direct, anonymous and owner-only services to their own backends", () => {
  const edge = readFileSync(reserveConfigPath, "utf8");
  const fallback = edge.indexOf("use_backend be_100_https if { nbsrv(be_100_https) gt 0 }");
  const direct = edge.indexOf("use_backend be_local_tls if sni_models");
  assert.ok(direct >= 0 && direct < fallback, "a direct service must not depend on the main server");
  assert.ok(edge.indexOf("use_backend be_local_tls if sni_recovery_app") > fallback);
  assert.match(edge, /use_backend be_recovery_nginx_public if host_recovery_app/);
  assert.match(edge, /http-request redirect scheme https code 301 if host_recovery_team/);
  assert.match(edge, /use_backend be_owner_team if host_recovery_team/);
  assert.match(edge, /backend be_owner_team\n    mode http\n    server native 10\.77\.0\.40:8004 check/);
  // A managed service without its own gateway never becomes public.
  assert.doesNotMatch(edge, /console\.example\.com/);
});

test("a direct service is checked by its declared answer", () => {
  const edge = readFileSync(reserveConfigPath, "utf8");
  assert.match(edge, /backend be_models_http[\s\S]*?uri \/readyz [\s\S]*?http-check expect status 200\n    server models_hub 10\.77\.0\.40:8007 check/);
  assert.match(edge, /backend be_cluster_http[\s\S]*?http-check expect rstatus \^\(200\|503\)\$\n    http-check expect hdr name content-type value -m beg application\/json/);
});

test("long requests and client addresses survive the default HTTPS route", () => {
  const primary = readFileSync(primaryConfigPath, "utf8"), edge = readFileSync(reserveConfigPath, "utf8");
  assert.match(primary, /server nginx_https 127\.0\.0\.1:8444 send-proxy-v2 check/);
  for (const config of [primary, edge]) {
    assert.match(config, /timeout client 660s/);
    assert.match(config, /timeout server 660s/);
  }
});
