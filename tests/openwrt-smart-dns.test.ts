import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import { openWrtLocalAddressDomains, renderOpenWrtAddressRules } from "../src/openwrt-smart-dns.js";
import { normalizeSmartDnsPolicy } from "../src/smart-dns-policy.js";
import { OPENAI_US_LAN_POLICY } from "../src/openai-lan-policy.js";
const openAiHosts = [...OPENAI_US_LAN_POLICY.suffixes, ...OPENAI_US_LAN_POLICY.domains];

test("OpenWrt address rules are generated from effective canonical LAN routes", () => {
  const policy = normalizeSmartDnsPolicy({
    defaultRoute: "proxy",
    localDefaultRoute: "direct",
    directSuffixes: ["ru"],
    directDomains: ["direct.example"],
    proxySuffixes: ["chatgpt.com", "direct.example"],
    proxyDomains: ["ifconfig.me"],
    localProxySuffixes: ["telegram.org", "chatgpt.com"],
    localProxyDomains: ["web.telegram.org"],
    vusaProxySuffixes: ["antigravity.google"],
    vusaProxyDomains: [],
    rules: [
      { id: "a", text: "antigravity.google", match: "suffix", through: ["vusa"], conditions: ["internalDns"] },
      { id: "b", text: "chatgpt.com", match: "suffix", through: ["vpn2"], conditions: ["internalDns"] },
      { id: "c", text: "hailuo.ai", match: "suffix", through: ["vpn2"], conditions: ["internalDns"] },
      { id: "d", text: "ifconfig.me", match: "exact", through: ["vpn2"], conditions: ["internalDns"] },
      { id: "e", text: "telegram.org", match: "suffix", through: ["vpn2"], conditions: ["internalDns"] },
      { id: "f", text: "ua", match: "suffix", through: ["vpn2"], conditions: ["internalDns"] },
      { id: "g", text: "web.telegram.org", match: "exact", through: ["vpn2"], conditions: ["internalDns"] },
    ],
  });

  const expected = [...new Set(["antigravity.google", "chatgpt.com", "hailuo.ai", "ifconfig.me", "telegram.org", "ua", "web.telegram.org", ...openAiHosts])].sort();
  assert.deepEqual(openWrtLocalAddressDomains(policy), expected);
  assert.equal(renderOpenWrtAddressRules(policy), expected.join("\n") + "\n");
  assert.ok(expected.includes("chatgpt.com"));
  assert.ok(expected.includes("openai.com"));
  assert.ok(!expected.includes("direct.example"));
});

test("normalized .ua proxy suffix is rendered as a LAN edge address rule", () => {
  const policy = normalizeSmartDnsPolicy({
    directSuffixes: [".ua", "ru"],
    proxySuffixes: [],
    directDomains: [],
    proxyDomains: [],
    localProxySuffixes: [],
    localProxyDomains: [],
    vusaProxySuffixes: [],
    vusaProxyDomains: [],
    rules: [
      { id: "hailuo", text: "hailuo.ai", match: "suffix", through: ["vpn2"], conditions: ["internalDns"] },
      { id: "ua", text: "ua", match: "suffix", through: ["vpn2"], conditions: ["internalDns"] },
    ],
  });

  assert.equal(renderOpenWrtAddressRules(policy), [...new Set(["hailuo.ai", "ua", ...openAiHosts])].sort().join("\n") + "\n");
});

test("OpenWrt deploy consumes generated rules and advertises the stable router DNS", async () => {
  const [script, deployAll, edgeDeploy] = await Promise.all([
    readFile("deploy/router/dhcp/configure-smart-dns.sh", "utf8"),
    readFile("scripts/deploy-all.sh", "utf8"),
    readFile("scripts/deploy-router-transparent-smart-edge.sh", "utf8"),
  ]);

  assert.ok(script.includes("rules_file="));
  assert.ok(script.includes('dhcp.lan.dhcp_option=6,$router_dns_ip'));
  assert.ok(script.includes('dhcp.@dnsmasq[0].confdir=$managed_confdir'));
  assert.ok(script.includes("printf 'rebind-domain-ok=/%s/\\n' \"$domain\""));
  assert.ok(!script.includes("printf 'local=/%s/\\naddress=/%s/%s\\nrebind-domain-ok=/%s/\\n'"));
  assert.ok(script.includes('rebind-domain-ok=/$first_domain/'));
  assert.ok(script.includes('! grep -Fq "address=/$first_domain/" "$managed_config"'));
  assert.ok(script.includes('! grep -Fq "local=/$first_domain/" "$managed_config"'));
  assert.ok(script.includes('mode="repair"'));
  assert.ok(script.includes('rules_file="$managed_rules"'));
  assert.ok(script.includes('rules_file="${3:-/etc/vpn-panel-smart-dns.domains}"'));
  assert.ok(script.includes('[ "$rules_file" = "$managed_rules" ] || cp "$rules_file" "$managed_rules"'));
  assert.ok(script.includes('backup_dir="/etc/vpn-panel-dnsmasq-backups"'));
  assert.ok(script.includes('config_backup="$backup_dir/smart-dns.conf.bak_${timestamp}"'));
  assert.ok(script.includes('"$managed_confdir"/smart-dns.conf.bak_*'));
  assert.ok(!script.includes('domains="'));
  assert.ok(script.includes("/etc/init.d/dnsmasq restart"));
  assert.ok(script.includes("smart_dns_pool_check"));
  assert.ok(script.includes("smart_dns_pool_lock"));
  assert.ok(!script.includes("delete dhcp.@dnsmasq[0].server"));
  assert.ok(!script.includes("add_list dhcp.@dnsmasq[0].server"));
  // The router must not watch its own DNS path: the panel host is the strong
  // node and reconciles the router from there.
  assert.ok(!script.includes("reboot"));
  assert.ok(deployAll.includes('"${TARGETS[0]}" == "router-dns"'));
  assert.ok(deployAll.includes("skipping unrelated Xray/HAProxy regeneration"));
  assert.ok(edgeDeploy.includes('public_edge_ip="${LAN_SMART_DNS_PUBLIC_EDGE_IP:-203.0.113.1}"'));
  assert.ok(edgeDeploy.includes("'$lan_cidr' '$public_edge_ip' '$backup'"));
  assert.ok(edgeDeploy.includes('src/cli/render-openwrt-smart-dns.ts'));
  assert.ok(edgeDeploy.includes("'$haos_ip' '$router_ip'"));
  assert.ok(!edgeDeploy.includes("nslookup chatgpt.com \"$router_ip\" 2>/dev/null | grep -Fq \"Address: $public_edge_ip\""));
  assert.ok(edgeDeploy.includes('remote_run --public-alias-check'));
  assert.ok(edgeDeploy.includes('remote_run --public-alias-apply'));
});

test("the router DNS watchdogs are retired, not installed", async () => {
  const deployAll = await readFile("scripts/deploy-all.sh", "utf8");

  // The watchdogs are gone from the repository: the router must not be able
  // to get them back, and they guarded a topology that no longer exists.
  for (const file of [
    "deploy/router/dhcp/smart-dns-upstream-watchdog.sh",
    "deploy/router/dhcp/smart-dns-upstream.init",
    "deploy/router/dhcp/smart-dns-route-watchdog.sh",
    "deploy/router/dhcp/smart-dns-route.init",
  ]) {
    await assert.rejects(() => readFile(file, "utf8"), `watchdog source must be gone: ${file}`);
  }

  // The deploy retires the watchdogs on the router instead of enabling them.
  assert.match(deployAll, /retire_router_watchdogs\(\)/);
  assert.match(deployAll, /for service in smart-dns-upstream smart-dns-route/);
  assert.match(deployAll, /\$service" stop/);
  assert.match(deployAll, /\$service" disable/);
  assert.ok(!deployAll.includes("/etc/init.d/smart-dns-upstream enable"));
  assert.ok(!deployAll.includes("/etc/init.d/smart-dns-route enable"));
  assert.ok(!deployAll.includes("cp /tmp/smart-dns-upstream-watchdog.sh"));
  assert.ok(!deployAll.includes("cp /tmp/smart-dns-route-watchdog.sh"));

  // The router forwards to the edge, not to the panel host that used to
  // serve DNS.
  assert.match(deployAll, /ROUTER_DNS_UPSTREAM="\$\{ROUTER_DNS_UPSTREAM:-10\.77\.0\.12\}"/);
  assert.match(deployAll, /ROUTER_FAKE_IP="\$\{ROUTER_FAKE_IP:-203\.0\.113\.1\}"/);
  assert.ok(!deployAll.includes("configure-smart-dns.sh 10.77.0.11"));
});

test("server-88 stale-lease listener is a temporary policy-free router forwarder", async () => {
  const [config, service, timer, deployScript] = await Promise.all([
    readFile("deploy/server-88/dnsmasq/lan-dns-compat.conf", "utf8"),
    readFile("deploy/server-88/systemd/lan-dns-compat.service", "utf8"),
    readFile("deploy/server-88/systemd/lan-dns-compat-retire.timer", "utf8"),
    readFile("scripts/deploy-server88-dns-compat.sh", "utf8"),
  ]);

  assert.match(config, /^server=10\.77\.0\.10$/m);
  assert.match(config, /^cache-size=0$/m);
  assert.match(config, /^pid-file=\/run\/lan-dns-compat\/dnsmasq\.pid$/m);
  assert.ok(!/^address=/m.test(config));
  assert.ok(!/^local=/m.test(config));
  assert.ok(service.includes("Compatibility DNS forwarder"));
  assert.match(service, /^RuntimeDirectory=lan-dns-compat$/m);
  assert.match(service, /^CapabilityBoundingSet=.*CAP_CHOWN/m);
  assert.ok(timer.includes("OnActiveSec=48h"));
  assert.ok(deployScript.includes("for _attempt in {1..10}"));
});
