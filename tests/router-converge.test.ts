import assert from "node:assert/strict";
import test from "node:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import {
  EDGE_IPV4,
  FAILOVER_ENABLED_FILE,
  LAN_EDGE_HOST,
  POLICY_FILE,
  diffDnsSettings,
  diffRedirects,
  dnsApplyScript,
  dnsSettingsApplyCommands,
  firewallApplyCommands,
  inspectRouterLanDump,
  parseFirewallSections,
  renderPolicyFile,
  renderRulesFile,
  requiredDnsSettings,
  requiredRedirects,
  routerMutationScript,
  sameContent,
} from "../src/router-converge.js";

test("the required redirects hand the fake IP to the HAOS edge", () => {
  const required = requiredRedirects();
  const sections = required.map((redirect) => redirect.section);

  // The fake IP of the LAN resolver must reach the edge, not the panel host.
  assert.ok(sections.includes("vpn_panel_public_smart_edge_https"));
  assert.ok(sections.includes("vpn_panel_transparent_https"));
  assert.ok(sections.includes("vpn_panel_haos_us_proxy"));
  assert.ok(sections.includes("vpn_panel_haos_de_proxy"));

  const alias = required.find((redirect) => redirect.section === "vpn_panel_public_smart_edge_https");
  assert.ok(alias);
  assert.equal(alias.fields.src_dip, EDGE_IPV4);
  assert.equal(alias.fields.dest_ip, LAN_EDGE_HOST);
  assert.equal(alias.fields.dest_port, "443");
  assert.equal(alias.fields.target, "DNAT");

  // Every proxy rule has a return path, or the hairpin breaks. The fake IP
  // alias does not need one: the reply comes back as routed reply traffic.
  for (const section of sections.filter((name) => name.startsWith("vpn_panel_haos_") && !name.endsWith("_return"))) {
    assert.ok(sections.includes(`${section}_return`), `${section} needs a return path`);
  }
  assert.equal(sections.includes("vpn_panel_public_smart_edge_https_return"), false);
});

test("failover owns dynamic routes while converge still repairs static policy", () => {
  const dump = [
    "---FAILOVER---", "enabled=1",
    "---FIREWALL---",
    ...requiredRedirects("10.77.0.40").flatMap((rule) => Object.entries(rule.fields).map(([field, value]) =>
      `firewall.${rule.section}.${field}='${field === "dest_port" ? ({ "443": "2443", "3127": "23127", "3128": "23128" }[value] ?? value) : value}'`,
    )),
    "---SETTINGS---", "noresolv=1", "server=10.77.0.40#2053",
    "confdir=/etc/vpn-panel-dnsmasq.d", "dhcp_option=6,10.77.0.10",
    "---POLICY---", renderPolicyFile(["chatgpt.com"]),
    "---RULES---", renderRulesFile(["chatgpt.com"]),
  ].join("\n");
  const state = inspectRouterLanDump(["chatgpt.com"], dump);
  assert.deepEqual(state.firewallDiff, { missing: [], changed: [] });
  assert.deepEqual(state.settingsChanged, []);
  assert.equal(state.requiredSettings.server, "10.77.0.40#2053");
  assert.equal(state.policyChanged, false);

  const drift = inspectRouterLanDump(["chatgpt.com", "openai.com"], dump.replace("noresolv=1", "noresolv=0").replace("proto='tcp'", "proto='udp'"));
  assert.deepEqual(drift.settingsChanged, ["noresolv"]);
  assert.equal(drift.policyChanged, true);
  assert.equal(drift.firewallDiff.changed[0]?.field, "proto");

  const unmanaged = inspectRouterLanDump(["chatgpt.com"], dump.replace("enabled=1", ""));
  assert.ok(unmanaged.firewallDiff.changed.some((item) => item.field === "dest_ip" && item.to === LAN_EDGE_HOST));
  assert.deepEqual(unmanaged.settingsChanged, ["server"]);
});

test("apply checks failover ownership at execution time before dynamic writes", () => {
  const commands = firewallApplyCommands({ missing: [], changed: [{ section: "vpn_panel_transparent_https", field: "dest_ip", from: "10.77.0.40", to: LAN_EDGE_HOST }] }, requiredRedirects());
  assert.match(commands[0]!, /if \[ ! -f .*\/enabled' \]; then uci set/);
  const script = dnsApplyScript(requiredDnsSettings());
  assert.match(script, /if \[ ! -f .*\/enabled' \]; then\nuci -q delete dhcp\.@dnsmasq\[0\]\.server/);

  // A stale primary snapshot must not write dynamic fields after failover
  // becomes enabled. Exercise the actual generated shell condition.
  const execute = (marker: string) => spawnSync("sh", ["-c", `uci() { printf '%s\\n' "$*"; }; ${commands.join("; ")}`.replaceAll(FAILOVER_ENABLED_FILE, marker)], { encoding: "utf8" });
  const managed = execute(new URL(import.meta.url).pathname);
  assert.equal(managed.status, 0);
  assert.equal(managed.stdout, "");
  const unmanaged = execute("/nonexistent-vpn-panel-test-enabled-marker");
  assert.equal(unmanaged.status, 0);
  assert.match(unmanaged.stdout, /dest_ip=10\.77\.0\.12/);
});

test("router mutations share the controller lock with a bounded BusyBox-compatible wait", () => {
  const transaction = "uci commit firewall && /etc/init.d/firewall reload";
  const script = routerMutationScript(transaction);
  assert.ok(script.includes("if [ -f '/etc/vpn-panel-smart-edge-failover/enabled' ]; then"));
  assert.ok(script.includes("exec 9>'/var/run/vpn-panel-smart-edge-failover/lock'"));
  assert.ok(script.includes("until flock -n 9; do"));
  assert.ok(script.includes('[ "$lock_attempt" -lt 30 ]'));
  assert.ok(script.indexOf("flock -n 9") < script.indexOf(transaction));
  assert.ok(script.endsWith(transaction));
  assert.equal(spawnSync("sh", ["-n"], { input: script, encoding: "utf8" }).status, 0);

  const stateDir = mkdtempSync(path.join(tmpdir(), "vpn-converge-lock-"));
  try {
    const protectedScript = routerMutationScript("printf 'mutation-ran'")
      .replaceAll(FAILOVER_ENABLED_FILE, new URL(import.meta.url).pathname)
      .replaceAll("/var/run/vpn-panel-smart-edge-failover", stateDir);
    // A busy controller must prevent the entire UCI transaction, including
    // on BusyBox where flock has no timeout option. Skip sleeps in this test.
    const denied = spawnSync("sh", ["-c", `flock() { return 1; }; sleep() { :; }; ${protectedScript}`], { encoding: "utf8" });
    assert.equal(denied.status, 1);
    assert.equal(denied.stdout, "");
    assert.match(denied.stderr, /lock timed out/);
    const released = spawnSync("sh", ["-c", protectedScript], { encoding: "utf8" });
    assert.equal(released.status, 0, released.stderr);
    assert.equal(released.stdout, "mutation-ran");
  } finally {
    rmSync(stateDir, { recursive: true, force: true });
  }
});

test("the policy file lists one allowed domain per line", () => {
  const rendered = renderPolicyFile(["ajay.app", "chatgpt.com"]);

  assert.equal(rendered, "rebind-domain-ok=/ajay.app/\nrebind-domain-ok=/chatgpt.com/\n");
});

test("the rules file keeps the plain domain list for the manual repair", () => {
  assert.equal(renderRulesFile(["ajay.app", "chatgpt.com"]), "ajay.app\nchatgpt.com\n");
});

test("the firewall dump is parsed into sections and fields", () => {
  const dump = [
    "firewall.vpn_panel_public_smart_edge_https=redirect",
    "firewall.vpn_panel_public_smart_edge_https.name='VPN Panel public Smart Edge HTTPS alias'",
    "firewall.vpn_panel_public_smart_edge_https.dest_ip='10.77.0.12'",
    "firewall.@redirect[0]=redirect",
  ].join("\n");

  const sections = parseFirewallSections(dump);
  const fields = sections.get("vpn_panel_public_smart_edge_https");

  assert.ok(fields);
  assert.equal(fields.get("name"), "VPN Panel public Smart Edge HTTPS alias");
  assert.equal(fields.get("dest_ip"), "10.77.0.12");
  // Anonymous sections carry no name and are not part of the state we manage.
  assert.equal(sections.has("@redirect[0]"), false);
});

test("the diff names what is missing and what drifted", () => {
  const required = requiredRedirects();
  const current = parseFirewallSections(
    [
      "firewall.vpn_panel_public_smart_edge_https=redirect",
      "firewall.vpn_panel_public_smart_edge_https.dest_ip='10.77.0.13'",
    ].join("\n"),
  );

  const diff = diffRedirects(current, required);

  assert.ok(diff.missing.includes("vpn_panel_transparent_https"));
  const drifted = diff.changed.find((item) => item.section === "vpn_panel_public_smart_edge_https" && item.field === "dest_ip");
  assert.ok(drifted);
  assert.equal(drifted.from, "10.77.0.13");
  assert.equal(drifted.to, LAN_EDGE_HOST);
});

test("a router that already matches produces no changes", () => {
  const required = requiredRedirects();
  const dump = required
    .flatMap((redirect) => [
      `firewall.${redirect.section}=redirect`,
      ...Object.entries(redirect.fields).map(([field, value]) => `firewall.${redirect.section}.${field}='${value}'`),
    ])
    .join("\n");

  const diff = diffRedirects(parseFirewallSections(dump), required);

  assert.deepEqual(diff.missing, []);
  assert.deepEqual(diff.changed, []);
});

test("the apply commands write only what drifted", () => {
  const required = requiredRedirects();
  const diff = {
    missing: ["vpn_panel_haos_de_proxy"],
    changed: [{ section: "vpn_panel_public_smart_edge_https", field: "dest_ip", from: "10.77.0.13", to: LAN_EDGE_HOST }],
  };

  const commands = firewallApplyCommands(diff, required);

  assert.ok(commands.includes("uci set firewall.vpn_panel_haos_de_proxy=redirect"));
  assert.ok(commands.includes(`if [ ! -f '${FAILOVER_ENABLED_FILE}' ]; then uci set firewall.vpn_panel_public_smart_edge_https.dest_ip='${LAN_EDGE_HOST}'; fi`));
  // A section that is already in place is not written again.
  assert.equal(
    commands.some((command) => command.startsWith("uci set firewall.vpn_panel_transparent_https=")),
    false,
  );
});

test("the DNS handoff points the router at the edge, not at the panel host", () => {
  const required = requiredDnsSettings();

  assert.equal(required.server, LAN_EDGE_HOST);
  assert.equal(required.server, "10.77.0.12");
  assert.equal(required.noresolv, "1");
  assert.equal(required.confdir, "/etc/vpn-panel-dnsmasq.d");
  assert.equal(required.dhcpDns, "10.77.0.10");
});

test("the DNS diff finds a drifted upstream and keeps the other DHCP options", () => {
  const required = requiredDnsSettings();
  const current = {
    noresolv: "1",
    server: "10.77.0.11",
    confdir: "/etc/vpn-panel-dnsmasq.d",
    dhcpDns: "10.77.0.10",
    dhcpOptions: ["6,10.77.0.10", "42,10.77.0.10"],
  };

  const changed = diffDnsSettings(current, required);

  assert.deepEqual(changed, ["server"]);
});

test("the DNS diff is empty when the router already forwards to the edge", () => {
  const required = requiredDnsSettings();
  const current = {
    noresolv: "1",
    server: "10.77.0.12",
    confdir: "/etc/vpn-panel-dnsmasq.d",
    dhcpDns: "10.77.0.10",
    dhcpOptions: ["6,10.77.0.10"],
  };

  assert.deepEqual(diffDnsSettings(current, required), []);
});

test("the apply script validates the candidate and never touches a watchdog", () => {
  const script = dnsApplyScript(requiredDnsSettings());

  assert.ok(script.includes("/usr/sbin/dnsmasq --test --conf-file=/tmp/vpn-panel-policy.candidate"));
  assert.ok(script.includes("UPSTREAM='10.77.0.12'"));
  assert.ok(script.includes("ROUTER_DNS='10.77.0.10'"));
  assert.ok(script.includes('uci add_list "dhcp.lan.dhcp_option=6,$ROUTER_DNS"'));
  // The router must not run a watchdog of its own any more.
  assert.equal(script.includes("smart-dns-upstream"), false);
  assert.equal(script.includes("smart-dns-route"), false);
  assert.equal(script.includes("watch"), false);
});

test("the settings commands rewrite the upstream as a list", () => {
  const commands = dnsSettingsApplyCommands(["server"], requiredDnsSettings());

  assert.ok(commands.includes("uci -q delete dhcp.@dnsmasq[0].server || true"));
  assert.ok(commands.includes("uci add_list 'dhcp.@dnsmasq[0].server=10.77.0.12'"));
});

test("the policy file path is the one the router reads", () => {
  assert.equal(POLICY_FILE, "/etc/vpn-panel-dnsmasq.d/smart-dns.conf");
});

test("a missing trailing newline is not a difference worth a restart", () => {
  assert.equal(sameContent("rebind-domain-ok=/a/\n", "rebind-domain-ok=/a/\n\n"), true);
  assert.equal(sameContent("rebind-domain-ok=/a/\n", "rebind-domain-ok=/b/\n"), false);
});
