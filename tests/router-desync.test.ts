// Tests for the router DPI desync module.
//
// The scope plan is derived from the router's LIVE zapret config, because
// another task owns that config and may change the filter mode, the
// IPSET_HOOK, the files the hook reads or the router-side resolver. These
// tests pin that derivation and the invariants of the refresh (atomic,
// idempotent, changed-only writes, and a scope that survives a failed run).

import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import {
  DEFAULT_SCOPE_DOMAINS,
  deriveRouterPlan,
  diffAddresses,
  extractDestinationRule,
  loadScopeConfig,
  normalizeListEntries,
  normalizeScopeDomains,
  parseHookScript,
  parseNftSetElements,
  parseResolverOutputs,
  parseZapretConfig,
  routerDesyncPage,
  routerScopeFile,
  type RouterDesyncStatus,
} from "../src/router-desync.js";

const CURRENT_CONFIG = `# --- Smart Edge desync (2026-10-23) ---
INIT_APPLY_FW=1
MODE_FILTER=ipset
IPSET_HOOK=/opt/zapret/ipset/edge.hook
NFQWS_PORTS_TCP=443
NFQWS_OPT="
--filter-tcp=443 --dpi-desync=synack --new
"
NFQWS_ENABLE=1
`;

const HOOK_SCRIPT = `#!/bin/sh
IPSET_DIR="$(dirname "$0")"
IPSET_DIR="$(cd "$IPSET_DIR"; pwd)"
[ "$1" = "zapret" ] || exit 0
cat "$IPSET_DIR/edge.lst" 2>/dev/null
cat "$IPSET_DIR/blocked-sni.lst" 2>/dev/null
ipset list telegram_v4 2>/dev/null | sed -n '/^Members:/,$p' | tail -n +2
`;

const RESOLVER_SCRIPT = `#!/bin/sh
IPSET_DIR="$(dirname "$0")"
IPSET_DIR="$(cd "$IPSET_DIR"; pwd)"
PANEL_SNI_CONF=/etc/vpn-panel-dnsmasq.d/smart-dns.conf
DOMFILE="$IPSET_DIR/blocked-sni-domains.lst"
NAMEFILE="$IPSET_DIR/blocked-sni-names.lst"
OUTFILE="$IPSET_DIR/blocked-sni.lst"
RESOLVERS="8.8.8.8 9.9.9.9 94.140.14.14"
`;

test("the config yields the filter mode and the IPSET_HOOK", () => {
  const config = parseZapretConfig(CURRENT_CONFIG);
  assert.equal(config.modeFilter, "ipset");
  assert.equal(config.ipsetHook, "/opt/zapret/ipset/edge.hook");
  assert.deepEqual(config.ipsetFiles, []);
  assert.deepEqual(config.hostlistFiles, []);
});

test("the hook script names the files in scope and the set it fills", () => {
  const hook = parseHookScript(HOOK_SCRIPT, "/opt/zapret/ipset/edge.hook");
  assert.deepEqual(hook.files, ["/opt/zapret/ipset/edge.lst", "/opt/zapret/ipset/blocked-sni.lst"]);
  assert.equal(hook.setName, "zapret");
});

test("the resolver script names the files it produces", () => {
  const outputs = parseResolverOutputs(RESOLVER_SCRIPT, "/opt/zapret/ipset/resolve-blocked-sni.sh");
  assert.deepEqual(outputs, [
    "/opt/zapret/ipset/blocked-sni-domains.lst",
    "/opt/zapret/ipset/blocked-sni-names.lst",
    "/opt/zapret/ipset/blocked-sni.lst",
  ]);
  assert.ok(!outputs.includes("/etc/vpn-panel-dnsmasq.d/smart-dns.conf"), "the input config is not an output");
});

test("the plan splits the hook files by owner and picks the rebuild strategy", () => {
  const config = parseZapretConfig(CURRENT_CONFIG);
  const hook = parseHookScript(HOOK_SCRIPT, "/opt/zapret/ipset/edge.hook");
  const outputs = parseResolverOutputs(RESOLVER_SCRIPT, "/opt/zapret/ipset/resolve-blocked-sni.sh");
  const plan = deriveRouterPlan({
    config,
    hookFiles: hook.files,
    resolverScript: "/opt/zapret/ipset/resolve-blocked-sni.sh",
    resolverFiles: outputs,
    setName: hook.setName,
    tableName: "zapret",
  });

  assert.equal(plan.mode, "hook");
  assert.equal(plan.rebuild, "delete-table-restart");
  assert.equal(plan.setName, "zapret");
  assert.equal(plan.hookFile, "/opt/zapret/ipset/edge.hook");
  // the resolver owns the resolved service list, the panel owns the edge list
  assert.deepEqual(plan.resolverFiles, ["/opt/zapret/ipset/blocked-sni.lst"]);
  assert.deepEqual(plan.panelFiles, ["/opt/zapret/ipset/edge.lst"]);
  assert.equal(plan.listFile, "/opt/zapret/ipset/edge.lst");
});

test("a userspace ipset config keeps the nfqws file and the live reload", () => {
  const config = parseZapretConfig('NFQWS_OPT="\n--filter-tcp=443 --ipset=/opt/zapret/ipset/edge.lst --dpi-desync=synack\n"\n');
  const plan = deriveRouterPlan({ config, kernelListFile: "/opt/zapret/ipset/zapret-ip-user.txt" });
  assert.equal(plan.mode, "userspace-ipset");
  assert.equal(plan.rebuild, "nfqws-reload");
  assert.equal(plan.listFile, "/opt/zapret/ipset/edge.lst");
  assert.deepEqual(plan.panelFiles, ["/opt/zapret/ipset/edge.lst"]);
});

test("a hostlist config is recognised as a domain list", () => {
  const config = parseZapretConfig('NFQWS_OPT="\n--filter-tcp=443 --hostlist=/opt/zapret/ipset/hosts.lst --dpi-desync=fake\n"\n');
  const plan = deriveRouterPlan({ config });
  assert.equal(plan.mode, "userspace-hostlist");
  assert.equal(plan.listKind, "hostlist");
  assert.equal(plan.listFile, "/opt/zapret/ipset/hosts.lst");
});

test("a config without any list reference yields no plan", () => {
  const config = parseZapretConfig("NFQWS_PORTS_TCP=443\nNFQWS_ENABLE=1\n");
  const plan = deriveRouterPlan({ config });
  assert.equal(plan.mode, "unknown");
  assert.equal(plan.listFile, "");
  assert.equal(plan.rebuild, "none");
});

test("list entries are trimmed, deduplicated and sorted", () => {
  const entries = normalizeListEntries("  192.0.2.15 \n192.0.2.10\n\n# comment\n192.0.2.15\n");
  assert.deepEqual(entries, ["192.0.2.10", "192.0.2.15"]);
});

test("the address diff reports what changed since the last refresh", () => {
  assert.deepEqual(diffAddresses(["a", "b"], ["a", "b"]), { added: 0, removed: 0 });
  assert.deepEqual(diffAddresses(["a", "b"], ["a", "c"]), { added: 1, removed: 1 });
  assert.deepEqual(diffAddresses([], ["a"]), { added: 1, removed: 0 });
});

test("the nft set elements are read as addresses, prefixes and ranges", () => {
  const dump = `table inet zapret {
	set zapret {
		type ipv4_addr
		elements = { 192.0.2.10, 185.76.151.0/24,
			     209.85.233.103-209.85.233.107 }
	}
}`;
  assert.deepEqual(parseNftSetElements(dump), [
    "192.0.2.10",
    "185.76.151.0/24",
    "209.85.233.103-209.85.233.107",
  ]);
  assert.deepEqual(parseNftSetElements("set zapret {\n type ipv4_addr\n}"), []);
});

test("the desync rule is picked, not the flow-offloading exemption", () => {
  const dump = `table inet zapret {
	chain postnat {
		tcp dport 443 ct original packets 1-9 ip daddr @zapret ip daddr != @nozapret return comment "direct flow offloading exemption"
		oifname @wanif tcp dport 443 ct original packets 1-9 ip daddr @zapret meta mark set meta mark | 0x20000000 queue flags bypass to 200
	}
}`;
  const rule = extractDestinationRule(dump);
  assert.ok(rule);
  assert.match(rule, /queue flags bypass to 200/);
  assert.doesNotMatch(rule, /flow offloading exemption/);
});

function status(overrides: Partial<RouterDesyncStatus> = {}): RouterDesyncStatus {
  const config = parseZapretConfig(CURRENT_CONFIG);
  const hook = parseHookScript(HOOK_SCRIPT, "/opt/zapret/ipset/edge.hook");
  return {
    reachable: true,
    error: null,
    checkedAt: "2026-10-24T12:00:00.000Z",
    serviceRunning: true,
    serviceState: "running",
    nfqwsPid: "1504",
    nftDestinationRule: "oifname @wanif tcp dport 443 ip daddr @zapret queue flags bypass to 200",
    config,
    plan: deriveRouterPlan({
      config,
      hookFiles: hook.files,
      resolverScript: "/opt/zapret/ipset/resolve-blocked-sni.sh",
      resolverFiles: ["/opt/zapret/ipset/blocked-sni.lst"],
      setName: hook.setName,
      tableName: "zapret",
    }),
    runningListFile: null,
    files: [
      {
        file: "/opt/zapret/ipset/edge.lst",
        role: "panel",
        count: 2,
        updatedAt: "2026-10-24T11:55:00.000Z",
        ageSeconds: 300,
      },
      {
        file: "/opt/zapret/ipset/blocked-sni.lst",
        role: "resolver",
        count: 327,
        updatedAt: "2026-10-24T11:40:00.000Z",
        ageSeconds: 1200,
      },
    ],
    set: { name: "zapret", entries: ["192.0.2.10", "192.0.2.15"], count: 336 },
    telegramIpsetMembers: ["91.108.16.0/22"],
    scope: null,
    change: { added: 2, removed: 1 },
    job: null,
    scopeConfig: {
      updatedAt: "2026-10-25T11:00:00.000Z",
      domains: ["discord.com", "discordapp.com"],
      source: "measured",
    },
    ...overrides,
  };
}

test("the admin page shows the live state, the sources and the controls", () => {
  const html = routerDesyncPage(status());
  assert.match(html, /Router DPI desync/);
  assert.match(html, /desync running/);
  assert.match(html, /\/opt\/zapret\/ipset\/edge\.lst/);
  assert.match(html, /\/opt\/zapret\/ipset\/blocked-sni\.lst/);
  assert.match(html, /nfqws pid/i);
  assert.match(html, /336 addresses/);
  assert.match(html, /value="start"/);
  assert.match(html, /value="stop"/);
  assert.match(html, /value="refresh"/);
});

test("an unreachable router renders a graceful state, not an error page", () => {
  const html = routerDesyncPage(status({ reachable: false, error: "ssh: connect timed out" }));
  assert.match(html, /Router unreachable/);
  assert.match(html, /ssh: connect timed out/);
  assert.doesNotMatch(html, /value="stop"/);
});

// ---------------------------------------------------------------------------
// The scope: only the domains that really need the desync
// ---------------------------------------------------------------------------

test("the scope list is normalized: comments, junk and duplicates are dropped", () => {
  const domains = normalizeScopeDomains(
    ["Discord.com", "  discord.com  ", "# a comment", "", "not a domain", "https://discord.gg/", "discord.gg", "youtube.com"].join("\n"),
  );
  assert.deepEqual(domains, ["discord.com", "discord.gg", "youtube.com"]);
});

test("the scope file sits next to the router resolver, so a renamed resolver keeps working", () => {
  const config = parseZapretConfig(CURRENT_CONFIG);
  const hook = parseHookScript(HOOK_SCRIPT, "/opt/zapret/ipset/edge.hook");
  const plan = deriveRouterPlan({
    config,
    hookFiles: hook.files,
    resolverScript: "/opt/zapret/ipset/resolve-blocked-sni.sh",
    resolverFiles: ["/opt/zapret/ipset/blocked-sni.lst"],
    setName: hook.setName,
    tableName: "zapret",
  });
  assert.equal(routerScopeFile(plan), "/opt/zapret/ipset/desync-domains.lst");
});

test("a panel without a scope file falls back to the measured scope", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "desync-scope-"));
  const previous = process.env.VPN_PANEL_DESYNC_SCOPE;
  process.env.VPN_PANEL_DESYNC_SCOPE = path.join(dir, "scope.json");
  try {
    const config = await loadScopeConfig();
    assert.deepEqual(config.domains, [...DEFAULT_SCOPE_DOMAINS].sort());
    assert.match(config.source, /default/);
  } finally {
    if (previous === undefined) delete process.env.VPN_PANEL_DESYNC_SCOPE;
    else process.env.VPN_PANEL_DESYNC_SCOPE = previous;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the measured scope holds only the domains the desync fixes", () => {
  // The scope was measured on the home WAN: a domain is in it only when the
  // desync measurably fixed it. Telegram, Anthropic, OpenAI and ChatGPT pass
  // without the desync, so desyncing them only added latency.
  for (const domain of ["anthropic.com", "openai.com", "chatgpt.com", "telegram.org", "t.me", "youtube.com"]) {
    assert.ok(!DEFAULT_SCOPE_DOMAINS.includes(domain), `${domain} must stay out of the scope`);
  }
  for (const domain of ["discord.com", "discordapp.com", "discord.gg"]) {
    assert.ok(DEFAULT_SCOPE_DOMAINS.includes(domain), `${domain} must be in the scope`);
  }
});

test("the admin page shows the scope editor with the domains in it", () => {
  const html = routerDesyncPage(status());
  assert.match(html, /\/api\/admin\/router\/desync\/scope/);
  assert.match(html, /<textarea name="domains"/);
  assert.match(html, /discord\.com\ndiscordapp\.com/);
  assert.match(html, /2 domains/);
});
