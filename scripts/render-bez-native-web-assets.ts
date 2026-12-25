#!/usr/bin/env -S npx tsx
/** Build-time only: Rust serves these shared product assets without Node/Python. */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { macosBezWebUiPython } from "../src/macos-installer.js";
import { BEZ_HOSTS_DOMAINS, BEZ_HOSTS_BLOCK_BEGIN, BEZ_HOSTS_BLOCK_END, getBezHostsTargets } from "../src/bez-hosts.js";
import { BEZ_DNS_UPSTREAM_HOST, BEZ_DNS_UPSTREAM_IP } from "../src/macos-smart-dns.js";
import { BEZ_SUPPORT } from "../src/bez-support-contract.js";
import { BEZ_DESKTOP_CONTRACT } from "../src/bez-desktop-contract.js";
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const dir = path.join(root, "rust/bez-autoheal/crates/bez-agent/src/web/assets");
const canonicalWeb = macosBezWebUiPython("https://bez.invalid", "BUILD_ASSET_ONLY");
const advanced = canonicalWeb.match(/^PAGE = r'''([\s\S]*?)'''\s*$/m)?.[1];
if (!advanced || !advanced.startsWith("<!doctype html>") || advanced.includes("BUILD_ASSET_ONLY")) throw new Error("Canonical advanced HTML could not be isolated");
const assets = [
  // The Rust page puts the application icon in place of __BEZ_ICON__.
  ["advanced.html", advanced.replace(/^[ \t]+$/gm, "").replace("  <title>Bez VPN</title>\n", "  <title>Bez VPN</title>\n  <link rel=\"icon\" type=\"image/svg+xml\" href=\"__BEZ_ICON__\">\n") + "\n"],
  ["hosts.json", JSON.stringify({domains:BEZ_HOSTS_DOMAINS,begin:BEZ_HOSTS_BLOCK_BEGIN,end:BEZ_HOSTS_BLOCK_END,targets:getBezHostsTargets()},null,2)+"\n"],
  ["network_checks.json", JSON.stringify({dnsHost:BEZ_DNS_UPSTREAM_HOST,dnsIp:BEZ_DNS_UPSTREAM_IP},null,2)+"\n"],
  ["support.json", JSON.stringify(BEZ_SUPPORT, null, 2) + "\n"],
  ["contract.json", JSON.stringify(BEZ_DESKTOP_CONTRACT, null, 2) + "\n"],
] as const;
for (const [name, content] of assets) {
  const target = path.join(dir, name);
  if (process.argv.includes("--check")) {
    if (!fs.existsSync(target) || fs.readFileSync(target, "utf8") !== content) {
      throw new Error("Rust web asset is stale: " + name);
    }
  } else {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(target, content);
  }
}
console.log(process.argv.includes("--check") ? "Rust web assets match the shared dashboard and contract" : "Rendered shared Rust web assets");
