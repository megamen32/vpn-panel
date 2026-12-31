// REMOVE_AFTER(2027-03-30): the Mac client of 1.4 in shell and Python, with the
// macos-*.ts files it is made of. The client in Rust replaces it. First move
// macosPackagePostinstall out: scripts/build-desktop-installers.mjs still calls it.
import { getInfrastructureConfig } from "./infrastructure-config.js";
import { macosConnectionControlPython, macosConnectionControlShell } from "./macos-connection-control.js";
import { macosCanaryLatchShell, macosCanaryActivationCheck } from "./macos-canary-latch.js";
import { macosPackagedSetupShell } from "./macos-packaged-setup.js";
import { macosPackageRuntimeGuardShell } from "./macos-package-runtime.js";
import { BEZ_CONFIRMATION_JS } from "./bez-confirmation-ui.js";
import { BEZ_PLATFORM_UI_JS } from "./bez-platform-ui.js";
import { BEZ_SUPPORT_BANNER_HTML, BEZ_SUPPORT_HTML, BEZ_SUPPORT_JS } from "./bez-support-ui.js";
import { BEZ_WEB_BASE_CSS } from "./bez-web-ui.js";
import { BEZ_MERGED_UI_JS, BEZ_PAC_FACT_HTML, BEZ_PAC_WARNING_HTML, BEZ_STAGES_CSS, BEZ_STAGES_HTML, BEZ_WSL_HTML, BEZ_BROWSER_RECOVERY_HTML } from "./bez-merged-ui.js";
import { BEZ_PAC_TEMPLATE } from "./bez-pac.js";
import { macosSupportPython } from "./macos-support.js";
import { BEZ_CLIENT_VERSION } from "./bez-version.js";
import { bezDesktopPythonSupport } from "./bez-desktop-contract.js";
import { macosDesktopAdapterPython, macosDesktopBrowserSupport } from "./macos-desktop-adapter.js";
import { BEZ_HOSTS_PROBE_URL, BEZ_HOSTS_DOMAINS, BEZ_HOSTS_BLOCK_BEGIN, BEZ_HOSTS_BLOCK_END, getBezHostsTargets } from "./bez-hosts.js";
import { macosRecommendationSyncShell } from "./bez-recommended-policy.js";

import { macosSiteRulesHtml, macosSiteRulesJs, macosSiteRulesPython, macosSiteRulesCore } from "./macos-site-rules.js";
import { macosConnectionDiagnosticsPython } from "./macos-connection-diagnostics.js";
import { macosCountryHtml, macosCountryJs, macosCountryPolicyPython, macosCountryShell, macosCountryWebPython } from "./macos-exit-country.js";
import { macosRouteRefreshShell } from "./macos-route-refresh.js";
import { macosAutoPython } from "./macos-auto.js";
import { macosGroupsHtml, macosGroupsCss, macosGroupsJs } from "./macos-groups-ui.js";
import { macosTailscaleSmartHtml, macosTailscaleSmartCss, macosTailscaleSmartJs } from "./macos-tailscale-ui.js";
import { macosHistoryHtml, macosHistoryCss, macosHistoryJs, macosHistoryPython } from "./macos-history-ui.js";
import { macosNetworkIdentityPython, macosRouteHistoryPython } from "./macos-route-history.js";
import { BEZ_CONTROL_DIRECT_CIDRS } from "./routing-rules.js";
import { macosEarlierHelperRemovalShell, macosPrivilegeRootSetupShell, macosPrivilegeSetupShell } from "./macos-privileges.js";
import { BEZ_DNS_HTTP_PORT, BEZ_DNS_LABEL, BEZ_DNS_RESOLVER_PORT, BEZ_DNS_TLS_PORT, macosPrimarySmartDnsPython } from "./macos-smart-dns.js";

import { macNetworkTool, macNetworksHtml, macNetworksJs, macNetworksPython } from "./macos-network-services.js";

export const BEZ_CLI_VERSION = BEZ_CLIENT_VERSION;

const SNI_EDGE_DOMAINS = BEZ_HOSTS_DOMAINS;
const HOSTS_BLOCK_BEGIN = BEZ_HOSTS_BLOCK_BEGIN;
const HOSTS_BLOCK_END = BEZ_HOSTS_BLOCK_END;
const MACOS_SNI_EDGE_IPS = Object.fromEntries(getBezHostsTargets().map(target => [target.id, target.ip])) as Record<"vpn2" | "vusa" | "fin", string>;

const MACOS_PRIVILEGE_DIRECT_ADDRESSES = [
  "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
  "224.0.0.0/4", "255.255.255.255/32", "::1/128", "fe80::/10",
  ...Object.values(MACOS_SNI_EDGE_IPS).map((ip) => ip + "/32"), ...BEZ_CONTROL_DIRECT_CIDRS,
  ...(getInfrastructureConfig().routing.additionalPrivilegeDirectCidrs ?? []),
];

/** Installer postinstall binds the privileged helper only to the current console user. */
/**
 * With a site this is the package's own postinstall: it also sets the client up
 * for the person at the computer. Without it the same script is shipped as
 * bezvpn-setup, which the client runs to repair privileges.
 */
export function macosPackagePostinstall(options: { site?: string } = {}): string {
  const payload = macosPrivilegeRootSetupShell(macHostsScript(), MACOS_PRIVILEGE_DIRECT_ADDRESSES);
  return `#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[[ "$(/usr/bin/id -u)" == 0 ]] || { echo "Bez package postinstall requires root" >&2; exit 1; }
console_user="$(/usr/bin/stat -f '%Su' /dev/console 2>/dev/null || true)"
case "$console_user" in ""|root|loginwindow) echo "Bez: no logged-in user; privileged setup skipped"; exit 0 ;; esac
console_uid="$(/usr/bin/id -u "$console_user" 2>/dev/null || true)"
if [[ ! "$console_uid" =~ ^[0-9]+$ ]] || [[ "$console_uid" -lt 500 ]]; then
  echo "Bez: no eligible console user; privileged setup skipped"
  exit 0
fi
/bin/bash -s -- "$console_user" <<'BEZ_PACKAGE_PRIVILEGES'
${payload}
BEZ_PACKAGE_PRIVILEGES
${options.site ? macosPackageSetupShell(options.site) : ""}`;
}

/** Tools of the set-up step; tests substitute recording fakes. */
export type MacosSetupTools = { launchctl: string; sudo: string; client: string; applications: string; root?: string };
const MACOS_SETUP_TOOLS: MacosSetupTools = {
  launchctl: "/bin/launchctl",
  sudo: "/usr/bin/sudo",
  client: "/Library/Application Support/BezVPN/runtime/bezvpn",
  applications: "/Applications",
};

/**
 * The client sets itself up as the person at the computer: a new one signs in with
 * the code that the site put into the name of the package ($1), an existing one is
 * updated and keeps its account. The client shows a failure itself, and the
 * application repeats the step, so the package stays installed.
 * Expects console_user and console_uid from the postinstall.
 */
export function macosPackageSetupShell(site: string, tools: MacosSetupTools = MACOS_SETUP_TOOLS): string {
  const q = (value: string) => "'" + value.replaceAll("'", "'\\''") + "'";
  const earlier = q(tools.applications + "/Bez.app");
  return `# The application had another name before 1.5.0.
if [[ -d ${earlier} && ! -L ${earlier} ]] && /usr/bin/grep -Fq com.bezrabotnyi.bez.setup ${earlier}/Contents/Info.plist; then
  /bin/rm -rf ${earlier}
fi
${q(tools.launchctl)} asuser "$console_uid" ${q(tools.sudo)} -u "$console_user" -H ${q(tools.client)} setup --package "$1" ${q(site)} &&
  ${macosEarlierHelperRemovalShell(tools.root)} ||
  echo "BezVPN: open BezVPN from Applications to finish"
`;
}

export function macHostsScript(
  vpn2Ip = "",
  vusaIp = "",
  finIp = "",
): string {
  return `#!/bin/bash
set -euo pipefail

# Manages /etc/hosts entries that route OpenAI/Claude traffic through the
# vpn2 SNI edge (smart-edge). Idempotent; supports --remove.
if [[ "$(uname -s)" != Darwin ]]; then echo "macOS only" >&2; exit 1; fi
[[ \${EUID:-$(id -u)} -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

VPN2_IP="${vpn2Ip}"
VUSA_IP="${vusaIp}"
FIN_IP="${finIp}"
BEGIN="${HOSTS_BLOCK_BEGIN}"
END="${HOSTS_BLOCK_END}"
MANAGED_DOMAINS="${SNI_EDGE_DOMAINS.join(" ")}"

flush_dns() { dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true; }

remove_block() {
  # Safely handle an orphan first marker without swallowing localhost entries.
  awk -v begin="$BEGIN" -v end="$END" '
    $0 == begin {
      if (inside) for (i = 1; i <= n; i++) print saved[i]
      delete saved; n = 0; inside = 1; next
    }
    $0 == end {
      if (inside) { inside = 0; delete saved; n = 0; next }
    }
    inside { saved[++n] = $0; next }
    { print }
    END { if (inside) for (i = 1; i <= n; i++) print saved[i] }
  ' /etc/hosts
}

# Entries outside BEZ markers belong to their owners (including legacy
# manual overrides). Preserve them; only rewrite the explicitly managed block.
drop_managed_lines() {
  cat
}

apply_candidate() {
  # A damaged or duplicated marker must never erase localhost.
  if ! awk '$1 == "127.0.0.1" && $2 == "localhost" { valid=1 } END { exit !valid }' /etc/hosts.bez-new; then
    echo "bez-hosts: refusing candidate without localhost" >&2
    return 1
  fi
  if cmp -s /etc/hosts /etc/hosts.bez-new; then
    return 0
  fi
  cp /etc/hosts "/etc/hosts.bak.bez-$(date +%Y%m%d%H%M%S)"
  ls -t /etc/hosts.bak.bez-* 2>/dev/null | tail -n +6 | xargs rm -f 2>/dev/null || true
  cat /etc/hosts.bez-new > /etc/hosts
  chmod 644 /etc/hosts
  flush_dns
}

TARGET="\${1:-vpn2}"
ACCEPT_UNVERIFIED=0
if [[ "\${2:-}" == --accept-unverified && "$TARGET" =~ ^(vpn2|vusa|fin)$ ]]; then
  ACCEPT_UNVERIFIED=1
elif [[ $# -gt 1 ]]; then
  exit 2
fi
snapshot="/Library/Application Support/BezVPN/smart-dns-hosts"
if [[ "$TARGET" == suspend ]]; then
  if [[ ! -e "$snapshot" ]]; then
    awk -v begin="$BEGIN" -v end="$END" '
      $0 == begin { collecting=1; n=0 }
      collecting { block[++n]=$0 }
      collecting && $0 == end { for(i=1;i<=n;i++) print block[i]; exit }
    ' /etc/hosts > "$snapshot"
  fi
  TARGET=off
elif [[ "$TARGET" == resume ]]; then
  if [[ -s "$snapshot" ]] && ! grep -Fxq "$BEGIN" /etc/hosts; then
    { cat /etc/hosts; if [[ -n "$(tail -c 1 /etc/hosts)" ]]; then printf '\\n'; fi; cat "$snapshot"; } > /etc/hosts.bez-new
    apply_candidate
    rm -f /etc/hosts.bez-new
  fi
  rm -f "$snapshot"
  exit 0
fi
# The installed native controller resolves the selected address from the
# current subscription. Keep this legacy entry point as a compatibility wrapper.
SUPPORT="/Library/Application Support/BezVPN"
if [[ -x "$SUPPORT/runtime/bezvpn-dns" ]]; then
  owner_uid="$(sed -n 's/.*"ownerUid":\\([0-9][0-9]*\\).*/\\1/p' "$SUPPORT/native-hosts-policy.json" | head -n 1)"
  [[ "$owner_uid" =~ ^[1-9][0-9]*$ ]] || { echo "bez-hosts: native owner is not configured" >&2; exit 1; }
  case "$TARGET" in vpn2|vusa|fin|off)
    exec "$SUPPORT/runtime/bezvpn-dns" "hosts-$TARGET" --owner-uid "$owner_uid"
    ;;
  esac
fi
if [[ "$TARGET" == "--remove" || "$TARGET" == "off" ]]; then
  { remove_block | drop_managed_lines; } > /etc/hosts.bez-new
  apply_candidate
  rm -f /etc/hosts.bez-new
  echo "bez-hosts: removed vpn2 SNI entries for OpenAI/Claude"
  exit 0
fi
case "$TARGET" in vpn2) EDGE_IP="$VPN2_IP";; vusa) EDGE_IP="$VUSA_IP";; fin) EDGE_IP="$FIN_IP";; *) echo "usage: bez-hosts [vpn2|vusa|fin|off]" >&2; exit 2;; esac

# ICMP may be filtered on working VPS nodes. Verify the actual HTTPS service
# at the pinned IPv4 address and SNI, without trusting DNS or a local proxy.
edge_https_reachable() {
  local ip="$1" status code=0
  if ! ping -n -c 1 -W 1200 "$ip" >/dev/null 2>&1; then
    echo "bez-hosts: ICMP filtered for $ip; checking HTTPS/TLS" >&2
  fi
  status="$(curl -4 --noproxy '*' --silent --show-error --connect-timeout 4 --max-time 9 \
    --resolve "chatgpt.com:443:$ip" --output /dev/null --write-out '%{http_code}' \
    '${BEZ_HOSTS_PROBE_URL}' 2>/dev/null)" || code=$?
  case "$code" in 51|58|59|60|77|83|90|91) return 2 ;; 0) ;; *) return 1 ;; esac
  case "$status" in 2??|3??) return 0 ;; *) return 1 ;; esac
}
probe_code=0
edge_https_reachable "$EDGE_IP" || probe_code=$?
if (( probe_code == 2 )); then
  echo "bez-hosts: TLS certificate verification failed; /etc/hosts unchanged" >&2
  exit 1
fi
if (( probe_code != 0 )); then
  if (( ! ACCEPT_UNVERIFIED )); then
    echo "BEZ_CONFIRM_HOSTS_UNVERIFIED: Проверка HTTPS для $TARGET ($EDGE_IP) не прошла. Записи hosts пока не изменены." >&2
    exit 75
  fi
  echo "bez-hosts: warning: applying explicitly confirmed target $TARGET without successful HTTPS verification" >&2
fi

{
  remove_block | drop_managed_lines
  echo "$BEGIN"
  echo "# OpenAI/Claude via $TARGET Xray SNI edge"
  ${SNI_EDGE_DOMAINS.map((domain) => `printf '%s\\t%s\\n' "$EDGE_IP" '${domain}'`).join("\n  ")}
  # IPv4-mapped IPv6 addresses prevent direct public AAAA from bypassing
  # the pinned SNI edge (only for these explicitly managed domains).
  echo "# IPv4-mapped IPv6 follows selected SNI edge"
  for host in $MANAGED_DOMAINS; do
    printf '::ffff:%s\\t%s\\n' "$EDGE_IP" "$host"
  done
  echo "$END"
} > /etc/hosts.bez-new

apply_candidate
rm -f /etc/hosts.bez-new

resolved="$(dscacheutil -q host -a name chatgpt.com | awk '/ip_address/ { print $2; exit }')"
if [[ "$resolved" == "$EDGE_IP" ]]; then
  echo "bez-hosts: chatgpt.com -> $EDGE_IP OK (OpenAI/Claude now exit via $TARGET)"
else
  echo "bez-hosts: warning: chatgpt.com resolved to '$resolved' (DNS cache may lag)" >&2
fi
`;
}

export function macosBezWebUiPython(baseUrl: string, configToken: string): string {
  const python = String.raw`#!/usr/bin/env python3
import argparse
import atexit
import copy
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import sys
import ssl
import statistics
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

APP_DIR = Path.home() / "Library/Application Support/BezVPN"
CLI_PATH = Path.home() / ".local/bin/bez"
CONFIG_PATH = APP_DIR / "config.json"
BASE_CONFIG_PATH = APP_DIR / "config-base.json"
STATE_PATH = APP_DIR / "state"
PROXY_STATE = APP_DIR / "proxy-state"
PORT_STATE = APP_DIR / "ports"
ENDPOINT_STATE = APP_DIR / "endpoint"
DIAGNOSTICS_HISTORY_PATH = APP_DIR / "endpoint-diagnostics-history.json"
DIAGNOSTICS_LEGACY_PATH = APP_DIR / "endpoint-diagnostics.json"
DIAGNOSTICS_HISTORY_LIMIT = 320
DIAGNOSTICS_DAILY_LIMIT = 30
DIAGNOSTICS_HISTORY = None
DASHBOARD_RANKING_CACHE = None
TELEMETRY_PATH = APP_DIR / "telemetry"
CUSTOM_POLICY_PATH = APP_DIR / "custom-policy.json"
HOSTS_SOURCE_PATH = Path("/etc/hosts")
HOSTS_CACHE_PATH = APP_DIR / "hosts-cache.json"
UPDATE_STATE_PATH = APP_DIR / "update-state.json"
UPDATE_LOCK = threading.Lock()
UPDATE_STATE = {"state": "idle", "detail": None, "startedAt": None, "finishedAt": None}
AUTO_UPDATE_STATE_PATH = APP_DIR / "auto-update"
CLI_UPDATE_STATUS_PATH = APP_DIR / "cli-update-status.json"
AUTO_UPDATE_REQUEST_PATH = APP_DIR / "auto-update-request"
AUTO_HEAL_SETTINGS_PATH = APP_DIR / "auto-heal.json"
AUTO_HEAL_STATE_PATH = APP_DIR / "auto-heal-state.json"
AUTO_HEAL_LOG_PATH = APP_DIR / "auto-heal.log"
XRAY_BIN = APP_DIR / "bin/xray"
GEO_DIR = APP_DIR / "bin"
GEO_STAMP_PATH = APP_DIR / "geo-stamp"
GEO_ASSETS = ("geoip.dat", "geosite.dat")
GEO_REFRESH_INTERVAL = 24 * 3600
XRAY_LABEL = "com.bezrabotnyi.bez"
XRAY_API_PORT = 28111
CSRF_TOKEN = secrets.token_urlsafe(32)
COMMAND_LOCK = threading.Lock()
PROFILE_COMMAND_LOCK = threading.Lock()
DIAGNOSTICS_LOCK = threading.Lock()
DIAGNOSTICS_STATE = {"running": False, "queued": False, "source": None, "startedAt": None,
                     "phase": None, "done": 0, "total": 0, "storageError": None}
AUTO_HEAL_LOCK = threading.RLock()
AUTO_HEAL_RUN_LOCK = threading.Lock()
AUTO_HEAL_STATE = {"status": "idle", "consecutiveFailures": 0, "lastCheck": None, "detail": None, "lastSwitch": None, "lastAttemptEpoch": 0, "healing": False, "lastRollbackError": None}
BASE_URL = __BEZ_BASE_URL__
CONFIG_TOKEN = __BEZ_CONFIG_TOKEN__
CLI_VERSION = __BEZ_CLI_VERSION__
PROXY_MODE_PATH = APP_DIR / "proxy-mode"
VPN_CONFIG_PATH = Path("/Library/Application Support/BezVPN/vpn-tun.json")
NATIVE_RUNNER = VPN_CONFIG_PATH.parent / "runtime" / "bezvpn-engine"
VPN_DAEMON_PLIST = "/Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist"
VPN_DAEMON_LABEL = "com.bezrabotnyi.bez-vpn"
SERVER_POLICY_LOCK = threading.Lock()
SERVER_POLICY_CACHE = {"policy": None, "fetchedAt": None, "error": None}

PAGE = r'''<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Bez VPN</title>
  <style>
    ${BEZ_WEB_BASE_CSS}
    .icon-button { font-size: 20px; width: 44px; padding: 0; }
    .mode-tabs { margin-top: 22px; display: flex; gap: 8px; flex-wrap: wrap; }
    .mode-tab { min-width: 132px; min-height: 48px; padding: 11px 22px; border-radius: 12px; background: #0c1322; color: #c8cde0; border: 1px solid #374158; font-weight: 700; }
    .mode-tab.active { background: #382a5f; color: #f5efff; border-color: #966de4; box-shadow: inset 0 0 0 1px #7251a9; }
    .mode-tab:hover:not(.active) { background: #23283d; }
    .mode-main { margin-top: 22px; display: grid; gap: 12px; }
    .mode-copy { color: var(--muted); font-size: 13px; line-height: 1.55; max-width: 620px; }
    .mode-copy strong { display: block; color: var(--text); font-size: 15px; margin-bottom: 4px; }
    .switch { display: inline-flex; gap: 11px; align-items: center; padding: 13px 18px; border-radius: 12px; border: 1px solid #4b426c; background: #26203d; font-weight: 720; white-space: nowrap; }
    .switch input, .toggle-label input { width: 19px; height: 19px; accent-color: #a17aef; }
    .update-panel { padding: 19px; margin-top: 16px; background: #101728; border: 1px solid #3c4460; border-radius: 14px; }
    .update-panel[hidden],.mode-main[hidden],.heal-bar[hidden],.advanced[hidden],pre[hidden] { display: none !important; }
    .advanced { margin-top: 17px; color: var(--muted); font-size: 13px; }
    .advanced summary { cursor: pointer; width: fit-content; }
    .advanced .smart-actions { margin-top: 13px; }
    .endpoint-current { padding: 7px 11px; border-radius: 8px; border: 1px solid #6f58a0; background: #2b2343; color: #e9dfff; font-size: 13px; font-weight: 700; }
    .endpoint-strategies { display: grid; grid-template-columns: repeat(2,minmax(0,1fr)); gap: 9px; margin-top: 20px; }
    .endpoint-strategy { display: grid; grid-template-columns: minmax(0,1fr) auto; align-items: start; gap: 4px 10px; text-align: left; }
    .endpoint-strategy small { grid-column: 1; color: #b4bdce; font-weight: 500; }
    .endpoint-strategy[aria-pressed="true"], .endpoint-strategy[aria-pressed="true"]:hover:not(:disabled) { background: #403066; border-color: #bc9cff; color: #faf5ff; box-shadow: inset 0 0 0 1px #bc9cff; }
    .endpoint-strategy[aria-pressed="true"] small { color: #efdeff; }
    .endpoint-strategy[aria-pressed="true"]::after { grid-row: 1; grid-column: 2; content: "✓"; color: #e5d2ff; }
    .endpoint-manual { margin-top: 14px; }
    .endpoint-manual summary { color: #c8d2e7; cursor: pointer; font-size: 13px; width: fit-content; }
    .endpoint-control { display: grid; grid-template-columns: minmax(0,1fr) auto; gap: 9px; align-items: center; margin-top: 9px; }
    select, textarea, .pac-row input { width: 100%; min-height: 43px; border: 1px solid #3d4762; border-radius: 11px; background: var(--field); color: var(--text); padding: 9px 12px; }
    .candidate-list { display: flex; flex-wrap: wrap; gap: 7px; margin-top: 8px; }
    .candidate { display: inline-flex; flex-wrap: wrap; align-items: baseline; gap: 7px; border: 1px solid #333d55; background: #101829; color: #b4bdce; border-radius: 9px; padding: 7px 11px; font-size: 12px; overflow-wrap: anywhere; }
    .candidate-button { font-family: inherit; text-align: left; }
    .candidate-button:hover:not(:disabled) { border-color: var(--violet-pale); color: var(--text); }
    .candidate-button:focus-visible { outline: 2px solid var(--violet-pale); outline-offset: 2px; }
    .candidate.current { border-color: #92df80; color: #d1ffb2; background: #20342a; }
    .candidate.secondary-route { border-color: #84a9eb; color: #d7e7ff; background: #202e48; }
    .candidate.failed { border-color: #754257; }
    .candidate-role { font-size: 11px; font-weight: 700; }
    .candidate-speed { color: var(--mint); font-size: 10px; font-weight: 750; white-space: nowrap; }
    .candidate-failure { color: #ff839b; font-size: 17px; font-weight: 800; line-height: .8; }
    .heal-bar { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin-top: 19px; padding-top: 20px; border-top: 1px solid var(--line); }
    .toggle-label { display: inline-flex; align-items: center; gap: 8px; font-weight: 640; }
    .heal-state { color: var(--muted); font-size: 13px; flex: 1 1 255px; overflow-wrap: anywhere; }
    .section-bar { display: flex; align-items: center; justify-content: space-between; gap: 14px; flex-wrap: wrap; }
    .table-wrap { overflow-x: auto; margin-top: 20px; border: 1px solid var(--line); border-radius: 12px; }
    table { width: 100%; border-collapse: collapse; min-width: 680px; }
    th,td { padding: 14px; border-bottom: 1px solid #2a3146; text-align: left; white-space: normal; }
    th { font-size: 12px; color: var(--muted); font-weight: 680; background: #11182a; white-space: nowrap; }
    .sort-header { display: inline-flex; align-items: center; gap: 6px; min-height: 24px; padding: 0; border: 0; background: transparent; color: inherit; font: inherit; cursor: pointer; text-decoration: underline dotted transparent; text-underline-offset: 4px; }
    .sort-header:hover { color: var(--text); text-decoration-color: currentColor; }
    .sort-header:focus-visible { outline: 2px solid var(--violet); outline-offset: 3px; border-radius: 3px; }
    .sort-indicator { color: #8993aa; font-size: 11px; }
    .sort-header[aria-pressed="true"] .sort-indicator { color: var(--violet-pale); }
    tbody tr:last-child td { border-bottom: 0; }
    .health { display: inline-flex; align-items: flex-start; gap: 8px; overflow-wrap: anywhere; }
    .health .dot { width: 8px; height: 8px; margin-top: 5px; }
    .health.ok .dot { background: var(--mint); }
    .health.failed .dot { background: #ff839b; }
    .smart-grid { display: grid; grid-template-columns: repeat(3,minmax(0,1fr)); gap: 14px; margin-top: 20px; }
    .field { min-width: 0; }
    .field label { display: block; margin-bottom: 8px; font-size: 13px; font-weight: 700; }
    textarea { min-height: 132px; resize: vertical; line-height: 1.55; }
    .smart-actions, .pac-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-top: 18px; }
    .pac-row input { max-width: 380px; }
    .hint { color: var(--muted); font-size: 13px; line-height: 1.6; max-width: 860px; margin: 12px 0 0; }
    .server-groups { display: grid; gap: 15px; margin-top: 19px; }
    .server-group h3 { font-size: 13px; color: var(--violet-pale); margin-bottom: 8px; }
    .server-group .chips { display: flex; flex-wrap: wrap; gap: 6px; }
    .policy-view { margin: 16px 0; padding: 14px; border: 1px solid var(--line); border-radius: 12px; }
    .policy-view summary { cursor: pointer; font-weight: 700; }
    .policy-view .table-wrap { max-height: 300px; margin-top: 10px; overflow: auto; }
    .policy-view table { min-width: 460px; font-size: 13px; }
    .policy-view th { position: sticky; top: 0; }
    .policy-view td { padding: 9px 14px; white-space: pre-line; overflow-wrap: anywhere; vertical-align: top; }
    .notice { min-height: 22px; margin-top: 13px; font-size: 13px; color: var(--muted); overflow-wrap: anywhere; }
    .notice.error { color: #ffa1ac; }
    .connection-indicator { padding: 5px 10px; border: 1px solid var(--line); border-radius: 8px; color: var(--muted); font-size: 13px; font-weight: 650; }
    .connection-indicator.active { color: var(--mint); }
    .mode-button[aria-pressed="true"], .mode-button[aria-pressed="true"]:hover:not(:disabled) { background: #403066; border-color: #bc9cff; color: #faf5ff; }
    .mode-button[aria-pressed="true"]::after { content: " ✓"; }
    #cli-auto-update[aria-pressed="true"] { border-color: #75d9b0; color: #b5fa89; }
    .hosts-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin-top: 19px; }
    .host-badge { color: var(--violet-pale); font-size: 12px; font-weight: 670; }
    .output { padding: 17px; white-space: pre-wrap; overflow: auto; max-height: 370px; border: 1px solid #3a4560; border-radius: 12px; background: #0a101e; color: #c3d3ea; font-size: 12px; line-height: 1.65; }
    .hosts-notes { font-size: 12px; color: var(--muted); margin-top: 9px; }
    .hosts-records { display: grid; gap: 12px; margin-top: 18px; }
    .host-plan { border: 1px solid #333d55; border-radius: 13px; background: #101829; overflow: hidden; }
    .host-plan-head { display: flex; justify-content: space-between; gap: 12px; align-items: center; padding: 12px 14px; background: #151e33; color: var(--text); font-weight: 700; }
    .host-plan-head small { color: var(--muted); font-weight: 500; }
    .host-record { display: grid; grid-template-columns: minmax(0, 1fr) minmax(130px, .55fr) auto; gap: 10px; align-items: center; padding: 10px 14px; border-top: 1px solid #2a3146; font-size: 13px; }
    .host-record-domain { color: var(--text); overflow-wrap: anywhere; }
    .host-record-ip { color: var(--violet-pale); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    .host-record-state { color: var(--mint); font-size: 12px; font-weight: 650; }
    .host-record-state.muted { color: var(--muted); }
    .hosts-raw { margin-top: 12px; color: var(--muted); font-size: 12px; }
    .hosts-raw summary { cursor: pointer; }

    @media (max-width: 950px) { .facts { grid-template-columns: repeat(2,minmax(0,1fr)); } .smart-grid { grid-template-columns: 1fr; } }
    @media (max-width: 700px) {
      .shell { grid-template-columns: 1fr; }
      aside { height: auto; position: static; padding: 15px 19px; }
      nav { display: flex; overflow-x: auto; margin-top: 14px; padding-bottom: 4px; }
      nav a { white-space: nowrap; }
      header { min-height: 78px; padding: 18px; }
      section { margin: 0 14px 14px; padding: 19px; }
      .endpoint-control { grid-template-columns: 1fr; }
      .mode-tab { min-width: 0; flex: 1; padding: 12px 9px; }
    }
    @media (max-width: 430px) { .facts { grid-template-columns: 1fr; } h1 { font-size: 22px; } .mode-tabs { gap: 5px; } }
    @media (prefers-reduced-motion: reduce) { html { scroll-behavior: auto; } button { transition: none; } }

    /* Shared dashboard surfaces, controls and connection guidance. */
    [hidden] { display: none !important; }
    .shell { grid-template-columns: 218px minmax(0, 1fr); }
    aside { padding: 30px 18px; }
    nav { margin-top: 32px; gap: 4px; }
    nav a { padding: 9px 12px; border-radius: var(--control-radius); font-size: 13px; }
    nav a[aria-current="location"] { background: var(--selected); color: var(--violet-pale); }
    header { min-height: 94px; max-width: 1500px; padding: 22px clamp(18px,3.3vw,40px); }
    .page-heading p { color: var(--muted); margin: 4px 0 0; font-size: 13px; }
    h1 { font-size: clamp(23px,2.5vw,29px); font-weight: 740; letter-spacing: -.04em; }
    h2 { font-size: 18px; font-weight: 690; }
    section { margin: 0 clamp(16px,3.3vw,40px) 16px; padding: clamp(18px,2.1vw,28px); background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); box-shadow: none; }
    main { max-width: 1500px; width: 100%; min-width: 0; }
    section,.update-panel,.table-wrap { min-width: 0; max-width: 100%; }
    input[type="number"] { width: 7em; max-width: 100%; }
    .facts { gap: 9px; margin-top: 18px; }
    .fact,.update-panel,.policy-view,.host-plan,.candidate,.table-wrap { border-color: var(--line); background: var(--field); border-radius: 11px; }
    .fact { padding: 12px 14px; }
    .fact .label { margin-bottom: 5px; font-size: 12px; }
    .value { font-weight: 620; }
    .update-panel { padding: 16px; margin-top: 14px; }
    button:not(.sort-header):not(.mode-tab):not(.toggle-control):not(.candidate-button) { border-radius: var(--control-radius); min-height: 37px; padding: 8px 13px; font-size: 13px; font-weight: 620; line-height: 1.3; }
    button:not(.sort-header):not(.mode-tab):not(.toggle-control):not(.candidate-button):not(.primary):not(.danger) { color: var(--text); background: var(--surface); border: 1px solid var(--line); }
    button:not(.sort-header):not(.mode-tab):not(.toggle-control):not(.candidate-button):not(.primary):not(.danger):hover:not(:disabled) { background: var(--hover); border-color: #59607b; }
    .primary { color: #142219; background: var(--mint); border: 1px solid var(--mint); }
    .primary:hover:not(:disabled) { background: #d0f5bf; border-color: #d0f5bf; }
    .danger { background: var(--danger-bg); border: 1px solid #633f53; color: #ffc0ce; }
    .danger:hover:not(:disabled) { background: #422b3b; }
    .icon-button { width: 37px; padding: 0 !important; }
    button:disabled { opacity: .55; cursor: not-allowed; }
    .mode-button[aria-pressed="true"], .endpoint-strategy[aria-pressed="true"] { background: var(--selected) !important; color: var(--violet-pale) !important; border-color: var(--violet) !important; box-shadow: none; }
    select,textarea,input:not([type="checkbox"]):not([type="radio"]) { min-height: 37px; padding: 8px 10px; font-size: 13px; border: 1px solid var(--line); border-radius: var(--control-radius); background: var(--field); color: var(--text); }
    textarea { min-height: 132px; }
    select { max-width: 100%; }
    input[type="checkbox"], input[type="radio"] { accent-color: var(--violet); }
    .notice { font-size: 13px; line-height: 1.5; margin-top: 10px; }
    .notice:empty { min-height: 0; margin-top: 0; }
    .hint { color: var(--muted); font-size: 12px; line-height: 1.55; }
    .smart-actions,.pac-row { margin-top: 14px; gap: 9px; }
    .section-bar { gap: 12px; }
    .header-actions { gap: 7px; }
    .table-wrap { margin-top: 16px; }
    th { background: var(--surface); }
    th,td { padding: 11px 12px; border-color: var(--line); }
    tbody tr:hover { background: #202432; }
    .candidate { background: var(--field); border-color: var(--line); }
    .candidate.current { background: var(--success-bg); border-color: #6ca67a; color: #d4f4c6; }
    .candidate.secondary-route { background: #202a3c; border-color: #60799d; }
    .candidate.failed { border-color: #805063; }
    .output { background: var(--field); border-color: var(--line); }
    .host-plan-head { background: var(--surface); }
    .host-record { border-color: var(--line); }
    .connection-indicator,.endpoint-current { background: var(--surface); border: 1px solid var(--line); padding: 5px 9px; border-radius: 7px; font-size: 12px; font-weight: 550; color: var(--muted); }
    .connection-indicator.active { color: var(--mint); }
    .mini-label { color: var(--muted); display: block; font-size: 11px; font-weight: 620; letter-spacing: .015em; }
    .cli-update-card { padding: 16px; }
    .cli-update-heading,.cli-update-content { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
    .cli-update-heading { padding-bottom: 12px; border-bottom: 1px solid var(--line); }
    .cli-update-title strong { display: flex; align-items: center; gap: 9px; font-size: 15px; }
    .version-tag { font-family: ui-monospace,SFMono-Regular,Menlo,monospace; font-size: 11px; font-weight: 550; padding: 3px 7px; border: 1px solid var(--line); border-radius: 6px; color: var(--muted); background: var(--surface); }
    .cli-update-content { padding-top: 13px; }
    .cli-update-copy { flex: 1 1 250px; min-width: 0; }
    .cli-update-copy .notice { color: var(--text); margin: 0; font-weight: 580; min-height: 0; }
    .cli-update-copy .notice[data-tone="ok"] { color: var(--mint); }
    .cli-update-copy .notice[data-tone="pending"] { color: var(--violet-pale); }
    .cli-update-copy .notice[data-tone="error"] { color: #ffadbc; }
    .cli-update-copy .hint { margin-top: 4px; }
    .cli-update-actions { flex: 0 0 auto; }
    .toggle-control { display: inline-flex; align-items: center; gap: 8px; color: var(--muted); background: transparent; border: 0; padding: 5px 0 5px 5px; min-height: 32px; font-size: 12px; font-weight: 600; border-radius: 6px; }
    #cli-auto-update[aria-pressed="true"] { color: var(--text); }
    .toggle-track { position: relative; display: inline-block; width: 34px; height: 19px; border-radius: 14px; background: #434a5e; flex: 0 0 auto; transition: background .16s; }
    .toggle-track::after { content: ""; position: absolute; width: 13px; height: 13px; border-radius: 50%; top: 3px; left: 3px; background: #eef0f6; transition: transform .16s; }
    .toggle-control[aria-pressed="true"] .toggle-track { background: #75b88b; }
    .toggle-control[aria-pressed="true"] .toggle-track::after { transform: translateX(15px); background: #11251a; }
    .recommendation { display: flex; align-items: flex-start; gap: 12px; background: #1c2825; border: 1px solid #3c5a47; border-radius: 11px; padding: 15px; margin-top: 20px; }
    .recommendation-mark { color: var(--mint); font-size: 20px; line-height: 1.3; }
    .recommendation-body { flex: 1 1 0; min-width: 0; }
    .recommendation-body .mini-label { color: #aac8a4; font-size: 11px; }
    .recommendation-body strong { display: block; font-size: 17px; letter-spacing: -.02em; margin-top: 2px; color: #d8f1cc; }
    .recommendation-body p { margin: 4px 0 0; font-size: 13px; color: #b9cabc; max-width: 650px; }
    .recommendation-state { color: #b9cabc; font-size: 11px; white-space: nowrap; padding-top: 3px; }
    .recommendation.is-active .recommendation-state { color: var(--mint); }
    .recommendation.is-active .recommendation-state::before { content: "✓ "; }
    .control-heading { display: flex; align-items: flex-start; gap: 10px; margin-top: 22px; }
    .control-heading strong { font-size: 14px; font-weight: 650; }
    .control-heading p { color: var(--muted); font-size: 12px; margin: 2px 0 0; }
    .step-number { display: inline-grid; width: 23px; height: 23px; place-items: center; border-radius: 6px; border: 1px solid var(--line); background: var(--surface); color: var(--violet-pale); font-weight: 700; font-size: 12px; flex: 0 0 auto; }
    .connection-tabs { display: grid; grid-template-columns: repeat(5,minmax(0,1fr)); margin-top: 12px; gap: 8px; }
    .connection-tabs .mode-tab { position: relative; display: flex; flex-direction: column; align-items: flex-start; gap: 6px; min-width: 0; min-height: 100px; padding: 13px 11px; background: var(--field); border: 1px solid var(--line); border-radius: 10px; text-align: left; box-shadow: none; }
    .connection-tabs .mode-tab:hover:not(:disabled) { background: var(--surface); border-color: #646d88; }
    .connection-tabs .mode-tab.active { background: var(--selected); border-color: var(--violet); box-shadow: inset 0 0 0 1px var(--violet); }
    .mode-name { color: var(--text); font-size: 14px; font-weight: 680; padding-right: 9px; }
    .mode-description { color: var(--muted); font-weight: 450; font-size: 12px; line-height: 1.4; overflow-wrap: anywhere; }
    .connection-tabs .mode-tab.active .mode-description { color: #d0cbea; }
    .connection-tabs .mode-tab.active::after { content: ""; width: 7px; height: 7px; position: absolute; top: 13px; right: 11px; border-radius: 50%; background: var(--violet-pale); }
    .recommended-mode .mode-name { color: var(--mint); }
    .mode-main { margin-top: 12px; gap: 12px; }
    .mode-copy { max-width: none; border-left: 2px solid var(--line); padding: 2px 0 2px 11px; }
    .mode-copy strong { font-size: 12px; font-weight: 630; }
    .mode-copy span { font-size: 12px; }
    .routing-heading { border-top: 1px solid var(--line); padding-top: 18px; margin-top: 3px; }
    .routing-choice { display: flex; gap: 10px; align-items: flex-end; flex-wrap: wrap; }
    .routing-field { width: min(100%, 330px); }
    .routing-field label { margin-bottom: 4px; }
    .routing-field select { width: 100%; }
    .profile-hint { margin: 0; max-width: 710px; }
    @media (max-width: 1150px) { .connection-tabs { grid-template-columns: repeat(3,minmax(0,1fr)); } .recommendation-state { white-space: normal; max-width: 110px; } }
    @media (max-width: 980px) { .shell { grid-template-columns: minmax(0,1fr); } aside { height: auto; position: static; padding: 14px 17px; min-width: 0; border-right: 0; border-bottom: 1px solid var(--line); } nav { min-width: 0; display:flex; overflow-x:auto; margin-top:14px; padding-bottom:4px; } nav a { white-space:nowrap; flex:none; } header { padding: 16px; min-height: 76px; } section { margin: 0 12px 12px; padding: 16px; } .connection-tabs { grid-template-columns: repeat(2,minmax(0,1fr)); } .recommendation { flex-wrap: wrap; } .recommendation-body { flex: 1 1 200px; } .recommendation-state { max-width: none; white-space: normal; padding-left: 30px; } .cli-update-actions { flex-wrap: wrap; flex: 1 1 auto; } }
    @media (max-width: 520px) { header { align-items: flex-start; flex-wrap: wrap; gap: 12px; } header .header-actions { width: 100%; } .connection-tabs .mode-tab { min-height: 90px; } }
    @media (max-width: 390px) { .cli-update-actions button { flex: 1 1 auto; } .connection-tabs .mode-tab { min-height: 94px; } .routing-field { width: 100%; } .recommendation { padding: 12px; } }
    @media (prefers-reduced-motion: reduce) { .toggle-track,.toggle-track::after { transition: none; } }
    [data-page][hidden], #settings-tabs[hidden] { display: none; }
    .primary-nav a[aria-current="page"], .settings-tabs a[aria-current="page"] { color: var(--violet-pale); background: var(--selected); }
    .settings-tabs, .advanced-links { display: flex; flex-wrap: wrap; gap: 5px; }
    .settings-tabs { margin: 0 clamp(18px,3.3vw,40px) 14px; }
    .settings-tabs a, .advanced-links a { display: inline-flex; align-items: center; min-height: 36px; padding: 6px 12px; font-weight: 600; font-size: 13px; border-radius: var(--control-radius); text-decoration: none; color: var(--muted); }
    .advanced-links { margin: 0 clamp(18px,3.3vw,40px) 14px; }
    .advanced-links a { padding: 3px 9px; min-height: 30px; text-decoration: underline; text-underline-offset: 3px; }
    .quick-panel { max-width: 880px; }
    .quick-heading { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px; }
    .quick-heading h2 { font-size: clamp(21px,3vw,28px); }
    .quick-panel .status-line { margin-top: 0; }
    .quick-panel .facts { grid-template-columns: repeat(auto-fit,minmax(min(100%,164px),1fr)); }
    .quick-action { border-top: 1px solid var(--line); margin-top: 20px; padding-top: 16px; display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }
    .quick-action .hint { flex: 1 1 230px; margin: 0; }
    .quick-action #quick-setup { min-height: 42px; padding-inline: 18px; }
    #quick-notice:empty, #compare-output:empty { display: none; }
    .compare-line { display: grid; grid-template-columns: minmax(0,1fr) auto; gap: 6px 12px; padding: 10px 0; border-top: 1px solid var(--line); }
    .compare-line small { grid-column: 1 / -1; color: var(--muted); }
    .compare-line strong { font-size: 14px; }
    ${macosHistoryCss}
    ${macosGroupsCss}
    ${BEZ_STAGES_CSS}
    ${macosTailscaleSmartCss}
    #settings section { max-width:1000px; }
    #site-form,#exit-country-form { margin-top:14px; }
    #site-form > label,#exit-country-form .row > span { display:block; color:var(--muted); font-size:12px; font-weight:600; margin-bottom:5px; }
    #settings .controls { display:flex; flex-wrap:wrap; align-items:center; gap:8px; }
    #settings .controls[hidden],#exit-country-limits[hidden] {display:none;}
    #site-address { width:min(100%,380px); flex:1 1 190px; max-width:380px; }
    #site-actions { margin-top:8px; }
    #site-list { display:flex; flex-wrap:wrap; gap:6px; margin:8px 0; }
    #site-saved { border-top:1px solid var(--line); margin-top:12px; padding-top:10px; }
    #site-saved summary { cursor:pointer; font-size:13px; color:var(--muted); }
    #exit-country-form { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px 14px; }
    #exit-country-form .row { min-width:0; }
    #exit-country-limits { grid-column:1/-1; display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:14px; }
    #exit-country-form select,#exit-country-form input { width:100%; }
    #exit-country-form .hint { grid-column:1/-1; margin:0; }
    #exit-country-form button { justify-self:start; }
    #exit-country-status { color:var(--muted); font-size:13px; margin:8px 0 0; }
    @media(max-width:520px){#exit-country-form,#exit-country-limits{grid-template-columns:minmax(0,1fr);}}
    #dashboard .quick-panel, .dashboard-quality { max-width: 1140px; }
    #dashboard .quick-panel .facts { margin-top: 12px; gap: 8px; }
    #dashboard .quick-panel .fact { padding: 10px 12px; }
    #dashboard .quick-panel .quick-action { margin-top: 12px; padding-top: 12px; }
    .dashboard-quality { min-width: 0; }
    .quality-heading,.quality-chart-heading,.quality-subheading { display:flex; align-items:center; justify-content:space-between; gap:8px 16px; flex-wrap:wrap; }
    .quality-heading h2 { font-size:clamp(20px,2.2vw,27px); }
    .quality-heading p,.quality-chart-heading > span,.quality-subheading > span,.quality-footnote { margin:4px 0 0; color:var(--muted); font-size:12px; overflow-wrap:anywhere; }
    .quality-chart-heading { margin:16px 0 10px; }
    .quality-chart-heading > span { color:var(--text); font-weight:600; }
    .quality-segment { border:1px solid var(--line); display:inline-flex; max-width:100%; flex-wrap:wrap; gap:2px; padding:3px; margin:0; border-radius:9px; background:var(--field); }
    .quality-segment label { display:inline-flex; position:relative; cursor:pointer; }
    .quality-segment label input,.sr-quality { position:absolute; width:1px; height:1px; padding:0; margin:-1px; clip-path:inset(50%); overflow:hidden; }
    .quality-segment label span { border-radius:6px; padding:5px 12px; font-size:12px; line-height:1.4; font-weight:600; color:var(--muted); }
    .quality-segment input:checked + span { background:var(--selected); color:var(--violet-pale); }
    .quality-segment input:focus-visible + span { outline:2px solid var(--violet); outline-offset:1px; }
    #dashboard-groups:not(:has(input,select)) { display:none; }
    #dashboard-groups select { width:auto;max-width:min(210px,60vw); padding:3px 8px; min-height:28px; font-size:12px; }
    .quality-segment label span { overflow-wrap:anywhere; max-width:200px; }
    .quality-plots { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px; }
    .quality-plots .history-plot { background:var(--field); height:100%; padding:13px 15px 7px; }
    .quality-plots .history-plot svg { height:clamp(112px,13vw,158px); margin-top:4px; }
    .quality-plot-value { display:block; font-size:clamp(21px,2.7vw,31px); font-weight:680; letter-spacing:-.045em; font-variant-numeric:tabular-nums; }
    .quality-plot-value small { font-size:12px; font-weight:560; color:var(--muted); letter-spacing:normal; }
    .quality-plots .history-plot-title { margin-bottom:5px; font-weight:600; }
    .quality-plots .history-plot-empty { min-height:106px; }
    .quality-analysis { display:grid; grid-template-columns:minmax(0,1.7fr) minmax(0,1fr); gap:14px; margin-top:18px; align-items:start; }
    .quality-subheading { margin-bottom:5px; }
    .quality-subheading h3 { font-size:15px; font-weight:650; margin:0; }
    .quality-comparison { min-width:0; }
    .quality-table { width:100%; min-width:0; table-layout:fixed; background:transparent; }
    .quality-table th { background:transparent; color:var(--muted); font-size:11px; font-weight:500; }
    .quality-table th,.quality-table td { padding:8px 6px; overflow-wrap:anywhere; white-space:normal; }
    .quality-table th:first-child { width:37%; }
    .quality-table th:first-child,.quality-table td:first-child { padding-left:0; }
    .quality-table .history-role { display:block; margin-top:2px; }
    .quality-footnote { font-size:10px; line-height:1.45; }
    .quality-decision { height:fit-content; background:var(--field); }
    .quality-details-link { display:inline-block; margin-top:15px; color:var(--violet-pale); font-size:12px; }
    @media(min-width:1150px) {
      #dashboard .quick-panel { display:grid; grid-template-columns:minmax(0,1fr) minmax(175px,.36fr); gap:10px 18px; }
      #dashboard .quick-heading { grid-column:1/-1; }
      #dashboard .quick-panel .facts { margin:0; }
      #dashboard .quick-panel .quick-action { gap:5px; align-content:center; justify-content:flex-start; padding:0; margin:0; border:0; }
      #dashboard .quick-action .hint { flex-basis:100%; font-size:11px; }
      #dashboard .quick-panel #quick-notice { grid-column:1/-1; }
      .dashboard-quality { display:grid; grid-template-columns:minmax(0,1.85fr) minmax(245px,1fr); gap:0 16px; align-items:start; }
      .quality-heading,.quality-chart-heading,.quality-details-link { grid-column:1/-1; }
      .quality-plots { grid-column:1; }
      .quality-analysis { display:contents; }
      .quality-comparison { grid-column:2; grid-row:3 / span 2; }
      .quality-decision { grid-column:1; margin-top:10px; }
      .quality-plots .history-plot svg { height:auto; }
      .quality-table th { font-size:10px; }
      .quality-table td { padding:8px 5px; }
    }
    @media (max-width:700px) {
      .quality-analysis { grid-template-columns:minmax(0,1fr); }
      .quality-plots { gap:8px; }
      .quality-plots .history-plot { padding:9px 9px 4px; }
      .quality-plots .history-plot-title small { font-size:9px; }
    }
    @media (max-width:560px) { .quality-plots { grid-template-columns:minmax(0,1fr); } .quality-plots .history-plot svg { height:122px; } }

  </style>
</head>
<body>
<div class="shell">
  <aside>
    <div><a href="/" style="color:inherit;text-decoration:none"><div class="brand">BEZ</div></a><div class="local">Дополнительные настройки</div></div>
    <nav class="primary-nav" aria-label="Разделы Bez"><a id="dashboard-link" href="#dashboard" aria-current="page">Дашборд</a><a id="settings-link" href="#settings">Настройки</a></nav>
  </aside>
  <main>
    <header>
      <div class="page-heading"><h1 id="page-title">Дашборд</h1></div>
    </header>
    ${BEZ_SUPPORT_BANNER_HTML}
    <div id="settings-tabs" class="settings-tabs" aria-label="Разделы настроек" role="navigation" hidden><a id="basic-link" href="#settings">Обычные</a><a id="advanced-link" href="#advanced">Расширенные</a></div>
    <div id="dashboard" data-page>
    <section id="status" class="quick-panel">
      <div class="quick-heading"><h2>Подключение</h2><div class="status-line" role="status"><span class="dot" id="status-dot"></span><span id="status-text">Загрузка…</span></div></div>
      ${BEZ_STAGES_HTML}
      <div class="facts">
        <div class="fact"><span class="label">Профиль</span><span class="value" id="fact-profile">—</span></div>
        <div class="fact"><span class="label">Активное подключение</span><span class="value" id="fact-scope">—</span></div>
        <div class="fact"><span class="label">Основной маршрут</span><span class="value" id="fact-endpoint">—</span></div>
      </div>
      <div class="quick-action"><button class="primary" id="quick-setup" type="button" disabled>Сделать хорошо</button><p id="quick-hint" class="hint">Читаем состояние подключения…</p></div>
      <p class="notice" id="quick-notice" role="status"></p>
    </section>
    <section id="dashboard-quality" class="dashboard-quality">
  <div class="quality-heading"><div><h2>Качество подключения</h2><p id="dashboard-chart-context">Читаем историю текущей сети…</p></div>
    <fieldset class="quality-segment" id="dashboard-groups"><legend class="sr-quality">Группа маршрутов</legend></fieldset>
  </div>
  <div class="quality-chart-heading"><span id="dashboard-chart-route"></span><fieldset class="quality-segment"><legend class="sr-quality">Период графиков</legend>
    <label><input type="radio" name="dashboard-period" value="6" checked><span>6 ч</span></label><label><input type="radio" name="dashboard-period" value="24"><span>24 ч</span></label>
  </fieldset></div>
  <div class="quality-plots"><div id="dashboard-ping"></div><div id="dashboard-speed"></div></div>
  <div class="quality-analysis"><div class="quality-comparison">
    <div class="quality-subheading"><h3>Сравнение маршрутов</h3><span id="dashboard-route-count"></span></div>
    <table class="quality-table"><thead><tr><th scope="col">Маршрут</th><th scope="col">Задержка ↓</th><th scope="col">Скорость ↑</th></tr></thead><tbody id="dashboard-routes"></tbody></table>
    <p class="quality-footnote">Полосы показывают взвешенные медианы. Метки отражают разброс задержки (P90) и скорости (P25).</p>
  </div><div class="history-decision quality-decision" id="dashboard-decision" aria-live="polite"></div></div>
  <a class="quality-details-link" href="#route-history-ranking">Вся история маршрутов ↗</a>
</section>
    </div>
    <div id="settings" data-page hidden>
    ${macosSiteRulesHtml}
    ${macosCountryHtml}
    ${macosGroupsHtml}
    ${macosTailscaleSmartHtml}
    </div>
    <div id="advanced" data-page hidden>
    <div class="advanced-links" role="navigation" aria-label="Расширенные настройки"><a href="#support-settings">Поддержка</a><a href="#profiles">Подключение</a><a href="#app-updates">Обновления</a><a href="#connection-tools">Соединение</a><a href="#networks">Сетевые подключения</a><a href="#endpoints">Маршруты</a><a href="#diagnostics">История</a><a href="#smart">Правила</a><a href="#hosts">Hosts</a></div>
    ${BEZ_SUPPORT_HTML}
    ${BEZ_BROWSER_RECOVERY_HTML}
    ${BEZ_WSL_HTML}
    <section id="profiles">
      <div class="section-bar">
        <h2>Подключение и маршрутизация</h2>
        <span class="connection-indicator" role="status"><span id="active-proxy">—</span></span>
      </div>
      <div class="recommendation" id="mode-recommendation" aria-live="polite">
        <div class="recommendation-mark" aria-hidden="true">✦</div>
        <div class="recommendation-body"><div class="mini-label">Рекомендуем для повседневного использования</div><strong>Smart + Smart DNS</strong><p>Нужные сайты открываются через Bez без ручной настройки прокси в приложениях. Остальные соединения идут напрямую по правилам Smart.</p></div>
        <span class="recommendation-state" id="mode-recommendation-state">Выберите оба режима ниже</span>
      </div>
      <div class="control-heading"><span class="step-number">1</span><div><strong>Способ подключения</strong><p>Как приложения подключаются к Bez</p></div></div>
      <div class="mode-tabs connection-tabs" role="tablist" aria-label="Способ подключения">
        <button class="mode-tab" data-connection="off" role="tab" aria-selected="false"><span class="mode-name">Off</span><span class="mode-description">Без подключения Bez</span></button>
        <button class="mode-tab" id="mode-local" data-scope="local" data-connection="local" role="tab" aria-selected="false"><span class="mode-name">Local</span><span class="mode-description">Только приложения с настроенным HTTP/SOCKS</span></button>
        <button class="mode-tab" id="mode-global" data-scope="global" data-connection="global" role="tab" aria-selected="false"><span class="mode-name">Global</span><span class="mode-description">Системный прокси для поддерживающих его приложений</span></button>
        <button class="mode-tab" id="mode-vpn" data-connection="vpn" role="tab" aria-selected="false"><span class="mode-name">VPN</span><span class="mode-description">Сетевой туннель для приложений</span></button>
        <button class="mode-tab recommended-mode" data-connection="smart-dns" role="tab" aria-selected="false"><span class="mode-name">Smart DNS</span><span class="mode-description">Выбранные домены через Bez, без системного прокси</span></button>
        <button class="mode-tab" id="mode-update" role="tab" aria-selected="false" hidden>Update</button>
      </div>
      <div class="mode-main" id="mode-main">
        <div class="mode-copy"><strong id="mode-summary">Режим пока не определён</strong><span id="mode-help">Выберите подключение и профиль маршрутизации.</span></div>
        <div class="control-heading routing-heading"><span class="step-number">2</span><div><strong>Профиль маршрутизации</strong><p>Какой трафик отправлять через удалённые серверы</p></div></div>
        <div class="routing-choice">
          <div class="routing-field"><label for="routing-profile" class="mini-label">Профиль</label>
          <select id="routing-profile" aria-describedby="routing-profile-help">
            <option value="smart">Smart · выборочно</option>
            <option value="all">Full · весь поддерживаемый трафик</option>
            <option value="ru">Except RU · кроме России</option>
            <option value="custom">Custom · свои правила</option>
          </select></div>
          <button class="secondary" id="config-update">Обновить правила</button>
        </div>
        <p class="hint profile-hint" id="routing-profile-help">Smart: проксируются только направления из правил Bez. Smart DNS не заменяет полноценный VPN-туннель.</p>
      </div>
      <div class="notice" id="connection-notice" role="status"></div>
      <div class="update-panel vpn-inline" id="vpn-inline" hidden>
        <div class="section-bar"><strong>VPN-туннель</strong><div class="header-actions"><button class="secondary" id="vpn-refresh">Обновить статус</button><button class="primary" id="vpn-on">Включить VPN</button><button class="secondary" id="vpn-switch" hidden>Сменить движок</button><button class="danger" id="vpn-off">Выключить VPN</button></div></div>
        <p class="hint">Трафик, попавший в туннель, обрабатывается по правилам выбранного профиля.</p>
        <div class="status-line"><span class="dot" id="vpn-dot"></span><span id="vpn-text">Загрузка…</span></div>
        <div class="notice" id="vpn-notice" role="status"></div>
      </div>
      <div class="update-panel" id="update-panel" hidden>
        <strong>Обновление конфигурации Bez</strong>
        <div class="notice" id="update-notice" role="status">Проверяем состояние обновления…</div>
        <p class="hint">Обновление сохраняет профиль и может ненадолго прервать работу прокси.</p>
        <div class="smart-actions"><button class="primary" id="update-apply">Обновить конфигурацию</button><button class="secondary" id="update-check">Проверить состояние</button><button class="secondary" id="update-back">К настройкам подключения</button></div>
      </div>
      <div class="heal-bar" id="proxy-mode-controls">
        <span class="toggle-label">Тип системного прокси</span>
        <button class="profile-button mode-button" id="proxy-mode-http">HTTP</button>
        <button class="profile-button mode-button" id="proxy-mode-socks">SOCKS</button>
      </div>
    </section>
    <section id="app-updates"><h2>Приложение</h2>
      <div class="update-panel cli-update-card">
        <div class="cli-update-heading">
          <div class="cli-update-title"><strong>Bez <span class="version-tag" id="cli-version">—</span></strong></div>
          <button class="toggle-control" id="cli-auto-update" type="button" aria-pressed="false" aria-label="Автообновление">
            <span class="toggle-track" aria-hidden="true"></span><span id="cli-auto-update-label">Автообновление</span>
          </button>
        </div>
        <div class="cli-update-content">
          <div class="cli-update-copy"><p class="notice" id="cli-update-status" role="status">Проверяем версию…</p><p class="hint" id="cli-update-meta">Автоматическая проверка каждые 15 минут.</p></div>
          <div class="header-actions cli-update-actions"><button class="secondary" id="cli-update-check" type="button">Проверить</button><button class="primary" id="cli-update-now" type="button">Обновить сейчас <span aria-hidden="true">↗</span></button></div>
        </div>
      </div>
      <div class="smart-actions"><button class="secondary" id="refresh">Обновить статус</button><button class="danger" id="off">Остановить Xray</button></div>
    </section>
    <section id="connection-tools">
      <h2>Проверка соединения</h2>
      <p class="hint" id="connection-compare-hint">Один HTTPS-сайт через Smart DNS и SOCKS. Замер показывает время ответа. Режим подключения сохраняется.</p>
      <div class="smart-actions"><button type="button" class="secondary" id="connection-compare">Сравнить Smart DNS и SOCKS</button></div>
      <div class="notice" id="compare-notice" role="status"></div><div id="compare-output"></div>
      <details class="update-panel" id="smart-dns-health-settings">
        <summary><strong>Проверка работоспособности Smart DNS</strong></summary>
        <p class="hint">Режим без отката оставляет Smart DNS включённым даже при ошибках внешней проверки. Локальная настройка DNS проверяется всегда.</p>
        <form id="smart-dns-health-form">
          <label>Режим <select id="sdh-mode"><option value="warn">Предупреждать, не отключать</option><option value="off">Выключить проверку</option><option value="strict">Откатывать при отказе</option></select></label>
          <div class="smart-actions">
            <label>Таймаут HTTPS, с <input id="sdh-timeout" type="number" min="2" max="25" required></label>
            <label>Попытки <input id="sdh-attempts" type="number" min="1" max="3" required></label>
            <label>Пауза, с <input id="sdh-retryDelay" type="number" min="0" max="5" required></label>
            <label>Интервал, с <input id="sdh-interval" type="number" min="15" max="600" required></label>
            <label>Задержка запуска, с <input id="sdh-grace" type="number" min="0" max="10" required></label>
          </div>
          <button class="secondary" type="submit">Сохранить проверку</button>
        </form>
        <div class="notice" id="sdh-notice" role="status"></div>
      </details>
      <div class="facts">
        <div class="fact"><span class="label">Транспорт основного маршрута</span><span class="value" id="fact-transport"></span><span class="label" id="fact-extra-routes"></span></div>
        <div class="fact"><span class="label">Локальные порты для приложений</span><div id="fact-proxy"><span class="value" id="fact-http">HTTP —</span><span class="value" id="fact-socks">SOCKS —</span></div></div>
        ${BEZ_PAC_FACT_HTML}
        <div class="fact"><span class="label">VPN-туннель</span><span class="value" id="fact-vpn">—</span></div>
      </div>
      ${BEZ_PAC_WARNING_HTML}
    </section>
    ${macNetworksHtml}
    <section id="endpoints">
      <div class="section-bar">
        <h2>Endpoint</h2>
        <span class="endpoint-current" id="endpoint-current" role="status">Загрузка режима…</span>
      </div>
      <div class="endpoint-strategies" role="group" aria-label="Автоматический выбор маршрута">
        <button class="secondary endpoint-strategy" id="endpoint-auto-balanced" aria-pressed="false" hidden><span>Авто</span><small>Меньше всего ждать: задержка и скорость</small></button>
        <button class="secondary endpoint-strategy" id="endpoint-auto" aria-pressed="false"><span>Auto Ping</span><small>По задержке</small></button>
        <button class="secondary endpoint-strategy" id="endpoint-auto-speed" aria-pressed="false"><span>Auto Speed</span><small>По скорости загрузки</small></button>
      </div>
      <details class="endpoint-manual">
        <summary>Ручной выбор маршрута</summary>
        <div class="endpoint-control">
          <select id="endpoint-select" aria-label="Маршрут для ручного выбора"></select>
          <button class="secondary" id="endpoint-apply">Применить маршрут</button>
        </div>
      </details>
      <p class="hint" id="candidate-hint">Нажмите на маршрут, чтобы выбрать его вручную. × отмечает неудачную последнюю проверку; скорость — последний доступный замер.</p>
      <div class="candidate-list" id="candidate-list"></div>
      <div class="heal-bar">
        <label class="toggle-label"><input type="checkbox" id="auto-heal-toggle">Фоновая проверка маршрутов</label>
        <span class="heal-state" id="auto-heal-status">Загрузка…</span>
        <button class="secondary" id="auto-heal-run">Проверить сейчас</button>
      </div>
      <form class="smart-actions" id="auto-heal-interval-form">
        <label for="auto-heal-interval">Пауза между фоновыми прогонами, сек</label>
        <input id="auto-heal-interval" type="number" min="10" max="3600" step="1" required style="width:7em">
        <label for="auto-speed-limit">Лимит Auto Speed, МиБ/ч</label>
        <input id="auto-speed-limit" type="number" min="0" max="9007199254740991" step="1" required value="0" aria-describedby="auto-speed-budget" style="width:7em">
        <button class="secondary" type="submit">Сохранить</button>
      </form>
      <p class="hint">При паузе от 120 секунд Bez проверяет активные маршруты в середине интервала без замера скорости. При ошибке полная проверка начнётся раньше. Переключатель выше отключает обе проверки.</p>
      <p class="hint" id="auto-speed-budget" role="status">0 — без лимита.</p>
      <div class="notice" id="notice" role="status"></div>
    </section>
    <section id="diagnostics">
      <div class="section-bar"><h2>Проверка endpoint</h2><button class="primary" id="diagnostics-run">Проверить все маршруты</button></div>
      <div class="smart-actions"><label for="diagnostics-network">Физическая сеть</label><select id="diagnostics-network" style="width:auto"><option value="current">Текущая сеть</option><option value="all">Все сети</option><option value="unknown">Сеть неизвестна</option></select></div>
      ${macosHistoryHtml}
      <div class="smart-actions"><label for="diagnostics-history">История на этом устройстве</label><select id="diagnostics-history" style="width:auto;max-width:100%"><option value="latest-speed">Последний прогон со скоростью</option><option value="">Последний завершённый прогон</option></select></div>
      <p class="hint">Отдельные прогоны за 24 часа. Более ранние замеры сводятся по дням и хранятся 30 дней.</p>
      <p class="hint">Auto Speed останавливает загрузку у явно медленных узлов. Для подробной проверки выберите «Замер 4 МиБ» в строке узла.</p>
      <div class="notice" id="diagnostics-notice" role="status"></div>
      <p class="hint" id="diagnostics-snapshot"></p>
      <p class="notice error" id="diagnostics-history-error" hidden></p>
      <div class="table-wrap">
        <table id="diagnostics-table">
          <thead><tr>
            <th aria-sort="none"><button class="sort-header" type="button" data-diagnostic-sort="endpoint" aria-label="Сортировать по Endpoint" aria-pressed="false">Endpoint <span class="sort-indicator" aria-hidden="true">↕</span></button></th>
            <th aria-sort="none"><button class="sort-header" type="button" data-diagnostic-sort="group" aria-label="Сортировать по группе" aria-pressed="false">Группа <span class="sort-indicator" aria-hidden="true">↕</span></button></th>
            <th aria-sort="none"><button class="sort-header" type="button" data-diagnostic-sort="status" aria-label="Сортировать по состоянию" aria-pressed="false">Состояние <span class="sort-indicator" aria-hidden="true">↕</span></button></th>
            <th aria-sort="none"><button class="sort-header" type="button" data-diagnostic-sort="latencyMs" aria-label="Сортировать по реальной задержке" aria-pressed="false">Реальная задержка <span class="sort-indicator" aria-hidden="true">↕</span></button></th>
            <th aria-sort="none"><button class="sort-header" type="button" data-diagnostic-sort="exitIp" aria-label="Сортировать по внешнему IP" aria-pressed="false">Внешний IP <span class="sort-indicator" aria-hidden="true">↕</span></button></th>
            <th aria-sort="none"><button class="sort-header" type="button" data-diagnostic-sort="speedMbps" aria-label="Сортировать по скорости" aria-pressed="false">Скорость <span class="sort-indicator" aria-hidden="true">↕</span></button></th>
            <th aria-sort="none"><button class="sort-header" type="button" data-diagnostic-sort="checkedAt" aria-label="Сортировать по времени проверки" aria-pressed="false">Проверен <span class="sort-indicator" aria-hidden="true">↕</span></button></th>
          </tr></thead>
          <tbody id="diagnostics-body"><tr><td colspan="7">Нет данных</td></tr></tbody>
        </table>
      </div>
    </section>
    <section id="smart">
      <h2>Правила маршрутизации</h2>
      <details class="policy-view" id="server" open>
        <summary>Правила VPN Panel</summary>
        <p class="hint">Политика панели для VPN и DNS. Фактический порядок правил клиента можно посмотреть в конфигурации Xray ниже.</p>
        <div id="server-policy-groups"><div class="hint">Загрузка…</div></div>
        <button class="secondary" id="server-policy-refresh">Обновить список</button>
        <div class="notice" id="server-notice" role="status"></div>
      </details>
      <details class="policy-view" id="xray-policy">
        <summary>Конфигурация Xray</summary>
        <p class="hint">Просмотр конфигурации. Xray читает правила сверху вниз и использует первое совпадение.</p>
        <div class="notice" id="xray-policy-notice" role="status"></div>
        <div id="xray-policy-rules"></div>
      </details>
      <div id="custom-policy-editor">
      <h3>Свои правила Custom</h3>
      <p class="hint" id="custom-status" role="status">Читаем локальные правила…</p>
      <p class="hint">По одному домену в строке. <code>example.org</code> включает домен и поддомены, <code>=example.org</code> совпадает точно. В Custom свои правила идут первыми в порядке «блокировать → напрямую → через VPN».</p>
      <div class="smart-grid">
        <div class="field"><label for="block-domains">Блокировать</label><textarea id="block-domains" spellcheck="false" placeholder="ads.example.org"></textarea></div>
        <div class="field"><label for="direct-domains">Напрямую</label><textarea id="direct-domains" spellcheck="false" placeholder="example.ru"></textarea></div>
        <div class="field"><label for="proxy-domains">Через VPN</label><textarea id="proxy-domains" spellcheck="false" placeholder="chatgpt.com"></textarea></div>
      </div>
      <div class="smart-actions">
        <button class="secondary" id="smart-save">Сохранить</button>
        <button class="primary" id="smart-apply">Сохранить и применить Custom</button>
      </div>
      <p class="hint">Сохранение обновляет единые правила маршрутизации Xray. «Сохранить и применить Custom» также загружает правила в Xray.</p>
      <label class="label" for="pac-url">PAC для приложений (необязательно)</label>
      <div class="pac-row"><input id="pac-url" readonly value="http://127.0.0.1:28110/proxy.pac"><button class="secondary" id="pac-copy">Копировать PAC URL</button></div>
      <div class="notice" id="smart-notice" role="status"></div>
      </div>
    </section>
    <section id="hosts">
      <div class="section-bar"><h2>Hosts · текущие записи</h2><button class="secondary" id="hosts-reload">Перечитать</button></div>
      <p class="hint">Текущее содержимое /etc/hosts читается без администратора. При ошибке чтения показывается последняя сохранённая копия с отметкой времени.</p>
      <div class="hosts-head"><span class="host-badge" id="hosts-source">Загрузка hosts…</span><span class="host-badge" id="hosts-mode"></span></div>
      <div class="hosts-records" id="hosts-records" aria-live="polite"><div class="hint">Чтение записей /etc/hosts…</div></div>
      <details class="hosts-raw"><summary>Показать исходный файл</summary><pre class="output" id="hosts-current-output" aria-live="polite">Чтение /etc/hosts…</pre></details>
      <p class="hosts-notes">Bez меняет только свой блок в /etc/hosts. Для изменений нужна разовая настройка системного помощника.</p>
      <div class="smart-actions">
        <button class="secondary" id="hosts-refresh">Обновить текущий блок Bez</button>
        <button class="secondary" id="hosts-vpn2">Выбрать vpn2</button>
        <button class="secondary" id="hosts-vusa">Выбрать vusa</button><button class="secondary" id="hosts-fin">Выбрать Финляндию</button>
        <button class="secondary" id="hosts-preview">Предпросмотр изменений</button>
        <button class="danger" id="hosts-off">Удалить блок Bez</button>
      </div>
      <div class="notice" id="hosts-notice" role="status"></div>
      <div id="hosts-preview-panel" hidden>
        <h3>Предпросмотр · в файл ещё ничего не записано</h3>
        <div class="hosts-records" id="hosts-preview-records"></div>
        <details class="hosts-raw"><summary>Показать текст планов</summary><pre class="output" id="hosts-preview-output"></pre></details>
      </div>
    </section>
    </div>
  </main>
</div>
<script>
let csrf = "__BEZ_CSRF__";
let current = null;
let updateView = false;
let updating = false;
let customStatus = "Читаем локальные правила…";
const profileNames = {smart: "Smart", all: "Full", custom: "Custom", ru: "Except RU"};
let latestEndpointChecks = new Map();
let latestEndpointChecksKey = "";
let profilePending = false;
let stopPending = false;
function setBusy(value) {
  document.querySelectorAll("button, select").forEach(function (node) {
    const stop = node.matches('#off, [data-connection="off"]');
    node.disabled = value && !(stop && profilePending && !stopPending);
  });
  if (!value) document.getElementById("update-apply").disabled = updating;
  applyDesktopCapabilities(undefined, value);
}
function notice(message, error) {
  const node = document.getElementById("notice");
  node.textContent = message || "";
  node.classList.toggle("error", Boolean(error));
}
function sectionNotice(id, message, error) {
  const node = document.getElementById(id);
  node.textContent = message || "";
  node.classList.toggle("error", Boolean(error));
}
${macosDesktopBrowserSupport()}
${BEZ_CONFIRMATION_JS}
${BEZ_PLATFORM_UI_JS}
async function request(path, body) {
  const action = desktopActionForRequest(path, body);
  if (action) return desktopLegacyResponse(path, await request("/api/v1/actions", action));
  for (let attempt = 0; attempt < 2; attempt++) {
    const options = body === undefined ? {} : {method: "POST", headers: {"Content-Type": "application/json", "X-Bez-CSRF": csrf}, body: JSON.stringify(body)};
    const response = await fetch(path, options);
    const data = await response.json();
    // A rejected CSRF token means dispatch never started. Refresh only that
    // session error; a failed or interrupted action must never be replayed.
    if (body !== undefined && attempt === 0 && response.status === 403 && data.code === "csrf_mismatch") {
      const sessionResponse = await fetch("/api/v1/session", {cache: "no-store", credentials: "same-origin"});
      const session = await sessionResponse.json();
      if (!sessionResponse.ok || typeof session.csrfToken !== "string" || !session.csrfToken) {
        throw new Error("Не удалось обновить сессию Bez. Перезагрузите страницу.");
      }
      csrf = session.csrfToken;
      continue;
    }
    if (bezConfirmable(path,body,response,data)) {
      if (await bezConfirmWarning(data)) return request(path,{...body,confirmation:data.confirmation});
      throw new Error("Действие отменено, прежние настройки сохранены.");
    }
    if (!response.ok) throw new Error(data.error || "Команда не выполнена");
    return data;
  }
}
function formatEndpointTransport(endpoint, tag) {
  if(tag==="bez-system")return "Системная сеть";
  const info = (endpoint.transports || {})[tag];
  return info ? String(info.network || "tcp").toUpperCase() + " / " + String(info.security || "none").toUpperCase() : "неизвестно";
}
function friendlyEndpointName(endpoint, id) {
  return endpoint?.labels?.[id] || (id === "bez-system" ? "Системный выход" : id);
}
function renderEndpointCandidates(endpoint, active) {
  const list = document.getElementById("candidate-list");
  const focusedTag = list.contains(document.activeElement) ? document.activeElement.dataset.endpoint : null;
  list.replaceChildren();
  const activeTags = active.map(function (route) { return route.tag; });
  const candidates = [...new Set([...(endpoint.mode === "manual" ? [endpoint.selected] : activeTags), ...endpoint.candidates])];
  candidates.forEach(function (tag) {
    const routes = active.filter(route => route.tag === tag);
    const pinned = endpoint.mode === "manual" && endpoint.selected === tag;
    const check = latestEndpointChecks.get(tag);
    const reachable = check
      ? (typeof check.reachable === "boolean" ? check.reachable : typeof check.ok === "boolean" ? check.ok : check.error ? false : null)
      : null;
    const speed = check && typeof check.speedMbps === "number" && Number.isFinite(check.speedMbps) ? check.speedMbps : null;
    const latency = check && typeof check.latencyMs === "number" ? check.latencyMs : null;
    const node = document.createElement("button");
    node.type = "button";
    node.className = "candidate candidate-button";
    node.dataset.endpoint = tag;
    node.setAttribute("aria-pressed", String(pinned));
    if (pinned || routes.some(route => route.primary)) node.classList.add("current");
    else if (routes.length) node.classList.add("secondary-route");
    if (reachable === false) node.classList.add("failed");

    const name = document.createElement("span");
    name.textContent = friendlyEndpointName(endpoint, tag);
    if (name.textContent !== tag) name.title = tag;
    node.disabled = tag === "bez-system";
    node.appendChild(name);
    const roles = pinned ? ["Закреплён"] : [...new Set(routes.map(route => route.role))];
    if (roles.length) {
      const label = document.createElement("span");
      label.className = "candidate-role";
      label.textContent = (routes.length && !routes.some(route => route.primary) ? "Отдельный · " : "") + roles.join(" · ");
      if (routes.length) label.textContent += " · активен";
      node.appendChild(label);
    }
    if (reachable === false) {
      const failure = document.createElement("span");
      failure.className = "candidate-failure";
      failure.setAttribute("aria-hidden", "true");
      failure.textContent = "×";
      node.appendChild(failure);
    }
    if (speed !== null) {
      const speedLabel = document.createElement("span");
      speedLabel.className = "candidate-speed";
      speedLabel.textContent = speed.toLocaleString("ru-RU", {maximumFractionDigits: 1}) + " Мбит/с";
      node.appendChild(speedLabel);
    }
    if (latency !== null) {
      const latencyLabel = document.createElement("span");
      latencyLabel.className = "candidate-speed";
      latencyLabel.textContent = latency + " мс";
      node.appendChild(latencyLabel);
    }

    const details = ["Транспорт: " + formatEndpointTransport(endpoint, tag)];
    if (reachable === true) details.push("последняя проверка прошла");
    else if (reachable === false) details.push("последняя проверка не прошла");
    if (speed !== null) {
      details.push("скорость " + speed.toLocaleString("ru-RU", {maximumFractionDigits: 1}) + " Мбит/с");
      if (check.speedCheckedAt) details.push("замер скорости " + formatChecked(check.speedCheckedAt));
    }
    if (check && check.checkedAt) details.push("проверен " + formatChecked(check.checkedAt));
    node.title = details.join(" · ");
    node.setAttribute("aria-label", name.textContent + (details.length ? " · " + details.join(" · ") : ""));
    list.appendChild(node);
  });
  if (focusedTag) {
    const replacement = [...list.querySelectorAll("button[data-endpoint]")].find(button => button.dataset.endpoint === focusedTag);
    if (replacement) replacement.focus({preventScroll: true});
  }
}
function renderEndpoints(endpoint, running, actions) {
  const active = endpoint.routes || [];
  const fastest = endpoint.strategy === "maxspeed";
  const balanced = endpoint.strategy === "balanced";
  if (Array.isArray(actions)) document.getElementById("endpoint-auto-balanced").hidden = !actions.includes("endpoint-auto-balanced");
  document.getElementById("endpoint-auto-balanced").setAttribute("aria-pressed", String(endpoint.mode === "auto" && balanced));
  document.getElementById("endpoint-auto").setAttribute("aria-pressed", String(endpoint.mode === "auto" && !fastest && !balanced));
  document.getElementById("endpoint-auto-speed").setAttribute("aria-pressed", String(endpoint.mode === "auto" && fastest));
  const autoName = balanced ? "Авто" : fastest ? "Auto Speed" : "Auto Ping";
  const modeName = endpoint.mode === "manual" ? "Ручной выбор" : autoName;
  const modeStatus = (running ? "Активный режим · " : "Сохранённый режим · ") + modeName;
  const modeLabel = document.getElementById("endpoint-current");
  if (modeLabel.textContent !== modeStatus) modeLabel.textContent = modeStatus;
  document.getElementById("fact-endpoint").textContent = endpoint.primary ? friendlyEndpointName(endpoint, endpoint.primary) : (running ? "Пока не определён" : "Выключен");
  document.getElementById("fact-transport").textContent = endpoint.primary ? formatEndpointTransport(endpoint, endpoint.primary) : "";
  document.getElementById("fact-extra-routes").textContent = active.filter(route => !route.primary)
    .map(route => route.role + " — " + friendlyEndpointName(endpoint, route.tag)).join(" · ");
  const transports = endpoint.transports || {};
  const select = document.getElementById("endpoint-select");
  const editedEndpoint = select.dataset.dirty === "true" && endpoint.candidates.includes(select.value) ? select.value : null;
  select.replaceChildren();
  endpoint.candidates.forEach(function (tag) {
    const option = document.createElement("option");
    option.value = tag; option.textContent = friendlyEndpointName(endpoint, tag);
    if (option.textContent === tag && transports[tag]) option.textContent += " · " + formatEndpointTransport(endpoint, tag);
    if (editedEndpoint ? editedEndpoint === tag : endpoint.mode === "manual" && endpoint.selected === tag) option.selected = true;
    select.appendChild(option);
  });
  renderEndpointCandidates(endpoint, active);
}
${macosHistoryJs}
function renderModeGuidance(data, profileKey, connection) {
  const recommended = data.running && profileKey === "smart" && connection === "smart-dns" && Boolean(data.smartDns?.running);
  const recommendation = document.getElementById("mode-recommendation");
  recommendation.classList.toggle("is-active", recommended);
  document.getElementById("mode-recommendation-state").textContent = recommended ? "Сейчас включено" : "Выберите Smart DNS и Smart";
  const profileHelp = {
    smart: "Smart: выбранные сайты через Bez, остальные напрямую. Охват зависит от способа подключения.",
    all: "Full: весь трафик, который выбранный способ подключения передаёт Xray, направляется через прокси согласно правилам Full.",
    ru: "Except RU: российские направления идут напрямую, остальные через Bez. Охват зависит от способа подключения.",
    custom: "Custom: используйте собственные правила исключений и проксирования в разделе «Правила»."
  };
  document.getElementById("routing-profile-help").textContent = profileHelp[profileKey] || "Выберите профиль маршрутизации.";
}
${BEZ_SUPPORT_JS}
function render(data) {
  renderSupport(data.support);
  renderConnectionProblem(data.connectionCheck);
  renderExitCountry(data);
  if (activePage === "advanced") renderRouteHistory(data);
  if (activePage === "dashboard") renderDashboardQuality(data);
  if (!current) sectionNotice("quick-notice", "", false);
  const quick = document.getElementById("quick-setup");
  quick.disabled = quickBusy || changingConnection;
  document.getElementById("quick-hint").textContent = "Bez проверит подключение и восстановит его, если найдёт рабочий путь.";
  if (document.getElementById("xray-policy").open && (!current || current.routingRevision !== data.routingRevision || current.running !== data.running)) {
    refreshXrayPolicy();
  }
  current = data;
  updateLatestEndpointChecks(data.measurements);
  const running = data.running;
  document.getElementById("status-dot").classList.toggle("running", running);
  document.getElementById("status-text").textContent = running ? "Bez запущен" : "Bez выключен";
  renderPacFacts(data);
  renderWsl(bezDesktopState); renderBrowserRecovery(bezDesktopState);
  watchTransition(renderTransition(data.transition) || changingConnection);
  document.getElementById("fact-profile").textContent = (profileNames[data.profile] || data.profile) + (running ? "" : " · сохранён");
  renderEndpoints(data.endpoint, running, data.capabilities && data.capabilities.actions);
  document.getElementById("fact-http").textContent = "HTTP " + data.proxy.http;
  document.getElementById("fact-socks").textContent = "SOCKS " + data.proxy.socks;
  const activeProxy = data.activeProxy;
  const vpn = data.vpn || {};
  const vpnUnknown = vpn.running == null || vpn.readbackAvailable === false || ["unknown", "unavailable", "error"].includes(vpn.state);
  const vpnRunning = !vpnUnknown && vpn.running === true;
  const smartDns = data.smartDns;
  let connectionStatus = "Xray выключен";
  if (running) {
    if (vpnRunning) connectionStatus = "VPN-туннель включён";
    else if (activeProxy === "http" || activeProxy === "socks") connectionStatus = "Global · системный " + activeProxy.toUpperCase();
    else if (data.scope === "local") connectionStatus = "Local · прокси для приложений";
    else connectionStatus = activeProxy === "off" ? "Global · системный прокси выключен" : "Статус системного прокси неизвестен";
  }
  if (smartDns && smartDns.configured && (smartDns.running || !smartDns.perService)) {
    connectionStatus = smartDns.running ? "Smart DNS · системный DNS" : "Smart DNS · требуется проверка";
  }
  document.getElementById("fact-scope").textContent = connectionStatus;
  if (smartDns?.lastError) connectionStatus += " · Smart DNS: " + smartDns.lastError;
  const indicator = document.getElementById("active-proxy");
  if (indicator.textContent !== connectionStatus) indicator.textContent = connectionStatus;
  indicator.parentElement.classList.toggle("active", data.connection === "smart-dns" || ((!smartDns?.configured || smartDns.perService) && running && (vpnRunning || data.scope === "local" || activeProxy === "http" || activeProxy === "socks")));
  document.getElementById("fact-vpn").textContent = vpnUnknown ? "Состояние неизвестно" : vpn.installed ? (vpnRunning ? (vpn.backend === "xray" ? "Xray TUN" : "sing-box TUN") : "Выключен") : "Не установлен";
  document.getElementById("vpn-on").hidden = vpnRunning || vpnUnknown;
  document.getElementById("vpn-off").hidden = !vpnRunning && !vpnUnknown;
  const vpnSwitch = document.getElementById("vpn-switch");
  vpnSwitch.hidden = !vpnRunning || !vpn.nativeAvailable;
  vpnSwitch.textContent = vpnRunning && vpn.backend === "xray" ? "Переключить на sing-box" : "Переключить на Xray";
  for (const mode of ["http", "socks"]) {
    const button = document.getElementById("proxy-mode-" + mode);
    button.classList.toggle("active", activeProxy === mode);
    button.setAttribute("aria-pressed", activeProxy === mode ? "true" : "false");
  }
  document.getElementById("vpn-dot").classList.toggle("running", vpnRunning);
  document.getElementById("vpn-text").textContent = vpnUnknown
    ? (vpn.error ? "Не удалось проверить туннель: " + vpn.error : vpn.state === "unavailable" ? "Проверка туннеля недоступна" : "Состояние туннеля неизвестно")
    : vpn.installed ? (vpnRunning ? (vpn.backend === "xray" ? "Xray · " + vpn.interface : "sing-box → Xray") : "Туннель выключен") : "Компоненты туннеля не установлены";
  const profileKey = data.profile === "full" ? "all" : data.profile;
  document.getElementById("routing-profile").value = profileKey;
  const connection = ["http", "socks"].includes(data.connection) ? "global" : data.connection;
  document.querySelectorAll(".mode-tab[data-connection]").forEach(function (button) {
    const active = !updateView && button.dataset.connection === connection;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.getElementById("mode-update").classList.toggle("active", updateView);
  document.getElementById("mode-update").setAttribute("aria-selected", updateView ? "true" : "false");
  document.getElementById("mode-main").hidden = updateView;
  document.getElementById("vpn-inline").hidden = updateView || (connection !== "vpn" && !vpnUnknown);
  document.getElementById("proxy-mode-controls").hidden = updateView || !running || (connection !== "global" && data.scope !== "global");
  document.getElementById("update-panel").hidden = !updateView;
  renderModeGuidance(data, profileKey, connection);
  document.getElementById("mode-summary").textContent = connectionStatus;
  document.getElementById("mode-help").textContent = connection === "vpn"
    ? "Трафик устройства идёт через VPN, а режим маршрутизации выбирает правила внутри туннеля."
    : connection === "global"
      ? (activeProxy === "off" ? "Системный прокси Bez выключен."
        : activeProxy ? "Система использует прокси Bez." : "Не удалось определить состояние системного прокси.")
      : connection === "smart-dns" ? "Выбранные домены разрешаются локальным DNS и перенаправляются через Xray. Это не полный VPN для всего трафика."
      : connection === "unknown" ? "Состояние подключения неизвестно. Обновите статус или выключите туннель."
      : connection === "local" ? "HTTP и SOCKS доступны только приложениям, где они настроены вручную." : "Bez не проксирует трафик.";
  renderCustomStatus();
  applyDesktopCapabilities();
}
function diagnosticsScheduleText(schedule) {
  switch (schedule?.status) {
    case "waiting": return [
      schedule.deferredGroups > 0 ? "Не проверено групп в последнем раунде: " + schedule.deferredGroups : "",
      "Следующая фоновая проверка около " + formatChecked(schedule.nextCheckAt),
    ].filter(Boolean).join(" · ");
    case "running": return "Идёт фоновая проверка";
    case "disabled": return "Фоновые проверки выключены";
    case "paused": return "Фоновые проверки на паузе";
    case "engine-stopped": return "Фоновая проверка ждёт включения Xray";
    case "unconfigured": return "Фоновая проверка ждёт конфигурации Xray";
    case "unavailable": return "Расписание недоступно";
    default: return "";
  }
}
function renderAutoHeal(data) {
  document.getElementById("auto-heal-toggle").checked = Boolean(data.enabled);
  const interval = document.getElementById("auto-heal-interval");
  if (interval.dataset.dirty !== "true") interval.value = data.intervalSeconds;
  const limit = document.getElementById("auto-speed-limit");
  if (limit.dataset.dirty !== "true") limit.value = data.speedLimitMiBPerHour;
  const budget = data.speedBudget;
  document.getElementById("auto-speed-budget").textContent = [
    data.speedLimitMiBPerHour === 0 ? "Без лимита" : "Лимит " + data.speedLimitMiBPerHour + " МиБ/ч",
    "За последний час зарезервировано " + budget.accountedMiB + " МиБ (до 1 МиБ на попытку)",
    budget.nextSlotAt ? "Можно мерить снова после " + formatChecked(budget.nextSlotAt) : "",
    "0 — отключить лимит",
  ].filter(Boolean).join(" · ");
  const state = data.state || {};
  let message = data.enabled ? "Фоновая проверка включена" : "Фоновая проверка выключена";
  if (state.status === "manual") message = "Закреплён ручной маршрут";
  if (state.healing) message = "Ищу рабочий endpoint…";
  else if (state.status === "healthy") message = "Работает · " + (state.detail || "HTTP probe успешен");
  else if (state.status === "not-applicable") message = state.detail || "Проверочные URL не отличаются от прямого маршрута";
  else if (state.status === "switched" && state.lastSwitch) message = "Переключено: " + state.lastSwitch.from + " → " + state.lastSwitch.to;
  else if (state.status === "unavailable" || state.status === "degraded") message = state.detail || "Нет подтверждённого работоспособного маршрута";
  else if (state.status === "error") message = state.detail || "Ошибка автолечения";
  if (state.lastRollbackError) message += " · Предыдущий возврат маршрута не подтверждён (" + formatChecked(state.lastRollbackError.at) + ")";
  document.getElementById("auto-heal-status").textContent = [message, diagnosticsScheduleText(state.checkSchedule)].filter(Boolean).join(" · ");
  if (quickCheckAt && state.lastCheck && state.lastCheck >= quickCheckAt && !state.healing && !["checking", "idle"].includes(state.status)) {
    sectionNotice("quick-notice", "Последняя проверка маршрутов. " + message, ["unavailable","degraded","error"].includes(state.status));
    quickCheckAt = null;
  }
  document.getElementById("auto-heal-run").disabled = Boolean(state.healing);
}
let healPollBusy = false;
let healPollTimer = 0;
async function refreshAutoHeal() {
  if (healPollBusy) return;
  window.clearTimeout(healPollTimer);
  healPollBusy = true;
  try {
    const data = await request("/api/auto-heal");
    renderAutoHeal(data);
    if (data.state && data.state.healing && (activePage === "advanced" || quickCheckAt)) healPollTimer = window.setTimeout(refreshAutoHeal, 700);
  } catch (error) { document.getElementById("auto-heal-run").disabled = false; document.getElementById("auto-heal-status").textContent = error.message; }
  finally { healPollBusy = false; }
}
const smartDnsHealthFields = ["mode", "timeout", "attempts", "retryDelay", "interval", "grace"];
function renderSmartDnsHealth(settings) {
  for (const key of smartDnsHealthFields) document.getElementById("sdh-" + key).value = settings[key];
  document.querySelector("#smart-dns-health-form button").disabled = Boolean(settings.needsPrivileges);
  if (settings.needsPrivileges) sectionNotice("sdh-notice", "Для обновления системной части один раз выполните bez setup-privileges.", true);
}
async function refreshSmartDnsHealth() {
  try { renderSmartDnsHealth(await request("/api/smart-dns-health")); }
  catch (error) { sectionNotice("sdh-notice", error.message, true); }
}
document.getElementById("smart-dns-health-form").addEventListener("submit", async function(event) {
  event.preventDefault();
  const settings = Object.fromEntries(smartDnsHealthFields.map(key => [key, key === "mode" ? document.getElementById("sdh-" + key).value : Number(document.getElementById("sdh-" + key).value)]));
  const button = event.currentTarget.querySelector("button");
  button.disabled = true;
  try {
    renderSmartDnsHealth(await request("/api/smart-dns-health", settings));
    sectionNotice("sdh-notice", "Настройки сохранены", false);
  } catch(error) { sectionNotice("sdh-notice", error.message, true); }
  finally { button.disabled = false; }
});
let statusEpoch = 0;
let changingConnection = false;
async function refresh() {
  if (changingConnection) return;
  const epoch = statusEpoch;
  try {
    await loadDesktopCapabilities();
    const data = await request("/api/status");
    if (epoch === statusEpoch) render(data);
  }
  catch (error) { notice(error.message, true); if (!current) sectionNotice("quick-notice", error.message, true); }
}
let cliUpdateState = null;
function renderCliUpdate(data) {
  if (cliUpdateState && cliUpdateState.dashboardVersion && data.dashboardVersion &&
      cliUpdateState.dashboardVersion !== data.dashboardVersion) {
    location.reload();
    return;
  }
  cliUpdateState = data;
  const busy = ["checking", "queued", "updating"].includes(data.state);
  document.getElementById("cli-update-now").disabled = busy;
  document.getElementById("cli-update-check").disabled = busy;
  const installed = data.currentVersion ? "v" + data.currentVersion : "версия неизвестна";
  const latest = data.latestVersion ? "v" + data.latestVersion : null;
  const enabled = Boolean(data.autoUpdateEnabled);
  document.getElementById("cli-version").textContent = installed;
  const button = document.getElementById("cli-auto-update");
  button.setAttribute("aria-pressed", String(enabled));
  button.setAttribute("aria-label", "Автообновление: " + (enabled ? "включено" : "выключено"));
  document.getElementById("cli-auto-update-label").textContent = enabled ? "Автообновление вкл." : "Автообновление выкл.";
  const updateButton = document.getElementById("cli-update-now");
  updateButton.classList.toggle("primary", Boolean(data.updateAvailable));
  updateButton.classList.toggle("secondary", !data.updateAvailable);
  let message;
  if (data.state === "queued") message = "Обновление поставлено в очередь…";
  else if (data.state === "checking") message = "Проверяем новую версию…";
  else if (data.state === "updating") message = "Устанавливаем " + (latest || "обновление") + "…";
  else if (data.error) message = "Ошибка обновления: " + data.error;
  else if (data.updateAvailable) message = "Доступна новая версия " + latest + " (сейчас " + installed + ").";
  else if (data.state === "updated") message = "Bez CLI обновлён до " + installed + ".";
  else if (latest) message = "Установлена последняя версия " + installed + ".";
  else message = "Установлена версия " + installed + ". Ожидаем первую проверку.";
  if (data.updateAvailable && enabled && !busy && !data.error) message += " Автоматическая проверка каждые 15 минут.";
  else if (data.updateAvailable && !enabled && !busy) message += " Можно установить вручную.";
  document.getElementById("cli-update-status").textContent = message;
  const checked = data.checkedAt ? " · проверено " + formatChecked(data.checkedAt) : "";
  document.getElementById("cli-update-meta").textContent = (data.updateAvailable && latest ? "Доступна " + latest + " · " : "") + (checked ? checked.slice(3) + " · " : "") + "Проверка каждые 15 мин.";
  const status = document.getElementById("cli-update-status");
  status.dataset.tone = data.error ? "error" : busy ? "pending" : !data.updateAvailable && latest ? "ok" : "neutral";
}
async function refreshCliUpdate() {
  try { renderCliUpdate(await request("/api/cli-update")); }
  catch (error) {
    if (!cliUpdateState || !["queued", "updating", "checking"].includes(cliUpdateState.state)) {
      document.getElementById("cli-update-status").textContent = error.message;
    }
  }
}
document.getElementById("cli-update-now").addEventListener("click", async function () {
  this.disabled = true;
  try { renderCliUpdate(await request("/api/cli-update", {install: true})); }
  catch (error) { document.getElementById("cli-update-status").textContent = error.message; this.disabled = false; }
});
document.getElementById("cli-auto-update").addEventListener("click", async function () {
  const button = this;
  const enabled = !Boolean(cliUpdateState && cliUpdateState.autoUpdateEnabled);
  button.disabled = true;
  try { renderCliUpdate(await request("/api/cli-update", {enabled: enabled})); }
  catch (error) { document.getElementById("cli-update-status").textContent = error.message; }
  finally { button.disabled = false; }
});
document.getElementById("cli-update-check").addEventListener("click", async function () {
  const button = this;
  button.disabled = true;
  try { renderCliUpdate(await request("/api/cli-update", {check: true})); }
  catch (error) { document.getElementById("cli-update-status").textContent = error.message; }
  finally { button.disabled = Boolean(cliUpdateState && ["queued", "updating", "checking"].includes(cliUpdateState.state)); }
});
function formatChecked(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleTimeString("ru-RU", {hour: "2-digit", minute: "2-digit", second: "2-digit"});
}
const diagnosticSources = {manual: "Ручная проверка", precise: "Длинный замер", leastping: "Auto Ping", maxspeed: "Auto Speed"};
const diagnosticPhases = {preparing: "подготовка", latency: "задержка и доступность", throughput: "скорость", selection: "выбор маршрута"};
const speedReasons = {
  "latency-only": "В этом сохранённом прогоне скорость не измерялась.",
  interval: "В этом прогоне проверялись доступность и задержка. Следующий замер скорости выполняется по расписанию.",
  budget: "Достигнут часовой лимит трафика на замеры скорости.",
  "no-route": "Скорость не измерялась: проверка доступности ни на одном маршруте не прошла.",
  failed: "Проверка скорости не дала результата.",
  unknown: "В этом прогоне нет замеров скорости. Выберите прогон со скоростью в истории.",
};
let diagnosticsSort = {key: "speedMbps", direction: "desc"};
let currentDiagnostics = null;
const diagnosticSortDefaults = {speedMbps: "desc", checkedAt: "desc"};
function updateLatestEndpointChecks(results) {
  if (!results || typeof results !== "object" || Array.isArray(results)) return;
  const checks = new Map(Object.entries(results));
  const key = JSON.stringify([...checks.entries()].map(function ([tag, item]) {
    return [tag, item.reachable, item.latencyMs, item.speedMbps, item.checkedAt, item.speedCheckedAt, item.error];
  }).sort((a, b) => a[0].localeCompare(b[0])));
  if (key === latestEndpointChecksKey) return;
  latestEndpointChecks = checks;
  latestEndpointChecksKey = key;
  if (current && current.endpoint && results !== current.measurements) renderEndpoints(current.endpoint, current.running);
}
function diagnosticSortValue(item, key) {
  const ok = item.reachable ?? item.ok;
  const group = historyGroupLabel(item.group,current?.siteGroupNames||{}) || "—";
  if (key === "endpoint") return item.endpoint || "";
  if (key === "group") return group;
  if (key === "status") return item.samples ? item.succeeded / item.samples : ok ? "Работает" : (item.error || "Ошибка");
  if (key === "latencyMs" || key === "speedMbps") {
    const value = item[key];
    return typeof value === "number" && Number.isFinite(value) ? value : null;
  }
  if (key === "exitIp") return item.exitIp || null;
  if (key === "checkedAt") {
    const value = item.checkedAt ? Date.parse(item.checkedAt) : NaN;
    return Number.isFinite(value) ? value : null;
  }
  return null;
}
function updateDiagnosticSortControls() {
  document.querySelectorAll("[data-diagnostic-sort]").forEach(function (button) {
    const active = diagnosticsSort && diagnosticsSort.key === button.dataset.diagnosticSort;
    const header = button.closest("th");
    button.setAttribute("aria-pressed", String(Boolean(active)));
    header.setAttribute("aria-sort", active ? (diagnosticsSort.direction === "asc" ? "ascending" : "descending") : "none");
    button.querySelector(".sort-indicator").textContent = active ? (diagnosticsSort.direction === "asc" ? "↑" : "↓") : "↕";
  });
}
function sortDiagnosticItems(items) {
  if (!diagnosticsSort) return items;
  const direction = diagnosticsSort.direction === "asc" ? 1 : -1;
  return items.map(function (item, index) { return {item: item, index: index}; }).sort(function (a, b) {
    const left = diagnosticSortValue(a.item, diagnosticsSort.key);
    const right = diagnosticSortValue(b.item, diagnosticsSort.key);
    if (left == null || left === "") return right == null || right === "" ? a.index - b.index : 1;
    if (right == null || right === "") return -1;
    const order = typeof left === "number" && typeof right === "number"
      ? left - right
      : String(left).localeCompare(String(right), "ru", {numeric: true, sensitivity: "base"});
    return order === 0 ? a.index - b.index : order * direction;
  }).map(function (entry) { return entry.item; });
}
function renderDiagnostics(data) {
  const networkSelect = document.getElementById("diagnostics-network");
  if (networkSelect && data.networks) {
    const selected = networkSelect.value;
    const options = [new Option("Текущая сеть · " + data.network.label, "current"), new Option("Все сети", "all")];
    for (const n of data.networks) options.push(new Option(n.label, n.key));
    networkSelect.replaceChildren(...options);
    networkSelect.value = options.some(o => o.value === selected) ? selected : "current";
  }
  currentDiagnostics = data;
  updateLatestEndpointChecks(data.endpointMeasurements);
  const history = document.getElementById("diagnostics-history");
  const runs = data.runs || [];
  const days = data.days || [];
  const historyKey = [data.selectedNetwork || "all", ...runs.map(function (run) { return run.id; }), ...days].join(",");
  if (history.dataset.key !== historyKey) {
    const previous = history.value;
    const latestSpeed = new Option("Последний прогон со скоростью", "latest-speed");
    latestSpeed.disabled = !runs.some(run => run.completed && run.speedCount > 0);
    history.replaceChildren(latestSpeed, new Option("Последний завершённый прогон", ""));
    const withSpeed = document.createElement("optgroup");
    withSpeed.label = "Прогоны с замерами скорости";
    const withoutSpeed = document.createElement("optgroup");
    withoutSpeed.label = "Прогоны без замеров скорости";
    const incomplete = document.createElement("optgroup");
    incomplete.label = "Незавершённые прогоны";
    runs.forEach(function (run) {
      const stamp = run.finishedAt || run.startedAt;
      const time = stamp ? new Date(stamp).toLocaleString("ru-RU") : "Дата неизвестна";
      const label = time + " · " + (diagnosticSources[run.source] || run.source) + (run.network ? " · " + run.network.label : "");
      if (!run.completed) incomplete.append(new Option(label + " · не завершён", run.id));
      else if (run.speedCount > 0) withSpeed.append(new Option(label + " · скорость: " + run.speedCount + (run.speedTotal ? "/" + run.speedTotal : ""), run.id));
      else withoutSpeed.append(new Option(label, run.id));
    });
    if (withSpeed.children.length) history.append(withSpeed);
    if (withoutSpeed.children.length) history.append(withoutSpeed);
    if (incomplete.children.length) history.append(incomplete);
    const archive = document.createElement("optgroup");
    archive.label = "Сводки по дням";
    days.forEach(day => archive.append(new Option(day + " · сводка", "day:" + day)));
    if (days.length) history.append(archive);
    if ([...history.options].some(option => option.value === previous && !option.disabled)) history.value = previous;
    history.dataset.key = historyKey;
  }
  const body = document.getElementById("diagnostics-body");
  const selected = runs.find(run => run.id === data.selected);
  const manualRunning = ["manual", "precise"].includes(data.source);
  const available = new Set(current?.endpoint?.candidates || []);
  body.replaceChildren();
  updateDiagnosticSortControls();
  sortDiagnosticItems(data.results || []).forEach(function (item) {
    const row = document.createElement("tr");
    const ok = data.day ? item.succeeded > 0 : (item.reachable ?? item.ok);
    const state = data.day ? item.succeeded + "/" + item.samples + " успешно" : ok ? "Работает" : (item.error || "Ошибка");
    const group = historyGroupLabel(item.group,current?.siteGroupNames||{}) || "—";
    const speedLabel = item.endpoint === "bez-system" ? "Системный выход · не VPN" : item.speedMbps != null ? item.speedMbps + " Мбит/с" + (selected?.source === "precise" ? " · 4 МиБ" : "")
      : item.speedStatus === "short" ? "≈ " + item.speedEstimateMbps + " Мбит/с · " + item.speedProbeBytes / 1024 + " КиБ"
      : ({failed: "Замер не удался", budget: "Пропущен по лимиту", deferred: "Отложен до следующей проверки"}[item.speedStatus] || "Нет замера");
    [friendlyEndpointName(current?.endpoint, item.endpoint), group, state, item.latencyMs == null ? "—" : item.latencyMs + " мс", item.exitIp || "—", speedLabel, formatChecked(item.checkedAt)].forEach(function (value, index) {
      const cell = document.createElement("td");
      if (index === 2) {
        const status = document.createElement("span"); status.className = "health " + (ok ? "ok" : "failed");
        const dot = document.createElement("span"); dot.className = "dot";
        const text = document.createElement("span"); text.textContent = value;
        status.append(dot, text); cell.appendChild(status);
      } else {
        cell.textContent = value;
        if (index === 5) {
          if (item.speedCheckedAt) cell.title = "Замер скорости в " + formatChecked(item.speedCheckedAt);
          if (!data.day && item.endpoint !== "bez-system" && available.has(item.endpoint)) {
            const action = document.createElement("button");
            action.type = "button";
            action.className = "secondary";
            action.style.cssText = "display:block;margin-top:6px;padding:4px 8px;font-size:.75rem";
            action.dataset.preciseEndpoint = item.endpoint;
            action.textContent = "Замер 4 МиБ";
            action.setAttribute("aria-label", "Длинный замер «" + item.endpoint + "» на 4 МиБ");
            action.disabled = Boolean(data.queued || manualRunning);
            cell.appendChild(action);
          }
        }
      }
      row.appendChild(cell);
    });
    body.appendChild(row);
  });
  if (!(data.results || []).length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 7;
    cell.textContent = selected && !selected.completed ? "Этот прогон прервался до сохранения замеров"
      : data.day ? "За этот день нет сохранённых замеров" : "Завершённых прогонов с результатами пока нет";
    row.appendChild(cell);
    body.appendChild(row);
  }
  const button = document.getElementById("diagnostics-run");
  button.disabled = Boolean(data.queued || manualRunning);
  button.textContent = data.queued ? "Проверка в очереди" : manualRunning ? "Проверка идёт…" : "Проверить все маршруты";
  const finished = selected && selected.finishedAt ? diagnosticSources[selected.source] + " · " + new Date(selected.finishedAt).toLocaleString("ru-RU") : "";
  const speedInfo = selected && (selected.speedTotal
    ? "Скорость измерена у " + selected.speedCount + " из " + selected.speedTotal + " узлов (попыток: " + selected.speedAttempted + ")"
    : selected.speedCount > 0 ? "Замеров скорости: " + selected.speedCount : speedReasons[selected.speedState]);
  const transfer = selected?.speedTransferBytes > 0 ? "Прочитано " +
    (selected.speedTransferBytes / 1048576).toLocaleString("ru-RU", {maximumFractionDigits: 2}) + " МиБ" : "";
  document.getElementById("diagnostics-snapshot").textContent = data.day
    ? "Сводка за " + data.day.date + " · прогонов: " + data.day.runs + " · прервано: " + data.day.failedRuns + " · средние задержка и скорость"
    : [selected && !selected.completed ? "Незавершённый прогон" : "", finished,
      selected && !selected.completed ? (data.results.length ? "Частичные результаты" : "") : speedInfo,
      selected?.speedShort ? "Коротких проб: " + selected.speedShort : "", transfer].filter(Boolean).join(" · ");
  const historyError = document.getElementById("diagnostics-history-error");
  historyError.textContent = data.error || "";
  historyError.hidden = !data.error;
  const checkName = data.source === "precise" ? "Идёт длинный замер на 4 МиБ" : data.source === "manual"
    ? "Идёт ручная проверка" : "Идёт проверка " + diagnosticSources[data.source];
  const showProgress = data.total && (data.phase === "latency" || (data.phase === "throughput" && data.source === "maxspeed"));
  const running = data.running ? [checkName, formatChecked(data.startedAt), diagnosticPhases[data.phase], showProgress ? data.done + "/" + data.total : ""].filter(Boolean).join(" · ") : "";
  const lastIncomplete = !data.running && runs[0] && !runs[0].completed
    ? "Последняя попытка в " + formatChecked(runs[0].finishedAt) + " не завершилась" : "";
  const next = diagnosticsScheduleText(data.checkSchedule);
  sectionNotice("diagnostics-notice", [running, lastIncomplete, next, data.queued ? "Ручная проверка в очереди" : "", data.storageError].filter(Boolean).join(". "), Boolean(data.storageError));
}
async function refreshDiagnostics() {
  const history = document.getElementById("diagnostics-history");
  const requested = history.value;
  const network = document.getElementById("diagnostics-network")?.value || "current";
  try {
    const data = await request("/api/diagnostics?network=" + encodeURIComponent(network) + (requested ? "&run=" + encodeURIComponent(requested) : ""));
    if (history.value === requested && (document.getElementById("diagnostics-network")?.value || "current") === network) {
      renderDiagnostics(data);
      if (history.value !== requested) refreshDiagnostics();
    }
  } catch (error) { document.getElementById("diagnostics-run").disabled = false; sectionNotice("diagnostics-notice", error.message, true); }
}
function lines(id) { return document.getElementById(id).value.split(/\r?\n/).map(function (value) { return value.trim(); }).filter(Boolean); }
function policyPayload() { return {block: lines("block-domains"), direct: lines("direct-domains"), proxy: lines("proxy-domains")}; }
function renderCustomStatus() {
  const profile = current && current.running ? "В Xray активен профиль " + (profileNames[current.profile] || current.profile) + "." : "";
  document.getElementById("custom-status").textContent = [customStatus, profile].filter(Boolean).join(" ");
}
function renderPolicy(policy) {
  [["block-domains", "block"], ["direct-domains", "direct"], ["proxy-domains", "proxy"]].forEach(function (pair) { document.getElementById(pair[0]).value = (policy[pair[1]] || []).join("\n"); });
  customStatus = "Правила сохранены на этом устройстве.";
  renderCustomStatus();
}
document.querySelectorAll(".smart-grid textarea").forEach(function (field) {
  field.addEventListener("input", function () { customStatus = "Есть несохранённые изменения."; renderCustomStatus(); });
});
async function loadPolicy() {
  try { renderPolicy(await request("/api/policy")); }
  catch (error) { sectionNotice("smart-notice", error.message, true); }
}
async function savePolicy(apply) {
  setBusy(true); sectionNotice("smart-notice", apply ? "Применение правил…" : "Сохранение правил…", false);
  try {
    const data = await request("/api/policy", {policy: policyPayload(), apply: Boolean(apply), scope: current && current.scope === "local" ? "local" : "global"});
    renderPolicy(data.policy); if (data.status) render(data.status); sectionNotice("smart-notice", data.message, false);
  } catch (error) { sectionNotice("smart-notice", error.message, true); }
  finally { setBusy(false); }
}
async function mutate(path, body, pending) {
  const connectionAction = ["/api/profile", "/api/connection"].includes(path);
  const profile = path === "/api/profile";
  const stop = path === "/api/off" || (path === "/api/connection" && body.mode === "off");
  if (changingConnection && !(profilePending && stop && !stopPending)) return;
  const showNotice = connectionAction || stop ? (message, error) => sectionNotice("connection-notice", message, error) : notice;
  const epoch = ++statusEpoch;
  if (profile) profilePending = true;
  if (stop) stopPending = true;
  changingConnection = true;
  setBusy(true); showNotice(pending, false);
  watchTransition(true);
  try {
    const data = await request(path, body);
    if (path === "/api/endpoint") document.getElementById("endpoint-select").dataset.dirty = "false";
    if (epoch === statusEpoch) { render(data.status); showNotice(data.message, false); }
  }
  catch (error) { if (epoch === statusEpoch) { if (current) render(current); showNotice(error.message, true); } }
  finally {
    if (profile) profilePending = false;
    if (stop) stopPending = false;
    changingConnection = profilePending || stopPending;
    setBusy(changingConnection);
    if (!changingConnection && epoch !== statusEpoch) refresh();
  }
}
document.querySelectorAll(".mode-tab[data-connection]").forEach(function (button) {
  button.addEventListener("click", function () {
    const connection = button.dataset.connection;
    updateView = false;
    if (button.getAttribute("aria-selected") === "true" && current) { render(current); return; }
    mutate("/api/connection", {mode: connection}, "Переключение подключения…");
  });
});
document.getElementById("mode-update").addEventListener("click", function () { updateView = true; if (current) render(current); refreshUpdate(); });
document.getElementById("config-update").addEventListener("click", function () { updateView = true; if (current) render(current); refreshUpdate(); });
document.getElementById("update-back").addEventListener("click", function () { updateView = false; if (current) render(current); });
function renderUpdate(data) {
  const messages = {idle: "Обновление запускается только по нажатию.", running: "Обновление выполняется. Прокси может временно переподключаться.", done: "Конфигурация обновлена.", error: "Обновление не завершилось."};
  sectionNotice("update-notice", (messages[data.state] || "Статус неизвестен") + (data.detail ? " " + data.detail : ""), data.state === "error");
  updating = data.state === "running";
  const button = document.getElementById("update-apply");
  button.disabled = updating;
  button.textContent = updating ? "Обновляется…" : "Обновить конфигурацию";
}
async function refreshUpdate() {
  try { renderUpdate(await request("/api/update")); }
  catch (error) { if (updateView) sectionNotice("update-notice", error.message, true); }
}
document.getElementById("update-apply").addEventListener("click", async function () {
  setBusy(true);
  try { renderUpdate(await request("/api/update", {})); }
  catch (error) { sectionNotice("update-notice", error.message, true); }
  finally { setBusy(false); }
});
document.getElementById("update-check").addEventListener("click", refreshUpdate);
document.getElementById("routing-profile").addEventListener("change", function () {
  mutate("/api/profile", {profile: this.value}, "Переключение маршрутизации…");
});
document.getElementById("endpoint-select").addEventListener("change", function () { this.dataset.dirty = "true"; });
document.getElementById("endpoint-apply").addEventListener("click", function () { mutate("/api/endpoint", {endpoint: document.getElementById("endpoint-select").value}, "Переключение endpoint…"); });
document.getElementById("candidate-list").addEventListener("click", function (event) {
  const button = event.target.closest("button[data-endpoint]");
  if (!button || !current) return;
  const tag = button.dataset.endpoint;
  if (current.endpoint.mode === "manual" && current.endpoint.selected === tag) return;
  document.getElementById("endpoint-select").dataset.dirty = "false";
  mutate("/api/endpoint", {endpoint: tag}, "Закрепляю маршрут " + tag + "…");
});
document.getElementById("endpoint-auto").addEventListener("click", function () { mutate("/api/endpoint", {endpoint: "auto", strategy: "leastping"}, "Включаю выбор по задержке…"); });
document.getElementById("endpoint-auto-speed").addEventListener("click", function () { mutate("/api/endpoint", {endpoint: "auto", strategy: "maxspeed"}, "Включаю выбор по скорости…"); });
document.getElementById("endpoint-auto-balanced").addEventListener("click", function () { mutate("/api/endpoint", {endpoint: "auto", strategy: "balanced"}, "Включаю Авто: задержка и скорость…"); });
document.getElementById("auto-heal-toggle").addEventListener("change", async function () {
  try { renderAutoHeal(await request("/api/auto-heal", {enabled: this.checked})); }
  catch (error) { this.checked = !this.checked; document.getElementById("auto-heal-status").textContent = error.message; }
});
document.getElementById("auto-heal-interval").addEventListener("input", function () { this.dataset.dirty = "true"; });
document.getElementById("auto-speed-limit").addEventListener("input", function () { this.dataset.dirty = "true"; });
document.getElementById("auto-heal-interval-form").addEventListener("submit", async function (event) {
  event.preventDefault();
  const interval = document.getElementById("auto-heal-interval");
  const limit = document.getElementById("auto-speed-limit");
  const button = this.querySelector("button");
  button.disabled = true;
  try {
    const data = await request("/api/auto-heal", {intervalSeconds: interval.valueAsNumber, speedLimitMiBPerHour: limit.valueAsNumber});
    interval.dataset.dirty = "false";
    limit.dataset.dirty = "false";
    renderAutoHeal(data);
    refreshDiagnostics();
    notice("Настройки фоновых проверок сохранены.", false);
  } catch (error) { notice(error.message, true); }
  finally { button.disabled = false; }
});
document.getElementById("auto-heal-run").addEventListener("click", async function () {
  this.disabled = true;
  document.getElementById("auto-heal-status").textContent = "Проверка маршрутов запускается…";
  try {
    const data = await request("/api/auto-heal/run", {});
    renderAutoHeal(data);
    window.setTimeout(refreshAutoHeal, 350);
  } catch (error) {
    this.disabled = false;
    document.getElementById("auto-heal-status").textContent = error.message;
  }
});
document.getElementById("diagnostics-history").addEventListener("change", refreshDiagnostics);
document.getElementById("diagnostics-network").addEventListener("change", function() {
  document.getElementById("diagnostics-history").value = "";
  refreshDiagnostics();
});
document.querySelectorAll("[data-diagnostic-sort]").forEach(function (button) {
  button.addEventListener("click", function () {
    const key = button.dataset.diagnosticSort;
    diagnosticsSort = diagnosticsSort && diagnosticsSort.key === key
      ? {key: key, direction: diagnosticsSort.direction === "asc" ? "desc" : "asc"}
      : {key: key, direction: diagnosticSortDefaults[key] || "asc"};
    if (currentDiagnostics) renderDiagnostics(currentDiagnostics);
    else updateDiagnosticSortControls();
  });
});
async function runDiagnostics(button, endpoint) {
  button.disabled = true;
  sectionNotice("diagnostics-notice", endpoint ? "Запускается длинный замер " + endpoint + "…" : "Проверка запускается…", false);
  try {
    await request("/api/diagnostics/run", endpoint ? {endpoint} : {});
    document.getElementById("diagnostics-history").value = "";
    await refreshDiagnostics();
  } catch (error) {
    button.disabled = false;
    sectionNotice("diagnostics-notice", error.message, true);
  }
}
document.getElementById("diagnostics-run").addEventListener("click", function () { runDiagnostics(this); });
document.getElementById("diagnostics-body").addEventListener("click", function (event) {
  const button = event.target.closest("button[data-precise-endpoint]");
  if (button) runDiagnostics(button, button.dataset.preciseEndpoint);
});
document.getElementById("smart-save").addEventListener("click", function () { savePolicy(false); });
document.getElementById("smart-apply").addEventListener("click", function () { savePolicy(true); });
function renderHostRecords(records, target, emptyText, preview = false) {
  const container = typeof target === "string" ? document.getElementById(target) : target;
  container.replaceChildren();
  if (!records || !records.length) {
    const empty = document.createElement("div"); empty.className = "hint"; empty.textContent = emptyText || "Записей нет"; container.appendChild(empty); return;
  }
  const groups = new Map();
  records.forEach(function (record) {
    const key = record.edge || "прочие";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(record);
  });
  groups.forEach(function (items, edge) {
    const plan = document.createElement("div"); plan.className = "host-plan";
    const head = document.createElement("div"); head.className = "host-plan-head";
    const title = document.createElement("span"); title.textContent = edge === "прочие" ? "Прочие записи" : "BEZ · " + edge;
    const count = document.createElement("small"); count.textContent = items.length + " записей";
    head.append(title, count); plan.appendChild(head);
    items.forEach(function (record) {
      const row = document.createElement("div"); row.className = "host-record";
      const domain = document.createElement("span"); domain.className = "host-record-domain"; domain.textContent = record.domain;
      const ip = document.createElement("span"); ip.className = "host-record-ip"; ip.textContent = record.ip;
      const state = document.createElement("span");
      state.className = "host-record-state" + (record.managed && !preview ? "" : " muted");
      state.textContent = preview ? "в плане" : record.managed ? "в блоке Bez" : "системная";
      row.append(domain, ip, state); plan.appendChild(row);
    });
    container.appendChild(plan);
  });
}
function renderHostPlans(plans) {
  const container = document.getElementById("hosts-preview-records");
  document.getElementById("hosts-preview-panel").hidden = false;
  container.replaceChildren();
  Object.keys(plans || {}).forEach(function (edge) {
    const title = document.createElement("div"); title.className = "hint"; title.textContent = "План для " + edge;
    container.appendChild(title);
    const temp = document.createElement("div");
    container.appendChild(temp);
    renderHostRecords(plans[edge], temp, "Записей для этого edge нет", true);
  });
}
async function refreshHosts() {
  try {
    const data = await request("/api/hosts-preview");
    document.getElementById("hosts-current-output").textContent = data.fullText || "(файл пуст)";
    renderHostRecords(data.records, "hosts-records", "В /etc/hosts нет распознанных записей");
    const origin = data.source === "cache" ? "Кэшированная копия" : "Текущий /etc/hosts";
    document.getElementById("hosts-source").textContent = origin + (data.fetchedAt ? " · " + new Date(data.fetchedAt).toLocaleString("ru-RU") : "");
    const managed = data.records.filter(record => record.managed);
    const edge = managed.find(record => record.edge)?.edge;
    const block = managed.length ? "Блок Bez" + (edge ? " · " + edge : "") : "Блока Bez нет";
    document.getElementById("hosts-mode").textContent = block + (data.syncEnabled === false ? " · автосинхронизация выключена" : "");
    document.getElementById("hosts-refresh").hidden = !managed.length || data.source === "cache";
    document.getElementById("hosts-off").hidden = !managed.length && data.syncEnabled === false;
    if (data.warning) sectionNotice("hosts-notice", data.warning, true);
  } catch (error) {
    document.getElementById("hosts-source").textContent = "Hosts недоступен";
    document.getElementById("hosts-records").textContent = "Нет прочитанной или кэшированной копии.";
    sectionNotice("hosts-notice", error.message, true);
  }
}
async function setHosts(target) {
  setBusy(true);
  sectionNotice("hosts-notice", "Проверяю и применяю записи Bez…", false);
  try {
    const data = await request("/api/hosts", {target: target});
    sectionNotice("hosts-notice", data.message, false);
    await refreshHosts();
  } catch (error) { sectionNotice("hosts-notice", error.message, true); }
  finally { setBusy(false); }
}
document.getElementById("hosts-vpn2").addEventListener("click", function () { setHosts("vpn2"); });
document.getElementById("hosts-vusa").addEventListener("click", function () { setHosts("vusa"); });
document.getElementById("hosts-fin").addEventListener("click", function () { setHosts("fin"); });
document.getElementById("hosts-refresh").addEventListener("click", function () { setHosts("refresh"); });
document.getElementById("hosts-reload").addEventListener("click", refreshHosts);
document.getElementById("hosts-preview").addEventListener("click", function () { request("/api/hosts-preview").then(function(data) { var output = document.getElementById("hosts-preview-output"); output.textContent = "Текущий блок Bez:\n" + (data.current || "(не установлен)") + "\n\nБудет записано для vpn2:\n" + data.vpn2 + "\n\nБудет записано для vusa:\n" + data.vusa + "\n\nБудет записано для fin:\n" + data.fin; renderHostPlans(data.plans); }).catch(function(error) { sectionNotice("hosts-notice", error.message, true); }); });
document.getElementById("hosts-off").addEventListener("click", function () { setHosts("off"); });
document.getElementById("pac-copy").addEventListener("click", async function () { try { await navigator.clipboard.writeText(document.getElementById("pac-url").value); sectionNotice("smart-notice", "PAC URL скопирован", false); } catch (error) { sectionNotice("smart-notice", "Не удалось скопировать PAC URL", true); } });
document.getElementById("off").addEventListener("click", function () { mutate("/api/off", {}, "Выключение Xray…"); });
document.getElementById("proxy-mode-http").addEventListener("click", function () { mutate("/api/connection", {mode: "http"}, "Переключение системного прокси на HTTP…"); });
document.getElementById("proxy-mode-socks").addEventListener("click", function () { mutate("/api/connection", {mode: "socks"}, "Переключение системного прокси на SOCKS…"); });
document.getElementById("server-policy-refresh").addEventListener("click", function () { refreshServerPolicy(true); });
document.getElementById("xray-policy").addEventListener("toggle", function () { if (this.open) refreshXrayPolicy(); });
function renderRuleTable(container, columns, rows) {
  container.replaceChildren();
  if (!rows.length) { container.textContent = "Правил нет"; return; }
  const wrapper = document.createElement("div"); wrapper.className = "table-wrap";
  const table = document.createElement("table");
  const head = table.createTHead().insertRow();
  columns.forEach(function (label) {
    const cell = document.createElement("th"); cell.scope = "col"; cell.textContent = label; head.appendChild(cell);
  });
  const body = table.createTBody();
  rows.forEach(function (values) {
    const row = body.insertRow();
    values.forEach(function (value) { row.insertCell().textContent = value; });
  });
  wrapper.appendChild(table); container.appendChild(wrapper);
}
async function refreshXrayPolicy() {
  const container = document.getElementById("xray-policy-rules");
  try {
    const data = await request("/api/xray-policy");
    const rows = data.rules.map(function (rule) {
      const conditions = Object.entries(rule.match).map(function (pair) {
        return pair[0] + " · " + (Array.isArray(pair[1]) ? pair[1].join(", ") : pair[1]);
      });
      const action = {direct: "Напрямую", block: "Блокировать", proxy: "Через VPN · " + rule.target}[rule.action];
      return [conditions.join("\n") || "Остальной трафик", action + (rule.custom ? " · Custom" : "")];
    });
    renderRuleTable(container, ["Совпадение", "Действие"], rows);
    const profile = profileNames[data.profile] || data.profile;
    sectionNotice("xray-policy-notice", "Конфигурация клиента · профиль " + profile + (data.running ? " · Xray запущен" : " · Xray выключен"), false);
  } catch (error) {
    container.replaceChildren(); sectionNotice("xray-policy-notice", error.message, true);
  }
}
const serverGroupTitles = [
  ["proxySuffixes", "Через VPN (DE-выход): домены и поддомены"],
  ["proxyDomains", "Через VPN (DE-выход): точные домены"],
  ["vusaProxySuffixes", "Через VPN (US-выход, vusa): домены и поддомены"],
  ["vusaProxyDomains", "Через VPN (US-выход, vusa): точные домены"],
  ["localProxySuffixes", "Через VPN в Smart/LAN (DPI-блокируемые): домены и поддомены"],
  ["localProxyDomains", "Через VPN в Smart/LAN (DPI-блокируемые): точные домены"],
  ["directSuffixes", "Напрямую (RU и локальные): домены и поддомены"],
  ["directDomains", "Напрямую (RU и локальные): точные домены"]
];
function renderServerPolicy(data) {
  const container = document.getElementById("server-policy-groups");
  const policy = data.policy;
  if (!policy) { container.replaceChildren(); sectionNotice("server-notice", data.error || "Политика недоступна", true); return; }
  container.replaceChildren();
  if (Array.isArray(policy.rules)) {
    const targets = {direct: "Напрямую", vpn2: "VPN2", vusa: "VUSA"};
    const conditions = {externalDns: "Внешний DNS", internalDns: "Внутренний DNS", vpn: "VPN"};
    const rows = policy.rules.map(function (rule) {
      return [rule.text + (rule.match === "exact" ? " · точный домен" : " · с поддоменами"),
        rule.through.map(function (target) { return targets[target] || target; }).join(" → "),
        rule.conditions.map(function (condition) { return conditions[condition] || condition; }).join(", ")];
    });
    const protectedRows = (policy.protectedDirectCidrs || []).map(function (cidr) {
      return [cidr, "Напрямую", "Все профили Bez"];
    });
    renderRuleTable(container, ["Адрес, домен или набор", "Маршрут", "Где действует"], protectedRows.concat(rows));
  } else serverGroupTitles.forEach(function (pair) {
    const values = policy[pair[0]] || [];
    if (!values.length) return;
    const group = document.createElement("div"); group.className = "server-group";
    const title = document.createElement("h3"); title.textContent = pair[1] + " (" + values.length + ")";
    const chips = document.createElement("div"); chips.className = "chips";
    values.forEach(function (value) { const chip = document.createElement("span"); chip.className = "candidate"; chip.textContent = value; chips.appendChild(chip); });
    group.append(title, chips); container.appendChild(group);
  });
  const timestamp = data.fetchedAt ? new Date(data.fetchedAt).toLocaleString("ru-RU") : "";
  sectionNotice("server-notice", data.error ? "Показана копия от " + timestamp + ". " + data.error : timestamp ? "Получено с сервера " + timestamp : "", Boolean(data.error));
}
async function refreshServerPolicy(force) {
  document.getElementById("server-policy-groups").innerHTML = "<div class=\"hint\">Загрузка…</div>";
  try { renderServerPolicy(await request("/api/server-policy" + (force ? "?refresh=1" : ""))); }
  catch (error) { sectionNotice("server-notice", error.message, true); }
}
async function vpnToggle(enabled, backend) {
  setBusy(true); sectionNotice("vpn-notice", enabled ? "Включаю туннель…" : "Выключаю туннель…", false);
  try {
    const data = await request("/api/vpn", {enabled: enabled, backend: backend});
    if (data.status) render(data.status);
    sectionNotice("vpn-notice", data.message, false);
  } catch (error) { sectionNotice("vpn-notice", error.message, true); }
  finally { setBusy(false); }
}
document.getElementById("vpn-on").addEventListener("click", function () { vpnToggle(true); });
document.getElementById("vpn-switch").addEventListener("click", function () { if (current && current.vpn) vpnToggle(true, current.vpn.backend === "xray" ? "sing-box" : "xray"); });
document.getElementById("vpn-off").addEventListener("click", function () { vpnToggle(false); });
document.getElementById("vpn-refresh").addEventListener("click", refresh);
document.getElementById("refresh").addEventListener("click", refresh);
let activePage = "dashboard";
let quickBusy = false;
let quickCheckAt = null;
let quickRequestId = null;
document.getElementById("quick-setup").addEventListener("click", async function () {
  if (quickBusy || changingConnection) return;
  quickBusy = true; quickCheckAt = null; this.disabled = true;
  // Reuse the operation ID after a lost response, even if the tab reloads.
  try { quickRequestId = quickRequestId || sessionStorage.getItem("bez.quick.pending"); } catch (_) {}
  if (!quickRequestId || !/^[a-f0-9-]{36}$/.test(quickRequestId)) {
    // getRandomValues also works in Safari versions predating randomUUID.
    const hex = Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, "0")).join("");
    quickRequestId = [hex.slice(0,8),hex.slice(8,12),hex.slice(12,16),hex.slice(16,20),hex.slice(20)].join("-");
  }
  try { sessionStorage.setItem("bez.quick.pending", quickRequestId); } catch (_) {}
  sectionNotice("quick-notice", "Проверяем подключение…", false);
  try {
    const result = await request("/api/quick-setup", {requestId:quickRequestId});
    quickRequestId = null;
    try { sessionStorage.removeItem("bez.quick.pending"); } catch (_) {}
    quickCheckAt = result.checkAt || null;
    if (result.status) render(result.status);
    sectionNotice("quick-notice", result.message, ["unknown","failed"].includes(result.outcome));
    if (!result.status) refresh();
    if (quickCheckAt) refreshAutoHeal();
  } catch (error) { sectionNotice("quick-notice", "Не получили результат. Повторите проверку. " + error.message, true); }
  finally { quickBusy = false; this.disabled = changingConnection; }
});
let comparing = false;
document.getElementById("connection-compare").addEventListener("click", async function () {
  if (comparing) return;
  comparing = true; this.disabled = true;
  const output = document.getElementById("compare-output");
  output.replaceChildren();
  sectionNotice("compare-notice", "Проверяем пути подключения…", false);
  try {
    const data = await request("/api/connection-compare", {});
    for (const row of data.rows) {
      const line = document.createElement("div"), label = document.createElement("strong"), value = document.createElement("span"), details = document.createElement("small");
      line.className = "compare-line"; label.textContent = row.label;
      value.textContent = row.state === "skipped" ? "Пропущено" : row.state === "limited" ? "Ответ с ограничением" : row.state !== "ok" ? "Ошибка" : Number.isFinite(row.totalMs) ? Math.round(row.totalMs) + " мс" : "Доступно";
      details.textContent = [row.httpCode ? "HTTP " + row.httpCode : "", row.id === "smart_dns" && Number.isFinite(row.dnsMs) ? "DNS " + Math.round(row.dnsMs) + " мс" : "", Number.isFinite(row.firstByteMs) ? "Первый байт " + Math.round(row.firstByteMs) + " мс" : "", row.detail].filter(Boolean).join(" · ");
      line.append(label, value); if (details.textContent) line.append(details); output.append(line);
    }
    sectionNotice("compare-notice", "Замер завершён" + (data.testedAt ? " · " + formatChecked(data.testedAt) : ""), false);
  } catch (error) { sectionNotice("compare-notice", error.message, true); }
  finally { comparing = false; this.disabled = false; }
});
${macosCountryJs}
function showPage(scroll) {
  const pages = Array.from(document.querySelectorAll("[data-page]"));
  const target = document.getElementById(location.hash.slice(1));
  const next = target?.closest("[data-page]")?.id || "dashboard";
  const switched = next !== activePage;
  activePage = next;
  for (const item of pages) item.hidden = item.id !== next;
  const advanced = next === "advanced", settings = next !== "dashboard";
  document.getElementById("settings-tabs").hidden = !settings;
  document.getElementById("page-title").textContent = settings ? "Настройки" : "Дашборд";
  for (const [id, selected] of [["dashboard-link",!settings],["settings-link",settings],["basic-link",next === "settings"],["advanced-link",advanced]]) {
    const link = document.getElementById(id);
    if (selected) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
  }
  if (target?.tagName === "DETAILS") target.open = true;
  if (scroll) {
    if (target && target.id !== next) target.scrollIntoView({block:"start"});
    else window.scrollTo(0,0);
  }
  if (switched) { dashboardHistory.request++; dashboardHistory.trendKey = ""; }
  if (switched && next === "settings") { loadGroups(); loadTailscaleSmart(); }
  if (switched && next === "dashboard" && current) renderDashboardQuality(current);
  if (switched && advanced) {
    if (current) renderRouteHistory(current);
    refreshDiagnostics(); refreshAutoHeal();
    loadDesktopCapabilities().then(() => {
      if (bezDesktopState.network?.available !== false) refreshNetworks();
      if (bezDesktopSupports("connections", "smart-dns")) refreshSmartDnsHealth();
      if (bezDesktopSupports("actions", "hosts-target")) refreshHosts();
    }).catch(error => notice(error.message, true));
    if (!advancedLoaded) { advancedLoaded = true; loadPolicy(); refreshServerPolicy(); }
  }
}
let advancedLoaded = false;
${macNetworksJs}
${macosSiteRulesJs}
${macosGroupsJs}
${macosTailscaleSmartJs}
window.addEventListener("hashchange", ()=>showPage(true));
applyDesktopCapabilities(null);
showPage(Boolean(location.hash));
refresh();
refreshCliUpdate();
${BEZ_MERGED_UI_JS}
setInterval(refresh, 5000);
setInterval(refreshCliUpdate, 5000);
setInterval(()=>{if (activePage === "advanced" && !document.hidden) refreshDiagnostics();}, 2500);
setInterval(()=>{if ((activePage === "advanced" || quickCheckAt) && !document.hidden) refreshAutoHeal();}, 5000);
setInterval(()=>{if (updateView && activePage === "advanced" && !document.hidden) refreshUpdate();}, 5000);
</script>
</body>
</html>'''


def read_value(path, key, default):
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1]
    except OSError:
        pass
    return default


def config_data():
    for path in (BASE_CONFIG_PATH, CONFIG_PATH):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
    return {}


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def atomic_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp-" + secrets.token_hex(4))
    try:
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, separators=(",", ":"))
            stream.write("\n")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def validate_policy(payload):
    if not isinstance(payload, dict):
        raise ValueError("Smart policy должна быть объектом")
    def legacy_values(key):
        values = payload.get(key, [])
        return values if isinstance(values, list) else []
    legacy = {
        "direct": legacy_values("directSuffixes") + ["=" + value for value in legacy_values("directDomains") if isinstance(value, str)],
        "proxy": legacy_values("proxySuffixes") + ["=" + value for value in legacy_values("proxyDomains") if isinstance(value, str)],
    }
    policy = {}
    for key in ("block", "direct", "proxy"):
        values = payload.get(key, legacy.get(key, []))
        if not isinstance(values, list) or len(values) > 500:
            raise ValueError("Некорректный список " + key)
        normalized = []
        for value in values:
            if not isinstance(value, str):
                raise ValueError("Некорректный домен в " + key)
            exact = value.strip().startswith("=")
            host = value.strip().lower().lstrip("=").strip(".")
            if not host or len(host) > 253 or "/" in host or "*" in host or any(char.isspace() for char in host) or host.endswith((".local", ".lan")):
                raise ValueError("Некорректный домен: " + value)
            host = ("=" if exact else "") + host
            if host not in normalized:
                normalized.append(host)
        policy[key] = normalized
    return policy


def policy_data():
    try:
        return validate_policy(json.loads(CUSTOM_POLICY_PATH.read_text(encoding="utf-8")))
    except OSError:
        return validate_policy({})
    except (ValueError, json.JSONDecodeError) as error:
        raise ValueError("Smart policy повреждена: " + str(error))


def pac_script():
    port = int(read_value(PORT_STATE, "http", "28109"))
    if not 1 <= port <= 65535:
        raise ValueError("Invalid Bez HTTP proxy port")
    return ${JSON.stringify(BEZ_PAC_TEMPLATE)}.replace("__BEZ_HTTP_PORT__", str(port))


def endpoint_candidates(config):
    return probe_endpoints(config)


def endpoint_transports(config):
    # Read from the actual loaded config, not from endpoint names or server
    # catalog guesses. Never expose VLESS UUIDs, private keys or other secrets.
    transports = {}
    for item in config.get("outbounds", []):
        if not isinstance(item, dict) or item.get("protocol") not in AUTO_PROBE_PROTOCOLS or not item.get("tag"):
            continue
        stream = item.get("streamSettings") or {}
        if not isinstance(stream, dict):
            stream = {}
        transports[str(item["tag"])] = {
            "network": str(stream.get("network") or ("hysteria2" if item["protocol"] in ("hysteria", "hysteria2") else "tcp")),
            "security": str(stream.get("security") or "none"),
        }
    return transports


def is_running():
    try:
        process = subprocess.run(
            ["/bin/launchctl", "print", "gui/{}/{}".format(os.getuid(), XRAY_LABEL)],
            capture_output=True, text=True, timeout=3, check=False,
        )
        return process.returncode == 0 and "state = running" in process.stdout
    except (OSError, subprocess.TimeoutExpired):
        return False


def active_endpoints(config, selection_mode, running):
    if not running:
        return {}
    if selection_mode == "manual":
        candidates = set(endpoint_candidates(config))
        targets = {rule.get("outboundTag") for rule in config.get("routing", {}).get("rules", [])
                   if not str(rule.get("ruleTag", "")).startswith("bez-canary-")}
        confirmed = candidates & targets
        return {"manual": next(iter(confirmed))} if len(confirmed) == 1 else {}
    groups = auto_groups(config)
    return {policy["tag"]: selected for policy in config.get("routing", {}).get("balancers", [])
            if policy.get("tag") in groups
            for selected in (routing_targets(policy["tag"], policy.get("fallbackTag"))[1],) if selected}


def endpoint_routes(active):
    roles = [("bez-all", "Основной"), ("bez-de", "Основной"), ("manual", "Основной"),
             ("bez-ai-us", "AI / США"), ("bez-us", "США")]
    ordered = roles + [(group, "Дополнительный") for group in active if group not in dict(roles)]
    return [{"tag": active[group], "role": role, "primary": role == "Основной"}
            for group, role in ordered if group in active]


def add_speed_summary(run, speed_state=None):
    samples = [sample for sample in run["results"] if isinstance(sample, dict)]
    nodes = {sample["endpoint"] for sample in samples if isinstance(sample.get("endpoint"), str)}
    speeds = {sample.get("endpoint") for sample in samples
              if isinstance(sample.get("endpoint"), str) and type(sample.get("speedMbps")) in (int, float) and sample["speedMbps"] > 0}
    run["speedCount"] = len(speeds)
    if any(sample.get("speedStatus") for sample in samples):
        run["speedTotal"] = len(nodes)
        run["speedAttempted"] = len({sample.get("endpoint") for sample in samples
                                     if sample.get("speedStatus") in ("measured", "failed", "short")})
        run["speedShort"] = len({sample.get("endpoint") for sample in samples if sample.get("speedStatus") == "short"})
        # A promotion may measure the same endpoint again. Keep the latest
        # sample size for comparable scoring, but account for every download.
        totals = {}
        for sample in samples:
            tag = sample.get("endpoint")
            size = sample.get("speedTotalProbeBytes", sample.get("speedProbeBytes"))
            if isinstance(tag, str) and type(size) is int and size >= 0:
                totals[tag] = max(totals.get(tag, 0), size)
        run["speedTransferBytes"] = sum(totals.values())
    if run["speedCount"]:
        run["speedState"] = "measured"
    elif speed_state and speed_state != "due":
        run["speedState"] = speed_state
    elif run.get("source") == "leastping":
        run["speedState"] = "latency-only"
    elif samples and not any(sample.get("reachable", sample.get("ok")) for sample in samples):
        run["speedState"] = "no-route"
    elif run.get("error") or run.get("source") == "manual":
        run["speedState"] = "failed"
    else:
        run["speedState"] = "unknown"


def load_diagnostics_history():
    global DIAGNOSTICS_HISTORY
    if DIAGNOSTICS_HISTORY is not None:
        return DIAGNOSTICS_HISTORY
    try:
        saved = json.loads(DIAGNOSTICS_HISTORY_PATH.read_text(encoding="utf-8"))
        if isinstance(saved, list):
            saved = {"runs": saved, "daily": {}}
        if not isinstance(saved.get("runs"), list) or not isinstance(saved.get("daily"), dict):
            raise ValueError("invalid history")
        DIAGNOSTICS_HISTORY = {"runs": [entry for entry in saved["runs"] if isinstance(entry, dict) and
                               isinstance(entry.get("id"), str) and isinstance(entry.get("results"), list)],
                               "daily": saved["daily"]}
    except (OSError, ValueError, AttributeError):
        DIAGNOSTICS_HISTORY = {"runs": [], "daily": {}}
        try:
            legacy = json.loads(DIAGNOSTICS_LEGACY_PATH.read_text(encoding="utf-8"))
            if isinstance(legacy.get("results"), list) and (legacy["results"] or legacy.get("error")):
                DIAGNOSTICS_HISTORY["runs"].append({"id": "legacy", "source": "manual", "startedAt": legacy.get("startedAt"),
                                                    "finishedAt": legacy.get("finishedAt"), "results": legacy["results"],
                                                    "error": legacy.get("error")})
        except (OSError, ValueError, AttributeError):
            pass
    for run in DIAGNOSTICS_HISTORY["runs"]:
        add_speed_summary(run, run.get("speedState"))
    if compact_diagnostics(DIAGNOSTICS_HISTORY):
        save_diagnostics_history(DIAGNOSTICS_HISTORY)
    return DIAGNOSTICS_HISTORY


def compact_diagnostics(history):
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=1)).isoformat().replace("+00:00", "Z")
    oldest_day = (now.astimezone().date() - timedelta(days=DIAGNOSTICS_DAILY_LIMIT - 1)).isoformat()
    daily = history["daily"]
    recent = []
    for run in history["runs"]:
        stamp = run.get("finishedAt") or run.get("startedAt")
        if len(recent) < DIAGNOSTICS_HISTORY_LIMIT and (not stamp or stamp >= cutoff):
            recent.append(run)
            continue
        try:
            day = datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone().date().isoformat()
        except (AttributeError, ValueError):
            continue
        if day < oldest_day:
            continue
        summary = daily.setdefault(day, {"runs": 0, "failedRuns": 0, "routes": {}})
        if stamp >= cutoff:
            key = run_network(run)["key"]
            entry = auto_activity_entry(run)
            if key != "unknown" and entry:
                summary.setdefault("autoActivityOverflow", {}).setdefault(key, []).append(entry)
        archive_run(summary, run)
    expired = [day for day in daily if day < oldest_day]
    for day in expired:
        del daily[day]
    changed = len(recent) != len(history["runs"]) or bool(expired)
    history["runs"] = recent
    return changed


def save_diagnostics_history(history):
    global DASHBOARD_RANKING_CACHE
    DASHBOARD_RANKING_CACHE = None
    try:
        atomic_json(DIAGNOSTICS_HISTORY_PATH, history)
        DIAGNOSTICS_STATE["storageError"] = None
    except OSError:
        DIAGNOSTICS_STATE["storageError"] = "Не удалось сохранить историю на диск"


DIAGNOSTICS_MEASUREMENTS = (None, {})


def endpoint_measurements(runs, network_key=None):
    global DIAGNOSTICS_MEASUREMENTS
    rust_measurements = rust_diagnostics_measurements(runs, network_key)
    if rust_measurements is not None:
        return rust_measurements
    key = (runs[0]["id"], runs[-1]["id"], len(runs), network_key) if runs else (network_key,)
    if DIAGNOSTICS_MEASUREMENTS[0] == key:
        return DIAGNOSTICS_MEASUREMENTS[1]
    endpoint_measurements = {}
    for history_run in runs:
        if history_run.get("error") or (network_key is not None and (network_key == "unknown" or run_network(history_run)["key"] != network_key)):
            continue
        by_endpoint = {}
        for sample in history_run.get("results", []):
            if not isinstance(sample, dict) or not isinstance(sample.get("endpoint"), str):
                continue
            by_endpoint.setdefault(sample["endpoint"], []).append(sample)
        for endpoint, samples in by_endpoint.items():
            measurement = endpoint_measurements.setdefault(endpoint, {
                "reachable": None, "checkedAt": None, "error": None,
                "latencyMs": None, "speedMbps": None, "speedCheckedAt": None,
            })
            states = []
            for sample in samples:
                state = sample.get("reachable")
                if not isinstance(state, bool):
                    state = sample.get("ok")
                if isinstance(state, bool):
                    states.append(state)
            if measurement["reachable"] is None and states:
                measurement["reachable"] = any(states)
                measurement["checkedAt"] = max(
                    (sample.get("checkedAt") or history_run.get("finishedAt") or "" for sample in samples),
                    default="",
                ) or None
                if not measurement["reachable"]:
                    measurement["error"] = next(
                        (sample.get("error") for sample in samples if sample.get("error")), "Ошибка проверки"
                    )
                latencies = [sample["latencyMs"] for sample in samples
                             if isinstance(sample.get("latencyMs"), (int, float))]
                if latencies:
                    measurement["latencyMs"] = round(statistics.median(latencies))
            for sample in samples:
                speed = sample.get("speedMbps")
                checked_at = sample.get("speedCheckedAt") or sample.get("checkedAt") or history_run.get("finishedAt") or ""
                if isinstance(speed, (int, float)) and not isinstance(speed, bool) and speed > 0 and (
                    measurement["speedCheckedAt"] is None or checked_at > measurement["speedCheckedAt"]
                ):
                    measurement["speedMbps"] = speed
                    measurement["speedCheckedAt"] = checked_at or None
    DIAGNOSTICS_MEASUREMENTS = (key, endpoint_measurements)
    return endpoint_measurements


def rust_diagnostics_measurements(runs, network_key):
    binary = bez_rust_binary()
    if binary is None:
        return None
    args = [str(binary), "diagnostics-measurements"]
    if network_key is not None:
        args.extend(["--network-key", network_key])
    result = subprocess.run(args, input=json.dumps({"runs": runs}, ensure_ascii=False).encode(),
                            capture_output=True, timeout=3, check=False)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.decode(errors="replace").strip() or "Rust diagnostics aggregation failed")
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise RuntimeError("Rust diagnostics aggregation returned invalid JSON")
    return value


${macosHistoryPython}

def diagnostics_payload(run_id=None, network_filter=None):
    network = network_context()
    selected_network = (network["key"] if network["key"] != "unknown" else "__no_current_network__") if network_filter == "current" else None if network_filter in (None, "all") else network_filter
    with DIAGNOSTICS_LOCK:
        history = load_diagnostics_history()
        all_runs, all_daily = history["runs"], history["daily"]
        runs = [r for r in all_runs if selected_network is None or run_network(r)["key"] == selected_network]
        daily = {day: value for day, row in all_daily.items()
                 if (value := daily_for_network(row, selected_network)) is not None}
        day = run_id[4:] if run_id and run_id.startswith("day:") else None
        summary = daily.get(day)
        run = {}
        if run_id == "latest-speed":
            run = next((item for item in runs if diagnostics_completed(item) and item["speedCount"]), {})
        elif summary is None:
            run = next((item for item in runs if item["id"] == run_id), {}) if run_id else next(
                (item for item in runs if diagnostics_completed(item)), {})
        summaries = [{"completed": diagnostics_completed(item), "network": run_network(item), **{
            key: item.get(key) for key in ("id", "source", "startedAt", "finishedAt", "speedCount", "speedState", "speedTotal", "speedAttempted",
                                          "speedShort", "speedTransferBytes")}}
            for item in runs]
        aggregate = []
        if summary is not None:
            for group, routes in summary["routes"].items():
                for tag, row in routes.items():
                    aggregate.append({"endpoint": tag, "group": group, "samples": row["samples"],
                                      "succeeded": row["succeeded"], **{
                        key: round(row[key][0] / row[key][1], 2) if row[key][1] else None
                        for key in ("latencyMs", "speedMbps")}})
        settings = auto_heal_settings()
        remaining = ENDPOINT_AUTO.next_round_at(settings) - time.monotonic()
        next_check = (datetime.now(timezone.utc) + timedelta(seconds=remaining)).isoformat(timespec="seconds") if (
            remaining > 0 and not DIAGNOSTICS_STATE["running"] and not DIAGNOSTICS_STATE["queued"]
            and ENDPOINT_AUTO.generation and settings["enabled"]) else None
        return {**DIAGNOSTICS_STATE, "runs": summaries, "days": sorted(daily, reverse=True), "nextCheckAt": next_check,
                "network": network, "networks": known_networks(history, network), "selectedNetwork": network_filter or "all",
                "selected": "day:" + day if summary is not None else run.get("id"),
                "day": {"date": day, "runs": summary["runs"], "failedRuns": summary["failedRuns"]} if summary is not None else None,
                "finishedAt": run.get("finishedAt"), "results": aggregate if summary is not None else run.get("results", []),
                "endpointMeasurements": endpoint_measurements(runs), "error": run.get("error")}


def diagnostics_completed(run):
    return bool(run["results"]) and not run.get("error")


def record_diagnostics(source, check, speed=None):
    network = network_context()
    try:
        revisions = route_revisions(json.loads(CONFIG_PATH.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        revisions = route_revisions(config_data())
    run = {"id": uuid.uuid4().hex, "source": source, "startedAt": utc_now(), "results": [], "error": None,
           "network": network}
    with DIAGNOSTICS_LOCK:
        DIAGNOSTICS_STATE.update({"running": True, "source": source, "startedAt": run["startedAt"],
                                  "phase": "preparing", "done": 0, "total": 0})
        if source in ("manual", "precise"):
            DIAGNOSTICS_STATE["queued"] = False
    auto_result = None
    try:
        auto_result = check(run["results"])
        if network_context() != network:
            run["networkChanged"] = True
            raise DiagnosticsInterrupted()
    except DiagnosticsInterrupted:
        run["error"] = "Во время проверки изменилось подключение или профиль. Прогон остановлен."
        raise
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        run["error"] = "Проверка маршрутов не завершилась"
        raise
    finally:
        run["finishedAt"] = utc_now()
        if network_context() != network:
            run["networkChanged"] = True
            run["error"] = run.get("error") or "Во время проверки изменилась физическая сеть"
        for sample in run["results"]:
            sample["routeRevision"] = revisions.get(sample.get("endpoint"))
        if (not run.get("error") and run_network(run)["key"] != "unknown"
                and source in ("leastping", "maxspeed") and isinstance(auto_result, dict)
                and isinstance(auto_result.get("scope"), str)):
            run["autoResult"] = {**auto_result, "finishedAt": run["finishedAt"]}
        add_speed_summary(run, speed["state"] if speed else None)
        with DIAGNOSTICS_LOCK:
            history = load_diagnostics_history()
            history["runs"].insert(0, run)
            compact_diagnostics(history)
            DIAGNOSTICS_STATE.update({"running": False, "source": None, "startedAt": None, "phase": None})
            save_diagnostics_history(history)


def telemetry_enabled():
    try:
        return TELEMETRY_PATH.read_text(encoding="utf-8").strip().lower() == "on"
    except OSError:
        return False


def run_diagnostics(endpoint=None):
    # The Auto loop uses the same lock and the same EndpointProbeXray instance.
    with AUTO_HEAL_RUN_LOCK:
        try:
            record_diagnostics("precise" if endpoint is not None else "manual",
                               lambda samples: ENDPOINT_AUTO.diagnostics(samples, endpoint))
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            ENDPOINT_AUTO.probes.close()
        finally:
            ENDPOINT_AUTO.schedule_next_round()


def start_diagnostics(endpoint=None):
    with DIAGNOSTICS_LOCK:
        pending = DIAGNOSTICS_STATE["queued"] or DIAGNOSTICS_STATE["source"] in ("manual", "precise")
        if not pending:
            DIAGNOSTICS_STATE["queued"] = True
    if not pending:
        threading.Thread(target=run_diagnostics, args=(endpoint,), daemon=True, name="bez-endpoint-diagnostics").start()
    return diagnostics_payload()


def auto_heal_settings():
    settings = {"enabled": True, "intervalSeconds": AUTO_ROUND_SECONDS, "speedLimitMiBPerHour": 0}
    try:
        saved = json.loads(AUTO_HEAL_SETTINGS_PATH.read_text(encoding="utf-8"))
        if isinstance(saved, dict):
            if isinstance(saved.get("backgroundEnabled"), bool):
                settings["enabled"] = saved["backgroundEnabled"]
            interval = saved.get("intervalSeconds")
            if valid_auto_interval(interval):
                settings["intervalSeconds"] = interval
            limit = saved.get("speedLimitMiBPerHour")
            if valid_auto_speed_limit(limit):
                settings["speedLimitMiBPerHour"] = limit
    except (OSError, ValueError):
        pass
    return settings


def save_auto_heal_settings(settings):
    atomic_json(AUTO_HEAL_SETTINGS_PATH, {"backgroundEnabled": settings["enabled"], "intervalSeconds": settings["intervalSeconds"],
                                         "speedLimitMiBPerHour": settings["speedLimitMiBPerHour"]})


def valid_auto_interval(value):
    return type(value) is int and AUTO_ROUND_MIN_SECONDS <= value <= AUTO_ROUND_MAX_SECONDS


def valid_auto_speed_limit(value):
    return type(value) is int and 0 <= value <= 2**53 - 1


def save_auto_heal_state():
    atomic_json(AUTO_HEAL_STATE_PATH, AUTO_HEAL_STATE)


def restore_auto_heal_state():
    try:
        saved = json.loads(AUTO_HEAL_STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if not isinstance(saved, dict):
        return
    for key in ("status", "consecutiveFailures", "lastCheck", "detail", "lastSwitch", "lastAttemptEpoch", "telemetryAcceptedAt", "lastRollbackError"):
        if key in saved:
            AUTO_HEAL_STATE[key] = saved[key]
    AUTO_HEAL_STATE["healing"] = False


def append_auto_heal_log(event, payload):
    APP_DIR.mkdir(parents=True, exist_ok=True)
    if AUTO_HEAL_LOG_PATH.exists() and AUTO_HEAL_LOG_PATH.stat().st_size > 262144:
        AUTO_HEAL_LOG_PATH.replace(AUTO_HEAL_LOG_PATH.with_suffix(".log.1"))
    record = {"at": utc_now(), "event": event, **payload}
    with AUTO_HEAL_LOG_PATH.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    os.chmod(AUTO_HEAL_LOG_PATH, 0o600)


def endpoint_selection(config):
    candidates = endpoint_candidates(config)
    try:
        selected = ENDPOINT_STATE.read_text(encoding="utf-8").strip() or "auto-balanced"
    except OSError:
        selected = "auto-balanced"
    if selected not in ("auto", "auto-balanced", "auto-maxspeed") and selected not in candidates:
        selected = "auto-balanced"
    return ("auto" if selected in ("auto", "auto-balanced", "auto-maxspeed") else "manual", selected)


__BEZ_NETWORK_IDENTITY_PYTHON__
__BEZ_ROUTE_HISTORY_PYTHON__
__BEZ_AUTO_PYTHON__


${macosCountryPolicyPython}

${macosCountryWebPython}

def cli_update_payload():
    enabled = False
    try:
        enabled = "enabled=1" in AUTO_UPDATE_STATE_PATH.read_text(encoding="utf-8").splitlines()
    except OSError:
        pass
    current = CLI_VERSION
    try:
        # The running dashboard may predate the installed binary, or may have
        # been restarted before a failed upgrade restored the prior CLI.
        with CLI_PATH.open(encoding="utf-8") as stream:
            for _ in range(30):
                line = stream.readline()
                match = re.fullmatch(r'CLI_VERSION="([0-9]+(?:[.][0-9]+){1,3})"\s*', line)
                if match:
                    current = match.group(1)
                    break
                if not line:
                    break
    except OSError:
        pass
    payload = {"currentVersion": current, "dashboardVersion": CLI_VERSION,
               "latestVersion": None, "updateAvailable": False, "autoUpdateEnabled": enabled,
               "checkedAt": None, "state": "idle", "error": None}
    cached = {}
    try:
        cached = json.loads(CLI_UPDATE_STATUS_PATH.read_text(encoding="utf-8"))
        if isinstance(cached, dict):
            for key in ("latestVersion", "checkedAt", "state", "error"):
                if key in cached:
                    payload[key] = cached[key]
        else:
            cached = {}
    except (OSError, ValueError):
        pass
    def version(value):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]+(?:[.][0-9]+){1,3}", value):
            return ()
        return tuple(map(int, value.split(".")))
    payload["updateAvailable"] = bool(version(current) and version(payload["latestVersion"]) > version(current))
    if payload["state"] in ("checking", "updating"):
        try:
            pid = cached.get("workerPid")
            if type(pid) is not int or pid <= 1:
                raise ProcessLookupError()
            os.kill(pid, 0)
        except (OSError, TypeError, ValueError):
            payload.update({"state": "error", "error": "Предыдущее обновление было прервано; повторите установку."})
    if AUTO_UPDATE_REQUEST_PATH.exists() and payload["state"] not in ("checking", "updating"):
        payload.update({"state": "queued", "error": None})
    elif not payload["updateAvailable"] and payload["state"] in ("available", "queued"):
        payload.update({"state": "updated", "error": None})
    return payload


def reconcile_cli_updater():
    # Reconcile an old 6h LaunchAgent or a missing agent after upgrades and
    # login; never stop a running updater. A request survives web restarts.
    while True:
        try:
            if AUTO_UPDATE_REQUEST_PATH.exists() or cli_update_payload()["autoUpdateEnabled"]:
                subprocess.run([str(CLI_PATH), "auto-update", "reconcile"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=12)
        except (OSError, subprocess.SubprocessError):
            pass
        time.sleep(30)


def auto_heal_payload():
    with AUTO_HEAL_LOCK:
        state = copy.deepcopy(AUTO_HEAL_STATE)
        settings = auto_heal_settings()
    return {**settings, "state": state, "speedBudget": auto_budget_status(settings["speedLimitMiBPerHour"])}


def auto_heal_check(force=False):
    if not AUTO_HEAL_RUN_LOCK.acquire(blocking=False):
        return auto_heal_payload()
    with DIAGNOSTICS_LOCK:
        queued = DIAGNOSTICS_STATE["queued"]
    if queued:
        AUTO_HEAL_RUN_LOCK.release()
        return auto_heal_payload()
    return run_auto_heal_check(force)


def retain_auto_rollback_error():
    detail = "Не удалось подтвердить восстановление предыдущего маршрута"
    if not AUTO_HEAL_STATE.get("lastRollbackError"):
        AUTO_HEAL_STATE["lastRollbackError"] = {"at": utc_now(), "detail": detail}
    AUTO_HEAL_STATE.update({"status": "error", "detail": detail, "healing": False})
    save_auto_heal_state()


def run_auto_heal_check(force):
    try:
        ENDPOINT_AUTO.tick(force)
    except DiagnosticsInterrupted:
        if ENDPOINT_AUTO.rollback_failed:
            retain_auto_rollback_error()
        else:
            state = "idle" if auto_heal_settings()["enabled"] else "disabled"
            AUTO_HEAL_STATE.update({"status": state, "detail": None, "healing": False})
            save_auto_heal_state()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        ENDPOINT_AUTO.probes.close()
        ENDPOINT_AUTO.schedule_next_round()
        if ENDPOINT_AUTO.rollback_failed:
            retain_auto_rollback_error()
        else:
            AUTO_HEAL_STATE.update({"status": "error", "detail": "Проверка маршрутов не завершилась", "healing": False})
            save_auto_heal_state()
    else:
        if ENDPOINT_AUTO.rollback_failed:
            retain_auto_rollback_error()
        elif AUTO_HEAL_STATE["status"] == "healthy" and AUTO_HEAL_STATE.get("lastRollbackError"):
            AUTO_HEAL_STATE["lastRollbackError"] = None
            save_auto_heal_state()
    finally:
        AUTO_HEAL_RUN_LOCK.release()
    return auto_heal_payload()


QUICK_SETUP_CACHE = {}
QUICK_SETUP_LOCK = threading.Lock()
QUICK_FAILURES = (OSError, RuntimeError, ValueError, subprocess.SubprocessError)


def quick_scope(status):
    network = status.get("routeHistory", {}).get("network", {})
    endpoint = status.get("endpoint", {})
    return (network.get("key"), network.get("path"), status.get("profile"), endpoint.get("mode"), endpoint.get("selected"))


def quick_guard(status):
    return (quick_scope(status), status.get("connection"), status.get("routingRevision"),
            status.get("endpoint", {}).get("active", {}), status.get("smartDns", {}).get("perService", False),
            status.get("proxyDiagnostics", {}))


def quick_check_groups(status, config):
    endpoint = status.get("endpoint",{})
    ports = {item["tag"]:item["port"] for item in config.get("inbounds",[]) if item.get("tag") and item.get("port")}
    groups = auto_groups(config)
    if endpoint.get("mode") == "manual":
        selected = endpoint.get("selected")
        if selected:
            groups = {"manual": [selected]}
    checks = []
    for group in groups:
        prefs = group_quality_preferences(group) or {}
        service = group_service_profile(group,prefs)
        url,codes = (service["url"],set(service["codes"])) if service else auto_witness(group)
        if group == "manual":
            url,codes = AUTO_NEUTRAL_URL,{"204"}
        port = ports.get("bez-canary-node-"+endpoint.get("selected","")) if group == "manual" else ports.get("bez-canary-"+group)
        limit = prefs.get("maxLatencyMs") or (service["slowMs"] if service else 1500)
        checks.append((group,port,url,codes,limit))
    def inspect(item):
        group,port,url,codes,limit = item
        elapsed = auto_head_latency(port,url,codes) if port else None
        return {"group":group,"origin":urlparse(url).hostname,"latencyMs":elapsed,
                "limitMs":limit,"state":"ok" if elapsed is not None else "unknown" if not port else "error",
                "fast":elapsed is not None and elapsed < limit}
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(inspect,checks))
    return checks, results


def quick_system_witness(status, checks):
    # Probe an actual destination of a group, not an arbitrary user URL or
    # a direct neutral endpoint misreported as proof of proxy interception.
    policy = site_load(APP_DIR)
    for group,_,url,codes,limit in checks:
        match = site_result(urlparse(url).hostname,policy)
        if match.get("route") == "proxy" and (match.get("target") == group or
                (group == "manual" and match.get("target") == status.get("endpoint",{}).get("selected"))):
            return url,codes,limit,True
    return AUTO_NEUTRAL_URL,{"204"},1500,False


def quick_probe(status):
    mode = status.get("connection")
    # Canary inbounds and personal groups exist in materialized runtime
    # config, not in the subscription base. Never fabricate a port.
    config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    checks, groups = quick_check_groups(status,config)
    url,codes,limit,verified = quick_system_witness(status,checks)
    result = {"groups":groups,"expectedCodes":[int(code) for code in sorted(codes)],
              "limitMs":limit,"systemPathVerified":verified and mode not in ("local","http","socks"),
              "proxyDiagnostics":status.get("proxyDiagnostics", {})}
    if mode == "smart-dns":
        comparison = connection_compare_payload(url,codes)
        rows = {row["id"]:row for row in comparison["rows"]}
        return {**result,"path":rows["smart_dns"],"smartDnsActive":comparison["smartDnsActive"],
                "socks":rows["socks"],"upstream":rows["upstream"]}
    proxy = status.get("proxy", {})
    if mode in ("socks", "local"):
        options = ["--noproxy", "", "--socks5-hostname", proxy["socks"]]
    elif mode == "http":
        options = ["--noproxy", "", "--proxy", "http://" + proxy["http"]]
    elif mode == "vpn":
        options = ["--noproxy", "*"]
    else:
        return {**result,"path":compare_row("unknown","Текущий путь","skipped","Не удалось определить действующее подключение.")}
    return {**result,"path":compare_probe(mode,urlparse(url).hostname + " · текущий путь",options,url,codes)}


def quick_good(probe):
    path = probe["path"]
    return (probe.get("proxyDiagnostics",{}).get("conflict") is not True and path.get("state") == "ok" and path.get("httpCode") in probe.get("expectedCodes",[200])
            and all(row.get("state")=="ok" for row in probe.get("groups",[])))


def quick_fast(probe):
    return (quick_good(probe) and finite_positive(probe["path"].get("totalMs"))
            and probe["path"]["totalMs"] < probe.get("limitMs",1500)
            and all(row.get("fast") for row in probe.get("groups",[])))


def quick_isolated(probe):
    path = probe["path"]
    socks = probe.get("socks",{})
    return (probe.get("systemPathVerified",True) and probe.get("smartDnsActive")
            and path.get("state")=="error" and not path.get("httpCode")
            and all(row.get("state")=="ok" for row in probe.get("groups",[]))
            and socks.get("state")=="ok" and socks.get("httpCode") in probe.get("expectedCodes",[200])
            and probe.get("upstream",{}).get("state")=="ok")


def quick_routes_due(status):
    endpoint, history = status["endpoint"], status.get("routeHistory", {})
    active = endpoint.get("active", {})
    if not active or (time.time() - observation_time(history.get("decisionAt")) > 2 * 3600):
        return True
    for group, tag in active.items():
        decision = history.get("decisions", {}).get(group,{})
        prefs = group_quality_preferences(group)
        mode = "speed" if (prefs or {}).get("strategy",endpoint.get("strategy")) == "maxspeed" else "ping"
        if prefs is not None:
            recorded = decision.get("qualityPolicy",{})
            check=prefs.get("check",BEZ_RECOMMENDED_POLICY["builtinGroups"].get(group,{}).get("check","neutral"))
            if (recorded.get("check","neutral") != check or any(recorded.get(k) != prefs.get(k) for k in ("country","minSpeedMbps","maxLatencyMs")) or
                    recorded.get("evidence",{}).get(tag,{}).get("state") != "pass"):
                return True
        if decision.get("status") in ("confirm-next","service-degraded","rollback-failed"):
            return True
        preferred = (prefs or {}).get("country", "auto")
        countries = country_route_map(config_data()) if preferred != "auto" else {}
        stats = history.get("ranking", {}).get(group, {})
        current = stats.get(tag, {}).get(mode, {})
        score = current.get("score")
        if not current.get("ready") or current.get("pendingChange") or not finite_positive(score):
            return True
        for candidate, row in stats.items():
            if countries.get(tag) == preferred and countries.get(candidate) != preferred:
                continue
            metric = row.get(mode, {})
            value = metric.get("score")
            if candidate == tag or not metric.get("ready") or not finite_positive(value):
                continue
            if (value >= 1.25 * score if mode == "speed" else score - value >= max(75, .2 * score)):
                return True
    return False


def quick_run_auto(start):
    # Coalesce with an in-flight Auto cycle. Never hold the profile or CLI
    # command locks while waiting: Auto may need them for a verified change.
    if not AUTO_HEAL_RUN_LOCK.acquire(timeout=90):
        return {"status":"busy", "decisions":{}, "finishedAt":None}
    owned = True
    try:
        live = status_payload()
        if (quick_scope(live) != quick_scope(start) or live.get("connection") != start.get("connection") or
                live.get("routingRevision") != start.get("routingRevision") or not auto_heal_settings()["enabled"]):
            return {"status":"changed", "decisions":{}, "finishedAt":None}
        baseline = start.get("routeHistory", {}).get("decisionAt")
        history = live.get("routeHistory", {})
        if history.get("decisionAt") and history["decisionAt"] != baseline and history.get("decisionSource") == "saved":
            return {"status":AUTO_HEAL_STATE["status"],"decisions":history["decisions"],"finishedAt":history["decisionAt"]}
        with DIAGNOSTICS_LOCK:
            if DIAGNOSTICS_STATE["queued"]:
                return {"status":"busy", "decisions":{}, "finishedAt":None}
        owned = False  # run_auto_heal_check releases the lock in its finally
        run = run_auto_heal_check(True)
    finally:
        if owned:
            AUTO_HEAL_RUN_LOCK.release()
    live = status_payload()
    history = live.get("routeHistory", {})
    finished = history.get("decisionAt")
    if (quick_scope(live) != quick_scope(start) or live.get("connection") != start.get("connection")
            or live.get("routingRevision") != start.get("routingRevision") or not auto_heal_settings()["enabled"]):
        return {"status":"changed","decisions":{},"finishedAt":None}
    if not finished or finished == baseline or history.get("decisionSource") != "saved":
        return {"status":"incomplete","decisions":{},"finishedAt":None}
    return {"status":run.get("state", {}).get("status"), "decisions":history.get("decisions", {}), "finishedAt":finished}


def quick_socks_repair(previous, checks):
    # Both independent observations referred to exactly this physical path,
    # policy and active routes. Recheck inside the mutation lock as well.
    scope = quick_scope(previous)
    if scope[0] in (None, "unknown") or not scope[1] or previous.get("smartDns", {}).get("perService"):
        return {"outcome":"limited","message":"Сбой подтверждён. Автоматическое восстановление требует однозначно определённой сети и общей настройки подключения."}
    with AUTO_HEAL_RUN_LOCK, PROFILE_COMMAND_LOCK, COMMAND_LOCK:
        if quick_guard(status_payload()) != quick_guard(previous):
            return {"outcome":"changed","message":"Во время измерений изменились сеть или настройки. Текущий выбор сохранён."}
        try:
            run_cli(["connection","socks"])
            live = status_payload()
            if quick_scope(live) != scope:
                return {"outcome":"changed","message":"Сеть или настройки изменились во время восстановления. Проверьте текущее подключение."}
            if (not live["running"] or live["connection"] != "socks" or
                    live["endpoint"].get("active", {}) != previous["endpoint"].get("active", {})):
                raise RuntimeError("macOS не подтвердила ожидаемый режим и маршруты.")
            probe = quick_probe(live)
            checks.append(probe)
            if quick_guard(status_payload()) != quick_guard(live):
                return {"outcome":"changed","message":"Путь изменился во время контрольной проверки."}
            if not quick_good(probe):
                raise RuntimeError("Проверочный сайт не ответил по восстановленному пути.")
            return {"outcome":"repaired","transportChanged":True,"message":"Связь восстановлена. После двух сбоев Smart DNS Bez переключил эту сеть на системный SOCKS и подтвердил ответ проверочного сервиса."}
        except QUICK_FAILURES as error:
            try:
                live = status_payload()
                if quick_scope(live) != scope or live.get("connection") not in (None,"off","socks","smart-dns"):
                    return {"outcome":"changed","message":"Настройки изменились. Откат мог бы перезаписать новый выбор."}
                if live.get("connection") != "smart-dns":
                    run_cli(["connection","smart-dns"])
                restored = status_payload()
                if quick_scope(restored) != scope or restored.get("connection") != "smart-dns":
                    raise RuntimeError("macOS не подтвердила возврат Smart DNS.")
                tail = "Исходный режим Smart DNS восстановлен."
            except QUICK_FAILURES as rollback:
                tail = "Не удалось подтвердить откат. " + str(rollback)[:180]
            return {"outcome":"failed","message":str(error)[:220] + " " + tail}


def quick_start(previous, checks):
    if previous.get("connection") != "off" or previous.get("smartDns", {}).get("configured"):
        return {"outcome":"limited","message":"На Mac осталась активная настройка подключения. Bez не смог определить исходный режим."}
    scope = quick_scope(previous)
    with AUTO_HEAL_RUN_LOCK, PROFILE_COMMAND_LOCK, COMMAND_LOCK:
        if quick_guard(status_payload()) != quick_guard(previous):
            return {"outcome":"changed","message":"Подключение изменилось до запуска."}
        for mode in ("smart-dns","socks"):
            try:
                run_cli(["connection",mode])
                live = status_payload()
                if quick_scope(live) != scope:
                    return {"outcome":"changed","message":"Во время запуска изменились сеть или выбор пользователя."}
                if live.get("running") and live.get("connection") == mode:
                    probe = quick_probe(live)
                    checks.append(probe)
                    if quick_guard(status_payload()) != quick_guard(live):
                        return {"outcome":"changed","message":"Подключение изменилось во время проверки."}
                    if quick_good(probe):
                        return {"outcome":"repaired","transportChanged":True,"message":"Bez включён. Проверочный адрес ответил через " + ("Smart DNS." if mode == "smart-dns" else "системный SOCKS.")}
            except QUICK_FAILURES:
                pass
            if quick_scope(status_payload()) != scope:
                return {"outcome":"changed","message":"Сеть или настройки изменились во время запуска."}
        try:
            run_cli(["connection","off"])
            restored = status_payload()
            if restored.get("running") or restored.get("connection") != "off":
                raise RuntimeError("macOS не подтвердила остановку.")
            detail = "Исходное состояние «Выключено» восстановлено."
        except QUICK_FAILURES as error:
            detail = "Не удалось подтвердить откат. " + str(error)[:180]
        return {"outcome":"failed","message":"Не подтверждена связь после попыток включения Bez. " + detail}


def configure_quick_connection(previous):
    checks = []
    if previous.get("running") and previous.get("scope") == "global" and previous.get("proxyDiagnostics",{}).get("conflict") is True:
        mode = previous.get("proxyMode")
        if mode in ("http","socks"):
            with PROFILE_COMMAND_LOCK, COMMAND_LOCK:
                if quick_guard(status_payload()) != quick_guard(previous):
                    return {"outcome":"changed","message":"Сеть или настройки изменились.","checks":[]}
                run_cli(["connection",mode])
            previous = status_payload()
            if previous.get("proxyDiagnostics",{}).get("conflict") is True:
                return {"outcome":"limited","message":"macOS не отключила конфликтующий PAC/WPAD.","checks":[]}
    if not previous.get("running"):
        result = quick_start(previous, checks)
        if result["outcome"] != "repaired":
            return {**result, "checks":checks}
        previous = status_payload()
        repaired = result
    else:
        checks.append(quick_probe(previous))
        repaired = None
    if not quick_fast(checks[-1]):
        checks.append(quick_probe(previous))
    live = status_payload()
    if quick_guard(live) != quick_guard(previous):
        return {"outcome":"changed","message":"Во время проверки изменились сеть, профиль или действующий маршрут.","checks":checks}
    if len(checks) >= 2 and previous.get("connection") == "smart-dns" and all(quick_isolated(p) for p in checks[-2:]):
        repaired = quick_socks_repair(previous, checks)
        if repaired["outcome"] != "repaired":
            return {**repaired,"checks":checks}
        previous = status_payload()
    fast = quick_fast(checks[-1])
    enabled = auto_heal_settings()["enabled"]
    automatic = previous.get("endpoint", {}).get("mode") == "auto"
    report = None
    if automatic and enabled and (not fast or quick_routes_due(previous)):
        report = quick_run_auto(previous)
        if report["status"] == "changed":
            return {"outcome":"changed","message":"Во время оптимизации изменились сеть или настройки.","checks":checks,"auto":report}
        live = status_payload()
        if quick_scope(live) != quick_scope(previous) or live.get("connection") != previous.get("connection"):
            return {"outcome":"changed","message":"Изменился путь до завершающей проверки.","checks":checks,"auto":report}
        checks.append(quick_probe(live))
        if quick_guard(status_payload()) != quick_guard(live):
            return {"outcome":"changed","message":"Путь изменился во время завершающей проверки.","checks":checks,"auto":report}
        fast = quick_fast(checks[-1])
    outcome = (repaired or {}).get("outcome", "healthy")
    detail = (repaired or {}).get("message", "Проверочный адрес доступен по текущему подключению.")
    if not fast or (report and (report["status"] != "healthy" or not report.get("finishedAt"))):
        outcome = "limited"
        detail = "Проверочный сайт работает медленно или не ответил." if not fast else "Сайт доступен. Оптимизация маршрутов не подтвердила исправность всех групп."
    last_probe = checks[-1]
    groups = last_probe.get("groups",[])
    if groups:
        detail += " Группы: {}/{} ответили.".format(sum(row.get("state")=="ok" for row in groups),len(groups))
    if last_probe.get("proxyDiagnostics",{}).get("conflict") is True:
        outcome = "limited"
        detail += " Активен PAC или WPAD: системный браузер может выбирать другой прокси."
    if last_probe.get("systemPathVerified") is False:
        detail += " Проверен запрос непосредственно через локальный механизм Bez, не браузер."
    if report:
        if report.get("finishedAt"):
            details = []
            for group, decision in report.get("decisions", {}).items():
                switched = decision.get("status") == "switched"
                if switched and outcome == "healthy":
                    outcome = "repaired"
                tag = decision.get("candidate") if switched else decision.get("active")
                evidence = decision.get("qualityPolicy",{}).get("evidence",{}).get(tag,{})
                if evidence.get("state") in ("unknown","fail"):
                    outcome = "limited"
                    detail = "Доступность или пороги качества группы пока не подтверждены."
                if tag:
                    details.append(group + ": " + tag + " (" + str(decision.get("reason") or decision.get("status") or "проверено") + ")")
            if details:
                detail += " " + ". ".join(details) + "."
        elif report["status"] == "busy":
            detail += " Сейчас идёт другой замер."
    elif not automatic:
        detail += " Ручной маршрут сохранён."
    elif not enabled:
        detail += " Фоновые проверки остаются на паузе."
    elif not repaired:
        detail += " История этой сети подтверждает выбранный маршрут."
    return {"outcome":outcome,"message":detail,"checks":checks,"auto":report,"transportChanged":bool(repaired)}


def quick_setup(request_id):
    if not isinstance(request_id, str) or not re.fullmatch(r"[a-f0-9-]{36}", request_id):
        raise ValueError("Некорректный идентификатор операции")
    with QUICK_SETUP_LOCK:
        now = time.monotonic()
        for key, (until, _) in list(QUICK_SETUP_CACHE.items()):
            if until < now:
                del QUICK_SETUP_CACHE[key]
        if request_id in QUICK_SETUP_CACHE:
            return QUICK_SETUP_CACHE[request_id][1]
        try:
            result = configure_quick_connection(status_payload())
        except QUICK_FAILURES as error:
            result = {"outcome":"failed","message":"Проверка не завершена. " + str(error)[:200],"checks":[]}
        if len(QUICK_SETUP_CACHE) >= 64:
            del QUICK_SETUP_CACHE[next(iter(QUICK_SETUP_CACHE))]
        QUICK_SETUP_CACHE[request_id] = (time.monotonic() + 600, result)
        return result


def refresh_geo_assets(force=False):
    """Keep the RU-only geo pair fresh while the Except RU profile is active.

    The panel rebuilds the pair every night; the client pulls the current
    copy once a day. Xray reads the files at start-up, so a refresh only
    takes effect after the daemon is restarted.
    """
    try:
        if read_value(STATE_PATH, "mode", "smart") != "ru":
            return False
    except Exception:
        return False
    now = time.time()
    try:
        last = float(GEO_STAMP_PATH.read_text(encoding="utf-8").strip() or 0)
    except (OSError, ValueError):
        last = 0.0
    if not force and now - last < GEO_REFRESH_INTERVAL:
        return False
    try:
        GEO_DIR.mkdir(parents=True, exist_ok=True)
        for name in GEO_ASSETS:
            request = Request(
                f"{BASE_URL}/api/user/client-geo/{name}",
                headers={"Authorization": f"Bearer {CONFIG_TOKEN}"},
            )
            with urlopen(request, timeout=120) as response:
                body = response.read()
            if not body:
                raise RuntimeError(f"empty {name}")
            staging = GEO_DIR / f"{name}.pending"
            staging.write_bytes(body)
            staging.replace(GEO_DIR / name)
        GEO_STAMP_PATH.write_text(str(now), encoding="utf-8")
        return True
    except Exception as error:
        append_auto_heal_log("geo", {"detail": str(error)[:180]})
        return False


def auto_heal_loop():
    next_geo = 0
    retention_day = None
    while True:
        auto_heal_check()
        today = datetime.now().date()
        if retention_day != today:
            retention_day = today
            with DIAGNOSTICS_LOCK:
                history = load_diagnostics_history()
                if compact_diagnostics(history):
                    save_diagnostics_history(history)
        if time.monotonic() >= next_geo:
            next_geo = time.monotonic() + AUTO_ROUND_SECONDS
            refresh_geo_assets()
        time.sleep(3)


def start_auto_heal_check(report_admission=False):
    with DIAGNOSTICS_LOCK:
        admitted = not DIAGNOSTICS_STATE["queued"] and AUTO_HEAL_RUN_LOCK.acquire(blocking=False)
    if not admitted:
        snapshot = auto_heal_payload()
        if report_admission:
            snapshot["admission"] = "running" if snapshot["state"].get("healing") else "busy"
        return snapshot
    # Publish the running state before the worker starts.
    with AUTO_HEAL_LOCK:
        AUTO_HEAL_STATE.update({"status": "checking", "detail": "Проверка маршрутов запущена...", "healing": True, "lastCheck": utc_now()})
        save_auto_heal_state()
        snapshot = auto_heal_payload()
    threading.Thread(target=run_auto_heal_check, args=(True,), daemon=True, name="bez-auto-heal-now").start()
    if report_admission:
        snapshot["admission"] = "started"
    return snapshot


${macosPrimarySmartDnsPython}

${macosConnectionDiagnosticsPython}
${macosSiteRulesCore}
${macosSiteRulesPython}

def follow_smart_dns_service():
    support = Path("/Library/Application Support/BezVPN")
    helper = "/Library/PrivilegedHelperTools/com.bezrabotnyi.bez"
    while True:
        if not (APP_DIR / "service-smart-dns").exists() or not (support / "smart-dns-network.plist").exists():
            time.sleep(3)
            continue
        try:
            if (support / "smart-dns-hosts").exists() != system_dns_applied():
                subprocess.run(["/usr/bin/sudo", "-n", helper, "dns-sync-hosts"], capture_output=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            pass
        # Wake when macOS changes networks, or retry a missed notification.
        try:
            subprocess.run(["/usr/bin/notifyutil", "-q", "-1", "com.apple.system.config.network_change"],
                           capture_output=True, timeout=60, check=True)
        except subprocess.TimeoutExpired:
            pass
        except (OSError, subprocess.SubprocessError):
            time.sleep(5)


def smart_dns_state(xray_running):
    support = Path("/Library/Application Support/BezVPN")
    try:
        last_error = (support / "smart-dns-last-error").read_text().strip()
    except OSError:
        last_error = ""
    if not (support / "smart-dns-network.plist").exists():
        return {"configured": False, "running": False, "lastError": last_error}
    try:
        process = subprocess.run(["/bin/launchctl", "print", "system/${BEZ_DNS_LABEL}"],
                                 text=True, capture_output=True, timeout=2, check=False)
        applied = system_dns_applied()
        active = xray_running and process.returncode == 0 and "state = running" in process.stdout and applied
    except (OSError, subprocess.SubprocessError):
        active = False
    return {"configured": True, "running": active, "lastError": last_error}


def dashboard_route_history(history, network, config, active_generation, strategy=None):
    # Called under DIAGNOSTICS_LOCK. Saving a completed run or compacting the
    # archive clears the cache. Periodic recomputation lets freshness expire
    # while Auto is stopped, without rescanning 30 days on every UI poll.
    global DASHBOARD_RANKING_CACHE
    key = network["key"]
    ranking, decisions, plan = {}, {}, {}
    source = "unknown-network" if key == "unknown" else "empty"
    report = None
    report_source = "none"
    checking = bool(active_generation is not None and active_generation == ENDPOINT_AUTO.generation
                    and DIAGNOSTICS_STATE["running"] and DIAGNOSTICS_STATE["source"] in ("maxspeed", "leastping"))
    if strategy is None and active_generation is not None:
        strategy = "maxspeed" if active_generation[0][1] == "auto-maxspeed" else "leastping"
    if key != "unknown":
        report = latest_auto_result(history, network, config, strategy)
        if report:
            decisions, plan = report["decisions"], report["probePlan"]
            report_source = "saved"
        cache_key = (key, tuple(sorted(route_revisions(config).items())))
        now = time.time()
        if (DASHBOARD_RANKING_CACHE is None or DASHBOARD_RANKING_CACHE[0] != cache_key
                or not 0 <= now - DASHBOARD_RANKING_CACHE[1] < 30):
            ranking = route_history_stats(history, key, config, now=now)
            DASHBOARD_RANKING_CACHE = (cache_key, now, ranking)
        else:
            ranking = DASHBOARD_RANKING_CACHE[2]
        if ranking:
            source = "history"
        if active_generation is not None and active_generation == ENDPOINT_AUTO.generation:
            if ENDPOINT_AUTO.ranking_network == key:
                if report is None and ENDPOINT_AUTO.decisions:
                    decisions = copy.deepcopy(ENDPOINT_AUTO.decisions)
                    report_source = "live"
                # Show an uncommitted first round only while it is running.
                # Once it finishes, history is authoritative and ages normally.
                if (not ranking and ENDPOINT_AUTO.ranking and DIAGNOSTICS_STATE["running"]
                        and DIAGNOSTICS_STATE["source"] in ("maxspeed", "leastping")):
                    ranking, source = ENDPOINT_AUTO.ranking, "checking"
            if report is None and ENDPOINT_AUTO.probe_plan_network == key:
                plan = copy.deepcopy(ENDPOINT_AUTO.probe_plan)
                if plan:
                    report_source = "live"
    return {"network": network, "fastHalfLifeHours": HISTORY_FAST_HOURS, "slowHalfLifeHours": HISTORY_SLOW_HOURS,
            "ranking": ranking, "rankingSource": source, "decisions": decisions, "probePlan": plan,
            "activity24h": auto_day_activity(history, key),
            "decisionAt": report["finishedAt"] if report else None, "decisionSource": report_source,
            "autoChecking": checking, "autoEnabled": active_generation is not None, "autoStrategy": strategy}


def status_payload():
    config = config_data()
    candidates = endpoint_candidates(config)
    selection_mode, selected = endpoint_selection(config)
    running = is_running()
    vpn = vpn_state()
    smart_dns = smart_dns_state(running)
    smart_dns["perService"] = (APP_DIR / "service-smart-dns").exists() and smart_dns["configured"]
    try:
        runtime_bytes = CONFIG_PATH.read_bytes()
        runtime_config = json.loads(runtime_bytes)
    except (OSError, ValueError):
        runtime_bytes, runtime_config = None, {}
    active = active_endpoints(runtime_config, selection_mode, running)
    routes = endpoint_routes(active)
    proxy = {mode: "127.0.0.1:" + read_value(PORT_STATE, mode, port)
             for mode, port in (("socks", "28108"), ("http", "28109"))}
    scope = "global" if PROXY_STATE.exists() else "local"
    active_proxy = active_proxy_state(running, vpn["running"], proxy)
    network = network_context()
    active_generation = None
    if running and selection_mode == "auto" and runtime_bytes is not None and auto_heal_settings()["enabled"]:
        active_generation = ((selection_mode, selected), runtime_bytes, network)
    with DIAGNOSTICS_LOCK:
        history = load_diagnostics_history()
        measurements = endpoint_measurements(history["runs"], network["key"])
        history_view = dashboard_route_history(history, network, runtime_config or config, active_generation,
                                               ("maxspeed" if selected == "auto-maxspeed" else "leastping") if selection_mode == "auto" else None)
    connection = "vpn" if vpn["running"] else "off" if not running else (
        active_proxy if active_proxy in ("http", "socks") else "local" if scope == "local" else None)
    if smart_dns["running"]:
        connection = "smart-dns"
    elif smart_dns["configured"] and not (APP_DIR / "service-smart-dns").exists():
        connection = None
    named_groups = site_group_metadata()
    return {
        "support": support_settings_payload(),
        "running": running,
        "routingRevision": xray_routing_revision(),
        "profile": read_value(STATE_PATH, "mode", "smart"),
        "scope": scope,
        "proxy": proxy,
        "proxyMode": proxy_mode_state(),
        "proxyDiagnostics": proxy_settings_diagnostics(scope),
        "exitCountry": country_model(config, read_value(STATE_PATH, "mode", "smart"), selection_mode),
        "activeProxy": active_proxy,
        "connection": connection,
        "network": network,
        "smartDns": smart_dns,
        "measurements": measurements,
        "siteGroupNames": {tag:g["name"] for tag,g in named_groups.items()},
        "siteGroupStrategies": {tag:g["strategy"] for tag,g in named_groups.items()},
        "siteGroupEnabled": {tag:g.get("enabled",True) for tag,g in named_groups.items()},
        "routeHistory": history_view,
        "vpn": vpn,
        "endpoint": {
            "mode": selection_mode,
            "selected": selected,
            "strategy": ("maxspeed" if selected == "auto-maxspeed" else "leastping") if selection_mode == "auto" else None,
            "candidates": candidates,
            "active": active,
            "primary": next((route["tag"] for route in routes if route["primary"]), None),
            "routes": routes,
            "transports": endpoint_transports(config),
        },
    }


def xray_routing_revision():
    try:
        return str(CONFIG_PATH.stat().st_mtime_ns)
    except OSError:
        return None


def xray_policy_payload():
    try:
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        rules = config["routing"]["rules"]
        if not isinstance(rules, list):
            raise ValueError("routing.rules must be a list")
        outbounds = {item["tag"]: item.get("protocol") for item in config.get("outbounds", []) if item.get("tag")}
    except (OSError, ValueError, KeyError, TypeError):
        return {"error": "Не удалось прочитать локальную конфигурацию Xray"}
    rows = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        tag = str(rule.get("ruleTag", ""))
        target = rule.get("balancerTag") or rule.get("outboundTag")
        if not target or target == "bez-api" or tag.startswith("bez-canary-"):
            continue
        action = {"freedom": "direct", "blackhole": "block"}.get(outbounds.get(target), "proxy")
        match = {key: rule[key] for key in ("domain", "ip", "port", "network", "protocol", "source", "sourcePort", "inboundTag") if key in rule}
        rows.append({"match": match, "action": action, "target": target, "custom": tag.startswith("bez-custom-")})
    return {"rules": rows, "running": is_running(), "profile": read_value(STATE_PATH, "mode", "smart")}


def system_proxy_settings():
    try:
        result = subprocess.run(["/usr/sbin/scutil", "--proxy"], capture_output=True, text=True, timeout=2, check=True)
        return dict(re.findall(r"^  ([A-Za-z0-9]+) : ([^\r\n]+)$", result.stdout, re.MULTILINE))
    except (OSError, subprocess.SubprocessError):
        return None


def proxy_settings_diagnostics(scope):
    settings = system_proxy_settings()
    if settings is None:
        return {"pac":"unknown","wpad":None,"conflict":None}
    enabled = settings.get("ProxyAutoConfigEnable") == "1"
    url = settings.get("ProxyAutoConfigURLString", "")
    own = url in ("http://127.0.0.1:28110/proxy.pac","http://localhost:28110/proxy.pac")
    pac = ("bez" if own else "external") if enabled else "off"
    wpad = settings.get("ProxyAutoDiscoveryEnable") == "1"
    return {"pac":pac,"wpad":wpad,"conflict":bool(scope == "global" and (enabled or wpad))}


def active_proxy_state(running, vpn_running, proxy):
    if vpn_running:
        return "vpn"
    if not running:
        return "off"
    settings = system_proxy_settings()
    if settings is None:
        return None
    for kind, mode in (("HTTP", "http"), ("HTTPS", "http"), ("SOCKS", "socks")):
        address = str(settings.get(kind + "Proxy")) + ":" + str(settings.get(kind + "Port"))
        if settings.get(kind + "Enable") == "1" and address == proxy[mode]:
            return mode
    return "off"


def proxy_mode_state():
    value = read_value(PROXY_MODE_PATH, "mode", "http").strip().lower()
    return value if value in ("http", "socks") else "http"


def fetch_server_policy():
    auth_file = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".curl", delete=False) as handle:
            auth_file = handle.name
            handle.write('header = "Authorization: Bearer %s"\n' % CONFIG_TOKEN)
            os.chmod(auth_file, 0o600)
        result = subprocess.run(
            ["curl", "--config", auth_file, "-fsSL", "-m", "12", BASE_URL + "/api/user/client-policy"],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False,
        )
        if result.returncode:
            raise RuntimeError("сервер недоступен: " + (result.stderr.strip() or ("HTTP " + str(result.returncode))))
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("сервер вернул некорректный ответ: " + str(error))
    finally:
        if auth_file:
            try:
                os.unlink(auth_file)
            except OSError:
                pass


def server_policy_payload(force=False):
    with SERVER_POLICY_LOCK:
        cached_at = SERVER_POLICY_CACHE["fetchedAt"]
        fresh = False
        if cached_at:
            try:
                fresh = (datetime.now(timezone.utc) - datetime.fromisoformat(cached_at)).total_seconds() < 300
            except ValueError:
                fresh = False
        if force or not fresh:
            try:
                SERVER_POLICY_CACHE["policy"] = fetch_server_policy()
                SERVER_POLICY_CACHE["fetchedAt"] = datetime.now(timezone.utc).isoformat()
                SERVER_POLICY_CACHE["error"] = None
            except (RuntimeError, OSError, subprocess.SubprocessError) as error:
                SERVER_POLICY_CACHE["error"] = str(error)
        return {
            "policy": SERVER_POLICY_CACHE["policy"],
            "fetchedAt": SERVER_POLICY_CACHE["fetchedAt"],
            "error": SERVER_POLICY_CACHE["error"],
        }


def native_vpn_interface():
    if not NATIVE_RUNNER.is_file() or not (APP_DIR / "native-xray-state.json").exists():
        return None
    try:
        result = subprocess.run([str(NATIVE_RUNNER), "status", str(CONFIG_PATH)],
                                capture_output=True, text=True, timeout=3, check=False)
        name = result.stdout.strip()
        return name if result.returncode == 0 and re.fullmatch(r"utun\d+", name) else None
    except (OSError, subprocess.SubprocessError):
        return None


def vpn_state():
    interface = native_vpn_interface()
    if interface:
        return {"running": True, "installed": True, "backend": "xray", "interface": interface,
                "nativeAvailable": True, "config": str(CONFIG_PATH)}
    try:
        probe = subprocess.run(["/bin/launchctl", "print", "system/" + VPN_DAEMON_LABEL],
                               text=True, capture_output=True, timeout=3, check=False)
        running = probe.returncode == 0 and "state = running" in probe.stdout
    except (OSError, subprocess.SubprocessError):
        running = False
    installed = Path("/Library/PrivilegedHelperTools/com.bezrabotnyi.bez").exists() or running
    return {"running": running, "installed": installed, "backend": "sing-box" if running else None,
            "nativeAvailable": NATIVE_RUNNER.is_file(), "config": str(VPN_CONFIG_PATH)}


def apply_hosts(target, confirmation=None):
    if target == "refresh":
        # Never infer an active edge from the potentially stale cached copy.
        try:
            live_text = HOSTS_SOURCE_PATH.read_text(encoding="utf-8", errors="replace")
        except OSError as error:
            raise RuntimeError("Нельзя определить текущий edge: " + str(error))
        begin = ${JSON.stringify(HOSTS_BLOCK_BEGIN)}
        end = ${JSON.stringify(HOSTS_BLOCK_END)}
        block = live_text.partition(begin)
        if not block[1] or end not in block[2]:
            raise ValueError("Блок Bez не установлен; сначала выберите vpn2, vusa или fin")
        content = block[2].split(end, 1)[0]
        match = re.search(r"(?m)^# OpenAI/Claude via (vpn2|vusa|fin) Xray SNI edge[ \t]*$", content)
        if not match:
            raise ValueError("Текущий edge неизвестен; выберите vpn2, vusa или fin")
        target = match.group(1)
    if target not in ("vpn2", "vusa", "fin", "off"):
        raise ValueError("Некорректный hosts target")
    return run_cli(["hosts", target] + (["--accept-unverified"] if confirmation == "hosts-unverified" else []))


def parse_hosts_records(full_text, begin, end):
    records = []
    inside = False
    edge = None
    for raw_line in full_text.splitlines():
        line = raw_line.strip()
        if line == begin:
            inside = True
            edge = None
            continue
        if line == end:
            inside = False
            edge = None
            continue
        if line.startswith("# OpenAI/Claude via "):
            match = re.search(r"via\s+([A-Za-z0-9_-]+)\s+Xray", line)
            edge = match.group(1) if match else "unknown"
            continue
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        ip = parts[0]
        for domain in parts[1:]:
            if domain.startswith("#"):
                break
            records.append({"ip": ip, "domain": domain, "edge": edge, "managed": inside, "active": inside})
    return records

def hosts_preview():
    begin = ${JSON.stringify(HOSTS_BLOCK_BEGIN)}
    end = ${JSON.stringify(HOSTS_BLOCK_END)}
    domains = ${JSON.stringify(SNI_EDGE_DOMAINS)}
    fetched_at = utc_now()
    source, warning = "live", None
    try:
        full_text = HOSTS_SOURCE_PATH.read_text(encoding="utf-8", errors="replace")
        if len(full_text.encode("utf-8")) > 524288:
            raise RuntimeError("/etc/hosts слишком велик для предпросмотра")
        # Rootless read. Cache is private to this Mac user and is not a config source.
        atomic_json(HOSTS_CACHE_PATH, {"fullText": full_text, "fetchedAt": fetched_at})
    except (OSError, RuntimeError) as error:
        try:
            cache = json.loads(HOSTS_CACHE_PATH.read_text(encoding="utf-8"))
            full_text = cache["fullText"]
            if not isinstance(full_text, str):
                raise ValueError("Кэш hosts повреждён")
            fetched_at = cache.get("fetchedAt")
            source = "cache"
            warning = "Не удалось перечитать /etc/hosts: " + str(error)
        except (OSError, ValueError, KeyError, TypeError):
            raise RuntimeError("Нет доступа к /etc/hosts и нет сохранённой копии: " + str(error))
    current = []
    inside = False
    for line in full_text.splitlines():
        if line == begin:
            inside = True
        if inside:
            current.append(line)
        if line == end:
            inside = False
    def plan(target, ip):
        return "\n".join([begin, "# OpenAI/Claude via " + target + " Xray SNI edge", *[ip + "\t" + domain for domain in domains], end])
    vpn2_plan = plan("vpn2", ${JSON.stringify(MACOS_SNI_EDGE_IPS.vpn2)})
    vusa_plan = plan("vusa", ${JSON.stringify(MACOS_SNI_EDGE_IPS.vusa)})
    fin_plan = plan("fin", ${JSON.stringify(MACOS_SNI_EDGE_IPS.fin)})
    return {"fullText": full_text, "source": source, "fetchedAt": fetched_at, "warning": warning,
            "syncEnabled": not (APP_DIR / "hosts-disabled").exists(),
            "current": "\n".join(current),
            "records": parse_hosts_records(full_text, begin, end),
            "plans": {"vpn2": parse_hosts_records(vpn2_plan, begin, end),
                      "vusa": parse_hosts_records(vusa_plan, begin, end),
                      "fin": parse_hosts_records(fin_plan, begin, end)},
            "vpn2": vpn2_plan, "vusa": vusa_plan, "fin": fin_plan}

${macosConnectionControlPython}

SITE_MUTATION_LOCAL=threading.local()

@contextlib.contextmanager
def site_runtime_guard():
    APP_DIR.mkdir(parents=True,exist_ok=True)
    fd=os.open(APP_DIR/"runtime.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        SITE_MUTATION_LOCAL.fd=fd
        yield
    finally:
        SITE_MUTATION_LOCAL.fd=None
        os.close(fd)

class BezConfirmationRequired(RuntimeError):
    def __init__(self, confirmation, message):
        self.confirmation = confirmation
        super().__init__(message)


def run_cli(arguments):
    if not CLI_PATH.exists():
        raise RuntimeError("bez CLI не найден")
    fd=getattr(SITE_MUTATION_LOCAL,"fd",None)
    inherited={"env":{**os.environ,"BEZ_RUNTIME_LOCK_FD":str(fd)},"pass_fds":(fd,)} if fd is not None else {}
    if bez_connection_cli(arguments):
        deadline = bez_connection_deadline()
        environment = {**inherited.get("env", os.environ), "BEZ_CONNECTION_DEADLINE": str(deadline)}
        result = bez_connection_process([str(CLI_PATH), *arguments], deadline + 6 * BEZ_CONNECTION_KILL_GRACE + 0.2,
                                        env=environment, pass_fds=inherited.get("pass_fds", ()),
                                        cleanup_grace=4 * BEZ_CONNECTION_KILL_GRACE)
    else:
        result = subprocess.run(
            [str(CLI_PATH), *arguments],
            **inherited,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            # Smart DNS retains its own existing transaction and validation budget.
            timeout=900 if arguments and arguments[0] in ("site-rules-refresh", "routes-refresh", "exit-country", "policy-sync") else 120,
            check=False,
        )
    message = result.stdout.strip()
    if result.returncode == 75:
        for line in message.splitlines():
            if arguments and arguments[0] == "hosts" and line.startswith("BEZ_CONFIRM_HOSTS_UNVERIFIED: "):
                raise BezConfirmationRequired("hosts-unverified", line.split(": ",1)[1])
            if arguments and arguments[0] == "profile" and line.startswith("BEZ_CONFIRM_PROFILE_CACHE: "):
                raise BezConfirmationRequired("profile-cache", line.split(": ",1)[1])
    if result.returncode:
        connection_error = bez_connection_error(message)
        if connection_error is not None:
            raise connection_error
        raise RuntimeError(message or "bez завершился с ошибкой")
    warnings = [line for line in message.splitlines() if "warning:" in line]
    return "\n".join([message.splitlines()[-1], *[line for line in warnings if line != message.splitlines()[-1]]]) if message else "Готово"


def run_update_worker():
    try:
        with COMMAND_LOCK:
            message = run_cli(["update"])
        UPDATE_STATE.update({"state": "done", "detail": message, "finishedAt": utc_now()})
    except Exception as error:
        UPDATE_STATE.update({"state": "error", "detail": str(error)[:250], "finishedAt": utc_now()})
    finally:
        atomic_json(UPDATE_STATE_PATH, UPDATE_STATE)
        UPDATE_LOCK.release()


def start_update():
    if not UPDATE_LOCK.acquire(blocking=False):
        return dict(UPDATE_STATE)
    UPDATE_STATE.update({"state": "running", "detail": None, "startedAt": utc_now(), "finishedAt": None})
    atomic_json(UPDATE_STATE_PATH, UPDATE_STATE)
    threading.Thread(target=run_update_worker, daemon=True, name="bez-update").start()
    return dict(UPDATE_STATE)


def update_payload():
    return dict(UPDATE_STATE)


${macNetworksPython}

${bezDesktopPythonSupport()}
${macosDesktopAdapterPython}
${macosSupportPython}

class Handler(BaseHTTPRequestHandler):
    server_version = "BezLocal/1"

    def allowed_host(self):
        host = self.headers.get("Host", "").split(":", 1)[0]
        return host in ("127.0.0.1", "localhost")

    def allowed_origin(self):
        origin = self.headers.get("Origin")
        return origin is None or origin == "http://" + self.headers.get("Host", "")

    def send_bytes(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, payload):
        self.send_bytes(status, "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def do_GET(self):
        if not self.allowed_host():
            self.send_json(403, {"error": "Недопустимый Host", "code": "invalid_host"})
            return
        if not self.allowed_origin():
            self.send_json(403, {"error": "Недопустимый Origin", "code": "invalid_origin"})
            return
        url = urlparse(self.path)
        path = url.path
        if path in ("/", "/advanced"):
            body = PAGE.replace("__BEZ_CSRF__", CSRF_TOKEN).encode("utf-8")
            self.send_bytes(200, "text/html; charset=utf-8", body)
        elif path == "/api/network-services":
            try:
                self.send_json(200, network_payload())
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                self.send_json(503, {"error": str(error)})
        elif path == "/api/smart-dns-health":
            try:
                self.send_json(200, json.loads(run_cli(["smart-dns-health", "get"])))
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                self.send_json(503, {"error": str(error)})
        elif path == "/api/v1/contract":
            self.send_json(200, BEZ_DESKTOP_CONTRACT)
        elif path == "/api/v1/state":
            self.send_json(200, desktop_state_payload())
        elif path == "/api/v1/session":
            self.send_json(200, {"csrfToken": CSRF_TOKEN})
        elif path == "/api/status":
            self.send_json(200, status_payload())
        elif path == "/api/cli-update":
            self.send_json(200, cli_update_payload())
        elif path == "/api/route-history/trend":
            try:
                self.send_json(200, route_history_series_payload(parse_qs(url.query)))
            except ValueError as error:
                self.send_json(409, {"error": str(error)})
        elif path == "/api/diagnostics":
            self.send_json(200, diagnostics_payload(parse_qs(url.query).get("run", [None])[0], parse_qs(url.query).get("network", [None])[0]))
        elif path == "/api/hosts-preview":
            self.send_json(200, hosts_preview())
        elif path == "/api/update":
            self.send_json(200, update_payload())
        elif path == "/api/auto-heal":
            self.send_json(200, auto_heal_payload())
        elif path == "/api/policy":
            self.send_json(200, policy_data())
        elif path == "/api/site-rules":
            self.send_json(200, {"sites":site_load(APP_DIR)["sites"]})
        elif path == "/api/site-groups":
            self.send_json(200, site_groups_payload())
        elif path == "/api/xray-policy":
            policy = xray_policy_payload()
            self.send_json(503 if "error" in policy else 200, policy)
        elif path == "/api/server-policy":
            self.send_json(200, server_policy_payload(force=url.query == "refresh=1"))
        elif path == "/api/vpn":
            self.send_json(200, vpn_state())
        elif path == "/proxy.pac":
            self.send_bytes(200, "application/x-ns-proxy-autoconfig; charset=utf-8", pac_script().encode("utf-8"))
        else:
            self.send_json(404, {"error": "Не найдено"})

    def do_POST(self):
        if not self.allowed_host():
            self.send_json(403, {"error": "Недопустимый Host", "code": "invalid_host"})
            return
        if not self.allowed_origin():
            self.send_json(403, {"error": "Недопустимый Origin", "code": "invalid_origin"})
            return
        if not secrets.compare_digest(self.headers.get("X-Bez-CSRF", ""), CSRF_TOKEN):
            self.send_json(403, {"error": "Сессия Bez обновилась", "code": "csrf_mismatch"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > 131072:
                raise ValueError("Некорректный запрос")
            payload = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(payload, dict):
                raise ValueError("Некорректный запрос")
            path = urlparse(self.path).path
            if path == "/api/support-settings":
                message = support_settings_set(payload)
                self.send_json(200, {"message":message,"status":status_payload()})
                return
            if path == "/api/v1/actions":
                status, result = desktop_action(payload)
                self.send_json(status, result)
                return
            if path == "/api/exit-country":
                profile, main = payload.get("profile"), payload.get("main")
                ai = validate_ai_country(payload["ai"]) if "ai" in payload else None
                if not isinstance(profile, str) or not isinstance(main, str) or main not in ("auto", *COUNTRY_LABELS):
                    raise ValueError("Некорректная страна или профиль")
                with PROFILE_COMMAND_LOCK, COMMAND_LOCK:
                    run_cli(["exit-country", profile, main, json.dumps(ai, allow_nan=False)])
                    base = config_data()
                    model = country_model(base, read_value(STATE_PATH, "mode", "smart"), endpoint_selection(base)[0])
                self.send_json(200, model)
                return
            if path in ("/api/site-rule","/api/site-groups"):
                with PROFILE_COMMAND_LOCK, COMMAND_LOCK, site_runtime_guard():
                    result = site_edit(payload) if path == "/api/site-rule" else site_groups_edit(payload)
                self.send_json(200, result)
                return
            if path == "/api/connection-compare":
                self.send_json(200, connection_compare_payload())
                return
            if path == "/api/smart-dns-health":
                with COMMAND_LOCK:
                    settings = json.loads(run_cli(["smart-dns-health", "set", json.dumps(payload)]))
                self.send_json(200, settings)
                return
            if path == "/api/network-services":
                with COMMAND_LOCK:
                    change_service(payload)
                    data = network_payload()
                self.send_json(200, data)
                return
            if path == "/api/quick-setup":
                result = quick_setup(payload.get("requestId"))
                self.send_json(200, {**{k:v for k,v in result.items() if not k.startswith("_")}, "status": status_payload()})
                return
            if path == "/api/profile":
                profile = payload.get("profile")
                scope = payload.get("scope")
                if profile not in ("smart", "full", "all", "custom", "ru") or scope not in (None, "local", "global"):
                    raise ValueError("Некорректный профиль")
                with PROFILE_COMMAND_LOCK:
                    message = run_cli(["profile", profile])
                    if scope is not None:
                        with bez_connection_guard(scope):
                            message = run_cli(["connection", scope])
            elif path == "/api/connection":
                mode = payload.get("mode")
                if mode not in ("off", "vpn", "local", "global", "http", "socks", "smart-dns"):
                    raise ValueError("Некорректный режим подключения")
                with bez_connection_guard(mode):
                    message = run_cli(["connection", mode])
            elif path == "/api/endpoint":
                endpoint = payload.get("endpoint")
                if not isinstance(endpoint, str) or not endpoint:
                    raise ValueError("Endpoint не выбран")
                strategy = payload.get("strategy")
                if strategy is not None and (endpoint != "auto" or strategy not in ("leastping", "maxspeed")):
                    raise ValueError("Некорректный режим Auto")
                with COMMAND_LOCK:
                    message = run_cli(["endpoint", endpoint] + ([strategy] if strategy else []))
            elif path == "/api/diagnostics/run":
                endpoint = payload.get("endpoint")
                if endpoint is not None and (not isinstance(endpoint, str) or endpoint not in probe_endpoints(config_data())):
                    raise ValueError("Выберите доступный endpoint")
                self.send_json(202, start_diagnostics(endpoint))
                return
            elif path == "/api/update":
                self.send_json(202, start_update())
                return
            elif path == "/api/cli-update":
                if payload == {"install": True}:
                    message = run_cli(["auto-update", "now"])
                elif payload.get("check") is True:
                    with COMMAND_LOCK:
                        message = run_cli(["auto-update", "check"])
                else:
                    enabled = payload.get("enabled")
                    if not isinstance(enabled, bool):
                        raise ValueError("Некорректная настройка автообновления CLI")
                    with COMMAND_LOCK:
                        message = run_cli(["auto-update", "on" if enabled else "off"])
                result = cli_update_payload()
                result["message"] = message
                self.send_json(200, result)
                return
            elif path == "/api/auto-heal":
                if not payload or payload.keys() - {"enabled", "intervalSeconds", "speedLimitMiBPerHour"}:
                    raise ValueError("Некорректная настройка проверки маршрутов")
                if "enabled" in payload and not isinstance(payload["enabled"], bool):
                    raise ValueError("Некорректная настройка проверки маршрутов")
                if "intervalSeconds" in payload and not valid_auto_interval(payload["intervalSeconds"]):
                    raise ValueError("Укажите целое число секунд от 10 до 3600")
                if "speedLimitMiBPerHour" in payload and not valid_auto_speed_limit(payload["speedLimitMiBPerHour"]):
                    raise ValueError("Укажите целое неотрицательное число МиБ в час. 0 отключает лимит.")
                with AUTO_HEAL_LOCK:
                    settings = auto_heal_settings()
                    settings.update(payload)
                    save_auto_heal_settings(settings)
                    if "enabled" in payload:
                        AUTO_HEAL_STATE.update({"status": "idle" if settings["enabled"] else "disabled", "detail": None})
                        save_auto_heal_state()
                self.send_json(200, auto_heal_payload())
                return
            elif path == "/api/auto-heal/run":
                self.send_json(202, start_auto_heal_check())
                return
            elif path == "/api/policy":
                policy = validate_policy(payload.get("policy"))
                apply_policy = payload.get("apply", False)
                scope = payload.get("scope", "global")
                if not isinstance(apply_policy, bool) or scope not in ("local", "global"):
                    raise ValueError("Некорректные параметры Smart policy")
                previous = CUSTOM_POLICY_PATH.read_bytes() if CUSTOM_POLICY_PATH.exists() else None
                atomic_json(CUSTOM_POLICY_PATH, policy)
                message = "Правила Custom сохранены на Mac"
                if apply_policy:
                    try:
                        with PROFILE_COMMAND_LOCK:
                            message = run_cli(["profile", "custom"])
                    except (RuntimeError, subprocess.TimeoutExpired):
                        if previous is None:
                            CUSTOM_POLICY_PATH.unlink(missing_ok=True)
                        else:
                            CUSTOM_POLICY_PATH.write_bytes(previous)
                            os.chmod(CUSTOM_POLICY_PATH, 0o600)
                        raise
                    message = "Правила Custom применены в Xray"
                self.send_json(200, {"message": message, "policy": policy, "status": status_payload() if apply_policy else None})
                return
            elif path == "/api/off":
                with COMMAND_LOCK:
                    message = run_cli(["off"])
            elif path == "/api/proxy-mode":
                mode = payload.get("mode")
                if mode not in ("http", "socks"):
                    raise ValueError("mode must be http or socks")
                with bez_connection_guard(mode):
                    message = run_cli(["proxy-mode", mode])
            elif path == "/api/vpn":
                enabled = payload.get("enabled")
                if not isinstance(enabled, bool):
                    raise ValueError("Некорректный запрос VPN")
                with COMMAND_LOCK:
                    backend = payload.get("backend")
                    if backend is None:
                        message = run_cli(["connection", "vpn" if enabled else "local"])
                    elif enabled and backend in ("xray", "sing-box"):
                        message = run_cli(["vpn", "on", backend])
                    else:
                        raise ValueError("Неизвестный движок VPN")
            elif path == "/api/hosts":
                target = payload.get("target")
                if not isinstance(target, str):
                    raise ValueError("Некорректный hosts target")
                with COMMAND_LOCK:
                    message = apply_hosts(target)
            else:
                self.send_json(404, {"error": "Не найдено"})
                return
            self.send_json(200, {"message": message, "status": status_payload()})
        except BezConnectionFailure as error:
            self.send_json(503, error.payload())
        except BezConfirmationRequired as warning:
            self.send_json(409, {"error": str(warning), "code": "confirmation_required", "confirmation": warning.confirmation})
        except (ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
            self.send_json(400, {"error": str(error)})

    def log_message(self, format, *args):
        return


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=28110)
    args = parser.parse_args()
    restore_auto_heal_state()
    if UPDATE_STATE_PATH.exists():
        try:
            last_update = json.loads(UPDATE_STATE_PATH.read_text(encoding="utf-8"))
            if isinstance(last_update, dict):
                if last_update.get("state") == "running":
                    last_update.update({"state": "idle", "detail": "После перезапуска проверьте конфигурацию", "finishedAt": utc_now()})
                UPDATE_STATE.update(last_update)
        except (OSError, ValueError):
            pass
    threading.Thread(target=follow_smart_dns_service, daemon=True, name="bez-dns-primary").start()
    atexit.register(ENDPOINT_AUTO.close)
    threading.Thread(target=auto_heal_loop, daemon=True, name="bez-auto-heal").start()
    threading.Thread(target=support_loop, daemon=True, name="bez-support").start()
    threading.Thread(target=reconcile_cli_updater, daemon=True, name="bez-cli-updater").start()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
`;
  return python
    .replace("__BEZ_BASE_URL__", () => baseUrl)
    .replace("__BEZ_CONFIG_TOKEN__", () => configToken)
    .replace("__BEZ_CLI_VERSION__", () => JSON.stringify(BEZ_CLI_VERSION))
    .replace("__BEZ_DESKTOP_HOST_TARGETS__", () => Buffer.from(JSON.stringify({targets: getBezHostsTargets(), begin: HOSTS_BLOCK_BEGIN, end: HOSTS_BLOCK_END}), "utf8").toString("base64"))
    .replace("__BEZ_NETWORK_IDENTITY_PYTHON__", () => macosNetworkIdentityPython)
    .replace("__BEZ_ROUTE_HISTORY_PYTHON__", () => macosRouteHistoryPython)
    .replace("__BEZ_AUTO_PYTHON__", () => macosAutoPython);
}

/**
 * Embed a value into a bash double-quoted string.
 *
 * A token is a credential, and a credential that reaches a shell must not be
 * able to expand: `$` and a backtick would run a command when the script
 * runs, and a quote would end the string. The panel generates base64url
 * tokens, but the escaping does not rely on that.
 */
export function bashDoubleQuoted(value: string): string {
  return `"${value.replace(/[\\"$`]/g, (character) => `\\${character}`)}"`;
}

export function bezMacInstallerScript(publicBaseUrl: string, clientToken: string): string {
  const infrastructure = getInfrastructureConfig();
  const fallbackHosts = infrastructure.app.bootstrapFallbackHosts
    ?? (infrastructure.app.bootstrapFallbackIp ? [new URL(publicBaseUrl).hostname] : []);
  const script = String.raw`#!/bin/bash
set -euo pipefail

# Rootless MVP: Xray listens on localhost and macOS network services use its
# HTTP/SOCKS proxy. A transparent TUN would require administrator privileges.
BASE_URL="__BEZ_BASE_URL__"
BASE_FALLBACK_IP="__BEZ_FALLBACK_IP__"
HOME_NETWORK_PROBE="__BEZ_HOME_PROBE__"
HOME_NETWORK_CIDR="__BEZ_HOME_CIDR__"
HOME_NETWORK_GATEWAY="__BEZ_HOME_GATEWAY__"
CONFIG_TOKEN="__BEZ_CONFIG_TOKEN__"
CLI_VERSION="__BEZ_CLI_VERSION__"
CLI_LATEST_VERSION="${"$"}{BEZ_EXPECTED_VERSION:-}"
PROFILE="__BEZ_PROFILE__"
CLI_DIR="$HOME/.local/bin"
CLI_PATH="$HOME/.local/bin/bez"
BEZ_RUST_BIN="$HOME/.local/lib/bez-rust/bez"
APP_DIR="$HOME/Library/Application Support/BezVPN"
${macosCanaryLatchShell}
BEZ_RUNTIME_DIR="/Library/Application Support/BezVPN/runtime"
BEZ_PYTHON=/usr/bin/python3
${macosPackageRuntimeGuardShell}
if [[ -e "$BEZ_RUNTIME_DIR" || -L "$BEZ_RUNTIME_DIR" ]]; then
  bez_package_runtime_trusted "$BEZ_RUNTIME_DIR" || { bez_package_runtime_diagnose "$BEZ_RUNTIME_DIR"; echo "bez: untrusted packaged runtime" >&2; exit 1; }
  [[ -x "$BEZ_RUNTIME_DIR/python/bin/python3" ]] || { echo "bez: packaged Python is missing" >&2; exit 1; }
  BEZ_PYTHON="$BEZ_RUNTIME_DIR/python/bin/python3"
  if [[ -x "$BEZ_RUNTIME_DIR/bez" ]]; then BEZ_RUST_BIN="$BEZ_RUNTIME_DIR/bez"; fi
  if [[ -x "$HOME/.local/lib/bez-rust/current/bez" ]]; then BEZ_RUST_BIN="$HOME/.local/lib/bez-rust/current/bez"; fi
fi
XRAY_BIN="$APP_DIR/bin/xray"
GEO_DIR="$APP_DIR/bin"
CONFIG_PATH="$APP_DIR/config.json"
BUNDLE_MARKER="$APP_DIR/bundle-offline"
STATE_PATH="$APP_DIR/state"
PROXY_STATE="$APP_DIR/proxy-state"
PORT_STATE="$APP_DIR/ports"
BASE_CONFIG_PATH="$APP_DIR/config-base.json"
HEAL_RULES_PATH="$APP_DIR/heal-rules.json"
HEAL_AUDIT_PATH="$APP_DIR/heal-audit.log"
CUSTOM_POLICY_PATH="$APP_DIR/custom-policy.json"
AUTO_UPDATE_STATE_PATH="$APP_DIR/auto-update"
CLI_UPDATE_STATUS_PATH="$APP_DIR/cli-update-status.json"
AUTO_UPDATE_REQUEST_PATH="$APP_DIR/auto-update-request"
ENDPOINT_STATE="$APP_DIR/endpoint"
TELEMETRY_STATE="$APP_DIR/telemetry"
WEB_UI_PATH="$APP_DIR/web-ui.py"
TRAY_BIN="$APP_DIR/bez-tray"
PROXY_MODE_STATE="$APP_DIR/proxy-mode"
VPN_CONFIG_PATH="/Library/Application Support/BezVPN/vpn-tun.json"
NATIVE_RUNNER="/Library/Application Support/BezVPN/runtime/bezvpn-engine"
PRIVILEGED_HELPER="/Library/PrivilegedHelperTools/com.bezrabotnyi.bezvpn"
VPN_PLIST_PATH="/Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist"
VPN_LABEL="com.bezrabotnyi.bez-vpn"
PLIST_PATH="$HOME/Library/LaunchAgents/com.bezrabotnyi.bez.plist"
LABEL="com.bezrabotnyi.bez"
WEB_PLIST_PATH="$HOME/Library/LaunchAgents/com.bezrabotnyi.bez-web.plist"
WEB_LABEL="com.bezrabotnyi.bez-web"
WEB_RUST_LABEL="com.bezrabotnyi.bez-web"
WEB_PYTHON_PLIST_PATH="$APP_DIR/com.bezrabotnyi.bez-web-python.plist"
WEB_OLD_PYTHON_PLIST_PATH="$HOME/Library/LaunchAgents/com.bezrabotnyi.bez-web-python.plist"
WEB_OLD_AUTOHEAL_LABEL="com.bezrabotnyi.bez-rust-autoheal"
WEB_OLD_AUTOHEAL_PLIST_PATH="$HOME/Library/LaunchAgents/com.bezrabotnyi.bez-rust-autoheal.plist"
WEB_PYTHON_LABEL="com.bezrabotnyi.bez-web-python"
TRAY_PLIST_PATH="$HOME/Library/LaunchAgents/com.bezrabotnyi.bez-tray.plist"
TRAY_LABEL="com.bezrabotnyi.bez-tray"
AUTO_UPDATE_PLIST_PATH="$HOME/Library/LaunchAgents/com.bezrabotnyi.bez-auto-update.plist"
AUTO_UPDATE_LABEL="com.bezrabotnyi.bez-auto-update"
LAUNCH_DOMAIN="gui/$(id -u)"
LOG_PATH="$HOME/Library/Logs/BezVPN.log"
WEB_LOG_PATH="$HOME/Library/Logs/BezVPN-web.log"
WEB_PORT=28110
API_PORT=28111
XRAY_VERSION="26.6.1"
SOCKS_PORT=28108
HTTP_PORT=28109
CODEX_INSTALL_DIR="$HOME/.local/bin"

die() { echo "bez: $*" >&2; exit 1; }
need_macos() { [[ "$(uname -s)" == Darwin ]] || die "macOS only"; }
HOSTS_DISABLED_PATH="$APP_DIR/hosts-disabled"
BEZ_HOSTS_BEGIN="# >>> bez vpn2 sni hosts >>>"
BEZ_HOSTS_END="# <<< bez vpn2 sni hosts <<<"

panel_fallback_matches() {
  [[ -n "$BASE_FALLBACK_IP" ]] || return 1
  case "$1" in
    __BEZ_FALLBACK_HOST_CASE__
  esac
  return 1
}

# Check the configured physical home LAN underneath VPN utun interfaces.
physical_home_network() {
  [[ -n "$HOME_NETWORK_PROBE" && -n "$HOME_NETWORK_CIDR" && -n "$HOME_NETWORK_GATEWAY" ]] || return 1
  local interface address gateway route_interface
  route_interface="$(route -n get "$HOME_NETWORK_PROBE" 2>/dev/null | awk '$1 == "interface:" {print $2; exit}')"
  for interface in $(ifconfig -l 2>/dev/null); do
    [[ "$interface" =~ ^en[0-9]+$ ]] || continue
    address="$(ipconfig getifaddr "$interface" 2>/dev/null || true)"
    gateway="$(ipconfig getoption "$interface" router 2>/dev/null || true)"
    if [[ "$gateway" == "$HOME_NETWORK_GATEWAY" && "$route_interface" == "$interface" ]] &&
       "$BEZ_PYTHON" -c 'import ipaddress, sys; sys.exit(0 if ipaddress.ip_address(sys.argv[1]) in ipaddress.ip_network(sys.argv[2], strict=False) else 1)' "$address" "$HOME_NETWORK_CIDR" 2>/dev/null; then
      printf '%s %s\n' "$interface" "$address"
      return 0
    fi
  done
  return 1
}
network_bez() {
  local home default_interface mode
  mode=""
  [[ $# -gt 0 ]] && mode="$1"
  home="$(physical_home_network || true)"
  if [[ "$mode" == "--brief" ]]; then
    [[ -n "$home" ]] && echo home || echo external
    return 0
  fi
  default_interface="$(route -n get default 2>/dev/null | awk '$1 == "interface:" {print $2; exit}')"
  if [[ -n "$home" ]]; then
    echo "Сеть: Домашняя ($home; шлюз $HOME_NETWORK_GATEWAY)"
  else
    echo "Сеть: Внешняя (нет подтверждённого физического домашнего LAN)"
  fi
  if [[ "$default_interface" == utun* ]]; then
    echo "Интернет: через VPN ($default_interface), местоположение сети от этого не меняется"
  elif [[ -n "$default_interface" ]]; then
    echo "Интернет: интерфейс $default_interface"
  fi
}
hosts_current_target() {
  awk -v begin="$BEZ_HOSTS_BEGIN" -v end="$BEZ_HOSTS_END" '
    $0 == begin { inside=1; next }
    $0 == end { inside=0 }
    inside && /^# OpenAI\/Claude via (vpn2|vusa|fin) Xray SNI edge$/ { print $4; exit }
  ' /etc/hosts 2>/dev/null
}
run_privileged() {
  [[ -x "$PRIVILEGED_HELPER" ]] || { echo "bez: run bez setup-privileges once in Terminal" >&2; return 1; }
  /usr/bin/sudo -n "$PRIVILEGED_HELPER" "$1"
}
hosts_bez() {
  local action="status" target count confirmed=0
  [[ $# -ge 1 ]] && action="$1"
  if [[ "${"$"}{2:-}" == --accept-unverified && "$action" =~ ^(sync|vpn2|vusa|fin)$ ]]; then
    confirmed=1
  elif [[ $# -gt 1 ]]; then
    die "invalid hosts confirmation"
  fi
  case "$action" in
    status)
      count="$(awk -v begin="$BEZ_HOSTS_BEGIN" -v end="$BEZ_HOSTS_END" '
        $0 == begin {inside=1; count=0; next}
        $0 == end {if (inside) completed=count; inside=0; next}
        inside && $0 !~ /^[[:space:]]*#/ && NF >= 2 {count++}
        END {print completed+0}
      ' /etc/hosts)"
      echo "BEZ hosts: $count active address entries; selected edge: $(hosts_current_target || true)"
      echo "BEZ hosts: wildcard artifact frames use SmartDNS (not /etc/hosts)"
      [[ -f "$HOSTS_DISABLED_PATH" ]] && echo "BEZ hosts: automatic updates disabled"
      return 0
      ;;
    sync|vpn2|vusa|fin|off)
      if smart_dns_configured; then
        die "сначала переключи Bez с режима Smart DNS, чтобы изменить записи hosts"
      fi
      target="$(hosts_current_target || true)"
      [[ "$target" == vpn2 || "$target" == vusa || "$target" == fin ]] || target=vusa
      [[ "$action" == sync ]] || target="$action"
      if (( confirmed )); then
        run_privileged "hosts-confirm-$target" || return "$?"
      else
        run_privileged "hosts-$target" || return "$?"
      fi
      if [[ "$action" == off ]]; then
        touch "$HOSTS_DISABLED_PATH"
      else
        rm -f "$HOSTS_DISABLED_PATH"
      fi
      ;;
    *) die "usage: bez hosts status|sync|vpn2|vusa|fin|off" ;;
  esac
}
maybe_sync_hosts() {
  [[ "${"$"}{BEZ_SETUP_APPLY:-0}" != 1 ]] || return 0
  bundle_mode && return 0
  smart_dns_configured && return 0
  [[ -e "$HOSTS_DISABLED_PATH" ]] && return 0
  # Hosts is an explicitly selected fallback; normal proxy activation must
  # not create an additional source of DNS routing decisions.
  grep -Fxq "$BEZ_HOSTS_BEGIN" /etc/hosts 2>/dev/null || return 0
  if [[ -x "$PRIVILEGED_HELPER" ]]; then
    hosts_bez sync >/dev/null || echo "bez: hosts sync failed (retry: bez hosts sync)" >&2
  fi
}

installed() { [[ -x "$XRAY_BIN" && -f "$CONFIG_PATH" && -f "$PLIST_PATH" ]]; }
state_mode() {
  local mode="smart"
  if [[ -r "$STATE_PATH" ]]; then
    mode="$(sed -n 's/^mode=//p' "$STATE_PATH" | head -n 1)"
  fi
  [[ "$mode" == smart || "$mode" == all || "$mode" == custom || "$mode" == ru ]] || mode=smart
  printf '%s\n' "$mode"
}
read_ports() {
  [[ -r "$PORT_STATE" ]] || return 1
  local socks http
  socks="$(sed -n 's/^socks=//p' "$PORT_STATE" | head -n 1)"
  http="$(sed -n 's/^http=//p' "$PORT_STATE" | head -n 1)"
  [[ "$socks" =~ ^[0-9]+$ && "$http" =~ ^[0-9]+$ ]] || return 1
  [[ "$socks" != "$WEB_PORT" && "$socks" != "$API_PORT" && "$http" != "$WEB_PORT" && "$http" != "$API_PORT" ]] || return 1
  SOCKS_PORT="$socks"
  HTTP_PORT="$http"
}
port_busy() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
bundle_mode() { [[ -f "$BUNDLE_MARKER" ]]; }
temp_json() {
  local path
  path="$(mktemp "$APP_DIR/$1.XXXXXX")"
  mv "$path" "$path.json"
  printf '%s\n' "$path.json"
}
choose_ports() {
  local base=28108
  while port_busy "$base" || port_busy "$((base + 1))" || (( base <= API_PORT && base + 1 >= WEB_PORT )); do
    [[ "$base" == 28108 ]] && base=29108 || base=$((base + 2))
    [[ "$base" -lt 20000 ]] || die "no free local proxy ports found"
  done
  SOCKS_PORT="$base"
  HTTP_PORT="$((base + 1))"
  printf 'socks=%s\nhttp=%s\n' "$SOCKS_PORT" "$HTTP_PORT" > "$PORT_STATE"
  chmod 600 "$PORT_STATE"
  echo "bez: using local proxy ports SOCKS=$SOCKS_PORT HTTP=$HTTP_PORT"
}
ensure_ports() {
  if read_ports && loaded; then return 0; fi
  if read_ports && ! port_busy "$SOCKS_PORT" && ! port_busy "$HTTP_PORT"; then return 0; fi
  choose_ports
}
download_current_cli() {
  local destination="$1" staged="${"$"}{BEZ_SETUP_STAGED_CLI:-}"
  if [[ -n "$staged" ]]; then
    [[ -f "$staged" && ! -L "$staged" && "$(stat -f '%u' "$staged")" == "$(id -u)" ]] || return 1
    /bin/bash -n "$staged" || return 1
    grep -Fxq "CLI_VERSION=\"$CLI_VERSION\"" "$staged" || return 1
    cp "$staged" "$destination"
    return
  fi
  (
    auth_file="$(mktemp)" || exit 1
    trap 'rm -f "$auth_file"' EXIT
    chmod 600 "$auth_file"
    printf 'header = "Authorization: Bearer %s"\n' "$CONFIG_TOKEN" > "$auth_file"
    if curl -q --proto '=https' --config "$auth_file" -fsSL --connect-timeout 8 --max-time 45 \
      "$BASE_URL/install/bez" -o "$destination"; then
      :
    elif [[ "$BASE_URL" == https://* ]]; then
      local base_host
      base_host="$(printf '%s' "$BASE_URL" | sed 's#^https://##; s#/.*$##')"
      if panel_fallback_matches "$base_host"; then
        echo "bez: DNS/proxy download failed; retrying directly via $BASE_FALLBACK_IP" >&2
        curl -q --noproxy '*' --resolve "$base_host:443:$BASE_FALLBACK_IP" \
          --proto '=https' --config "$auth_file" -fsSL --connect-timeout 8 --max-time 45 \
          "$BASE_URL/install/bez" -o "$destination" || exit 1
      else
        exit 1
      fi
    else
      exit 1
    fi
    bash -n "$destination" || exit 1
    grep -Fq "upgrade) upgrade_bez" "$destination" || exit 1
  )
}
panel_curl() {
  if curl "$@"; then
    return 0
  fi
  local base_host
  base_host="$(printf '%s' "$BASE_URL" | sed 's#^https://##; s#/.*$##')"
  if panel_fallback_matches "$base_host"; then
    echo "bez: panel DNS/proxy request failed; retrying directly via $BASE_FALLBACK_IP" >&2
    curl --noproxy '*' --resolve "$base_host:443:$BASE_FALLBACK_IP" "$@"
  else
    return 1
  fi
}
auto_update_enabled() {
  [[ -r "$AUTO_UPDATE_STATE_PATH" ]] && grep -qx 'enabled=1' "$AUTO_UPDATE_STATE_PATH"
}
write_cli_update_status() {
  local latest="$1" state="$2" error="$3" current="$4" enabled=0
  auto_update_enabled && enabled=1
  "$BEZ_PYTHON" - "$current" "$latest" "$state" "$error" "$CLI_UPDATE_STATUS_PATH" "$enabled" "$$" <<'PY'
import datetime, json, os, re, sys

current, latest, state, error, path, enabled, worker_pid = sys.argv[1:]
def version(value):
    if not re.fullmatch(r"[0-9]+(?:[.][0-9]+){1,3}", value or ""):
        return None
    return tuple(int(part) for part in value.split("."))
installed, newest = version(current), version(latest)
payload = {
    "currentVersion": current,
    "latestVersion": latest or None,
    "updateAvailable": bool(installed is not None and newest is not None and newest > installed),
    "autoUpdateEnabled": enabled == "1",
    "workerPid": int(worker_pid) if state in ("checking", "updating") else None,
    "checkedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z") if state != "checking" else None,
    "state": state,
    "error": error or None,
}
temporary = path + "." + str(os.getpid()) + ".tmp"
with open(temporary, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, ensure_ascii=False, separators=(",", ":"))
os.chmod(temporary, 0o600)
os.replace(temporary, path)
PY
}
fetch_latest_cli_version() (
  local response
  auth_file="$(mktemp)" || exit 1
  trap 'rm -f "$auth_file"' EXIT
  chmod 600 "$auth_file"
  printf '%s\n' "header = \"Authorization: Bearer $CONFIG_TOKEN\"" > "$auth_file"
  response="$(panel_curl --proto '=https' --config "$auth_file" -fsSL --connect-timeout 8 --max-time 12 \
    "$BASE_URL/install/bez/version")" || exit 1
  "$BEZ_PYTHON" -c 'import json,re,sys; value=json.loads(sys.argv[1]).get("version", ""); sys.exit(2) if not re.fullmatch(r"[0-9]+(?:[.][0-9]+){1,3}", value) else print(value)' "$response"
)
cli_update_available() {
  "$BEZ_PYTHON" - "$1" "$2" <<'PY'
import re, sys
def version(value):
    if not re.fullmatch(r"[0-9]+(?:[.][0-9]+){1,3}", value or ""):
        return None
    return tuple(int(part) for part in value.split("."))
current, latest = map(version, sys.argv[1:])
raise SystemExit(0 if current is not None and latest is not None and latest > current else 1)
PY
}
check_cli_update() {
  local latest state
  write_cli_update_status "" checking "" "$CLI_VERSION"
  if ! latest="$(fetch_latest_cli_version 2>/dev/null)"; then
    write_cli_update_status "" error "Сервер версий недоступен" "$CLI_VERSION"
    echo "bez: не удалось проверить новую версию" >&2
    return 1
  fi
  CLI_LATEST_VERSION="$latest"
  state=checked
  if cli_update_available "$CLI_VERSION" "$latest"; then state=available; fi
  write_cli_update_status "$latest" "$state" "" "$CLI_VERSION"
  if [[ "$state" == available ]]; then
    echo "bez: доступна версия $latest (установлена $CLI_VERSION)"
  else
    echo "bez: установлена последняя версия $CLI_VERSION"
  fi
}
write_auto_update_plist() {
  mkdir -p "$(dirname "$AUTO_UPDATE_PLIST_PATH")" "$HOME/Library/Logs"
  local tmp
  tmp="$(mktemp)"
  cat > "$tmp" <<PLIST
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>Label</key><string>$AUTO_UPDATE_LABEL</string><key>ProgramArguments</key><array><string>$CLI_PATH</string><string>auto-update</string><string>run</string></array><key>StartInterval</key><integer>900</integer><key>RunAtLoad</key><true/><key>StandardOutPath</key><string>$HOME/Library/Logs/BezVPN-auto-update.log</string><key>StandardErrorPath</key><string>$HOME/Library/Logs/BezVPN-auto-update.log</string></dict></plist>
PLIST
  mv "$tmp" "$AUTO_UPDATE_PLIST_PATH"
  chmod 600 "$AUTO_UPDATE_PLIST_PATH"
}
auto_update_loaded() { launchctl print "$LAUNCH_DOMAIN/$AUTO_UPDATE_LABEL" >/dev/null 2>&1; }
auto_update_agent_running() {
  launchctl print "$LAUNCH_DOMAIN/$AUTO_UPDATE_LABEL" 2>/dev/null | grep -q 'state = running'
}
ensure_auto_update_agent() {
  local job="$LAUNCH_DOMAIN/$AUTO_UPDATE_LABEL"
  if auto_update_loaded; then
    if launchctl print "$job" 2>/dev/null | grep -q 'run interval = 900 seconds'; then return 0; fi
    # Don't unload an old updater while it is upgrading itself.
    if auto_update_agent_running; then return 0; fi
    launchctl bootout "$job" >/dev/null 2>&1 || return 1
  fi
  write_auto_update_plist || return 1
  launchctl bootstrap "$LAUNCH_DOMAIN" "$AUTO_UPDATE_PLIST_PATH"
}
start_auto_update() {
  ensure_auto_update_agent || return 1
  if auto_update_agent_running; then return 0; fi
  # No -k: simultaneous requests must not kill the current installation.
  launchctl kickstart "$LAUNCH_DOMAIN/$AUTO_UPDATE_LABEL"
}
stop_auto_update() {
  # Finishing a started installation is safer than stopping mid-replacement.
  if auto_update_agent_running; then return 0; fi
  if auto_update_loaded; then launchctl bootout "$LAUNCH_DOMAIN/$AUTO_UPDATE_LABEL" >/dev/null 2>&1 || true; fi
  rm -f "$AUTO_UPDATE_PLIST_PATH"
}
auto_update_status() {
  local enabled=0
  auto_update_enabled && enabled=1
  "$BEZ_PYTHON" - "$CLI_VERSION" "$enabled" "$CLI_UPDATE_STATUS_PATH" <<'PY'
import json, sys
current, enabled, path = sys.argv[1:]
try:
    with open(path, encoding="utf-8") as stream:
        saved = json.load(stream)
except (OSError, ValueError):
    saved = {}
latest = saved.get("latestVersion") or ""
checked = saved.get("checkedAt") or ""
error = saved.get("error") or ""
print("Bez CLI: v" + current)
print("Автообновление CLI: " + ("включено" if enabled == "1" else "выключено"))
if latest:
    print("Последняя версия: v" + latest)
if saved.get("updateAvailable"):
    print("Обновление доступно")
if checked:
    print("Последняя проверка: " + checked)
if error:
    print("Ошибка проверки: " + error)
elif saved.get("state") == "updating":
    print("Статус: устанавливается обновление")
PY
}
auto_update_bez() {
  local action=status
  if [[ $# -gt 0 ]]; then action="$1"; shift; fi
  case "$action" in
    on)
      [[ $# -eq 0 ]] || die "usage: bez auto-update on"
      mkdir -p "$APP_DIR"
      printf 'enabled=1\n' > "$AUTO_UPDATE_STATE_PATH"
      chmod 600 "$AUTO_UPDATE_STATE_PATH"
      start_auto_update || die "не удалось включить фоновое автообновление"
      echo "bez: автообновление CLI включено; проверки каждые 15 минут"
      ;;
    off)
      [[ $# -eq 0 ]] || die "usage: bez auto-update off"
      printf 'enabled=0\n' > "$AUTO_UPDATE_STATE_PATH"
      chmod 600 "$AUTO_UPDATE_STATE_PATH"
      echo "bez: автообновление CLI выключено; ручное обновление доступно"
      ;;
    status)
      [[ $# -eq 0 ]] || die "usage: bez auto-update status"
      auto_update_status
      ;;
    check)
      [[ $# -eq 0 ]] || die "usage: bez auto-update check"
      if auto_update_agent_running; then
        echo "bez: обновление уже проверяется или устанавливается"
        return 0
      fi
      check_cli_update || return 1
      if auto_update_enabled && cli_update_available "$CLI_VERSION" "$CLI_LATEST_VERSION"; then
        start_auto_update || return 1
      fi
      ;;
    now)
      [[ $# -eq 0 ]] || die "usage: bez auto-update now"
      mkdir -p "$APP_DIR"
      (umask 077; touch "$AUTO_UPDATE_REQUEST_PATH")
      start_auto_update || die "Не удалось запустить установщик через launchd"
      echo "bez: обновление запущено"
      ;;
    reconcile)
      [[ $# -eq 0 ]] || die "usage: bez auto-update reconcile"
      if auto_update_enabled || [[ -e "$AUTO_UPDATE_REQUEST_PATH" ]]; then
        ensure_auto_update_agent || return 1
        if [[ -e "$AUTO_UPDATE_REQUEST_PATH" ]] && ! auto_update_agent_running; then
          start_auto_update || return 1
        fi
      fi
      ;;
    run)
      [[ $# -eq 0 ]] || die "usage: bez auto-update run"
      if [[ -e "$AUTO_UPDATE_REQUEST_PATH" ]]; then
        rm -f "$AUTO_UPDATE_REQUEST_PATH"
      else
        auto_update_enabled || exit 0
      fi
      if ! check_cli_update; then exit 1; fi
      if ! cli_update_available "$CLI_VERSION" "$CLI_LATEST_VERSION"; then
        recommended_policy_sync || echo "bez: не удалось обновить рекомендации; сохранены прежние правила" >&2
        exit 0
      fi
      write_cli_update_status "$CLI_LATEST_VERSION" updating "" "$CLI_VERSION"
      # Use an independent invocation. A fatal error in upgrade_bez must
      # return to this worker and become a durable error receipt, not exit it.
      if BEZ_EXPECTED_VERSION="$CLI_LATEST_VERSION" "$CLI_PATH" upgrade; then
        local installed_version
        installed_version="$("$CLI_PATH" version)"
        if [[ "$installed_version" == "$CLI_LATEST_VERSION" ]]; then
          write_cli_update_status "$installed_version" updated "" "$installed_version"
          echo "bez: обновление до $installed_version завершено"
          return 0
        fi
      fi
      write_cli_update_status "$CLI_LATEST_VERSION" error "Не удалось завершить обновление; см. BezVPN-auto-update.log" "$CLI_VERSION"
      return 1
      ;;
    *) die "usage: bez auto-update on|off|status|check|now|reconcile" ;;
  esac
}
install_cli() {
  mkdir -p "$CLI_DIR" || die "cannot create $CLI_DIR"
  local tmp
  tmp="$(mktemp "$CLI_DIR/.bez-install.XXXXXXXX")" || die "cannot stage CLI"
  if ! download_current_cli "$tmp"; then rm -f "$tmp"; die "cannot download current bez from VPN Panel"; fi
  if [[ -n "$CLI_LATEST_VERSION" ]] && ! grep -Fxq "CLI_VERSION=\"$CLI_LATEST_VERSION\"" "$tmp"; then
    rm -f "$tmp"; die "Пакет Bez устарел. Скачайте актуальный установщик."
  fi
  chmod 700 "$tmp" || { rm -f "$tmp"; die "cannot protect $CLI_PATH"; }
  mv -f "$tmp" "$CLI_PATH" || { rm -f "$tmp"; die "cannot install $CLI_PATH"; }
  if [[ ":$PATH:" != *":$CLI_DIR:"* ]] && ! grep -Fqx 'export PATH="$HOME/.local/bin:$PATH"' "$HOME/.zprofile" 2>/dev/null; then
    printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$HOME/.zprofile"
  fi
  echo "bez installed at $CLI_PATH"
  if [[ $# -eq 0 ]]; then echo "No administrator password is required. Run: bez install"; fi
}
download_xray() {
  local asset tmp expected actual
  if [[ -x "$BEZ_RUNTIME_DIR/xray" ]] &&
     [[ "$("$BEZ_RUNTIME_DIR/xray" version | awk 'NR == 1 {print $2}')" == "$XRAY_VERSION" ]]; then
    mkdir -p "$APP_DIR/bin"
    local packaged_candidate
    packaged_candidate="$(mktemp "$APP_DIR/bin/.xray.XXXXXXXX")" || return 1
    if install -m 755 "$BEZ_RUNTIME_DIR/xray" "$packaged_candidate" &&
       "$packaged_candidate" version >/dev/null && mv -f "$packaged_candidate" "$XRAY_BIN"; then return 0; fi
    rm -f "$packaged_candidate"
    return 1
  fi
  case "$(uname -m)" in
    arm64) asset=Xray-macos-arm64-v8a.zip ;;
    x86_64) asset=Xray-macos-64.zip ;;
    *) die "unsupported macOS architecture" ;;
  esac
  tmp="$(mktemp -d)"
  curl -fsSL "https://github.com/XTLS/Xray-core/releases/download/v$XRAY_VERSION/$asset" -o "$tmp/xray.zip" || die "cannot download official Xray"
  curl -fsSL "https://github.com/XTLS/Xray-core/releases/download/v$XRAY_VERSION/$asset.dgst" -o "$tmp/xray.dgst" || die "cannot download Xray checksum"
  expected="$(grep -Eio '[0-9a-f]{64}' "$tmp/xray.dgst" | head -n 1)"
  actual="$(shasum -a 256 "$tmp/xray.zip" | awk '{print $1}')"
  [[ "$expected" =~ ^[0-9a-fA-F]{64}$ && "$actual" == "$expected" ]] || die "Xray SHA-256 verification failed"
  unzip -q "$tmp/xray.zip" -d "$tmp/unpacked"
  [[ -x "$tmp/unpacked/xray" ]] || die "Xray archive has no executable"
  mkdir -p "$APP_DIR/bin"
  local candidate
  candidate="$(mktemp "$APP_DIR/bin/.xray.XXXXXXXX")" || return 1
  if ! install -m 755 "$tmp/unpacked/xray" "$candidate" ||
     ! "$candidate" version >/dev/null ||
     ! mv -f "$candidate" "$XRAY_BIN"; then
    rm -f "$candidate"
    rm -rf "$tmp"
    return 1
  fi
  rm -rf "$tmp"
}
ensure_xray_version() {
  local current=""
  if [[ -x "$XRAY_BIN" ]]; then
    current="$("$XRAY_BIN" version 2>/dev/null | awk 'NR == 1 { print $2 }' || true)"
  fi
  if [[ "$current" == "$XRAY_VERSION" ]]; then
    echo "bez: Xray $XRAY_VERSION уже установлен"
    return 0
  fi
  download_xray
}
__BEZ_PRIVILEGE_SHELL__

vpn_daemon_loaded() { vpn_legacy_loaded || vpn_native_configured; }
vpn_legacy_loaded() { launchctl print "system/$VPN_LABEL" >/dev/null 2>&1; }
vpn_native_configured() { [[ -f "$PLIST_PATH" ]] && grep -Fq "$NATIVE_RUNNER" "$PLIST_PATH"; }
vpn_native_interface() {
  [[ -x "$NATIVE_RUNNER" ]] && "$NATIVE_RUNNER" status "$CONFIG_PATH" 2>/dev/null
}
vpn_legacy_on() {
${macosCanaryActivationCheck}
  printf '%s\n' "$SOCKS_PORT" | run_privileged vpn-on
}
vpn_restart_as() {
  write_plist "$1" && restart_daemon && wait_proxy
}
vpn_native_probe() {
  local interface result code peer route_interface
  local deadline=$((SECONDS + 20))
  until interface="$(vpn_native_interface)"; do
    (( SECONDS < deadline )) || return 1
    sleep 0.25
  done
  # Use the same IPv4 capture scope as the legacy adapter and verify the actual peer route.
  result="$(curl -q -4 --noproxy '*' -sS --connect-timeout 4 --max-time 10 -o /dev/null -w '%{http_code} %{remote_ip}' https://t.me/)" || return 1
  read -r code peer <<< "$result"
  [[ "$code" =~ ^[23][0-9][0-9]$ && -n "$peer" ]] || return 1
  route_interface="$(/sbin/route -n get -inet "$peer" | awk '$1 == "interface:" {print $2}')"
  [[ "$route_interface" == "$interface" ]]
}
vpn_switch_backend() (
  local requested="$1" previous=off target="$1" switched=0
  if vpn_native_configured; then previous=xray
  elif vpn_legacy_loaded; then previous=sing-box
  fi
  if [[ "$target" == auto ]]; then
    if [[ -x "$NATIVE_RUNNER" ]] && run_privileged native-check >/dev/null 2>&1; then target=xray
    else target=sing-box
    fi
  fi
  if [[ "$target" == xray ]]; then
    if vpn_native_interface >/dev/null; then echo "bez: native Xray VPN already running"; return 0; fi
    [[ -x "$NATIVE_RUNNER" ]] && run_privileged native-check >/dev/null 2>&1 ||
      { echo "bez: run bez setup-privileges to install native Xray support" >&2; return 1; }
  fi
  restore_backend() {
    (( switched )) || return 0
    # Restore the previous local proxy before re-enabling its TUN adapter.
    if [[ "$previous" == xray && "$target" == sing-box ]]; then
      if vpn_legacy_loaded; then run_privileged vpn-off || return 1; fi
      vpn_restart_as xray && vpn_native_probe
    else
      vpn_restart_as local || return 1
      if [[ "$previous" == sing-box || "$requested" == auto ]]; then vpn_legacy_on; fi
    fi
  }
  trap 'if (( switched )); then restore_backend || echo "bez: rollback failed; check bez vpn status and bez logs" >&2; fi' EXIT
  trap 'exit 1' HUP INT TERM
  if [[ "$target" == xray ]]; then
    switched=1
    if vpn_legacy_loaded; then run_privileged vpn-off || return 1; fi
    if ! vpn_restart_as xray || ! vpn_native_probe; then
      if [[ "$requested" == auto ]] && restore_backend; then
        switched=0
        echo "bez: native Xray did not pass the TUN check; sing-box fallback is active" >&2
        return 0
      fi
      echo "bez: native Xray failed its TUN check; restoring previous connection" >&2
      return 1
    fi
  else
    if vpn_native_configured; then
      switched=1
      vpn_restart_as local || return 1
    fi
    if vpn_native_interface >/dev/null; then
      echo "bez: native Xray is still active" >&2
      return 1
    fi
    vpn_legacy_on || return 1
  fi
  switched=0
  echo "bez: VPN tunnel enabled ($target)"
)
vpn_tunnel_on() {
  need_macos
  installed || die "run bez install first"
  read_ports || die "Bez proxy ports are unavailable"
  local requested=auto
  if (( $# )); then requested="$1"; fi
  case "$requested" in auto|xray|sing-box) ;; *) die "usage: bez vpn on [auto|xray|sing-box]" ;; esac
  if ! vpn_native_configured; then
    port_busy "$SOCKS_PORT" || die "local Xray is not listening on $SOCKS_PORT; run: bez smart --local"
  fi
  smart_dns_off || return 1
  vpn_switch_backend "$requested"
}
vpn_tunnel_off() {
  need_macos
  if vpn_native_configured; then
    read_ports || return 1
    if ! vpn_restart_as local; then
      vpn_restart_as xray || echo "bez: could not restore the native engine" >&2
      return 1
    fi
  fi
  if vpn_legacy_loaded; then run_privileged vpn-off || return 1; fi
  echo "bez: VPN tunnel disabled"
}
vpn_tunnel_status() {
  local interface
  if interface="$(vpn_native_interface)"; then
    echo "VPN tunnel: enabled (native Xray, $interface)"
  elif vpn_legacy_loaded && launchctl print "system/$VPN_LABEL" | grep -q "state = running"; then
    echo "VPN tunnel: enabled (utun via sing-box)"
  elif vpn_native_configured || [[ -e "$VPN_PLIST_PATH" ]]; then
    echo "VPN tunnel: configured but not running"
  else
    echo "VPN tunnel: disabled"
  fi
}
vpn_tunnel() {
  local action=status
  if (( $# )); then action="$1"; shift; fi
  case "$action" in
    on) (( $# <= 1 )) || die "usage: bez vpn on [auto|xray|sing-box]"; vpn_tunnel_on "$@" ;;
    off) vpn_tunnel_off ;;
    status) vpn_tunnel_status ;;
    *) die "usage: bez vpn on [auto|xray|sing-box]|off|status" ;;
  esac
}

ensure_geo_assets() {
  # The "everything except Russia" profile routes with the RU-only geo
  # databases. Xray loads them from its own directory, so they live next to
  # the binary. The panel rebuilds the pair every night; the client pulls the
  # current copy before the profile is activated.
  local name tmp auth_file target="${"$"}{1:-$GEO_DIR}"
  mkdir -p "$target" || die "cannot create $target"
  auth_file="$(mktemp)"
  chmod 600 "$auth_file"
  printf 'header = "Authorization: Bearer %s"\n' "$CONFIG_TOKEN" > "$auth_file"
  for name in geoip.dat geosite.dat; do
    tmp="$(mktemp)"
    if ! panel_curl --config "$auth_file" -fsSL --retry 2 --connect-timeout 15 --max-time 120 \
      "$BASE_URL/api/user/client-geo/$name" -o "$tmp"; then
      rm -f "$tmp" "$auth_file"
      die "cannot download $name"
    fi
    if [[ ! -s "$tmp" ]]; then
      rm -f "$tmp" "$auth_file"
      die "downloaded $name is empty"
    fi
    install -m 644 "$tmp" "$target/$name.pending" || { rm -f "$tmp" "$auth_file"; die "cannot stage $name"; }
    mv "$target/$name.pending" "$target/$name" || { rm -f "$tmp" "$auth_file"; die "cannot install $name"; }
    rm -f "$tmp"
  done
  rm -f "$auth_file"
}
download_profile_config() (
  local mode="$1" destination="$2" auth_file
  auth_file="$(mktemp)" || return 1
  trap 'rm -f "$auth_file"' EXIT
  chmod 600 "$auth_file"
  printf 'header = "Authorization: Bearer %s"\n' "$CONFIG_TOKEN" > "$auth_file"
  local code=0
  panel_curl --config "$auth_file" -fsSL --connect-timeout 8 --max-time 25 -H "accept: application/json" "$BASE_URL/api/user/client-xray-config?mode=$mode" -o "$destination" || code=$?
  case "$code" in
    0) return 0 ;;
    5|6|7|18|28|52|55|56) echo "bez: cannot reach VPN Panel for $mode config" >&2; return 75 ;;
    *) die "cannot download $mode config (curl $code)" ;;
  esac
)
# Keep last known valid configurations bound to the current account and
# origin; never substitute Smart for Full or use another account's cache.
profile_cache_path() {
  local key
  key="$(printf '%s\n%s\n' "$BASE_URL" "$CONFIG_TOKEN" | /usr/bin/shasum -a 256 | awk '{print $1}')" || return 1
  [[ "$key" =~ ^[a-f0-9]{64}$ && "$1" =~ ^(smart|all|ru)$ ]] || return 1
  printf '%s/profile-cache-%s-%s.json\n' "$APP_DIR" "$key" "$1"
}
save_profile_cache() {
  local target temp
  target="$(profile_cache_path "$1")" || return 1
  temp="$(mktemp "$APP_DIR/.profile-cache.XXXXXXXX")" || return 1
  if cp "$BASE_CONFIG_PATH" "$temp" && chmod 600 "$temp" && mv -f "$temp" "$target"; then return 0; fi
  rm -f "$temp"
  return 1
}
fetch_config() (
  local mode="$1" use_custom="${"$"}{2:-0}" response
  mkdir -p "$APP_DIR"
  ensure_ports
  response="$(temp_json .config)" || return 1
  trap 'rm -f "$response"' EXIT
  download_profile_config "$mode" "$response" || return 1
  install_fetched_config "$mode" "$use_custom" "$response"
)
install_fetched_config() {
  local mode="$1" use_custom="$2" response="$3"
  "$BEZ_PYTHON" - "$response" "$SOCKS_PORT" "$HTTP_PORT" <<'PY' || return 1
import json
import sys

path, socks_port, http_port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
with open(path, encoding="utf-8") as stream:
    config = json.load(stream)
for inbound in config.get("inbounds", []):
    if inbound.get("protocol") == "socks":
        inbound["port"] = socks_port
    elif inbound.get("protocol") == "http":
        inbound["port"] = http_port
with open(path, "w", encoding="utf-8") as stream:
    json.dump(config, stream, separators=(",", ":"))
    stream.write("\n")
PY
  "$XRAY_BIN" run -test -config "$response" >/dev/null || die "Xray rejected the downloaded config"
  chmod 600 "$response" || return 1
  mv "$response" "$BASE_CONFIG_PATH" || die "cannot atomically install base config"
  materialize_config "$use_custom" "$ENDPOINT_STATE" "$mode" || return 1
  save_profile_cache "$mode" || echo "bez: warning: profile cache could not be saved" >&2
}
prepare_bundled_config() {
  local mode="$1" use_custom="${"$"}{2:-0}" source response
  source="$APP_DIR/config-$mode.json"
  [[ -f "$source" ]] || source="$CONFIG_PATH"
  [[ -f "$source" ]] || die "bundled config is missing"
  mkdir -p "$APP_DIR"
  ensure_ports
  response="$(temp_json .bundled-config)"
  chmod 600 "$response"
  "$BEZ_PYTHON" - "$source" "$response" "$SOCKS_PORT" "$HTTP_PORT" <<'PY'
import json
import sys

source, target, socks_port, http_port = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
with open(source, encoding="utf-8") as stream:
    config = json.load(stream)
for inbound in config.get("inbounds", []):
    if inbound.get("protocol") == "socks":
        inbound["port"] = socks_port
    elif inbound.get("protocol") == "http":
        inbound["port"] = http_port
with open(target, "w", encoding="utf-8") as stream:
    json.dump(config, stream, separators=(",", ":"))
    stream.write("\n")
PY
  "$XRAY_BIN" run -test -config "$response" >/dev/null || die "Xray rejected the bundled config"
  mv "$response" "$BASE_CONFIG_PATH" || die "cannot atomically install bundled base config"
  materialize_config "$use_custom" "$ENDPOINT_STATE" "$mode"
}
materialize_config() {
  local use_custom="${"$"}{1:-0}" endpoint_path="${"$"}{2:-$ENDPOINT_STATE}" profile="${"$"}{3:-$(state_mode)}"
  if [[ "$use_custom" == 1 ]]; then profile=custom; fi
  if [[ ! -f "$BASE_CONFIG_PATH" && -f "$CONFIG_PATH" ]]; then
    cp "$CONFIG_PATH" "$BASE_CONFIG_PATH" || die "cannot migrate current Bez config"
    chmod 600 "$BASE_CONFIG_PATH"
  fi
  [[ -f "$BASE_CONFIG_PATH" ]] || die "bez base config is missing"
  local response
  response="$(temp_json .materialized-config)"
  "$BEZ_PYTHON" - "$BASE_CONFIG_PATH" "$HEAL_RULES_PATH" "$CUSTOM_POLICY_PATH" "$endpoint_path" "$API_PORT" "$use_custom" "$response" "$profile" <<'PY'
import json, socket, sys, time
from pathlib import Path
${macosNetworkIdentityPython}

${macosCountryPolicyPython}

base_path, rules_path, custom_policy_path, endpoint_path, api_port, use_custom, target_path = sys.argv[1:8]
profile = sys.argv[8] if len(sys.argv) > 8 else "smart"
base_path, rules_path, custom_policy_path, endpoint_path, target_path = map(Path, (base_path, rules_path, custom_policy_path, endpoint_path, target_path))
config = json.loads(base_path.read_text(encoding="utf-8"))
# Bind public relay connections to the configured physical interface when another VPN owns the default route.
relay_interface_path = base_path.parent / "relay-interface"
if relay_interface_path.is_file():
    relay_interface = relay_interface_path.read_text().strip()
    socket.if_nametoindex(relay_interface)
    for outbound in config.get("outbounds", []):
        if outbound.get("protocol") == "vless" and "-relay" in outbound.get("tag", ""):
            outbound.setdefault("streamSettings", {}).setdefault("sockopt", {})["interface"] = relay_interface
# Keep Xray's leastPing dependency idle. Bez owns measurement and selection.
if isinstance(config.get("observatory"), dict):
    config["observatory"]["subjectSelector"] = []
api_port = int(api_port)
now = int(time.time())
rules = []
if rules_path.exists():
    state = json.loads(rules_path.read_text(encoding="utf-8"))
    for item in state.get("rules", []):
        if item.get("route") == "proxy" and int(item.get("expiresAt", 0)) > now:
            rules.append(item)
    state["rules"] = rules
    rules_path.write_text(json.dumps(state, separators=(",", ":")) + "\n", encoding="utf-8")
routing = config.setdefault("routing", {})
base_rules = routing.setdefault("rules", [])
outbound_tags = {str(item["tag"]) for item in config.get("outbounds", [])
                 if item.get("tag") and item.get("protocol") in ("vless", "hysteria", "hysteria2")}
network_key = network_context()["key"]
try:
    cache = json.loads((base_path.parent / "auto-route-cache.json").read_text(encoding="utf-8"))
    cached_routes = cache.get("networks", {}).get(network_key, {}).get(profile, {}) if network_key != "unknown" and cache.get("version") == 2 else {}
except (OSError, ValueError, AttributeError):
    cached_routes = {}
revisions = route_revisions(config)
for balancer in routing.get("balancers", []):
    if relay_interface_path.is_file():
        bound_tags = {out["tag"] for out in config["outbounds"]
                      if out.get("streamSettings", {}).get("sockopt", {}).get("interface") == relay_interface}
        preferred = next((tag for tag in balancer.get("selector", []) if tag in bound_tags), None)
        if preferred:
            balancer["fallbackTag"] = preferred
    cached = cached_routes.get(balancer.get("tag")) if isinstance(cached_routes, dict) else None
    cached_tag = cached.get("endpoint") if isinstance(cached, dict) else None
    if isinstance(cached_tag, str) and cached_tag in outbound_tags and cached.get("revision") == revisions.get(cached_tag):
        balancer["fallbackTag"] = cached_tag
apply_main_country(config, stored_main_country(base_path.parent, profile))
config["api"] = {"tag": "bez-api", "services": ["RoutingService"]}
config["inbounds"] = [item for item in config.get("inbounds", [])
                      if item.get("tag") != "bez-api" and not item.get("tag", "").startswith(("bez-canary-", "bez-dns-"))]
config["inbounds"].append({"tag": "bez-api", "listen": "127.0.0.1", "port": api_port, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}})
for protocol, listen_port, destination_port in (("http", ${BEZ_DNS_HTTP_PORT}, 80), ("tls", ${BEZ_DNS_TLS_PORT}, 443)):
    config["inbounds"].append({
        "tag": "bez-dns-" + protocol, "listen": "127.0.0.1", "port": listen_port, "protocol": "dokodemo-door",
        "settings": {"address": "192.0.2.1", "port": destination_port, "network": "tcp"},
        "sniffing": {"enabled": True, "destOverride": [protocol]},
    })
base_rules[:] = [item for item in base_rules
                 if item.get("ruleTag") not in ("bez-api", "bez-control-direct", "bez-dns-no-host") and not item.get("ruleTag", "").startswith("bez-canary-")]
api_rule = {"ruleTag": "bez-api", "type": "field", "inboundTag": ["bez-api"], "outboundTag": "bez-api"}
control_cidrs = __BEZ_CONTROL_CIDRS__
control_rules = [{"ruleTag": "bez-control-direct", "type": "field", "ip": control_cidrs, "outboundTag": "direct"}] if control_cidrs else []
balancer_tags = {str(item.get("tag")) for item in routing.get("balancers", [])}
proxy_balancer = "bez-de" if "bez-de" in balancer_tags else "bez-all"
if proxy_balancer not in balancer_tags:
    raise SystemExit("custom policy requires a Bez proxy balancer")
endpoint = (endpoint_path.read_text(encoding="utf-8").strip() if endpoint_path.exists() else "") or "auto-balanced"
if endpoint not in ("auto", "auto-balanced", "auto-maxspeed"):
    if endpoint not in outbound_tags:
        raise SystemExit(f"unknown Bez endpoint: {endpoint}")

${macosSiteRulesCore}
site_rules = site_load(base_path.parent)
site_overlay = site_materialize(config, site_rules, proxy_balancer,
                                json.loads(base_path.read_text(encoding="utf-8")) if site_rules["groups"] else None)

def hosts(key):
    if use_custom != "1" or not custom_policy_path.exists():
        return []
    policy = json.loads(custom_policy_path.read_text(encoding="utf-8"))
    legacy = {
        "direct": list(policy.get("directSuffixes", [])) + ["=" + value for value in policy.get("directDomains", []) if isinstance(value, str)],
        "proxy": list(policy.get("proxySuffixes", [])) + ["=" + value for value in policy.get("proxyDomains", []) if isinstance(value, str)],
    }
    values = policy.get(key, legacy.get(key, []))
    if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
        raise SystemExit(f"custom policy {key} must be an array of strings")
    normalized = []
    for value in values:
        exact = value.strip().startswith("=")
        host = value.strip().lower().lstrip("=").strip(".")
        if not host or "/" in host or "*" in host or " " in host or host.endswith((".local", ".lan")):
            raise SystemExit(f"invalid custom policy host: {value!r}")
        host = ("=" if exact else "") + host
        if host not in normalized:
            normalized.append(host)
    return normalized

def xray_domains(key):
    return [("full:" if host.startswith("=") else "domain:") + host.lstrip("=") for host in hosts(key)]

custom_block = xray_domains("block")
custom_direct = xray_domains("direct")
custom_proxy = xray_domains("proxy")
heal_overlay = [{"type": "field", "domain": ["full:" + item["host"]], "balancerTag": proxy_balancer} for item in rules]
custom_overlay = []
if custom_block:
    block_tags = [str(item.get("tag")) for item in config.get("outbounds", []) if item.get("protocol") == "blackhole" and item.get("tag")]
    if not block_tags:
        config.setdefault("outbounds", []).append({"tag": "bez-block", "protocol": "blackhole"})
        block_tags = ["bez-block"]
    custom_overlay.append({"type": "field", "ruleTag": "bez-custom-block", "domain": custom_block, "outboundTag": block_tags[0]})
if custom_direct:
    custom_overlay.append({"type": "field", "ruleTag": "bez-custom-direct", "domain": custom_direct, "outboundTag": "direct"})
if custom_proxy:
    custom_overlay.append({"type": "field", "ruleTag": "bez-custom-proxy", "domain": custom_proxy, "balancerTag": proxy_balancer})
routing["rules"] = [api_rule] + control_rules + site_overlay + custom_overlay + heal_overlay + base_rules
dns_guard = {"ruleTag": "bez-dns-no-host", "type": "field", "inboundTag": ["bez-dns-http", "bez-dns-tls"],
             "ip": ["192.0.2.1/32"], "outboundTag": "block"}
if any(item.get("tag") == "block" for item in config.get("outbounds", [])):
    routing["rules"].insert(2, dns_guard)
if endpoint not in ("auto", "auto-balanced", "auto-maxspeed"):
    for rule in routing["rules"]:
        if rule.pop("balancerTag", None) is not None:
            rule["outboundTag"] = endpoint
# Keep the balancer and individual endpoint checks on the same running engine
# as user traffic, including in native TUN mode where only it owns the utun.
checks = []
if endpoint in ("auto", "auto-balanced", "auto-maxspeed"):
    groups = dict.fromkeys(rule["balancerTag"] for rule in routing["rules"] if "balancerTag" in rule)
    checks.extend(("bez-canary-" + tag, "balancerTag", tag) for tag in groups)
checks.extend(("bez-canary-node-" + item["tag"], "outboundTag", item["tag"])
              for item in config.get("outbounds", [])
              if item.get("tag") and item.get("protocol") in ("vless", "hysteria", "hysteria2"))
reservations = []
try:
    check_rules = []
    for tag, target_field, target in checks:
        listener = socket.socket()
        reservations.append(listener)
        listener.bind(("127.0.0.1", 0))
        config["inbounds"].append({"tag": tag, "listen": "127.0.0.1", "port": listener.getsockname()[1],
                                    "protocol": "socks", "settings": {"auth": "noauth"}})
        check_rules.append({"ruleTag": tag, "type": "field", "inboundTag": [tag], target_field: target})
    routing["rules"][2:2] = check_rules  # Keep API and the protected direct IP first.
finally:
    for listener in reservations:
        listener.close()
target_path.write_text(json.dumps(config, separators=(",", ":")) + "\n", encoding="utf-8")
PY
  "$XRAY_BIN" run -test -config "$response" >/dev/null || { rm -f "$response"; die "Xray rejected custom policy"; }
  chmod 600 "$response"
  mv "$response" "$CONFIG_PATH" || die "cannot atomically install materialized config"
}
materialize_current_config() {
  if [[ "$(state_mode)" == custom ]]; then
    materialize_config 1
  else
    materialize_config 0
  fi
}
write_plist() {
  mkdir -p "$(dirname "$PLIST_PATH")" "$HOME/Library/Logs" || return 1
  local backend=local
  if (( $# )); then backend="$1"; elif vpn_native_configured; then backend=xray; fi
  "$BEZ_PYTHON" - "$PLIST_PATH" "$LABEL" "$XRAY_BIN" "$CONFIG_PATH" "$NATIVE_RUNNER" "$LOG_PATH" "$backend" <<'PY'
import os, plistlib, sys, tempfile
from pathlib import Path

path, label, binary, config, runner, log, backend = sys.argv[1:]
args = [binary, "run", "-config", config]
if backend == "xray":
    args = [runner, "run", binary, config]
payload = {"Label": label, "ProgramArguments": args, "RunAtLoad": True, "KeepAlive": True,
           "StandardOutPath": log, "StandardErrorPath": log}
with tempfile.NamedTemporaryFile(dir=Path(path).parent, delete=False) as temporary:
    try:
        plistlib.dump(payload, temporary)
        temporary.flush()
        os.replace(temporary.name, path)
    finally:
        Path(temporary.name).unlink(missing_ok=True)
PY
}
bez_copy_native_component() {
  local name="$1" source="$2" destination="$3"
  [[ -f "$BEZ_RUNTIME_DIR/$name.swift" && -x "$BEZ_RUNTIME_DIR/$name" ]] || return 1
  cmp -s "$source" "$BEZ_RUNTIME_DIR/$name.swift" || return 1
  install -m 755 "$BEZ_RUNTIME_DIR/$name" "$destination"
}
bez_copy_rust_component() {
  local name="$1" destination="$2"
  [[ -x "$BEZ_RUNTIME_DIR/$name" ]] || return 1
  install -m 755 "$BEZ_RUNTIME_DIR/$name" "$destination"
}
write_web_ui() {
  mkdir -p "$APP_DIR"
  local build
  build="$(mktemp -d "$APP_DIR/.network-tool.XXXXXXXX")" || return 1
  cat > "$build/services.swift" <<'BEZ_SERVICE_SWIFT'
${macNetworkTool}
BEZ_SERVICE_SWIFT
  if [[ ! -x "$APP_DIR/network-services" ]] || ! cmp -s "$build/services.swift" "$APP_DIR/network-services.swift"; then
    if bez_copy_native_component network-services "$build/services.swift" "$build/services"; then :
    elif [[ -d "$BEZ_RUNTIME_DIR" ]]; then
      rm -rf "$build"; echo "bez: установите актуальный пакет Bez для обновления системных компонентов" >&2; return 1
    elif ! swiftc "$build/services.swift" -o "$build/services"; then rm -rf "$build"; return 1; fi
    mv -f "$build/services" "$APP_DIR/network-services" && mv -f "$build/services.swift" "$APP_DIR/network-services.swift" || return 1
  fi
  rm -rf "$build"
  cat > "$WEB_UI_PATH" <<'PY'
__BEZ_WEB_UI_PYTHON__
PY
  chmod 700 "$WEB_UI_PATH"
}
write_native_client_config() {
  mkdir -p "$APP_DIR" || return 1
  # First-install glue only. Normal CLI commands execute the native binary.
  printf '%s\n%s\n' "$BASE_URL" "$CONFIG_TOKEN" | "$BEZ_PYTHON" -I -c '
import json, os, sys, tempfile
from pathlib import Path
assert os.geteuid() != 0, "native credentials belong to the desktop user"
values = sys.stdin.read(16385).splitlines()
assert len(values) == 2 and len(values[0]) + len(values[1]) < 16384, "invalid client configuration"
path = Path(sys.argv[1])
assert not path.is_symlink(), "native credential file must not be a symlink"
fd, temporary = tempfile.mkstemp(prefix=".native-client-", dir=path.parent)
try:
    with os.fdopen(fd, "w") as stream:
        json.dump({"schema":"bez.native.client.v1","baseUrl":values[0],"configToken":values[1],"version":sys.argv[2]}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
finally:
    Path(temporary).unlink(missing_ok=True)
' "$APP_DIR/native-client.json" "$CLI_VERSION"
}
activate_native_cli() {
  write_native_client_config || return 1
  [[ -f "$BEZ_RUNTIME_DIR/runtime-manifest.json" && -x "$BEZ_RUNTIME_DIR/bez" ]] || {
    echo "bez: полный native runtime отсутствует; установите актуальный пакет Bez" >&2
    return 1
  }
  "$BEZ_RUNTIME_DIR/bez" runtime bootstrap "$BEZ_RUNTIME_DIR"
}
write_web_plist() {
  write_web_ui || return 1
  mkdir -p "$(dirname "$WEB_PLIST_PATH")" "$HOME/Library/Logs"
  # Preserve an explicit recovery asset; only the native service is registered.
  write_web_python_rollback_plist || return 1
  [[ -x "$BEZ_RUST_BIN" ]] || die "полный Rust runtime отсутствует; установите пакет Bez"
  "$BEZ_RUST_BIN" runtime identity >/dev/null || die "устаревший Rust runtime; установите пакет Bez"
  write_native_client_config || return 1
  local tmp
  tmp="$(mktemp "$(dirname "$WEB_PLIST_PATH")/.bez-web.XXXXXXXX")" || return 1
  cat > "$tmp" <<PLIST
<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>Label</key><string>$WEB_LABEL</string>
<key>ProgramArguments</key><array><string>$BEZ_RUST_BIN</string><string>serve</string><string>--port</string><string>$WEB_PORT</string></array>
<key>EnvironmentVariables</key><dict>
<key>BEZ_XRAY_CONFIG</key><string>$CONFIG_PATH</string>
<key>BEZ_DESKTOP_STATE_DIR</key><string>$APP_DIR</string>
</dict>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>ProcessType</key><string>Interactive</string>
<key>StandardOutPath</key><string>$WEB_LOG_PATH</string><key>StandardErrorPath</key><string>$WEB_LOG_PATH</string>
</dict></plist>
PLIST
  chmod 600 "$tmp" && mv "$tmp" "$WEB_PLIST_PATH"
}
write_web_python_rollback_plist() {
  [[ -x "$BEZ_PYTHON" ]] || return 0
  local tmp
  tmp="$(mktemp)"
  cat > "$tmp" <<PLIST
<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>Label</key><string>$WEB_LABEL</string>
<key>ProgramArguments</key><array><string>$BEZ_PYTHON</string><string>-B</string><string>$WEB_UI_PATH</string><string>--port</string><string>$WEB_PORT</string></array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>$WEB_LOG_PATH</string><key>StandardErrorPath</key><string>$WEB_LOG_PATH</string>
</dict></plist>
PLIST
  mv "$tmp" "$WEB_PYTHON_PLIST_PATH"
  chmod 600 "$WEB_PYTHON_PLIST_PATH"
  if [[ -f "$WEB_OLD_PYTHON_PLIST_PATH" ]]; then
    mv -f "$WEB_OLD_PYTHON_PLIST_PATH" "$APP_DIR/com.bezrabotnyi.bez-web-python.previous.plist" || return 1
  fi
}
loaded() { launchctl print "$LAUNCH_DOMAIN/$LABEL" >/dev/null 2>&1; }
web_loaded() { launchctl print "$LAUNCH_DOMAIN/$WEB_LABEL" >/dev/null 2>&1; }
python_web_loaded() {
  launchctl print "$LAUNCH_DOMAIN/$WEB_PYTHON_LABEL" >/dev/null 2>&1 && return 0
  launchctl print "$LAUNCH_DOMAIN/$WEB_LABEL" 2>/dev/null | grep -q '/python/bin/python3'
}
tray_loaded() { launchctl print "$LAUNCH_DOMAIN/$TRAY_LABEL" >/dev/null 2>&1; }
write_tray_app() {
  local tray_stage
  tray_stage="$(mktemp -d "$APP_DIR/.tray-build.XXXXXXXX")" || return 1
  if ! bez_copy_rust_component bez-tray "$tray_stage/bez-tray"; then
    rm -rf "$tray_stage"
    echo "bez: установите актуальный пакет Bez с Rust tray" >&2
    return 1
  fi
  mv -f "$tray_stage/bez-tray" "$TRAY_BIN" || { rm -rf "$tray_stage"; return 1; }
  rm -rf "$tray_stage"
  local tmp
  tmp="$(mktemp)"
  cat > "$tmp" <<PLIST
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>Label</key><string>$TRAY_LABEL</string><key>ProgramArguments</key><array><string>$TRAY_BIN</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict><key>LimitLoadToSessionType</key><string>Aqua</string><key>ProcessType</key><string>Interactive</string><key>StandardOutPath</key><string>$HOME/Library/Logs/BezVPN-tray.log</string><key>StandardErrorPath</key><string>$HOME/Library/Logs/BezVPN-tray.log</string></dict></plist>
PLIST
  mv "$tmp" "$TRAY_PLIST_PATH"; chmod 600 "$TRAY_PLIST_PATH"
}
start_tray() {
${macosCanaryActivationCheck}
  write_tray_app || return 1
  # Re-register the replaced ad-hoc binary: kickstart keeps launchd's cached
  # code requirement and macOS can reject the new executable before it starts.
  if tray_loaded; then
    launchctl bootout "$LAUNCH_DOMAIN/$TRAY_LABEL" >/dev/null 2>&1 || return 1
    for _ in $(seq 1 20); do tray_loaded || break; sleep 0.25; done
    if tray_loaded; then
      echo "bez: прежний трей ещё зарегистрирован в launchd" >&2
      return 1
    fi
  fi
${macosCanaryActivationCheck}
  launchctl enable "$LAUNCH_DOMAIN/$TRAY_LABEL" || return 1
  launchctl bootstrap "$LAUNCH_DOMAIN" "$TRAY_PLIST_PATH" || return 1
  wait_tray || return "$?"
  echo "bez: трей обновлён"
}
wait_tray() {
  for _ in $(seq 1 20); do
${macosCanaryActivationCheck}
    if launchctl print "$LAUNCH_DOMAIN/$TRAY_LABEL" 2>/dev/null | grep -q 'state = running'; then
${macosCanaryActivationCheck}
      return 0
    fi
    sleep 0.25
  done
  echo "bez: новый трей не запустился; см. BezVPN-tray.log" >&2
  return 1
}
start_daemon() {
${macosCanaryActivationCheck}
  if loaded; then
    launchctl kickstart -k "$LAUNCH_DOMAIN/$LABEL"
  else
    launchctl bootstrap "$LAUNCH_DOMAIN" "$PLIST_PATH"
  fi
}
restart_daemon() {
${macosCanaryActivationCheck}
  if loaded; then
    launchctl bootout "$LAUNCH_DOMAIN/$LABEL" >/dev/null 2>&1 || true
    for _ in $(seq 1 20); do loaded || break; sleep 0.25; done
    if loaded; then
      echo "bez: previous Xray launchd job is still loaded" >&2
      return 1
    fi
  fi
  start_daemon
}
start_web_daemon() {
${macosCanaryActivationCheck}
  # The Rust run lifecycle owns both the API and recovery loop. Do not start
  # it alongside the pre-migration standalone autoheal job.
  if launchctl print "$LAUNCH_DOMAIN/$WEB_OLD_AUTOHEAL_LABEL" >/dev/null 2>&1; then
    launchctl bootout "$LAUNCH_DOMAIN/$WEB_OLD_AUTOHEAL_LABEL" || return 1
  fi
  if [[ -f "$WEB_OLD_AUTOHEAL_PLIST_PATH" ]]; then
    mv -f "$WEB_OLD_AUTOHEAL_PLIST_PATH" "$APP_DIR/com.bezrabotnyi.bez-rust-autoheal.previous.plist" || return 1
  fi
  # Keep exactly one local API owner loaded; Python is an explicit rollback.
  if web_loaded; then launchctl bootout "$LAUNCH_DOMAIN/$WEB_RUST_LABEL" >/dev/null 2>&1 || true; fi
  if python_web_loaded; then launchctl bootout "$LAUNCH_DOMAIN/$WEB_PYTHON_LABEL" >/dev/null 2>&1 || true; fi
  for _ in $(seq 1 20); do
    web_loaded || python_web_loaded || break
    sleep 0.25
  done
  if web_loaded || python_web_loaded || launchctl print "$LAUNCH_DOMAIN/$WEB_OLD_AUTOHEAL_LABEL" >/dev/null 2>&1; then
    echo "bez: previous local control-plane owner is still loaded" >&2
    return 1
  fi
${macosCanaryActivationCheck}
  launchctl bootstrap "$LAUNCH_DOMAIN" "$WEB_PLIST_PATH"
}
rollback_web_daemon() {
  need_macos
  write_web_ui || return 1
  write_web_python_rollback_plist || die "Python rollback runtime is unavailable"
  if web_loaded; then launchctl bootout "$LAUNCH_DOMAIN/$WEB_RUST_LABEL" >/dev/null 2>&1 || true; fi
  if python_web_loaded; then launchctl bootout "$LAUNCH_DOMAIN/$WEB_PYTHON_LABEL" >/dev/null 2>&1 || true; fi
  for _ in $(seq 1 20); do web_loaded || python_web_loaded || break; sleep 0.25; done
  if web_loaded || python_web_loaded; then return 1; fi
  [[ -f "$WEB_PYTHON_PLIST_PATH" ]] || return 1
  local rollback_stage
  rollback_stage="$(mktemp "$(dirname "$WEB_PLIST_PATH")/.bez-web-rollback.XXXXXXXX")" || return 1
  install -m 600 "$WEB_PYTHON_PLIST_PATH" "$rollback_stage" || { rm -f "$rollback_stage"; return 1; }
  mv -f "$rollback_stage" "$WEB_PLIST_PATH" || return 1
  launchctl bootstrap "$LAUNCH_DOMAIN" "$WEB_PLIST_PATH"
}
wait_web() {
  for _ in $(seq 1 20); do
${macosCanaryActivationCheck}
    if curl -fsS --max-time 1 "http://127.0.0.1:$WEB_PORT/api/v1/contract" >/dev/null 2>&1 || curl -fsS --max-time 1 "http://127.0.0.1:$WEB_PORT/" >/dev/null 2>&1; then
${macosCanaryActivationCheck}
      return 0
    fi
    sleep 0.25
  done
  echo "bez: local dashboard did not start; see $WEB_LOG_PATH" >&2
  return 1
}
${macosConnectionControlShell()}

network_services() {
  networksetup -listallnetworkservices | awk 'NR > 1 && $0 !~ /^\*/ && length($0) { print }'
}
active_network_services() {
  local active_devices
  active_devices="$(scutil --nwi 2>/dev/null | awk '/^Network interfaces:/ { for (i = 3; i <= NF; i++) print $i }')"
  [[ -n "$active_devices" ]] || return 0
  networksetup -listnetworkserviceorder | awk '
    /^\([0-9]+\)/ { service = $0; sub(/^\([0-9]+\) /, "", service); next }
    /Device: / { device = $0; sub(/.*Device: /, "", device); sub(/\).*/, "", device); print service "\t" device }
  ' | while IFS=$'\t' read -r service device; do
    grep -Fxq "$device" <<< "$active_devices" && printf '%s\n' "$service"
  done
}
proxy_enabled() {
  networksetup "$1" "$2" 2>/dev/null | awk -F': ' '$1 == "Enabled" { print $2; exit }'
}
proxy_field() {
  networksetup "$1" "$2" 2>/dev/null | awk -F': ' -v field="$3" '$1 == field { print $2; exit }'
}
proxy_mode() {
  local mode="http"
  if [[ -r "$PROXY_MODE_STATE" ]]; then
    mode="$(sed -n 's/^mode=//p' "$PROXY_MODE_STATE" | head -n 1)"
  fi
  [[ "$mode" == http || "$mode" == socks ]] || mode=http
  printf '%s\n' "$mode"
}

system_proxy_active() {
  local mode port
  mode="$(proxy_mode)"
  port="$HTTP_PORT"
  [[ "$mode" != socks ]] || port="$SOCKS_PORT"
  bez_connection_control proxy-status "$APP_DIR" "$mode" "$port" >/dev/null
}
restore_service_proxies() {
  bez_connection_control proxy-restore "$APP_DIR" || return 1
}
apply_proxies() {
${macosCanaryActivationCheck}
  # Old TSV snapshots are read only to migrate existing installations.
  if [[ -r "$PROXY_STATE" ]] && ! grep -Fxq '# bez-proxy-managed-v3' "$PROXY_STATE"; then
    restore_proxies || return 1
  elif [[ ! -e "$PROXY_STATE" ]]; then
    restore_service_proxies || return 1
  fi
  local mode port marker
  mode="$(proxy_mode)"
  port="$HTTP_PORT"
  [[ "$mode" != socks ]] || port="$SOCKS_PORT"
  marker="$(mktemp "$APP_DIR/.proxy-state.XXXXXX")" || return 1
  printf '# bez-proxy-managed-v3\n' > "$marker" || { rm -f "$marker"; return 1; }
  chmod 600 "$marker" || { rm -f "$marker"; return 1; }
  if ! bez_connection_control proxy-apply "$APP_DIR" "$mode" "$port"; then rm -f "$marker"; return 1; fi
  if ! mv -f "$marker" "$PROXY_STATE"; then
    rm -f "$marker"
    restore_service_proxies
    return 1
  fi
}

proxy_mode_bez() {
  local mode="${"$"}{1:-}"
  if [[ -z "$mode" ]]; then
    echo "proxy mode: $(proxy_mode)"
    return 0
  fi
  [[ "$mode" == http || "$mode" == socks ]] || die "usage: bez proxy-mode [http|socks]"
  local previous_mode
  previous_mode="$(proxy_mode)"
  mkdir -p "$APP_DIR"
  printf 'mode=%s\n' "$mode" > "$PROXY_MODE_STATE"
  chmod 600 "$PROXY_MODE_STATE"
  if [[ -e "$PROXY_STATE" ]]; then
    read_ports || die "Bez proxy ports are unavailable"
    if ! apply_proxies; then
      if [[ "$(proxy_mode)" == "$mode" ]]; then printf 'mode=%s\n' "$previous_mode" > "$PROXY_MODE_STATE"; fi
      return 1
    fi
    echo "bez: system proxy mode set to $mode and applied"
  else
    echo "bez: system proxy mode set to $mode (applies on next --global activation)"
  fi
}
restore_proxies() {
  restore_service_proxies || return 1
  [[ -r "$PROXY_STATE" ]] || return 0
  local line service web_state web_server web_port secure_state secure_server secure_port socks_state socks_server socks_port
  while IFS= read -r line; do
    [[ "$line" == \#* || -z "$line" ]] && continue
    if [[ "$(awk -F '\t' '{ print NF }' <<< "$line")" -ge 10 ]]; then
      IFS=$'\t' read -r service web_state web_server web_port secure_state secure_server secure_port socks_state socks_server socks_port <<< "$line"
    else
      local legacy_web legacy_secure legacy_socks
      IFS=$'\t' read -r service legacy_web legacy_secure legacy_socks <<< "$line"
      web_state="$legacy_web"
      secure_state="$legacy_secure"
      socks_state="$legacy_socks"
      web_server=""; web_port=""; secure_server=""; secure_port=""; socks_server=""; socks_port=""
    fi
    [[ -n "$service" ]] || continue
    if [[ -n "$web_server" && "$web_port" =~ ^[0-9]+$ ]]; then networksetup -setwebproxy "$service" "$web_server" "$web_port" >/dev/null 2>&1 || true; fi
    if [[ -n "$secure_server" && "$secure_port" =~ ^[0-9]+$ ]]; then networksetup -setsecurewebproxy "$service" "$secure_server" "$secure_port" >/dev/null 2>&1 || true; fi
    if [[ -n "$socks_server" && "$socks_port" =~ ^[0-9]+$ ]]; then networksetup -setsocksfirewallproxy "$service" "$socks_server" "$socks_port" >/dev/null 2>&1 || true; fi
    case "$web_state" in Yes|yes|on|On) web_state=on ;; *) web_state=off ;; esac
    case "$secure_state" in Yes|yes|on|On) secure_state=on ;; *) secure_state=off ;; esac
    case "$socks_state" in Yes|yes|on|On) socks_state=on ;; *) socks_state=off ;; esac
    networksetup -setwebproxystate "$service" "$web_state" >/dev/null 2>&1 || true
    networksetup -setsecurewebproxystate "$service" "$secure_state" >/dev/null 2>&1 || true
    networksetup -setsocksfirewallproxystate "$service" "$socks_state" >/dev/null 2>&1 || true
  done < "$PROXY_STATE"
  rm -f "$PROXY_STATE"
}
wait_proxy() {
  if [[ "${"$"}{BEZ_CONNECTION_DEADLINE:-}" != "" ]]; then
    bez_connection_control wait-ports "$SOCKS_PORT" "$HTTP_PORT"
    return
  fi
  for _ in $(seq 1 120); do
    if nc -z 127.0.0.1 "$SOCKS_PORT" >/dev/null 2>&1 && nc -z 127.0.0.1 "$HTTP_PORT" >/dev/null 2>&1; then return 0; fi
    sleep 0.25
  done
  echo "bez: Xray did not open local proxy ports; see bez logs" >&2
  return 1
}
wait_traffic() {
  local mode="$1" code exit_ip probe_url
  # Probe through the same proxy kind that is about to become the system proxy,
  # so a broken SOCKS (or HTTP) path can never be applied to macOS settings.
  local probe_proxy="http://127.0.0.1:$HTTP_PORT"
  if [[ "$(proxy_mode)" == socks ]]; then
    probe_proxy="socks5h://127.0.0.1:$SOCKS_PORT"
  fi
  for _ in $(seq 1 10); do
    code="$(curl --silent --show-error --max-time 8 --proxy "$probe_proxy" -o /dev/null -w '%{http_code}' https://t.me/ 2>/dev/null || true)"
    if [[ "$code" =~ ^(2|3) ]]; then
      if [[ "$mode" != all ]]; then return 0; fi
      exit_ip="$(curl --silent --show-error --max-time 8 --proxy "$probe_proxy" https://api.ipify.org 2>/dev/null || true)"
      [[ -n "$exit_ip" ]] && return 0
    fi
    sleep 2
  done
  echo "bez: proxy ports opened but traffic is not ready; see bez logs" >&2
  return 1
}
activate() {
  local mode="$1" config_mode="$1" use_custom=0 offline="" system_proxy=1 option
  if [[ "$mode" == custom ]]; then
    config_mode=smart
    use_custom=1
  fi
  if bundle_mode; then
    offline=--offline
    system_proxy=0
  fi
  shift
  while [[ $# -gt 0 ]]; do
    option="$1"
    case "$option" in
      --offline) offline=--offline ;;
      --local|--no-system-proxy) system_proxy=0 ;;
      --global) system_proxy=1 ;;
      *) die "unknown activation option: $option" ;;
    esac
    shift
  done
  installed || die "run bez install first"
  if [[ "$config_mode" == ru ]]; then
    # The profile needs the RU geo pair before Xray validates the config.
    ensure_geo_assets || return 1
  fi
  case "$offline" in
    "") fetch_config "$config_mode" "$use_custom" || return 1 ;;
    --offline) prepare_bundled_config "$config_mode" "$use_custom" || return 1 ;;
    *) die "unknown activation option: $offline" ;;
  esac
  smart_dns_off || return 1
  printf 'mode=%s\n' "$mode" > "$STATE_PATH"
  restart_daemon
  wait_proxy
  wait_traffic "$mode"
  if ! grep -Fq "$BEZ_HOSTS_BEGIN" /etc/hosts 2>/dev/null; then maybe_sync_hosts; fi
  if (( system_proxy )); then
    apply_proxies
    echo "bez: $mode enabled (macOS system proxy, no root)"
  else
    echo "bez: $mode enabled (local proxy only; macOS system settings unchanged)"
    echo "bez: run: eval \"\$(bez proxy)\""
  fi
}
configure_profile() (
  local profile="$1" config_mode stage confirmed="${"$"}{2:-}" rc=0 cached
  [[ -z "$confirmed" || "$confirmed" == --use-cached ]] || return 1
  case "$profile" in
    smart|all|ru|custom) ;;
    full) profile=all ;;
    *) die "usage: bez profile smart|full|ru|custom" ;;
  esac
  installed || die "run bez install first"
  config_mode="$profile"
  if [[ "$profile" == custom ]]; then config_mode=smart; fi
  stage="$(mktemp -d "$APP_DIR/.profile-download.XXXXXXXX")" || return 1
  trap 'rm -rf "$stage"' EXIT
  trap 'exit 1' HUP INT TERM
  if ! bundle_mode; then
    download_profile_config "$config_mode" "$stage/config.json" || rc=$?
    if (( rc != 0 )); then
      cached="$(profile_cache_path "$config_mode")" || return 1
      if (( rc != 75 )) || [[ ! -s "$cached" ]] || ! "$XRAY_BIN" run -test -config "$cached" >/dev/null 2>&1; then
        echo "bez: no usable cached configuration for the requested profile" >&2
        return 1
      fi
      if [[ "$profile" == ru ]]; then
        echo "bez: Except RU requires current validated geo assets; previous profile retained" >&2
        return 1
      fi
      if [[ "$confirmed" != --use-cached ]]; then
        echo "BEZ_CONFIRM_PROFILE_CACHE: VPN Panel недоступна. Можно применить последнюю проверенную конфигурацию выбранного профиля." >&2
        return 75
      fi
      cp "$cached" "$stage/config.json" || return 1
      echo "bez: warning: using last validated configuration for $config_mode" >&2
    fi
    if [[ "$profile" == ru ]]; then ensure_geo_assets "$stage" || return 1; fi
  fi
  # Downloading leaves the mutable runtime unlocked. Recheck whether Xray is
  # running only after taking the same lock as Off.
  "$CLI_PATH" profile-apply "$profile" "$stage"
)
apply_prepared_profile() (
  local profile="$1" stage="$2" config_mode="$1" use_custom=0 path backup was_loaded=0
  case "$profile" in smart|all|ru|custom) ;; *) return 1 ;; esac
  [[ "$stage" == "$APP_DIR"/.profile-download.* && -d "$stage" ]] || return 1
  if [[ "$profile" == custom ]]; then config_mode=smart; use_custom=1; fi
  if loaded; then was_loaded=1; fi
  backup="$(mktemp -d "$APP_DIR/.profile.XXXXXXXX")" || return 1
  for path in "$BASE_CONFIG_PATH" "$CONFIG_PATH" "$STATE_PATH"; do
    if [[ -e "$path" ]]; then cp -p "$path" "$backup/$(basename "$path")" || { rm -rf "$backup"; return 1; }; fi
  done
  restore_profile_on_error() {
    local result="$?" restart=0 copy restore_failed=0
    if (( result != 0 )); then
      if ! cmp -s "$CONFIG_PATH" "$backup/$(basename "$CONFIG_PATH")"; then restart=1; fi
      for path in "$BASE_CONFIG_PATH" "$CONFIG_PATH" "$STATE_PATH"; do
        copy="$backup/$(basename "$path")"
        if [[ -f "$copy" ]]; then
          cp -p "$copy" "$path" || restore_failed=1
        else
          rm -f "$path" || restore_failed=1
        fi
      done
      if (( restore_failed == 0 && restart && was_loaded )); then
        restart_daemon && wait_proxy || restore_failed=1
      fi
      if (( restore_failed )); then
        echo "bez: rollback failed; previous configuration retained in $backup" >&2
        return "$result"
      fi
    fi
    rm -rf "$backup"
  }
  trap restore_profile_on_error EXIT
  trap 'exit 1' HUP INT TERM
  if bundle_mode; then
    prepare_bundled_config "$config_mode" "$use_custom" || return 1
  else
    if [[ "$profile" == ru ]]; then
      mkdir -p "$GEO_DIR" || return 1
      mv "$stage/geoip.dat" "$GEO_DIR/geoip.dat" && mv "$stage/geosite.dat" "$GEO_DIR/geosite.dat" || return 1
    fi
    ensure_ports
    install_fetched_config "$config_mode" "$use_custom" "$stage/config.json" || return 1
  fi
  if (( was_loaded )); then
    restart_daemon && wait_proxy || return 1
    if vpn_native_configured; then
      local deadline=$((SECONDS + 20))
      until vpn_native_interface >/dev/null; do
        (( SECONDS < deadline )) || return 1
        sleep 0.25
      done
    fi
  fi
  printf 'mode=%s\n' "$profile" > "$STATE_PATH"
  echo "Профиль маршрутизации: $(profile_label)"
)
install_bez() {
  need_macos
  if bundle_mode && [[ "${"$"}{BEZ_ONLINE_BOOTSTRAP:-0}" != 1 ]]; then
    prepare_bundled_config smart
    write_plist
    write_web_plist
    printf 'mode=smart\n' > "$STATE_PATH"
    start_daemon
    start_web_daemon
    wait_web || return "$?"
    wait_proxy
    echo "bez: bundled smart mode enabled (local proxy only; no network or root required)"
    return 0
  fi
  echo "bez: proxy uses rootless mode; optional automatic hosts sync uses existing sudo privileges"
  echo "bez: Xray will run as your user and macOS proxy settings will be changed for your user"
  mkdir -p "$APP_DIR"
  download_xray
  fetch_config smart
  if [[ "${"$"}{BEZ_ONLINE_BOOTSTRAP:-0}" == 1 && -f "$BUNDLE_MARKER" ]]; then rm "$BUNDLE_MARKER"; fi
  write_plist
  write_web_plist
  printf 'mode=smart\n' > "$STATE_PATH"
  start_daemon
  start_web_daemon
  wait_web || return "$?"
  start_tray
  wait_proxy
  if [[ "${"$"}{BEZ_ONLINE_BOOTSTRAP:-0}" == 1 ]]; then
    smart_dns_on || die "Smart DNS не включился. DNS восстановлен; откройте bez web для диагностики."
    if [[ ! -e "$AUTO_UPDATE_STATE_PATH" ]]; then
      (umask 077; printf 'enabled=1\n' > "$AUTO_UPDATE_STATE_PATH")
    fi
    if auto_update_enabled; then ensure_auto_update_agent || echo "bez: не удалось запустить автообновление" >&2; fi
    echo "bez: установлен, профиль Smart и подключение Smart DNS включены"
  else
    apply_proxies
    maybe_sync_hosts
    echo "bez: installed and smart mode enabled"
  fi
}
update_bez() {
  need_macos
  installed || die "run bez install first"
  local mode was_loaded=0
  if loaded; then was_loaded=1; fi
  mode="$(state_mode)"
  if bundle_mode; then
    die "офлайн-бандл не скачивает конфигурацию: установи новый private release для обновления"
  fi
  if [[ ! -e "$APP_DIR/auto-route-cache.json" ]]; then
    # Carry the live choices over from the previous CLI on the first upgrade.
    curl -q -fsS --noproxy '*' --max-time 7 "http://127.0.0.1:$WEB_PORT/api/status" 2>/dev/null | \
      "$BEZ_PYTHON" -c '
import json, os, sys
try:
    status = json.load(sys.stdin)
    endpoint = status["endpoint"]
    if endpoint["mode"] == "auto" and endpoint["active"]:
        with os.fdopen(os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
            json.dump({status["profile"]: endpoint["active"]}, stream)
except (OSError, ValueError, KeyError):
    pass
' "$APP_DIR/auto-route-cache.json" || true
  fi
  ensure_xray_version || return 1
  if [[ "$mode" == custom ]]; then
    fetch_config smart 1
  else
    fetch_config "$mode" 0
  fi
  write_plist || return 1
  if (( was_loaded )); then restart_daemon; fi
  write_web_plist
  start_web_daemon
  wait_web || return "$?"
  if (( was_loaded )); then
    wait_proxy
    if [[ -e "$PROXY_STATE" ]]; then ensure_requested_scope; fi
  fi
  maybe_sync_hosts
  start_tray
  echo "bez: $mode config updated"
}
${macosPackagedSetupShell}
upgrade_bez() {
  need_macos
  installed || die "run bez install first"
  bundle_mode && die "offline bundle: install a newer private release to upgrade"
  local stage previous staged_version
  mkdir -p "$CLI_DIR" || die "cannot stage CLI"
  stage="$(mktemp "$CLI_DIR/.bez-upgrade.XXXXXXXX")" || die "cannot stage CLI"
  if ! download_current_cli "$stage"; then
    rm -f "$stage"
    die "latest Bez download failed; current version unchanged"
  fi
  staged_version="$("$BEZ_PYTHON" - "$stage" <<'PY'
import re, sys
for line in open(sys.argv[1], encoding="utf-8"):
    match = re.fullmatch(r'CLI_VERSION="([0-9]+(?:[.][0-9]+){1,3})"\s*', line.rstrip("\r\n"))
    if match:
        print(match.group(1))
        break
PY
)"
  if [[ -z "$staged_version" || -n "$CLI_LATEST_VERSION" && "$staged_version" != "$CLI_LATEST_VERSION" ]]; then
    rm -f "$stage"
    die "downloaded Bez version did not match the version check; current CLI unchanged"
  fi
  # A newer launcher is not a newer native runtime. This updater only
  # transfers the shell entrypoint; it must never claim a complete client
  # upgrade while continuing to run an obsolete Rust binary.
  if [[ "$staged_version" != "$CLI_VERSION" && -x "$BEZ_RUST_BIN" ]]; then
    rm -f "$stage"
    die "bez: требуется полный пакет Bez с обновлённым Rust runtime; обновление одного CLI отклонено"
  fi
  chmod 700 "$stage"
  previous="$(mktemp "$CLI_DIR/.bez-previous.XXXXXXXX")" || { rm -f "$stage"; die "cannot stage rollback"; }
  cp -p "$CLI_PATH" "$previous" || { rm -f "$stage" "$previous"; die "cannot preserve CLI"; }
  mv "$stage" "$CLI_PATH" || { mv "$previous" "$CLI_PATH"; die "cannot activate new CLI"; }
  echo "bez: new CLI installed; updating components without resetting active settings"
  if "$CLI_PATH" update; then
    rm -f "$previous"
    write_cli_update_status "$staged_version" updated "" "$staged_version"
    echo "bez: upgrade complete"
  else
    mv "$previous" "$CLI_PATH" || true
    echo "bez: components update failed; previous CLI restored" >&2
    return 1
  fi
}
smart_dns_configured() { [[ -e "/Library/Application Support/BezVPN/smart-dns-network.plist" ]]; }
smart_dns_off() {
  if smart_dns_configured || [[ -e "/Library/LaunchDaemons/${BEZ_DNS_LABEL}.plist" ]]; then
    run_privileged dns-off || return 1
    rm -f "$APP_DIR/service-smart-dns"
  fi
}
prepare_service_proxy() {
  read_ports || die "Bez proxy ports are unavailable"
  if ! loaded; then start_daemon || return 1; fi
  wait_proxy
}
${macosRouteRefreshShell(SNI_EDGE_DOMAINS)}
${macosRecommendationSyncShell}
smart_dns_on() (
${macosCanaryActivationCheck}
  local target="${"$"}{1:-}"
  need_macos
  installed || die "run bez install first"
  run_privileged dns-guard-check >/dev/null 2>&1 || die "Для Smart DNS один раз выполни bez setup-privileges в Терминале."
  local other_vpn
  other_vpn="$(/usr/sbin/scutil --nc list 2>/dev/null | sed -nE 's/^[[:space:]*]*[(]Connected[)][[:space:]]+[^[:space:]]+[[:space:]]+VPN[[:space:]]+[^"]*"([^"]+)".*/\1/p' | head -1)" || other_vpn=""
  [[ -z "$other_vpn" ]] || die "Подключён другой VPN. Выключите $other_vpn и снова включите Smart DNS."
  read_ports || die "Bez proxy ports are unavailable"
  if ! loaded; then start_daemon || return 1; fi
  wait_proxy || return 1
  local source="$CONFIG_PATH" stage backend="" fresh=1
  smart_dns_configured && fresh=0
  stage="$(mktemp -d "$APP_DIR/.smart-dns.XXXXXXXX")" || return 1
  trap 'rm -rf "$stage"' EXIT
  dns_secondary_source "$stage/smart.json" || return 1
  [[ ! -f "$stage/smart.json" ]] || source="$stage/smart.json"
  dns_policy_build "$source" "$CONFIG_PATH" "$target" > "$stage/policy.json" || return 1
  if [[ -n "$target" ]]; then
${macosCanaryActivationCheck}
    run_privileged dns-service-on < "$stage/policy.json" || return 1
    touch "$APP_DIR/service-smart-dns"
    if (( fresh )); then dns_policy_cache save "$stage/policy.json" || true; fi
    return 0
  fi
  if vpn_native_configured; then backend=xray; elif vpn_legacy_loaded; then backend=sing-box; fi
  if [[ -n "$backend" ]]; then vpn_tunnel_off || return 1; fi
${macosCanaryActivationCheck}
  if ! run_privileged dns-on < "$stage/policy.json"; then
    if [[ -n "$backend" ]]; then vpn_tunnel_on "$backend" || true; fi
    return 1
  fi
  rm -f "$APP_DIR/service-smart-dns"
  restore_proxies
  if (( fresh )); then dns_policy_cache save "$stage/policy.json" || true; fi
  echo "bez: Smart DNS включён (системный DNS 127.0.0.1:${BEZ_DNS_RESOLVER_PORT})"
)
off_bez() {
  need_macos
  smart_dns_off || return 1
  if vpn_daemon_loaded; then vpn_tunnel_off || return 1; fi
  if loaded && ! launchctl bootout "$LAUNCH_DOMAIN/$LABEL" >/dev/null 2>&1 && loaded; then
    die "could not stop the Xray process"
  fi
  restore_proxies
  echo "bez: off; previous macOS proxy settings restored"
}
tray_connection() {
  local mode="$1"
  case "$mode" in
    global|http|socks)
      BEZ_CONNECTION_DEADLINE="$(bez_connection_control begin)" || return 1
      export BEZ_CONNECTION_DEADLINE
      ;;
  esac
  case "$mode" in
    off)
      off_bez
      return
      ;;
    smart-dns)
      smart_dns_on
      return
      ;;
    global) mode="$(proxy_mode)" ;;
    http|socks|vpn|local) ;;
    *) die "usage: bez connection off|global|http|socks|vpn|smart-dns|local" ;;
  esac

  smart_dns_off || return 1
  read_ports || die "Bez proxy ports are unavailable"
  if ! loaded; then start_daemon && wait_proxy || return 1; fi
  case "$mode" in
    vpn)
      vpn_tunnel_on || return 1
      restore_proxies
      ;;
    local)
      if vpn_daemon_loaded; then vpn_tunnel_off || return 1; fi
      restore_proxies
      ;;
    http|socks)
      if vpn_daemon_loaded; then vpn_tunnel_off || return 1; fi
      wait_proxy || return 1
      local had_proxy=0
      if [[ -e "$PROXY_STATE" ]]; then had_proxy=1; fi
      proxy_mode_bez "$mode" || return 1
      if (( ! had_proxy )); then
        apply_proxies || { restore_proxies; return 1; }
      fi
      system_proxy_active || die "macOS did not activate the requested system proxy"
      ;;
  esac
}
profile_label() {
  case "$(state_mode)" in
    smart) printf 'Smart\n' ;;
    all) printf 'Full\n' ;;
    custom) printf 'Custom\n' ;;
    ru) printf 'Except RU\n' ;;
    *) printf '%s\n' "$(state_mode)" ;;
  esac
}
status_bez() {
  need_macos
  read_ports || true
  echo "Bez — текущий статус"
  auto_update_status
  if loaded; then
    echo "Состояние: запущен"
  else
    echo "Состояние: выключен"
  fi
  echo "Профиль: $(profile_label)"
  if [[ -e "$PROXY_STATE" ]]; then
    if system_proxy_active; then
      echo "Область: Global (системный proxy macOS)"
    else
      echo "Область: Global requested, proxy is not applied"
    fi
  else
    echo "Область: Local (только приложения с proxy)"
  fi
  echo "HTTP/HTTPS: 127.0.0.1:$HTTP_PORT (системный proxy только в Global)"
  echo "SOCKS (только для приложений): 127.0.0.1:$SOCKS_PORT"
  echo "Режим системного proxy (Global): $(proxy_mode)"
  vpn_tunnel_status
  network_bez
  hosts_bez status
  if smart_dns_configured; then
    if launchctl print "system/${BEZ_DNS_LABEL}" 2>/dev/null | grep -q "state = running" && loaded &&
      scutil --dns | awk '/^resolver #2$/ { exit } /nameserver\[0\] *: 127\.0\.0\.1$/ { found=1 } /port *: ${BEZ_DNS_RESOLVER_PORT}$/ { port=1 } END { exit !(found && port) }'; then
      echo "DNS: Smart DNS включён (127.0.0.1:${BEZ_DNS_RESOLVER_PORT})"
    else
      echo "DNS: Smart DNS настроен, требуется проверка"
    fi
  else
    echo "DNS: системный resolver не меняется"
  fi
  local selected active
  selected="$(endpoint_selection)"
  case "$selected" in
    auto|auto-balanced|auto-maxspeed)
      echo "Endpoint: $(endpoint_auto_label "$selected")"
      active="$(active_endpoint_selection || true)"
      [[ -z "$active" ]] || echo "Active endpoint: $active"
      ;;
    *) echo "Endpoint: $selected (ручной выбор)" ;;
  esac
  echo "Web: http://127.0.0.1:$WEB_PORT"
  echo "Custom policy: $CUSTOM_POLICY_PATH"
}
endpoint_candidates() {
  "$BEZ_PYTHON" - "$BASE_CONFIG_PATH" <<'PY'
import json, sys
from pathlib import Path

path = Path(sys.argv[1])
if not path.exists():
    raise SystemExit("bez base config is missing")
config = json.loads(path.read_text(encoding="utf-8"))
for outbound in config.get("outbounds", []):
    if outbound.get("protocol") in ("vless", "hysteria", "hysteria2") and outbound.get("tag"):
        print(outbound["tag"])
PY
}
active_endpoint_selection() {
  loaded || return 0
  curl -q -fsS --noproxy '*' --max-time 8 "http://127.0.0.1:$WEB_PORT/api/status" 2>/dev/null | "$BEZ_PYTHON" -c '
import json, sys
try:
    routes = json.load(sys.stdin)["endpoint"]["routes"]
except (ValueError, KeyError):
    routes = []
print(" · ".join(route["role"] + ": " + route["tag"] for route in routes))
'
}
endpoint_selection() {
  if [[ -r "$ENDPOINT_STATE" ]]; then
    head -n 1 "$ENDPOINT_STATE"
  else
    echo auto-balanced
  fi
}
${macosCountryShell}
endpoint_is_auto() { [[ "$1" == auto || "$1" == auto-balanced || "$1" == auto-maxspeed ]]; }
endpoint_auto_label() {
  case "$1" in
    auto-balanced) echo "Auto" ;;
    auto-maxspeed) echo "Auto (maxSpeed)" ;;
    *) echo "Auto (leastPing)" ;;
  esac
}
enable_endpoint_auto_checks() {
  "$BEZ_PYTHON" - "$APP_DIR/auto-heal.json" <<'PY'
import json, os, sys, tempfile
from pathlib import Path

path = Path(sys.argv[1])
try:
    saved = json.loads(path.read_text())
    if not isinstance(saved, dict):
        saved = {}
except (OSError, ValueError):
    saved = {}
saved["backgroundEnabled"] = True
with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as staging:
    staging.write(json.dumps(saved).encode())
os.replace(staging.name, path)
PY
}
set_endpoint_bez() {
  local endpoint="$1" previous tmp
  installed || die "run bez install first"
  read_ports || die "Bez proxy ports are unavailable"
  if ! endpoint_is_auto "$endpoint" && ! endpoint_candidates | grep -Fxq "$endpoint"; then
    die "unknown endpoint '$endpoint'; run: bez endpoint list"
  fi
  previous="$(endpoint_selection)"
  tmp="$(mktemp "$APP_DIR/.endpoint.XXXXXX")"
  printf '%s\n' "$endpoint" > "$tmp"
  chmod 600 "$tmp"
  if endpoint_is_auto "$endpoint"; then
    if endpoint_is_auto "$previous"; then
      mv "$tmp" "$ENDPOINT_STATE"
      enable_endpoint_auto_checks
      echo "bez: endpoint selection is $(endpoint_auto_label "$endpoint")"
      return 0
    fi
  fi
  if [[ "$(state_mode)" == custom ]]; then
    materialize_config 1 "$tmp"
  else
    materialize_config 0 "$tmp"
  fi
  mv "$tmp" "$ENDPOINT_STATE"
  if ! restart_daemon || ! wait_proxy || ! wait_traffic "$(state_mode)"; then
    printf '%s\n' "$previous" > "$ENDPOINT_STATE"
    chmod 600 "$ENDPOINT_STATE"
    materialize_current_config
    restart_daemon
    wait_proxy || true
    die "endpoint '$endpoint' did not pass the traffic check; restored '$previous'"
  fi
  if endpoint_is_auto "$endpoint"; then
    enable_endpoint_auto_checks
    echo "bez: endpoint selection is $(endpoint_auto_label "$endpoint")"
  else
    echo "bez: endpoint pinned to $endpoint"
  fi
}
endpoint_bez() {
  local action="${"$"}{1:-status}"
  case "$action" in
    status) endpoint_selection ;;
    list) endpoint_candidates ;;
    auto)
      case "${"$"}{2:-balanced}" in
        balanced) set_endpoint_bez auto-balanced ;;
        leastping) set_endpoint_bez auto ;;
        maxspeed) set_endpoint_bez auto-maxspeed ;;
        *) die "usage: bez endpoint auto [balanced|leastping|maxspeed]" ;;
      esac
      ;;
    *) set_endpoint_bez "$action" ;;
  esac
}
telemetry_bez() {
  local action="${"$"}{1:-status}"
  case "$action" in
    on) printf 'on\n' > "$TELEMETRY_STATE"; chmod 600 "$TELEMETRY_STATE"; echo "bez: телеметрия endpoint-проверок включена" ;;
    off) printf 'off\n' > "$TELEMETRY_STATE"; chmod 600 "$TELEMETRY_STATE"; echo "bez: телеметрия endpoint-проверок выключена" ;;
    status) [[ -r "$TELEMETRY_STATE" && "$(head -n 1 "$TELEMETRY_STATE")" == on ]] && echo on || echo off ;;
    *) die "usage: bez telemetry [on|off|status]" ;;
  esac
}
web_bez() {
  installed || die "run bez install first"
  if ! nc -z 127.0.0.1 "$API_PORT" >/dev/null 2>&1; then
    read_ports || die "Bez proxy ports are unavailable"
    materialize_current_config
    restart_daemon
    wait_proxy
  fi
  write_web_plist
  start_web_daemon
  wait_web || return "$?"
  open "http://127.0.0.1:$WEB_PORT/"
  echo "bez: local dashboard opened at http://127.0.0.1:$WEB_PORT/"
}
logs_bez() { [[ -f "$LOG_PATH" ]] && tail -n 100 "$LOG_PATH" || echo "bez: no log yet"; }
proxy_bez() {
  ensure_ports
  echo "export http_proxy=http://127.0.0.1:$HTTP_PORT"
  echo "export https_proxy=http://127.0.0.1:$HTTP_PORT"
  echo "export all_proxy=socks5h://127.0.0.1:$SOCKS_PORT"
  echo "export HTTP_PROXY=http://127.0.0.1:$HTTP_PORT"
  echo "export HTTPS_PROXY=http://127.0.0.1:$HTTP_PORT"
  echo "export ALL_PROXY=socks5h://127.0.0.1:$SOCKS_PORT"
}
activate_local_bez() {
  local mode="$1"
  if bundle_mode; then
    activate "$mode" --offline --local
  else
    activate "$mode" --local
  fi
}
restore_requested_scope() {
  if [[ ! -e "$PROXY_STATE" && ( -e "$APP_DIR/service-proxies.plist" || -e "$APP_DIR/service-smart-dns" ) ]]; then prepare_service_proxy; return; fi
  local mode
  mode="$(state_mode)"
  if [[ -e "$PROXY_STATE" ]]; then
    if bundle_mode; then
      activate "$mode" --offline --global
    else
      activate "$mode" --global
    fi
  elif bundle_mode; then
    activate "$mode" --offline --local
  else
    activate "$mode" --local
  fi
}
ensure_requested_scope() {
  [[ -e "$PROXY_STATE" ]] || return 0
  read_ports || die "Bez proxy ports are unavailable"
  if ! system_proxy_active; then
    apply_proxies
  fi
}
check_bez() {
  need_macos
  installed || die "сначала выбери установку в меню или выполни bez install"
  if ! loaded; then
    if smart_dns_configured; then start_daemon && wait_proxy || return 1
    else restore_requested_scope; fi
  fi
  ensure_requested_scope
  ensure_ports
  echo "Проверка Telegram через HTTP proxy 127.0.0.1:$HTTP_PORT"
  local label url code attempt failed=0
  while IFS='|' read -r label url; do
    code=000
    for attempt in 1 2 3 4 5 6; do
      code="$(curl -sS -o /dev/null --proxy "http://127.0.0.1:$HTTP_PORT" --connect-timeout 10 --max-time 20 -w '%{http_code}' "$url" 2>/dev/null || printf '000')"
      [[ "$code" =~ ^(2|3|401|403) ]] && break
      if (( attempt < 6 )); then sleep 3; fi
    done
    case "$code" in
      2*|3*|401|403) echo "✓ $label: HTTP $code" ;;
      *) echo "✗ $label: HTTP $code (проверь 'bez logs')"; failed=$((failed + 1)) ;;
    esac
  done <<'CHECKS'
Telegram|https://t.me/
CHECKS
  if (( failed > 0 )); then
    echo "Проверка завершена с ошибками" >&2
    return 1
  fi
  if [[ "$(state_mode)" == all ]]; then
    local exit_ip
    exit_ip="$(curl -4 -sS --proxy "http://127.0.0.1:$HTTP_PORT" --connect-timeout 10 --max-time 20 https://api.ipify.org 2>/dev/null || true)"
    [[ "$exit_ip" =~ ^[0-9a-fA-F:.]+$ ]] || { echo "Не удалось получить VPN exit IP" >&2; return 1; }
    echo "VPN exit IP: $exit_ip"
  else
    echo "Smart: Telegram проверен через policy. VPN exit IP показывается только в Full."
  fi
  echo "Проверка завершена успешно"
}
cline_bez() {
  need_macos
  installed || die "сначала выбери установку в меню или выполни bez install"
  if ! loaded; then restore_requested_scope; fi
  ensure_requested_scope
  ensure_ports
  cat <<EOF
Cline / VS Code через Bez

SmartDNS на этом Mac не нужен: Cline должен использовать локальный HTTP proxy.

HTTP proxy:  http://127.0.0.1:$HTTP_PORT
SOCKS5:      127.0.0.1:$SOCKS_PORT

Для VS Code открой Settings → Open User Settings (JSON) и добавь:
{
  "http.proxy": "http://127.0.0.1:$HTTP_PORT",
  "http.proxySupport": "override"
}

Для браузерного расширения выбери SOCKS5, адрес 127.0.0.1, порт $SOCKS_PORT.
Для CLI в текущем терминале выполни:
  eval "\$(bez proxy)"

Проверка:
  bez check
EOF
}
ensure_custom_policy() {
  [[ -f "$CUSTOM_POLICY_PATH" ]] && return 0
  mkdir -p "$APP_DIR"
  local tmp
  tmp="$(temp_json .custom-policy)"
  cat > "$tmp" <<'JSON'
{
  "block": [],
  "direct": [],
  "proxy": []
}
JSON
  chmod 600 "$tmp"
  mv "$tmp" "$CUSTOM_POLICY_PATH"
}
custom_policy_bez() {
  local action="${"$"}{1:-show}"
  ensure_custom_policy
  case "$action" in
    show) cat "$CUSTOM_POLICY_PATH" ;;
    path) echo "$CUSTOM_POLICY_PATH" ;;
    edit)
      if [[ -n "${"$"}{EDITOR:-}" ]]; then "$EDITOR" "$CUSTOM_POLICY_PATH"; else open -e "$CUSTOM_POLICY_PATH"; fi
      echo "Сохрани файл и выполни bez custom local или bez custom global, чтобы применить изменения."
      ;;
    web)
      open "$BASE_URL/admin/smart-dns"
      echo "Открыт редактор общей Smart-политики. Локальный Custom-файл: $CUSTOM_POLICY_PATH"
      ;;
    *) die "usage: bez custom [local|global|show|path|edit|web]" ;;
  esac
}
custom_bez() {
  local action="${"$"}{1:-global}"
  case "$action" in
    local) activate custom --local ;;
    global) activate custom --global ;;
    show|path|edit|web) custom_policy_bez "$action" ;;
    *) die "usage: bez custom [local|global|show|path|edit|web]" ;;
  esac
}
heal_host() {
  "$BEZ_PYTHON" - "$1" <<'PY'
import ipaddress, sys
from urllib.parse import urlparse

raw = sys.argv[1]
parsed = urlparse(raw if "://" in raw else "https://" + raw)
if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port not in (None, 443):
    raise SystemExit(2)
host = (parsed.hostname or "").lower().rstrip(".")
try:
    ipaddress.ip_address(host)
    raise SystemExit(2)
except ValueError:
    pass
if not host or host == "localhost" or host.endswith((".local", ".lan")) or "*" in host or "." not in host:
    raise SystemExit(2)
print(host)
PY
}
heal_audit() { printf '%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$1" "$2" >> "$HEAL_AUDIT_PATH"; chmod 600 "$HEAL_AUDIT_PATH"; }
heal_add_proxy() {
  local host="$1"
  "$BEZ_PYTHON" - "$HEAL_RULES_PATH" "$host" <<'PY'
import json, sys, time
from pathlib import Path

path, host = Path(sys.argv[1]), sys.argv[2]
state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"enabled": True, "rules": []}
now = int(time.time())
rules = [item for item in state.get("rules", []) if int(item.get("expiresAt", 0)) > now and item.get("host") != host]
if len(rules) >= 25:
    raise SystemExit("bez heal: maximum of 25 local rules reached")
rules.append({"host": host, "route": "proxy", "createdAt": now, "expiresAt": now + 86400, "directFailures": 2, "proxySuccesses": 2})
state["enabled"] = True
state["rules"] = rules
path.write_text(json.dumps(state, separators=(",", ":")) + "\n", encoding="utf-8")
PY
  chmod 600 "$HEAL_RULES_PATH"
  materialize_current_config
  restart_daemon
  wait_proxy
}
heal_remove_proxy() {
  local host="$1"
  "$BEZ_PYTHON" - "$HEAL_RULES_PATH" "$host" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
if p.exists():
    state = json.loads(p.read_text(encoding="utf-8"))
    state["rules"] = [r for r in state.get("rules", []) if r.get("host") != sys.argv[2]]
    p.write_text(json.dumps(state, separators=(",", ":")) + "\n", encoding="utf-8")
PY
  materialize_current_config
  restart_daemon
  wait_proxy
}
heal_test() {
  local url="$1" host direct_ok=0 proxy_ok=0 code
  host="$(heal_host "$url")" || die "heal accepts one public HTTPS hostname on port 443"
  installed || die "run bez install first"
  read_ports || die "Bez proxy ports are unavailable"
  for _ in 1 2; do
    code="$(curl -4 -sS -o /dev/null --noproxy '*' --connect-timeout 5 --max-time 5 -w '%{http_code}' "$url" 2>/dev/null || printf 000)"
    [[ "$code" =~ ^(2|3|401|403) ]] && direct_ok=$((direct_ok + 1))
  done
  if (( direct_ok > 0 )); then
    heal_audit "$host" "no-change direct=$direct_ok/2"
    echo "bez heal: no rule for $host (direct=$direct_ok/2)"
    return 0
  fi
  heal_add_proxy "$host"
  for _ in 1 2; do
    code="$(curl -4 -sS -o /dev/null --proxy "http://127.0.0.1:$HTTP_PORT" --connect-timeout 5 --max-time 5 -w '%{http_code}' "$url" 2>/dev/null || printf 000)"
    [[ "$code" =~ ^(2|3|401|403) ]] && proxy_ok=$((proxy_ok + 1))
  done
  if (( proxy_ok == 2 )); then
    heal_audit "$host" "proxy ttl=86400"
    echo "bez heal: $host -> proxy for 24h"
  else
    heal_remove_proxy "$host"
    heal_audit "$host" "no-change direct=0/2 proxy=$proxy_ok/2"
    echo "bez heal: no rule for $host (proxy=$proxy_ok/2)"
  fi
}
heal_replay() {
  local har="$1" url count=0
  [[ -r "$har" ]] || die "cannot read HAR file"
  while IFS= read -r url; do
    heal_test "$url"
    count=$((count + 1)); (( count < 25 )) || break
  done < <("$BEZ_PYTHON" - "$har" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
seen = set()
for entry in data.get("log", {}).get("entries", []):
    response = entry.get("response", {})
    url = entry.get("request", {}).get("url", "")
    if response.get("status") == 0 and url.startswith("https://"):
        host = url.split("/", 3)[2].lower()
        if host not in seen:
            seen.add(host); print(url)
PY
)
}
heal_bez() {
  local action="$1" host
  [[ -n "$action" ]] || action=status
  mkdir -p "$APP_DIR"
  case "$action" in
    on) [[ -f "$HEAL_RULES_PATH" ]] || printf '{"enabled":true,"rules":[]}\n' > "$HEAL_RULES_PATH"; chmod 600 "$HEAL_RULES_PATH"; echo "bez heal: enabled (use test URL or replay HAR)" ;;
    off) rm -f "$HEAL_RULES_PATH"; materialize_current_config; restart_daemon; echo "bez heal: disabled; local overlays removed" ;;
    status|list) [[ -f "$HEAL_RULES_PATH" ]] && cat "$HEAL_RULES_PATH" || echo '{"enabled":false,"rules":[]}' ;;
    test) [[ $# -eq 2 ]] || die "usage: bez heal test https://host/path"; heal_test "$2" ;;
    replay) [[ $# -eq 2 ]] || die "usage: bez heal replay file.har"; heal_replay "$2" ;;
    drop) [[ $# -eq 2 ]] || die "usage: bez heal drop host"; host="$(heal_host "$2")" || die "invalid host"; heal_remove_proxy "$host"; echo "bez heal: removed $host" ;;
    *) die "usage: bez heal on|off|status|list|test URL|replay HAR|drop HOST" ;;
  esac
}
help_bez() {
  cat <<'HELP'
Как работает Bez:

  локальный proxy — Xray работает на 127.0.0.1; Telegram, браузер, VS Code
                    и другие приложения настраиваются на этот proxy отдельно.
  системный proxy — Bez меняет proxy macOS; приложения, которые уважают
                    системные настройки, начинают использовать VPN автоматически.
  Smart            — только нужные сервисы через VPN, остальное напрямую.
  Full             — весь внешний TCP/UDP через VPN, LAN/private напрямую.
  Custom           — твои правила из custom-policy.json поверх Smart.
  Endpoint Auto     — bez endpoint auto, выбор по HTTPS-замерам (или leastping, maxspeed).
  Endpoint manual   — один выбранный маршрут до возврата в Auto.
  bez vpn on        включить нативный TUN Xray, с резервом через sing-box.
  bez vpn on xray   включить и проверить нативный TUN Xray.
  bez vpn on sing-box  включить резервный TUN sing-box.
  bez connection smart-dns  запустить локальный Smart DNS и включить его в macOS.
  bez network       — физическая домашняя сеть отдельно от VPN-интерфейса.
  bez hosts sync    — обновить постоянные домены Claude/OpenAI в /etc/hosts.
  bez hosts status  — проверить управляемые записи; wildcard через SmartDNS.
  bez hosts off     — отключить автообновление управляемого блока.

Локальная панель: bez web (только http://127.0.0.1:28110).
  bez --version       показать установленную версию CLI.
  bez auto-update on|off|status|check  управлять фоновым обновлением CLI.

Для TUN, Smart DNS и hosts выполни один раз: bez setup-privileges.
Корпоративный VPN подключай первым.
HELP
}
codex_binary() {
  if [[ -x "$CODEX_INSTALL_DIR/codex" ]]; then
    printf '%s\n' "$CODEX_INSTALL_DIR/codex"
  else
    command -v codex || true
  fi
}
install_codex() {
  command -v curl >/dev/null 2>&1 || die "curl is required to install Codex"
  echo "bez: Codex is not installed; installing it for this user without root"
  HTTP_PROXY="http://127.0.0.1:$HTTP_PORT" \
  HTTPS_PROXY="http://127.0.0.1:$HTTP_PORT" \
  ALL_PROXY="socks5h://127.0.0.1:$SOCKS_PORT" \
  CODEX_NON_INTERACTIVE=1 CODEX_INSTALL_DIR="$CODEX_INSTALL_DIR" \
    sh -c 'curl -fsSL https://chatgpt.com/codex/install.sh | sh' || die "Codex installation failed"
}
codex_bez() {
  need_macos
      if ! installed; then
        install_bez
      elif ! loaded; then
        restore_requested_scope
      fi
  ensure_ports
  local codex_bin
  codex_bin="$(codex_binary)"
  if [[ -z "$codex_bin" ]]; then
    if bundle_mode; then
      die "bundled Codex is missing; reinstall the private bundle"
    fi
    install_codex
    codex_bin="$CODEX_INSTALL_DIR/codex"
  fi
  [[ -x "$codex_bin" ]] || die "Codex executable was not found after installation"
  http_proxy="http://127.0.0.1:$HTTP_PORT" \
  https_proxy="http://127.0.0.1:$HTTP_PORT" \
  all_proxy="socks5h://127.0.0.1:$SOCKS_PORT" \
  HTTP_PROXY="http://127.0.0.1:$HTTP_PORT" \
  HTTPS_PROXY="http://127.0.0.1:$HTTP_PORT" \
  ALL_PROXY="socks5h://127.0.0.1:$SOCKS_PORT" \
    "$codex_bin" "$@"
}
unproxy_bez() { echo 'unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY'; }
interactive_bez() {
  need_macos
  [[ -t 0 ]] || die "bez without a command requires an interactive terminal"
  if ! installed; then
    echo "Bez ещё не установлен в этом пользователе."
    printf 'Установить сейчас без sudo? [Д/н]: '
    local install_choice
    IFS= read -r install_choice || return 0
    case "$install_choice" in
      н|Н|n|N) return 0 ;;
      *) install_bez ;;
    esac
  fi
  local choice
  while true; do
    echo
    status_bez
    echo
    echo "Выбери профиль и область применения"
    echo "                 Local                         Global"
    echo "  1) Smart     только приложения с proxy   2) весь Mac через system proxy"
    echo "  3) Full      только приложения с proxy   4) весь Mac через system proxy"
    echo "  5) Custom    правила из файла            6) правила из файла, весь Mac"
    echo "  7) Except RU всё кроме России -> VPN     8) то же, весь Mac"
    echo
    echo "  e) Открыть Custom-файл    w) Открыть локальную веб-панель"
    echo "  a) Настройка приложений    t) Проверить Cline/ChatGPT/Claude"
    echo "  o) Выключить Bez           h) Справка             q) Выйти"
    printf 'Выбор [1-8/e/w/a/t/o/h/q]: '
    IFS= read -r choice || break
    case "$choice" in
      1) activate_local_bez smart ;;
      2) activate smart --global ;;
      3) activate_local_bez all ;;
      4) activate all --global ;;
      5) custom_bez local ;;
      6) custom_bez global ;;
      7) activate_local_bez ru ;;
      8) activate ru --global ;;
      e|E) custom_policy_bez edit ;;
      w|W) web_bez ;;
      a|A) cline_bez ;;
      t|T) check_bez ;;
      o|O) off_bez ;;
      h|H) help_bez ;;
      q|Q|'') break ;;
      *) echo "Не понял выбор '$choice'. Введи 1-6, e, w, a, t, o, h или q." ;;
    esac
    [[ "$choice" == o || "$choice" == O || "$choice" == q || "$choice" == Q ]] && break
    printf '\nНажми Enter, чтобы вернуться в меню...'
    IFS= read -r || true
  done
}

if [[ $# -eq 1 && "$1" == bootstrap-install ]]; then
  (( EUID != 0 )) || die "Откройте Терминал под своей учётной записью macOS и запустите команду без sudo."
  need_macos
  install_cli bootstrap-install
  # Install the narrow root-owned helper with one administrator authorization.
  # Do not elevate the user-owned CLI, dashboard, Xray or its credentials.
  if /usr/bin/sudo -k -n "$PRIVILEGED_HELPER" check >/dev/null 2>&1 &&
     /usr/bin/sudo -k -n "$PRIVILEGED_HELPER" native-check >/dev/null 2>&1 &&
     /usr/bin/sudo -k -n "$PRIVILEGED_HELPER" dns-guard-check >/dev/null 2>&1; then
    echo "bez: системный компонент уже установлен; пароль не нужен"
  else
    echo "bez: Один раз подтвердите установку системного компонента паролем администратора Mac. Символы пароля не отображаются."
    "$CLI_PATH" setup-privileges || die "Системный компонент не установлен. Повторите команду установки в Терминале."
  fi
  export BEZ_ONLINE_BOOTSTRAP=1
  export BEZ_RUST_ADAPTER=1
  exec "$CLI_PATH" install
fi
if [[ $# -eq 0 && "$0" != "$CLI_PATH" ]]; then install_cli; exit 0; fi
need_macos
if [[ $# -eq 0 ]]; then
  if installed; then web_bez; else interactive_bez; fi
  exit 0
fi
# Native installed commands enter Rust before legacy setup locks.
case "$1" in
  setup|setup-privileges|install|web-rollback) ;;
  *)
    if [[ -x "$BEZ_RUST_BIN" && "${"$"}{BEZ_RUST_ADAPTER:-0}" != 1 ]]; then
      [[ -f "$APP_DIR/native-client.json" ]] || write_native_client_config || exit 1
      export BEZ_DESKTOP_STATE_DIR="$APP_DIR"
      unset BEZ_NATIVE_CLI BEZ_CLI_VERSION
      exec "$BEZ_RUST_BIN" "$@"
    fi
    ;;
esac
# Global has one deadline across admission, listeners, native writes and rollback.
case "$1:${"$"}{2:-}" in
  connection:global|connection:http|connection:socks|tray-connection:global|tray-connection:http|tray-connection:socks|proxy-mode:http|proxy-mode:socks)
    if [[ "${"$"}{BEZ_RUNTIME_LOCK_FD:-}" == "" || ! -e "/dev/fd/${"$"}{BEZ_RUNTIME_LOCK_FD:-missing}" ]]; then
      mkdir -p "$APP_DIR"
      bez_connection_control lock "$APP_DIR/runtime.lock" "$0" "$@"
      exit $?
    fi
    ;;
esac
# A VPN/profile change may restart the same launchd job or assign new ports.
# Keep the lock through nested CLI updates; launchd jobs do not inherit it.
if [[ "$0" == "$CLI_PATH" || "${"$"}{1:-}" == setup ]]; then
  case "$1:${"$"}{2:-}" in
    vpn:status|vpn:|endpoint:status|endpoint:list|endpoint:|custom:show|custom:path|heal:status|heal:list) ;;
    setup:*|install:*|smart:*|all:*|full:*|ru:*|custom:*|profile-apply:*|update:*|upgrade:*|auto-update:run|auto-update:check|off:*|connection:*|tray-connection:*|proxy-mode:*|unproxy:*|heal:*|routes-refresh:*|site-rules-refresh:*|policy-sync:*|exit-country:*|endpoint:*|vpn:*)
      if [[ "${"$"}{BEZ_RUNTIME_LOCK_FD:-}" == "" || ! -e "/dev/fd/${"$"}{BEZ_RUNTIME_LOCK_FD:-missing}" ]]; then
        mkdir -p "$APP_DIR"
        exec "$BEZ_PYTHON" -c '
import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
os.set_inheritable(fd, True)
os.environ["BEZ_RUNTIME_LOCK_FD"] = str(fd)
os.execv("/bin/bash", ["/bin/bash", *sys.argv[2:]])
' "$APP_DIR/runtime.lock" "$0" "$@"
      fi
      ;;
  esac
fi
if [[ -x "$BEZ_RUST_BIN" && "${"$"}{BEZ_RUST_ADAPTER:-0}" != 1 && "${"$"}{1:-}" != web-rollback && "${"$"}{1:-}" != setup && "${"$"}{1:-}" != install && "${"$"}{1:-}" != setup-privileges ]]; then
  export BEZ_CLI_VERSION="$CLI_VERSION"
  export BEZ_NATIVE_CLI="$0"
  exec "$BEZ_RUST_BIN" "$@"
fi
command=help
[[ $# -gt 0 ]] && command="$1"
[[ "$command" == full ]] && command=all
case "$command" in
  setup) setup_bez ;;
  version|--version) echo "$CLI_VERSION" ;;
  install) install_bez && { [[ "${"$"}{BEZ_SETUP_APPLY:-0}" == 1 ]] || activate_native_cli; } ;;
  smart|all|ru)
    shift
    activate "$command" "$@"
    ;;
  custom) shift; custom_bez "$@" ;;
  routes-refresh) routes_refresh_bez routes ;;
  site-rules-refresh) routes_refresh_bez sites ;;
  policy-sync) shift; recommended_policy_sync "$@" ;;
  exit-country) shift; country_preferences_bez "$@" ;;
  endpoint) shift; endpoint_bez "$@" ;;
  telemetry) shift; telemetry_bez "$@" ;;
  web) web_bez ;;
  web-rollback) rollback_web_daemon ;;
  update) update_bez ;;
  upgrade) upgrade_bez ;;
  auto-update) shift; auto_update_bez "$@" ;;
  off) off_bez ;;
  status) status_bez ;;
  logs) logs_bez ;;
  check) check_bez ;;
  cline) cline_bez ;;
  proxy) proxy_bez ;;
  proxy-mode) shift; proxy_mode_bez "$@" ;;
  profile) shift; configure_profile "${"$"}{1:-}" "${"$"}{2:-}" ;;
  profile-apply) shift; apply_prepared_profile "${"$"}{1:-}" "${"$"}{2:-}" ;;
  connection|tray-connection) shift; tray_connection "${"$"}{1:-}" ;;
  unproxy) unproxy_bez ;;
  vpn) shift; vpn_tunnel "$@" ;;
  service-prepare) prepare_service_proxy ;;
  smart-dns-health)
    case "$2" in
      get) [[ $# == 2 ]] || exit 2
        "$BEZ_PYTHON" -c 'import json,pathlib; p=pathlib.Path("/Library/Application Support/BezVPN/smart-dns-health.json"); s=json.loads(p.read_text()) if p.exists() else {"mode":"warn","timeout":12,"attempts":2,"retryDelay":1,"interval":60,"grace":2}; h=pathlib.Path("/Library/PrivilegedHelperTools/com.bezrabotnyi.bez"); s["needsPrivileges"]=not h.exists() or "dns-health-config" not in h.read_text(); print(json.dumps(s))' ;;
      set) [[ $# == 3 ]] || exit 2
        normalized="$3"
        if [[ -x "$BEZ_RUST_BIN" ]]; then
          normalized="$(printf '%s' "$3" | "$BEZ_RUST_BIN" smart-dns-health-settings)" || exit 2
        fi
        printf '%s' "$normalized" | run_privileged dns-health-config ;;
      *) exit 2 ;;
    esac ;;
  diagnostics-measurements)
    [[ -x "$BEZ_RUST_BIN" ]] || exit 1
    shift
    exec "$BEZ_RUST_BIN" diagnostics-measurements "$@" ;;
  service-smart-dns) [[ $# == 2 ]] || exit 2; smart_dns_on "$2" ;;
  service-dns-restore)
    [[ $# == 2 ]] || exit 2
    "$BEZ_PYTHON" -c 'import json,sys; print(json.dumps({"service":sys.argv[1]}))' "$2" | run_privileged dns-service-off || exit 1
    if ! smart_dns_configured; then rm -f "$APP_DIR/service-smart-dns"; fi ;;
  setup-privileges) setup_privileges ;;
  hosts) shift; hosts_bez "$@" ;;
  network) shift; network_bez "$@" ;;
  heal) shift; heal_bez "$@" ;;
  codex) shift; codex_bez "$@" ;;
  *) echo "usage: bez [interactive]|version|install|connection|profile|smart|all|ru|custom|endpoint|telemetry|web|update|upgrade|auto-update|off|status|logs|check|cline|proxy|proxy-mode|unproxy|vpn|setup-privileges|hosts|network|heal|codex" ;;
esac
`;
  const baseUrl = JSON.stringify(publicBaseUrl.replace(/\/+$/, ""));
  // The token travels into a bash string and into a Python string literal, so
  // each language needs its own escaping.
  const configToken = JSON.stringify(clientToken);
  const bashConfigToken = bashDoubleQuoted(clientToken);
  return script
    .replace('BASE_URL="__BEZ_BASE_URL__"', () => "BASE_URL=" + baseUrl)
    .replace('BASE_FALLBACK_IP="__BEZ_FALLBACK_IP__"', () => "BASE_FALLBACK_IP=" + bashDoubleQuoted(infrastructure.app.bootstrapFallbackIp))
    .replace("__BEZ_FALLBACK_HOST_CASE__", () => fallbackHosts.length
      ? fallbackHosts.map(bashDoubleQuoted).join("|") + ") return 0 ;;"
      : "# No direct fallback hosts configured.")
    .replace('PROFILE="__BEZ_PROFILE__"', () => "PROFILE=" + bashDoubleQuoted(infrastructure.app.fixedClientLogin))
    .replace('HOME_NETWORK_PROBE="__BEZ_HOME_PROBE__"', () => "HOME_NETWORK_PROBE=" + bashDoubleQuoted(infrastructure.routing.homeNetwork?.probeAddress ?? ""))
    .replace('HOME_NETWORK_CIDR="__BEZ_HOME_CIDR__"', () => "HOME_NETWORK_CIDR=" + bashDoubleQuoted(infrastructure.routing.homeNetwork?.cidr ?? ""))
    .replace('HOME_NETWORK_GATEWAY="__BEZ_HOME_GATEWAY__"', () => "HOME_NETWORK_GATEWAY=" + bashDoubleQuoted(infrastructure.routing.homeNetwork?.gateway ?? ""))
    .replace('CONFIG_TOKEN="__BEZ_CONFIG_TOKEN__"', () => "CONFIG_TOKEN=" + bashConfigToken)
    .replace("__BEZ_CLI_VERSION__", () => BEZ_CLI_VERSION)
    .replace("__BEZ_WEB_UI_PYTHON__", () => macosBezWebUiPython(baseUrl, configToken))
    .replace("__BEZ_CONTROL_CIDRS__", () => JSON.stringify(BEZ_CONTROL_DIRECT_CIDRS))
    .replace("__BEZ_PRIVILEGE_SHELL__", () => macosPrivilegeSetupShell(macHostsScript(), MACOS_PRIVILEGE_DIRECT_ADDRESSES)) + "\n";
}

function requireHttpsBaseUrl(publicBaseUrl: string): URL {
  const baseUrl = new URL(publicBaseUrl);
  if (baseUrl.protocol !== "https:") throw new Error("macOS installer requires an HTTPS public base URL");
  return baseUrl;
}

/** Build a copyable command from an authenticated account's installation grant. */
export function bezInstallerCommand(publicBaseUrl: string, credential: string): string {
  const base = requireHttpsBaseUrl(publicBaseUrl);
  if (base.username || base.password || base.search || base.hash) throw new Error("Invalid macOS installer base URL");
  if (!/^[A-Za-z0-9._~-]+$/.test(credential)) throw new Error("Invalid macOS installer credential");
  const url = new URL(base.pathname.replace(/\/+$/, "") + "/install/bez", base.origin);
  const shellUrl = url.href.replace(/'/g, "'\\''");
  return `(set -o pipefail && curl -q -fsSL --proto '=https' -H 'Authorization: Bearer ${credential}' '${shellUrl}' | /bin/bash -s -- bootstrap-install)`;
}

/** @deprecated Legacy per-user sing-box command; new clients should use /install/bez. */
export function macosInstallerCommand(publicBaseUrl: string, token: string): string {
  const installerUrl = new URL("/install/macos.sh", requireHttpsBaseUrl(publicBaseUrl));
  installerUrl.searchParams.set("token", token);
  return `curl -fsSL '${installerUrl.toString()}' | zsh`;
}

/** @deprecated Kept for existing Masha links while /install/bez is the supported Xray bootstrap. */
export function macosInstallerScript(publicBaseUrl: string, token: string): string {
  const installerUrl = new URL("/api/user/macos-config", requireHttpsBaseUrl(publicBaseUrl));
  installerUrl.searchParams.set("token", token);
  const configUrl = JSON.stringify(installerUrl.toString());
  return `#!/usr/bin/env sh
set -eu
umask 077

if [ "$(uname -s)" != "Darwin" ]; then
  echo "This installer is for macOS only." >&2
  exit 1
fi
if ! command -v sing-box >/dev/null 2>&1; then
  echo "Install sing-box first (for example: brew install sing-box)." >&2
  exit 1
fi

CONFIG_DIR="$HOME/.config/sing-box"
CONFIG_PATH="$CONFIG_DIR/config.json"
PLIST_PATH="$HOME/Library/LaunchAgents/com.bezrabotnyi.macos-sing-box.plist"
LABEL="com.bezrabotnyi.macos-sing-box"
TMP_CONFIG="$(mktemp "\${TMPDIR:-/tmp}/bezvpn-macos.XXXXXX.json")"
trap 'rm -f "$TMP_CONFIG"' EXIT
curl -fsSL --retry 3 ${configUrl} -o "$TMP_CONFIG"
sing-box check -c "$TMP_CONFIG"
mkdir -p "$CONFIG_DIR" "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
install -m 600 "$TMP_CONFIG" "$CONFIG_PATH"
cat > "$PLIST_PATH" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>$(command -v sing-box)</string><string>run</string><string>-c</string><string>$CONFIG_PATH</string></array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$HOME/Library/Logs/bezvpn-macos-sing-box.log</string>
  <key>StandardErrorPath</key><string>$HOME/Library/Logs/bezvpn-macos-sing-box.log</string>
</dict></plist>
PLIST
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST_PATH"
launchctl kickstart -k "gui/$(id -u)/$LABEL"
echo "Legacy sing-box profile installed; use /install/bez for the rootless Xray client."
`;
}
