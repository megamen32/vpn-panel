import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
import { useInfrastructureFixture } from "./infrastructure-fixture.js";

const hostIpFixture = { vpn2: "192.0.2.231", vusa: "198.51.100.231", finland: "203.0.113.231" } as const;
const installerFixture = {
  fallbackIp: "203.0.113.234",
  homeNetwork: { probeAddress: "10.23.45.1", cidr: "10.23.45.0/24", gateway: "10.23.45.254" },
};
useInfrastructureFixture((config) => {
  config.app.bootstrapFallbackIp = installerFixture.fallbackIp;
  config.app.bootstrapFallbackHosts = ["panel.fixture.example", "fixture.example"];
  config.app.fixedClientLogin = "fixture-profile";
  config.routing.homeNetwork = installerFixture.homeNetwork;
  for (const entry of config.vpsRegistry) {
    if (entry.id in hostIpFixture) entry.publicIp = hostIpFixture[entry.id as keyof typeof hostIpFixture];
  }
});
const { bezMacInstallerScript, macHostsScript, macosBezWebUiPython } = await import("../src/macos-installer.js");
const { BEZ_DESKTOP_CONTRACT } = await import("../src/bez-desktop-contract.js");
const { getBezHostsTargets } = await import("../src/bez-hosts.js");
const { MACOS_CONFIG_TOKEN } = await import("../src/macos-token.js");
const { VPS_REGISTRY } = await import("../src/vps-registry.js");
const { BEZ_CONTROL_DIRECT_CIDRS } = await import("../src/routing-rules.js");

// The token of the account the bootstrap is generated for.
const CLIENT_TOKEN = "client-token";

test("bez bootstrap installs a rootless Xray system-proxy CLI", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  assert.match(script, /^#!\/bin\/bash/);
  for (const command of ["install", "update", "smart", "full", "all", "off", "status", "logs", "proxy", "unproxy", "codex"]) {
    assert.match(script, new RegExp(`\\b${command}\\b`));
  }
  assert.match(script, /\.local\/bin\/bez/);
  assert.match(script, /\$BASE_URL\/install\/bez/);
  assert.match(script, /download_current_cli\(\)/);
  assert.match(script, /upgrade\) upgrade_bez/);
  assert.doesNotMatch(script, /github\.com\/megamen32\/bez\/releases\/latest\/download/);
  assert.match(script, /client-xray-config\?mode=/);
  assert.ok(script.includes(`CONFIG_TOKEN="${CLIENT_TOKEN}"`));
  // The panel capability token must never travel into a bootstrap script.
  assert.ok(!script.includes(MACOS_CONFIG_TOKEN));
  assert.match(script, /Authorization: Bearer/);
  assert.ok(script.includes("LaunchAgents/com.bezrabotnyi.bez.plist"));
  assert.match(script, /networksetup/);
  assert.match(script, /launchctl (bootstrap|bootout|kickstart)/);
  assert.match(script, /run -test/);
  assert.match(script, /x86_64\) asset=Xray-macos-64\.zip/);
  assert.doesNotMatch(script, /security (find|add)-generic-password/);
  assert.doesNotMatch(script, /password for|read -r -s/);
  assert.doesNotMatch(script, /autoSystemRoutingTable/);
  assert.match(script, /atomic|mv|rename/i);

  // Rootless bootstrap stays rootless; the TUN tunnel is a separate opt-in elevated path.
  const installPath = script.slice(script.indexOf("\ninstall_bez()"), script.indexOf("\nupdate_bez()"));
  assert.doesNotMatch(installPath, /exec sudo|sudo HOME|LaunchDaemons/);
  const vpnPath = script.slice(script.indexOf("setup_privileges()"), script.indexOf("fetch_config()"));
  assert.ok(script.includes('VPN_PLIST_PATH="/Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist"'));
  assert.match(vpnPath, /NOPASSWD: %s vpn-on, %s vpn-off/);
  assert.doesNotMatch(vpnPath, /sudo HOME=/);
  assert.match(vpnPath, /sing-box SHA-256 verification failed/);
});

test("bez avoids a local proxy that already owns the default ports", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  assert.match(script, /choose_ports/);
  assert.match(script, /28108/);
  assert.match(script, /PORT_STATE/);
  assert.match(script, /python3/);
  assert.match(script, /SOCKS_PORT/);
  assert.match(script, /HTTP_PORT/);
  assert.match(script, /status_bez\(\) \{[\s\S]*read_ports/);
});

test("bez restores macOS proxy states using networksetup on/off values", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  assert.match(script, /case \"\$web_state\"/);
  assert.match(script, /web_state=on/);
  assert.match(script, /web_state=off/);
  assert.match(script, /setwebproxystate \"\$service\" \"\$web_state\"/);
});

test("bez restores previous macOS proxy endpoints, not only enabled states", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  assert.match(script, /proxy_field\(\)/);
  assert.match(script, /Server/);
  assert.match(script, /Port/);
  assert.match(script, /setwebproxy \"\$service\" \"\$web_server\" \"\$web_port\"/);
  assert.match(script, /setsecurewebproxy \"\$service\" \"\$secure_server\" \"\$secure_port\"/);
  assert.match(script, /setsocksfirewallproxy \"\$service\" \"\$socks_server\" \"\$socks_port\"/);
});

test("bez codex installs rootlessly when absent and always launches with proxy variables", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const codexFunction = script.slice(script.indexOf("codex_bez()"), script.indexOf("unproxy_bez()"));

  assert.match(script, /codex\) shift; codex_bez/);
  assert.match(script, /https:\/\/chatgpt\.com\/codex\/install\.sh/);
  assert.match(script, /CODEX_INSTALL_DIR=\"\$HOME\/\.local\/bin\"/);
  assert.match(script, /CODEX_NON_INTERACTIVE=1/);
  assert.match(script, /http_proxy=http:\/\/127\.0\.0\.1:\$HTTP_PORT/);
  assert.match(script, /https_proxy=http:\/\/127\.0\.0\.1:\$HTTP_PORT/);
  assert.match(script, /all_proxy=socks5h:\/\/127\.0\.0\.1:\$SOCKS_PORT/);
  assert.doesNotMatch(codexFunction, /sudo/);
});

test("bez supports activating the bundled config without network access", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  assert.match(script, /smart\|all\|ru\)\n\s+shift\n\s+activate "\$command" "\$@"/);
  assert.match(script, /case "\$offline" in[\s\S]*--offline\) prepare_bundled_config/);
  assert.match(script, /config-\$mode\.json/);
  assert.match(script, /Xray rejected the bundled config/);
});

test("bez can run locally without changing macOS system proxy settings", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  assert.match(script, /--local/);
  assert.match(script, /system_proxy=1/);
  assert.ok(script.includes("if (( system_proxy )); then"));
  assert.match(script, /temp_json\(\)/);
  assert.doesNotMatch(script, /mktemp "\$APP_DIR\/\.config\.XXXXXX\.json"/);
  assert.doesNotMatch(script, /mktemp "\$APP_DIR\/\.bundled-config\.XXXXXX\.json"/);
});

test("bez is webUI-first after installation and keeps the setup menu for first use", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  assert.match(script, /interactive_bez\(\)/);
  assert.match(script, /Bez — текущий статус/);
  assert.match(script, /Выбери профиль и область применения/);
  assert.match(script, /activate_local_bez smart/);
  assert.match(script, /activate_local_bez all/);
  assert.match(script, /if \[\[ \$# -eq 0 \]\]; then\n\s+if installed; then web_bez; else interactive_bez; fi/);
});

test("private bundle stays offline and local after the daemon is restarted", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const codexFunction = script.slice(script.indexOf("codex_bez()"), script.indexOf("unproxy_bez()"));

  assert.match(script, /BUNDLE_MARKER=.*bundle-offline/);
  assert.match(script, /bundle_mode\(\)/);
  assert.match(script, /bundle_mode[\s\S]*prepare_bundled_config/);
  assert.match(script, /bundle_mode[\s\S]*--local/);
  assert.match(script, /restore_requested_scope\(\)[\s\S]*bundle_mode[\s\S]*--offline --global/);
  assert.match(codexFunction, /restore_requested_scope/);
});

test("offline bundle update fails closed without attempting a network download", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const updateFunction = script.slice(script.indexOf("\nupdate_bez()"), script.indexOf("\noff_bez()"));

  assert.match(updateFunction, /bundle_mode/);
  assert.match(updateFunction, /private release/i);
  assert.match(updateFunction, /if bundle_mode; then[\s\S]*die .*private release/);
});

test("bez update preserves Local scope instead of enabling the macOS system proxy", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const updateFunction = script.slice(script.indexOf("\nupdate_bez()"), script.indexOf("\noff_bez()"));

  assert.match(updateFunction, /if \[\[ -e "\$PROXY_STATE" \]\]; then ensure_requested_scope; fi/);
  assert.doesNotMatch(updateFunction, /then apply_proxies/);
});

test("bez check returns a failure status when a checked service is unavailable", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const checkFunction = script.slice(script.indexOf("check_bez()"), script.indexOf("cline_bez()"));

  assert.match(checkFunction, /failed=0/);
  assert.match(checkFunction, /failed=\$\(\(failed \+ 1\)\)/);
  assert.match(checkFunction, /return 1/);
});

test("fetch_config cleans authorization and temporary response files on exit", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const fetchFunction = script.slice(script.indexOf("fetch_config()"), script.indexOf("prepare_bundled_config()"));

  assert.match(fetchFunction, /trap .*rm -f .*EXIT/);
});

test("offline bundle Codex launch fails closed when its embedded binary is missing", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const codexFunction = script.slice(script.indexOf("codex_bez()"), script.indexOf("unproxy_bez()"));

  assert.match(codexFunction, /if bundle_mode; then/);
  assert.match(codexFunction, /bundled Codex is missing/);
});

test("private bundle installer selects a matching Codex architecture", async () => {
  const installer = await readFile("scripts/bez-bundle-install.sh", "utf8");

  assert.equal(spawnSync("bash", ["-n", "scripts/bez-bundle-install.sh"]).status, 0);
  assert.match(installer, /codex-release-\$\{BEZ_RELEASE_VERSION\}-\$\{ARCH\}/);
  assert.match(installer, /file "\$PAYLOAD_DIR\/codex-release\/bin\/codex"/);
  assert.match(installer, /grep -q "\$ARCH"/);
  assert.match(installer, /bundle-offline/);
  assert.match(installer, /BACKUP_ROOT/);
  assert.match(installer, /cp -PpR/);
  assert.doesNotMatch(installer, /sudo/);
});

test("bez exposes a Russian interactive app menu and a global proxy override", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  assert.match(script, /Bez — текущий статус/);
  assert.match(script, /Smart/);
  assert.match(script, /Full/);
  assert.match(script, /Custom/);
  assert.match(script, /Local/);
  assert.match(script, /Global/);
  assert.match(script, /Проверить Cline\/ChatGPT\/Claude/);
  assert.match(script, /Настройка приложений/);
  assert.match(script, /while true/);
  assert.match(script, /--global\) system_proxy=1/);
  assert.match(script, /read -r choice/);
});

test("bez includes Cline diagnostics and app-specific proxy instructions", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const checkFunction = script.slice(script.indexOf("check_bez()"), script.indexOf("cline_bez()"));

  assert.match(script, /check_bez\(\)/);
  assert.match(checkFunction, /https:\/\/t\.me\//);
  assert.match(checkFunction, /VPN exit IP/);
  assert.match(checkFunction, /state_mode\).*== all/);
  assert.match(checkFunction, /for attempt in 1 2 3 4 5 6/);
  assert.match(checkFunction, /sleep 3/);
  assert.doesNotMatch(checkFunction, /chatgpt\.com|claude\.ai|cline\.bot/);
  assert.match(script, /cline_bez\(\)/);
  assert.match(script, /http\.proxy/);
  assert.match(script, /bez check/);
  assert.match(script, /check\) check_bez/);
  assert.match(script, /cline\) cline_bez/);
});

test("bez opens with status and presents three profiles across local and global scopes", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const menu = script.slice(script.indexOf("interactive_bez()"), script.indexOf("if [[ $# -eq 0 &&"));

  assert.match(menu, /status_bez/);
  assert.match(menu, /Smart/);
  assert.match(menu, /Full/);
  assert.match(menu, /Custom/);
  assert.match(menu, /Local/);
  assert.match(menu, /Global/);
  assert.match(menu, /Выбери профиль/);
});

test("macOS Bez WebUI manages only its Xray SNI hosts block", () => {
  const webUi = macosBezWebUiPython("https://vpn.example.com");
  const hosts = macHostsScript();

  for (const target of ["vpn2", "vusa", "off"]) assert.match(webUi, new RegExp(`hosts-${target}`));
  assert.match(webUi, /hosts-preview/);
  assert.match(webUi, /\/api\/hosts-preview/);
  assert.match(webUi, /hosts_preview/);
  assert.match(webUi, /\/api\/hosts/);
  assert.match(webUi, /apply_hosts/);
  assert.match(hosts, /TARGET="\$\{1:-vpn2\}"/);
  assert.match(hosts, /vusa\).*VUSA_IP/);
  assert.match(hosts, /"--remove" \|\| "\$TARGET" == "off"/);
  assert.match(hosts, /# >>> bez vpn2 sni hosts >>>/);
});

test("macOS Bez installs a native menu-bar renderer for the shared desktop API", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const rustTray = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/bin/bez-tray.rs", import.meta.url), "utf8");
  assert.match(script, /TRAY_LABEL="com\.bezrabotnyi\.bez-tray"/);
  const build = script.slice(script.indexOf("\nwrite_tray_app()"), script.indexOf("\nstart_tray()"));
  assert.match(build, /mktemp -d "\$APP_DIR\/\.tray-build\.XXXXXXXX"/);
  assert.match(build, /bez_copy_rust_component bez-tray/);
  assert.match(build, /Rust tray/);
  assert.ok(build.indexOf('return 1\n  fi') < build.indexOf('mv -f "$tray_stage/bez-tray" "$TRAY_BIN"'));
  const trayStart = script.slice(script.indexOf("\nstart_tray()"), script.indexOf("\nstart_daemon()"));
  assert.match(trayStart, /start_tray\(\) \{\s+if \[\[ -e [^\n]*BezCanary\/STOP\.json[^\n]*\|\| -L [^\n]*\]\]; then[\s\S]*?return 76\s+fi\s+write_tray_app \|\| return 1/);
  assert.match(script, /tray-connection\) shift; tray_connection/);
  assert.match(rustTray, /NSStatusBar/);
  const model = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/bin/bez_tray/model.rs", import.meta.url), "utf8");
  assert.match(model, /client\.action\(payload\)/);
  assert.doesNotMatch(rustTray, /BEZ_CLI_PATH|perform_command/);
  assert.match(rustTray, /setActivationPolicy/);
});

test("macOS tray re-registers its executable only after a successful build", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const start = script.indexOf("\nstart_tray()");
  const end = script.indexOf("\nstart_daemon()", start);
  assert.ok(start >= 0 && end > start);
  const trayLifecycle = script.slice(start, end);
  const fixture = String.raw`
set -euo pipefail
exec 3>&1
LAUNCH_DOMAIN=gui/501
TRAY_LABEL=com.bezrabotnyi.bez-tray
TRAY_PLIST_PATH=/fixture/bez-tray.plist
write_tray_app() { echo event:compile >&3; [[ "$COMPILE_OK" == yes ]]; }
tray_loaded() { [[ "$TRAY_LOADED" == yes ]]; }
sleep() { :; }
launchctl() {
  case "$1" in
    bootout)
      echo event:bootout >&3
      if [[ "$CAN_UNLOAD" == yes ]]; then TRAY_LOADED=no; fi
      return 0
      ;;
    bootstrap)
      echo event:bootstrap >&3
      TRAY_LOADED=yes
      return 0
      ;;
    enable) echo event:enable >&3; return 0 ;;
    kickstart) echo event:kickstart >&3; return 0 ;;
    print) echo 'state = running'; return 0 ;;
    *) echo "unexpected launchctl operation: $1" >&2; return 99 ;;
  esac
}
`;
  const run = (env: Record<string, string>) => {
    const result = spawnSync("bash", ["-c", fixture + trayLifecycle + "\nstart_tray\n"], {
      encoding: "utf8", timeout: 3_000,
      env: { ...process.env, COMPILE_OK: "yes", TRAY_LOADED: "yes", CAN_UNLOAD: "yes", ...env },
    });
    assert.equal(result.error, undefined);
    return { ...result, events: result.stdout.split(/\r?\n/).filter(line => line.startsWith("event:")) };
  };
  const failedBuild = run({ COMPILE_OK: "no" });
  assert.equal(failedBuild.status, 1, failedBuild.stderr);
  assert.deepEqual(failedBuild.events, ["event:compile"], "a compiler failure must leave the existing launchd job intact");

  const replacement = run({});
  assert.equal(replacement.status, 0, replacement.stderr);
  assert.deepEqual(replacement.events, ["event:compile", "event:bootout", "event:enable", "event:bootstrap"],
    "launchd must register the replacement executable with new launch constraints");

  const firstLaunch = run({ TRAY_LOADED: "no" });
  assert.equal(firstLaunch.status, 0, firstLaunch.stderr);
  assert.deepEqual(firstLaunch.events, ["event:compile", "event:enable", "event:bootstrap"]);

  const stuckOldJob = run({ CAN_UNLOAD: "no" });
  assert.equal(stuckOldJob.status, 1, stuckOldJob.stderr);
  assert.deepEqual(stuckOldJob.events, ["event:compile", "event:bootout"],
    "do not bootstrap until the old launchd job has actually unloaded");
});

test("the tray CLI dispatches connection modes and keeps the current Xray profile", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const connection = script.slice(script.indexOf("tray_connection()"), script.indexOf("profile_label()"));
  const dispatch = script.slice(script.indexOf("\ncommand=help\n"));
  const fixture = String.raw`
set -euo pipefail
PROXY_STATE=/dev/null
[[ "$GLOBAL" == yes ]] || PROXY_STATE=/dev/null/no-proxy
loaded() { [[ "$RUNNING" == yes ]]; }
vpn_daemon_loaded() { [[ "$VPN" == yes ]]; }
state_mode() { echo all; }
proxy_mode() { echo socks; }
smart_dns_off() { :; }
smart_dns_on() { echo dns-on; }
start_daemon() { echo start; }
system_proxy_active() { [[ "$PROXY_ACTIVE" == yes ]]; }
die() { echo "$*" >&2; exit 1; }
activate() { echo "activate $*"; }
off_bez() { echo off; }
restore_proxies() { echo restore; }
vpn_tunnel_on() { echo vpn-on; [[ "$VPN_ON" == yes ]]; }
vpn_tunnel_off() { echo vpn-off; [[ "$VPN_OFF" == yes ]]; }
proxy_mode_bez() { echo "proxy $*"; }
apply_proxies() { echo apply; }
read_ports() { :; }
wait_proxy() { :; }
bez_connection_control() { [[ "$1" == begin ]] && printf '999999999\n'; }
`;
  for (const [mode, state, output, code] of [
    ["socks", {}, "proxy socks\n", 0],
    ["http", { RUNNING: "no", GLOBAL: "no" }, "start\nproxy http\napply\n", 0],
    ["vpn", {}, "vpn-on\nrestore\n", 0],
    ["vpn", { VPN_ON: "no" }, "vpn-on\n", 1],
    ["http", { VPN: "yes", GLOBAL: "no" }, "vpn-off\nproxy http\napply\n", 0],
    ["http", { VPN: "yes", GLOBAL: "no", VPN_OFF: "no" }, "vpn-off\n", 1],
    ["local", { VPN: "yes", GLOBAL: "no" }, "vpn-off\nrestore\n", 0],
    ["off", { VPN: "yes" }, "off\n", 0],
    ["global", {}, "proxy socks\n", 0],
    ["smart-dns", {}, "dns-on\n", 0],
    ["http", { GLOBAL: "no", PROXY_ACTIVE: "no" }, "proxy http\napply\n", 1],
  ] as const) {
    const run = spawnSync("bash", ["-s", "--", "tray-connection", mode], {
      input: fixture + connection + dispatch,
      encoding: "utf8",
      env: { ...process.env, RUNNING: "yes", GLOBAL: "yes", VPN: "no", VPN_ON: "yes", VPN_OFF: "yes", PROXY_ACTIVE: "yes", ...state },
    });
    assert.equal(run.status, code, run.stderr);
    assert.equal(run.stdout, output);
  }
});

test("bez accepts Full as the clear alias for the legacy all profile", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  assert.match(script, /smart\|all\|ru\)/);
  assert.match(script, /\[\[ "\$command" == full \]\] && command=all/);
});

test("bez ships the Except RU profile and pulls the RU-only geo pair", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  // The current dashboard uses a profile select; the CLI keeps the ru alias.
  const webUi = macosBezWebUiPython(JSON.stringify("https://vpn.example.com"), JSON.stringify(CLIENT_TOKEN));
  assert.match(webUi, /<select id="routing-profile"[\s\S]*?<option value="ru">Except RU/);
  assert.match(webUi, /profileNames = \{smart: "Smart", all: "Full", custom: "Custom", ru: "Except RU"\}/);
  assert.match(webUi, /profile not in \("smart", "full", "all", "custom", "ru"\)/);
  assert.match(script, /\[\[ "\$mode" == smart \|\| "\$mode" == all \|\| "\$mode" == custom \|\| "\$mode" == ru \]\]/);

  // The RU geo databases are downloaded from the panel before Xray validates
  // the config, because the profile routes with them.
  assert.match(script, /ensure_geo_assets\(\)/);
  assert.match(script, /\/api\/user\/client-geo\/\$name/);
  assert.match(script, /if \[\[ "\$config_mode" == ru \]\]; then/);
  assert.match(script, /refresh_geo_assets/);
});

test("bez custom profile is backed by a local JSON policy and can open the web editor", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);

  assert.match(script, /CUSTOM_POLICY_PATH="\$APP_DIR\/custom-policy\.json"/);
  assert.match(script, /custom\) shift; custom_bez/);
  assert.match(script, /custom_policy_bez\(\)/);
  assert.match(script, /\/admin\/smart-dns/);
  assert.match(script, /Xray rejected custom policy/);
});

test("bez check restarts the last requested scope instead of downgrading global proxy to local", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const checkFunction = script.slice(script.indexOf("check_bez()"), script.indexOf("cline_bez()"));

  assert.doesNotMatch(checkFunction, /activate_local_bez/);
  assert.match(checkFunction, /restore_requested_scope/);
  assert.match(script, /--global\) system_proxy=1/);
});

test("bez waits for usable traffic after switching a profile", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const activateFunction = script.slice(script.indexOf("activate()"), script.indexOf("\ninstall_bez()"));

  assert.match(script, /wait_traffic\(\)/);
  assert.match(script, /https:\/\/t\.me\//);
  assert.match(activateFunction, /wait_proxy\n\s+wait_traffic "\$mode"/);
  assert.match(script, /wait_proxy\(\) \{[\s\S]*seq 1 120/);
});

test("bez status and checks detect when a requested global proxy is no longer applied", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const statusFunction = script.slice(script.indexOf("status_bez()"), script.indexOf("logs_bez()"));
  const checkFunction = script.slice(script.indexOf("check_bez()"), script.indexOf("cline_bez()"));
  const restoreScopeFunction = script.slice(script.indexOf("ensure_requested_scope()"), script.indexOf("check_bez()"));

  assert.match(script, /system_proxy_active\(\)/);
  assert.match(statusFunction, /Global requested, proxy is not applied/);
  assert.match(statusFunction, /HTTP\/HTTPS:/);
  assert.match(statusFunction, /SOCKS \(только для приложений\):/);
  assert.match(statusFunction, /DNS: системный resolver не меняется/);
  assert.match(checkFunction, /ensure_requested_scope/);
  assert.match(restoreScopeFunction, /read_ports \|\| die "Bez proxy ports are unavailable"/);
});

test("bez supervises global native proxy transactions and preserves the shared per-service ownership", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const apply = script.slice(script.indexOf("apply_proxies() {"), script.indexOf("proxy_mode_bez() {"));
  assert.ok(apply.includes('mode="$(proxy_mode)"'));
  assert.ok(apply.includes('bez_connection_control proxy-apply "$APP_DIR" "$mode" "$port"'));
  assert.ok(script.includes('bez_connection_control proxy-status "$APP_DIR" "$mode" "$port"'));
  assert.ok(script.includes('restore-proxies'));
  assert.ok(script.includes('next["ProxyAutoConfigEnable"] = 0'));
  assert.ok(script.includes('next["ProxyAutoDiscoveryEnable"] = 0'));
  assert.ok(script.includes('# bez-proxy-managed-v3'));
  assert.ok(script.includes('applyProxySettings(prefs, [service], args[2], port)'));
});


test("bez exposes rootless local heal controls without central DNS mutation", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const healFunctionStart = script.indexOf("heal_host()");
  const healFunctionEnd = script.indexOf("help_bez()");
  const healFunctions = script.slice(healFunctionStart, healFunctionEnd);

  assert.ok(healFunctionStart >= 0, "heal command functions must exist");
  assert.match(script, /HEAL_RULES_PATH="\$APP_DIR\/heal-rules\.json"/);
  assert.match(script, /HEAL_AUDIT_PATH="\$APP_DIR\/heal-audit\.log"/);
  assert.match(script, /heal\) shift; heal_bez "\$@"/);
  for (const command of ["on", "off", "status", "list", "test", "replay", "drop"]) {
    assert.match(healFunctions, new RegExp(`\\b${command}\\b`));
  }
  assert.match(healFunctions, /curl .*--proxy/);
  assert.match(healFunctions, /curl .*--noproxy '\*'/);
  assert.doesNotMatch(healFunctions, /sudo|networksetup|smart-dns|\/etc\/hosts/i);
});

test("bez exposes a loopback-only local dashboard with status and endpoint controls", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const webUi = macosBezWebUiPython('"https://vpn.example.com"', '"test-token"');

  assert.match(script, /WEB_UI_PATH="\$APP_DIR\/web-ui\.py"/);
  assert.match(script, /WEB_PLIST_PATH=.*com\.bezrabotnyi\.bez-web\.plist/);
  assert.match(script, /ENDPOINT_STATE="\$APP_DIR\/endpoint"/);
  assert.match(script, /TELEMETRY_STATE="\$APP_DIR\/telemetry"/);
  assert.match(script, /endpoint_bez\(\)/);
  assert.match(script, /endpoint\) shift; endpoint_bez/);
  assert.match(script, /telemetry\) shift; telemetry_bez/);
  assert.match(script, /telemetry_bez\(\)/);
  assert.match(script, /web\) web_bez/);
  assert.match(script, /Endpoint:/);
  assert.match(script, /RoutingService/);
  assert.match(webUi, /result = routing_call\("bi", group\)/);
  assert.match(webUi, /\[str\(XRAY_BIN\), "api", args\[0\]/);
  assert.match(script, /rule\.pop\("balancerTag", None\)/);
  assert.match(script, /rule\["outboundTag"\] = endpoint/);
  assert.match(webUi, /report_auto_samples/);
  assert.match(webUi, /api\/user\/bez-endpoint-health/);
  assert.match(script, /materialize_config [01] "\$tmp"/);
  assert.match(script, /restored '\$previous'/);
  assert.match(script, /set_endpoint_bez\(\) \{[\s\S]*read_ports \|\| die "Bez proxy ports are unavailable"/);
  assert.match(script, /wait_web\(\)/);
  assert.match(script, /start_web_daemon\n\s+wait_web/);
  assert.match(script, /web_bez\(\) \{[\s\S]*nc -z 127\.0\.0\.1 "\$API_PORT"[\s\S]*materialize_current_config/);

  assert.match(webUi, /ThreadingHTTPServer\(\("127\.0\.0\.1", args\.port\)/);
  assert.doesNotMatch(webUi, /ThreadingHTTPServer\(\("0\.0\.0\.0"/);
  assert.match(webUi, /\/api\/status/);
  assert.match(webUi, /\/api\/profile/);
  assert.match(webUi, /\/api\/endpoint/);
  assert.match(webUi, /X-Bez-CSRF/);
  assert.match(webUi, /id="mode-local" data-scope="local"/);
  assert.match(webUi, /id="mode-global" data-scope="global"/);
  assert.match(webUi, /id="mode-vpn" data-connection="vpn"/);
  assert.match(webUi, /<option value="smart">/);
  assert.match(webUi, /<option value="all">/);
  assert.match(webUi, /<option value="ru">/);
  assert.match(webUi, /id="config-update"/);
  assert.match(webUi, /id="vpn-inline"/);
  assert.match(webUi, /id="mode-update"/);
  assert.match(webUi, /id="routing-profile"/);
  assert.match(webUi, /<option value="custom">/);
  assert.match(webUi, />Auto Ping</);
  assert.match(webUi, /active_endpoints/);
  assert.match(webUi, /active = active_endpoints\(runtime_config, selection_mode, running\)/);
});

test("bez updater refuses script-only native Rust release upgrades", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const upgrade = script.slice(script.indexOf("upgrade_bez() {"), script.indexOf("\nsmart_dns_configured()"));
  assert.match(upgrade, /"\$staged_version" != "\$CLI_VERSION" && -x "\$BEZ_RUST_BIN"/);
  assert.match(upgrade, /требуется полный пакет Bez/);
  assert.match(upgrade, /rm -f "\$stage"/);
  assert.ok(upgrade.indexOf("требуется полный пакет Bez") < upgrade.indexOf("mv \"$stage\" \"$CLI_PATH\""));
});

test("bez registers the full native Web UI and preserves an explicit recovery asset", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const writePlistStart = script.indexOf("write_web_plist()");
  const writePlist = script.slice(writePlistStart, script.indexOf("\nloaded() {", writePlistStart));
  const startWeb = script.slice(script.indexOf("start_web_daemon()"), script.indexOf("wait_web()"));

  assert.match(script, /export BEZ_CLI_VERSION="\$CLI_VERSION"/);
  assert.match(script, /WEB_RUST_LABEL="com\.bezrabotnyi\.bez-web"/);
  assert.match(script, /WEB_PYTHON_LABEL="com\.bezrabotnyi\.bez-web-python"/);
  assert.match(script, /WEB_PYTHON_PLIST_PATH=.*com\.bezrabotnyi\.bez-web-python\.plist/);
  assert.match(script, /WEB_PYTHON_PLIST_PATH="\$APP_DIR\/com\.bezrabotnyi\.bez-web-python\.plist"/);
  assert.match(startWeb, /WEB_OLD_AUTOHEAL_LABEL/);
  assert.match(startWeb, /bootout.*WEB_OLD_AUTOHEAL_LABEL/);
  assert.match(script, /WEB_OLD_AUTOHEAL_LABEL="com\.bezrabotnyi\.bez-rust-autoheal"/);
  assert.match(script, /if \[\[ -x "\$BEZ_RUNTIME_DIR\/bez" \]\]; then BEZ_RUST_BIN="\$BEZ_RUNTIME_DIR\/bez"; fi/);
  assert.doesNotMatch(writePlist, /BEZ_RUST_WEB_CANARY:-0/);
  assert.doesNotMatch(writePlist, /install -m 600 "\$WEB_PYTHON_PLIST_PATH" "\$WEB_PLIST_PATH"/);
  assert.match(writePlist, /BEZ_RUST_BIN/);
  assert.match(writePlist, /<string>serve<\/string><string>--port<\/string>/);
  assert.match(writePlist, /<key>ProcessType<\/key><string>Interactive<\/string>/);
  assert.doesNotMatch(writePlist, /BEZ_WEB_CSRF/);
  assert.match(writePlist, /<key>BEZ_XRAY_CONFIG<\/key><string>\$CONFIG_PATH<\/string>/);
  assert.match(writePlist, /<key>BEZ_DESKTOP_STATE_DIR<\/key><string>\$APP_DIR<\/string>/);
  assert.doesNotMatch(writePlist, /BEZ_SOCKS_ENDPOINTS|BEZ_CANDIDATES/);
  assert.match(writePlist, /EnvironmentVariables/);
  assert.doesNotMatch(writePlist, /<string>\$python_bin<\/string>/);
  assert.match(script, /write_web_python_rollback_plist\(\)/);
  assert.match(startWeb, /WEB_PYTHON_LABEL/);
  assert.match(script, /rollback_web_daemon\(\)/);
  assert.match(script, /web-rollback\) rollback_web_daemon/);
  assert.match(script, /api\/v1\/contract/);
});

test("bez dashboard distinguishes the main, AI and manually pinned routes", () => {
  const webUi = macosBezWebUiPython("https://vpn.example.com");
  const renderer = ["formatEndpointTransport", "friendlyEndpointName", "renderEndpointCandidates", "renderEndpoints"].map(name => {
    const start = webUi.indexOf("function " + name + "(");
    const end = webUi.indexOf("\n}", start) + 2;
    assert.ok(start >= 0 && end > start, "Missing standalone renderer " + name);
    return webUi.slice(start, end);
  }).join("\n");
  class Element {
    attributes = new Set<string>();
    aria = new Map<string, string>();
    children: Element[] = [];
    dataset: {endpoint?: string} = {};
    className = "";
    disabled = false;
    textContent = "";
    classList = {
      add: (value: string) => this.attributes.add(value),
      toggle: (value: string, active: boolean) => active ? this.attributes.add(value) : this.attributes.delete(value),
    };
    contains(element: Element | null): boolean { return element === this || this.children.some(child => child.contains(element)); }
    appendChild(child: Element) { this.children.push(child); }
    replaceChildren() { this.children.length = 0; }
    setAttribute(name: string, value: string) { this.aria.set(name, value); }
  }
  const nodes = Object.fromEntries([
    "endpoint-select", "fact-endpoint", "fact-transport", "fact-extra-routes", "endpoint-auto", "endpoint-auto-speed", "endpoint-auto-balanced", "candidate-list", "endpoint-current",
  ].map(id => [id, new Element()]));
  const document = { activeElement: null, createElement: () => new Element(), getElementById: (id: string) => nodes[id] };
  const endpoint = {
    mode: "auto", selected: "auto-maxspeed", strategy: "maxspeed",
    labels: { de: "Германия", us: "США" },
    transports: { de: {network: "tcp", security: "reality"}, us: {network: "xhttp", security: "tls"} },
    candidates: ["reserve", "us", "de"], primary: "de" as string | null,
    routes: [
      { tag: "de", role: "Основной", primary: true },
      { tag: "us", role: "AI / США", primary: false },
    ],
  };
  const render = (running = true) => runInNewContext(renderer + "\nrenderEndpoints(endpoint, running);", { document, endpoint, running, latestEndpointChecks: new Map() });
  const routes = nodes["candidate-list"].children;

  endpoint.strategy = "balanced";
  render();
  assert.equal(nodes["endpoint-current"].textContent, "Активный режим · Авто");
  assert.equal(nodes["endpoint-auto-balanced"].aria.get("aria-pressed"), "true");
  assert.equal(nodes["endpoint-auto"].aria.get("aria-pressed"), "false");
  assert.equal(nodes["endpoint-auto-speed"].aria.get("aria-pressed"), "false");
  endpoint.strategy = "maxspeed";
  render();
  assert.equal(nodes["endpoint-current"].textContent, "Активный режим · Auto Speed");
  assert.equal(nodes["endpoint-auto"].aria.get("aria-pressed"), "false");
  assert.equal(nodes["endpoint-auto-speed"].aria.get("aria-pressed"), "true");
  assert.equal(nodes["fact-endpoint"].textContent, "Германия");
  assert.equal(nodes["fact-extra-routes"].textContent, "AI / США — США");
  assert.equal(nodes["fact-transport"].textContent, "TCP / REALITY");
  assert.deepEqual(routes.map(row => row.children[0].textContent), ["Германия", "США", "reserve"]);
  assert.deepEqual(routes.map(row => row.dataset.endpoint), ["de", "us", "reserve"]);
  assert.equal(routes[0].attributes.has("current"), true);
  assert.equal(routes[1].attributes.has("secondary-route"), true);
  assert.equal(routes[2].children.some(child => child.className === "candidate-role"), false);

  endpoint.routes[1].tag = "de";
  endpoint.strategy = "leastping";
  render();
  assert.equal(routes[0].children.find(child => child.className === "candidate-role")?.textContent, "Основной · AI / США · активен");
  assert.equal(nodes["endpoint-current"].textContent, "Активный режим · Auto Ping");
  assert.equal(nodes["endpoint-auto"].aria.get("aria-pressed"), "true");
  assert.equal(nodes["endpoint-auto-speed"].aria.get("aria-pressed"), "false");

  endpoint.routes[1].tag = "bez-system";
  render();
  const system=routes.find(row=>row.dataset.endpoint==="bez-system");
  assert.equal(system?.children[0].textContent,"Системный выход");
  assert.equal(system?.disabled,true,"system exit is selected by an opted-in group, never a global pin");
  assert.equal(nodes["fact-extra-routes"].textContent,"AI / США — Системный выход");
  assert.ok(!nodes["endpoint-select"].children.some(row=>row.textContent.includes("Системный выход")));

  endpoint.mode = "manual";
  endpoint.selected = "reserve";
  endpoint.primary = "reserve";
  endpoint.routes = [{ tag: "reserve", role: "Основной", primary: true }];
  render();
  assert.equal(routes[0].children.find(child => child.className === "candidate-role")?.textContent, "Закреплён · активен");
  assert.equal(nodes["fact-endpoint"].textContent, "reserve");
  assert.equal(nodes["endpoint-current"].textContent, "Активный режим · Ручной выбор");
  assert.equal(nodes["endpoint-auto"].aria.get("aria-pressed"), "false");
  assert.equal(nodes["endpoint-auto-speed"].aria.get("aria-pressed"), "false");
  endpoint.primary = null;
  endpoint.routes = [];
  render(false);
  assert.equal(nodes["endpoint-current"].textContent, "Сохранённый режим · Ручной выбор");
  assert.equal(nodes["fact-endpoint"].textContent, "Выключен");
});

test("bez dashboard exposes non-disruptive endpoint diagnostics and Smart PAC controls", () => {
  const webUi = macosBezWebUiPython('"https://vpn.example.com"', '"test-token"');

  assert.match(webUi, /DIAGNOSTICS_HISTORY_PATH = APP_DIR \/ "endpoint-diagnostics-history\.json"/);
  assert.match(webUi, /CUSTOM_POLICY_PATH = APP_DIR \/ "custom-policy\.json"/);
  assert.match(webUi, /def auto_measure\(group, endpoint, port\):/);
  assert.match(webUi, /speed\.cloudflare\.com\/__down/);
  assert.match(webUi, /api\.ipify\.org/);
  assert.match(webUi, /"latencyMs"/);
  assert.match(webUi, /"speedMbps"/);
  assert.match(webUi, /"exitIp"/);
  assert.match(webUi, /threading\.Thread\(target=run_diagnostics/);
  assert.match(webUi, /"error": None/);
  assert.match(webUi, /refreshDiagnostics/);
  assert.match(webUi, /AUTO_HEAL_STATE.update/);
  assert.match(webUi, /"healing": True/);
  assert.match(webUi, /id="diagnostics-history"/);
  assert.match(webUi, /record_diagnostics\("precise" if endpoint is not None else "manual",\s+lambda samples: ENDPOINT_AUTO.diagnostics\(samples, endpoint\)\)/);
  assert.match(webUi, /\/api\/diagnostics/);
  assert.match(webUi, /\/api\/diagnostics\/run/);

  assert.match(webUi, /def validate_policy\(payload\):/);
  assert.match(webUi, /def pac_script\(\):/);
  assert.match(webUi, /FindProxyForURL/);
  assert.match(webUi, /PROXY 127\.0\.0\.1:/);
  assert.match(webUi, /\/api\/policy/);
  assert.match(webUi, /\/proxy\.pac/);
  assert.match(webUi, /id="diagnostics-table"/);
  assert.match(webUi, /id="diagnostics-run"/);
  assert.match(webUi, /id="smart-save"/);
  assert.match(webUi, /id="smart-apply"/);
  assert.match(webUi, /id="pac-url"/);
});

test("bez Smart editor uses three ordered block, direct, proxy lists and reads legacy rules", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const webUi = macosBezWebUiPython('"https://vpn.example.com"', '"test-token"');

  assert.match(webUi, /id="block-domains"/);
  assert.match(webUi, /id="direct-domains"/);
  assert.match(webUi, /id="proxy-domains"/);
  assert.match(webUi, /блокировать → напрямую → через VPN/);
  assert.match(webUi, /Правила VPN Panel/);
  assert.match(webUi, /Array\.isArray\(policy\.rules\)/);
  assert.match(webUi, /\/api\/xray-policy/);
  assert.match(webUi, /for key in \("block", "direct", "proxy"\):/);
  assert.match(script, /custom_block = xray_domains\("block"\)/);
  assert.match(script, /"block": \[\],\n  "direct": \[\],\n  "proxy": \[\]/);
  assert.match(script, /routing\["rules"\] = \[api_rule\] \+ control_rules \+ site_overlay \+ custom_overlay \+ heal_overlay \+ base_rules/);
});

test("Bez Auto confirms improvements, rolls back a bad readback, and respects manual changes", async () => {
  const webUi = macosBezWebUiPython('"https://vpn.example.com"', '"test-token"');
  const directory = await mkdtemp(join(tmpdir(), "bez-auto-"));
  const modulePath = join(directory, "web_ui.py");

  try {
    await writeFile(modulePath, webUi);
    const result = spawnSync("python3", ["-c", `
import json, runpy
g = runpy.run_path(${JSON.stringify(modulePath)})["EndpointAuto"].round.__globals__
controller = g["ENDPOINT_AUTO"]
config = {"routing":{"balancers":[{"tag":"bez-de","selector":["a","b"],"fallbackTag":"a"}]}}
generation = (("auto", "auto"), json.dumps(config).encode(), {"key":"fixture-network"})
groups = {"bez-de":["a","b"]}
active = {"endpoint":"a", "override":"a"}
switched = []
g["auto_generation"] = lambda: generation
g["routing_targets"] = lambda group, fallback=None: (active["override"], active["endpoint"])
g["auto_control_generation"] = lambda: g["auto_generation"]()[:2]
g["is_running"] = lambda: True
settings = g["auto_heal_settings"]()
g["auto_heal_settings"] = lambda: {**settings, "enabled":True, "speedLimitMiBPerHour":24}
g["group_quality_preferences"] = lambda group: None
g["save_auto_heal_state"] = lambda: None
g["append_auto_heal_log"] = lambda event, payload: None
send_report = g["report_auto_samples"]
g["report_auto_samples"] = lambda strategy, samples: None
controller.probes.ports = {"a":10000,"b":10001}
def override(group, tag):
    active.update(endpoint=tag, override=tag)
    switched.append(tag)
    return True
g["routing_override"] = override
g["auto_measure"] = lambda group, endpoint, port: {
    "group":group, "endpoint":endpoint, "reachable":True,
    "latencyMs":250 if endpoint == "a" else 90, "speedMbps":None,
}
g["auto_curl"] = lambda port, *args: ("200", .25 if port == 10000 else .09, .3, 100)
g["stream_speed"] = lambda port, size: (20.0, size)
controller.round(generation, "leastping", groups, {}, [])
assert switched == [], switched
controller.round(generation, "leastping", groups, {}, [])
assert switched == ["b"], switched

active.update(endpoint="a", override="a")
g["auto_curl"] = lambda port, *args: ("000" if port == 28108 else "200", .25 if port == 10000 else .09, .3, 100)
controller.round(generation, "leastping", groups, {}, [])
controller.round(generation, "leastping", groups, {}, [])
assert switched == ["b", "b", "a"], switched

g["auto_generation"] = lambda: (("manual", "a"), generation[1], generation[2])
try:
    controller.round(generation, "leastping", groups, {}, [])
except g["DiagnosticsInterrupted"]:
    pass
else:
    raise AssertionError("manual selection must interrupt an obsolete Auto round")
assert switched == ["b", "b", "a"], switched

samples = [
    {"endpoint":"a","reachable":True,"latencyMs":100,"speedMbps":10},
    {"endpoint":"b","reachable":True,"latencyMs":200,"speedMbps":15},
]
assert g["auto_proposal"]("maxspeed", "a", samples) == ("b",False)
assert g["auto_proposal"]("leastping", "a", samples) == (None,False)
samples[0].update(reachable=False, latencyMs=None)
assert g["auto_proposal"]("maxspeed", "a", samples) == ("b",True)

g["telemetry_enabled"] = lambda: False
def unexpected_request(*args, **kwargs):
    raise AssertionError("telemetry off must suppress upload")
g["urlopen"] = unexpected_request
send_report("maxspeed", samples)

# Independent quota test: the new passive observations above consumed slots.
g["AUTO_SPEED_BUDGET"].unlink(missing_ok=True)
for _ in range(24):
    assert g["auto_budget_slot"]()
assert not g["auto_budget_slot"]()
`], { encoding: "utf8", env: { ...process.env, HOME: directory } });
    assert.equal(result.status, 0, result.stderr || result.stdout);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }

  assert.match(webUi, /class EndpointProbeXray/);
  assert.match(webUi, /id="endpoint-auto-speed"/);
  assert.match(webUi, /\/api\/user\/bez-endpoint-health/);
});

test("bez dashboard exposes the server policy, proxy mode and VPN tunnel controls", () => {
  const webUi = macosBezWebUiPython('"https://vpn.example.com"', '"test-token"');
  assert.equal(spawnSync("python3", ["-c", "import ast,sys; ast.parse(sys.stdin.read())"], { input: webUi }).status, 0);

  assert.match(webUi, /def fetch_server_policy\(\)/);
  assert.match(webUi, /\/api\/user\/client-policy/);
  assert.match(webUi, /def server_policy_payload\(force=False\)/);
  assert.match(webUi, /elif path == "\/api\/server-policy"/);
  assert.match(webUi, /def proxy_mode_state\(\)/);
  assert.match(webUi, /elif path == "\/api\/proxy-mode"/);
  assert.match(webUi, /elif path == "\/api\/vpn"/);
  assert.match(webUi, /run_cli\(\["connection", "vpn" if enabled else "local"\]\)/);
  assert.match(webUi, /run_cli\(\["vpn", "on", backend\]\)/);
  const vpnHandler = webUi.match(/elif path == "\/api\/vpn":([\s\S]*?)(?=\n            elif |\n            else:)/)?.[0];
  assert.ok(vpnHandler, "VPN action handler is present");
  assert.match(vpnHandler, /run_cli\(/);
  assert.doesNotMatch(vpnHandler, /with administrator privileges/);
  assert.match(webUi, /def vpn_state\(\)/);
  assert.match(webUi, /id="server-policy-groups"/);
  assert.match(webUi, /id="proxy-mode-socks"/);
  assert.match(webUi, /id="vpn-on"/);
  assert.match(webUi, /BASE_URL = "https:\/\/vpn\.example\.com"/);
  assert.match(webUi, /CONFIG_TOKEN = "test-token"/);
});

test("bez CLI ships an elevated utun tunnel with a pinned sing-box build", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  assert.equal(spawnSync("bash", ["-n"], { input: script }).status, 0);
  assert.match(script, /version=1\.13\.14/);
  assert.match(script, /73e8967b0fc08e17bce4263ca56ebc394822401a16497a1c4e02316c888202ab/);
  assert.match(script, /5245d645e847f90bb708da74bc020ae078c28489690756419685c04f56b4e3bb/);
  assert.match(script, /"action":"sniff"/);
  assert.match(script, /"auto_route":true/);
  assert.ok(script.includes('"route_exclude_address":' + JSON.stringify(BEZ_CONTROL_DIRECT_CIDRS)));
  assert.ok(script.includes("control_cidrs = " + JSON.stringify(BEZ_CONTROL_DIRECT_CIDRS)));
  assert.match(script, /control_rules = .* if control_cidrs else \[\]/);
  assert.match(script, /"server_port":__SOCKS_PORT__/);
  assert.match(script, /vpn\) shift; vpn_tunnel "\$@"/);
  assert.match(script, /proxy-mode\) shift; proxy_mode_bez "\$@"/);
  assert.match(script, /vpn-on\|vpn-off\)\s+bez_native_dns_trusted/);
  assert.match(script, /exec "\$support\/runtime\/bezvpn-dns" "\$1" --owner-uid __BEZ_PROXY_UID__/);
});

test("Bez installs its sudo rule after the Mac user override and verifies it without a cached password", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const setup = script.slice(script.indexOf("setup_privileges()"), script.indexOf("vpn_daemon_loaded()"));
  const harness = String.raw`
set -euo pipefail
PRIVILEGED_HELPER=/Library/PrivilegedHelperTools/com.bezrabotnyi.bez
need_macos() { :; }
die() { echo "$*" >&2; exit 1; }
id() { if [[ "$1" == -u ]]; then echo 501; else echo user; fi; }
sudo_fixture() {
  if [[ "$1" == /bin/bash ]]; then
    local source policy
    source="$(cat)"
    policy="$(sed -n 's#^policy=/private/etc/sudoers.d/##p' <<< "$source")"
    last_policy="$(printf '%s\n' user "$policy" | LC_ALL=C sort | tail -1)"
    return
  fi
  [[ "$1" == -k && "$2" == -n && "$3" == "$PRIVILEGED_HELPER" && "$last_policy" != user ]] || return 1
  case "$4" in check|native-check|dns-guard-check|proxy-capabilities) ;; *) return 1 ;; esac
  [[ "$4" != "$DENY_CHECK" ]]
}
`;
  const command = harness + setup.replaceAll("/usr/bin/sudo", "sudo_fixture") + "\nsetup_privileges\n";
  const run = spawnSync("bash", ["-s"], { input: command, encoding: "utf8", env: { ...process.env, DENY_CHECK: "none" } });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /системные команды настроены/);
  for (const check of ["check", "native-check", "dns-guard-check", "proxy-capabilities"]) {
    const denied = spawnSync("bash", ["-s"], { input: command, encoding: "utf8", env: { ...process.env, DENY_CHECK: check } });
    assert.notEqual(denied.status, 0, check + " must be verified without cached credentials");
    assert.doesNotMatch(denied.stdout, /системные команды настроены/);
  }
  assert.match(setup, /^policy=\/private\/etc\/sudoers\.d\/zz-bezvpn$/m);
  assert.match(setup, /bez_native_xray_trusted/);
  assert.match(setup, /bez_native_dns_trusted/);
  const installedHelper=setup.split("cat > \"$stage/helper\" <<'BEZ_HELPER'\n")[1]?.split("\nBEZ_HELPER")[0] ?? "";
  assert.match(installedHelper, /  check\)/);
  assert.doesNotMatch(installedHelper, /python=|launchctl/);
});

test("mac hosts script manages an idempotent vpn2 SNI block for OpenAI/Claude", () => {
  const script = macHostsScript();

  assert.match(script, /^#!\/bin\/bash/);
  assert.equal(spawnSync("bash", ["-n"], { input: script }).status, 0);
  assert.match(script, /# >>> bez vpn2 sni hosts >>>/);
  assert.match(script, /# <<< bez vpn2 sni hosts <<</);
  assert.ok(script.includes('VPN2_IP="' + hostIpFixture.vpn2 + '"'));
  assert.ok(script.includes('VUSA_IP="' + hostIpFixture.vusa + '"'));
  assert.match(script, /EDGE_IP=.*VPN2_IP/);
  assert.ok(script.includes("printf '%s\\t%s\\n' \"$EDGE_IP\" 'openai.com'"));
  assert.ok(script.includes("assets-proxy.anthropic.com"));
  assert.ok(script.includes("a.claude.ai"));
  assert.match(script, /--remove/);
  assert.match(script, /dscacheutil -flushcache/);
  assert.match(script, /killall -HUP mDNSResponder/);
  assert.match(script, /chmod 644 \/etc\/hosts/);
  // Idempotency: re-running removes the previous block before appending a new one.
  assert.match(script, /remove_block\(\)/);
  assert.match(script, /drop_managed_lines\(\)/);
  // Backup retention keeps the five most recent host backups.
  assert.match(script, /tail -n \+6 \| xargs rm -f/);
});

test("mac hosts defaults come from the canonical VPS registry", () => {
  const script = macHostsScript();
  const expected = new Map(VPS_REGISTRY.map((entry) => [entry.id, entry.publicIp]));
  assert.equal(expected.get("vpn2"), hostIpFixture.vpn2);
  assert.equal(expected.get("vusa"), hostIpFixture.vusa);
  assert.equal(expected.get("finland"), hostIpFixture.finland);
  assert.match(script, new RegExp('VPN2_IP="' + expected.get("vpn2") + '"'));
  assert.match(script, new RegExp('VUSA_IP="' + expected.get("vusa") + '"'));
  assert.match(script, new RegExp('FIN_IP="' + expected.get("finland") + '"'));
  assert.doesNotMatch(script, /198\.51\.100\.40/);
  assert.ok(bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN).includes('plan("fin", "' + expected.get("finland") + '")'));
});

test("mac hosts checks HTTPS/TLS from the client itself before changing hosts", async () => {
  const script = macHostsScript("203.0.113.9", "203.0.113.10");
  assert.match(script, /curl -4 --noproxy '\*'/);
  assert.match(script, /--resolve "chatgpt\.com:443:\$ip"/);
  assert.match(script, /edge_https_reachable "\$EDGE_IP"/);
  assert.match(script, /BEZ_CONFIRM_HOSTS_UNVERIFIED/);
  assert.match(script, /::ffff:%s/);
  assert.match(script, /ping -n -c 1/);
  const dir = await mkdtemp(join(tmpdir(), "bez-vps-gate-"));
  const hostPath = join(dir, "hosts");
  try {
    const original = "127.0.0.1 localhost\n::1 localhost\n";
    await writeFile(hostPath, original);
    let shell = script.replaceAll("/etc/hosts", hostPath);
    shell = shell.split("\n").filter((line) => !line.includes("macOS only") && !line.includes("run with sudo")).join("\n");
    shell = shell.replace("edge_https_reachable() {", "edge_https_reachable() { return 1; }\nunused_preflight() {");
    const result = spawnSync("bash", ["-c", shell, "bez-hosts-test", "vusa"], { cwd: dir, encoding: "utf8" });
    assert.notEqual(result.status, 0);
    assert.equal(result.status, 75);
    assert.match(result.stderr, /BEZ_CONFIRM_HOSTS_UNVERIFIED/);
    assert.equal(await readFile(hostPath, "utf8"), original);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("bez upgrade fetches authenticated CLI and retains existing network profile and hosts target", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  assert.match(script, /download_current_cli\(\)/);
  assert.match(script, /curl --proto '=https' --config "\$auth_file"/);
  assert.ok(script.includes('BASE_FALLBACK_IP="' + installerFixture.fallbackIp + '"'));
  assert.ok(script.includes("panel_curl()"));
  assert.ok(script.includes("--noproxy '*'"));
  assert.ok(script.includes('--resolve "$base_host:443:$BASE_FALLBACK_IP"'));
  assert.match(script, /upgrade\) upgrade_bez/);
  const upgrade = script.slice(script.indexOf("upgrade_bez()"), script.indexOf("\noff_bez()"));
  assert.match(upgrade, /download_current_cli "\$stage"/);
  assert.match(upgrade, /"\$CLI_PATH" update/);
  assert.match(upgrade, /previous CLI restored/);
  const hosts = script.slice(script.indexOf("hosts_current_target()"), script.indexOf("maybe_sync_hosts()"));
  assert.match(hosts, /target="\$\(hosts_current_target/);
  assert.match(hosts, /target=vusa/);
  assert.match(hosts, /run_privileged "hosts-\$target"/);
});

test("Finnish Helsinki SNI edge remains selectable and is checked on the client Mac", () => {
  const hosts = macHostsScript();
  assert.ok(hosts.includes('FIN_IP="' + hostIpFixture.finland + '"'));
  assert.ok(hosts.includes('fin) EDGE_IP="$FIN_IP"'));
  assert.ok(hosts.includes('edge_https_reachable "$EDGE_IP"'));
  assert.ok(hosts.includes('::ffff:%s'));
  const client = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  assert.ok(client.includes("hosts-fin"));
  assert.ok(client.includes('setHosts("fin")'));
  assert.ok(client.includes('sync|vpn2|vusa|fin|off)'));
  const webUi = macosBezWebUiPython('"https://vpn.example.com"', '"test-token"');
  const encodedTargets = webUi.match(/DESKTOP_HOSTS = json\.loads\(_bez_contract_base64\.b64decode\("([A-Za-z0-9+/=]+)"\)/);
  assert.ok(encodedTargets);
  const targets = JSON.parse(Buffer.from(encodedTargets[1], "base64").toString("utf8")).targets;
  assert.deepEqual(targets, getBezHostsTargets());
  assert.ok(targets.some((target: any) => target.id === "fin" && target.ip === hostIpFixture.finland));
  assert.match(webUi, /for item in DESKTOP_HOST_TARGETS/);
  assert.match(webUi, /elif action == "hosts-target"/);
  assert.ok(client.includes('target="$(hosts_current_target'));
  assert.ok(client.includes('plan("fin", "' + hostIpFixture.finland + '")'));
  assert.equal(targets.find((target: any) => target.id === "fin").label, "Finland Helsinki VPN");
});

test("mac hosts script pins a custom edge IP and never widens the domain set", () => {
  const script = macHostsScript("203.0.113.9");

  assert.match(script, /VPN2_IP="203\.0\.113\.9"/);
  assert.match(script, /EDGE_IP=.*VPN2_IP/);
  assert.doesNotMatch(script, /proton/);
  assert.doesNotMatch(script, /telegram|youtube|discord/);
});

test("BEZ detects physical home LAN even when a VPN owns the default route", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  assert.match(script, /physical_home_network\(\)/);
  assert.match(script, /ipconfig getifaddr "\$interface"/);
  assert.match(script, /ipconfig getoption "\$interface" router/);
  assert.ok(script.includes('route -n get "$HOME_NETWORK_PROBE"'));
  assert.match(script, /network\) shift; network_bez/);
  assert.match(script, /network_bez\n  hosts_bez status/);
  const webUi = macosBezWebUiPython('"https://vpn.example.com"', '"test-token"');
  assert.match(webUi, /"network": legacy\.get\("network"\) or network_context\(\)/);
  assert.deepEqual(BEZ_DESKTOP_CONTRACT.menu.find(node => node.id === "network"),
    { id: "network", kind: "status", labelPath: "network.label", labelPrefix: "Сеть: ", omitEmpty: true });
  assert.doesNotMatch(script, /route\.contains\("gateway: 10\.77\.0\.10"\)/);
});

test("BEZ hosts are managed by CLI and auto-synced on install and update", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  assert.match(script, /hosts\) shift; hosts_bez/);
  assert.match(script, /maybe_sync_hosts\(\)/);
  assert.match(script, /refusing candidate without localhost/);
  assert.match(script, /install_root 0700/);
  assert.match(script, /run_privileged "hosts-\$target"/);
  assert.match(script, /hosts_bez sync/);
  assert.match(script.slice(script.indexOf("\ninstall_bez()"), script.indexOf("\nupdate_bez()")), /maybe_sync_hosts/);
  assert.match(script.slice(script.indexOf("\nupdate_bez()"), script.indexOf("\noff_bez()")), /maybe_sync_hosts/);
  assert.match(script.slice(script.indexOf("\nupdate_bez()"), script.indexOf("\noff_bez()")), /start_tray/);
});

test("macOS hosts generator handles orphan markers and preserves localhost", async () => {
  const dir = await mkdtemp(join(tmpdir(), "bez-hosts-safety-"));
  const hostPath = join(dir, "hosts");
  const begin = "# >>> bez vpn2 sni hosts >>>";
  const end = "# <<< bez vpn2 sni hosts <<<";
  try {
    const fixture = [
      begin, "##", "# Host Database", "127.0.0.1 localhost",
      "255.255.255.255 broadcasthost", "::1 localhost",
      begin, "# old generated block", "# 192.0.2.15 claude.ai", end,
      "# >>> GPTAdmin Claude CDN SNI via vpn2 >>>",
      "192.0.2.15 assets-proxy.anthropic.com",
      "192.0.2.15 example-uuid.frame.claudeusercontent.com",
      "# <<< GPTAdmin Claude CDN SNI via vpn2 <<<", "",
    ].join("\n");
    await writeFile(hostPath, fixture);
    let script = macHostsScript().replaceAll("/etc/hosts", hostPath);
    script = script.split("\n").filter((line) => !line.includes("macOS only") && !line.includes("run with sudo")).join("\n");
    script = script.replace("flush_dns() { dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true; }", "flush_dns() { :; }");
    script = script.slice(0, script.indexOf("\nresolved="));
    // Simulate an available VPS so hosts fixture does not depend on the
    // build server's connectivity. The real preflight is tested separately.
    script = script.replace("edge_https_reachable() {", "edge_https_reachable() { return 0; }\\nunused_preflight() {".replace("\\n", "\n"));
    const run = (mode: string) => spawnSync("bash", ["-c", script, "bez-hosts-test", mode], { cwd: dir, encoding: "utf8" });
    const first = run("vpn2");
    assert.equal(first.status, 0, first.stderr);
    const once = await readFile(hostPath, "utf8");
    assert.match(once, /127\.0\.0\.1 localhost/);
    assert.match(once, /::1 localhost/);
    assert.match(once, /192\.0\.2\.15\s+assets-proxy\.anthropic\.com/);
    assert.match(once, /192\.0\.2\.15\s+example-uuid\.frame\.claudeusercontent\.com/);
    assert.equal(once.split(begin).length - 1, 1);
    const second = run("vpn2");
    assert.equal(second.status, 0, second.stderr);
    assert.equal(await readFile(hostPath, "utf8"), once);
    const removed = run("off");
    assert.equal(removed.status, 0, removed.stderr);
    const afterOff = await readFile(hostPath, "utf8");
    assert.match(afterOff, /127\.0\.0\.1 localhost/);
    // Non-BEZ manual overrides must survive a BEZ off operation.
    assert.match(afterOff, /192\.0\.2\.15\s+assets-proxy\.anthropic\.com/);
    assert.doesNotMatch(afterOff, /# >>> bez vpn2 sni hosts >>>/);
    assert.match(afterOff, /example-uuid\.frame\.claudeusercontent\.com/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("bez traffic pre-check probes the proxy kind that is about to become system-wide", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const waitFunction = script.slice(script.indexOf("wait_traffic()"), script.indexOf("activate()"));

  assert.match(waitFunction, /probe_proxy="http:\/\/127\.0\.0\.1:\$HTTP_PORT"/);
  assert.match(waitFunction, /socks5h:\/\/127\.0\.0\.1:\$SOCKS_PORT/);
  assert.match(waitFunction, /if \[\[ "\$\(proxy_mode\)" == socks \]\]/);
  assert.match(waitFunction, /--proxy "\$probe_proxy"/);
  // The pre-check runs before any networksetup mutation inside activate().
  const activateFunction = script.slice(script.indexOf("activate()"), script.indexOf("\ninstall_bez()"));
  assert.match(activateFunction, /wait_proxy\n\s+wait_traffic "\$mode"\n\s+if ! grep -Fq "\$BEZ_HOSTS_BEGIN"/);
  assert.match(activateFunction, /if \(\( system_proxy \)\); then/);
});

test("bez uses high non-conflicting ports by default", () => {
  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const webUi = macosBezWebUiPython('"https://vpn.example.com"', '"test-token"');

  assert.match(script, /SOCKS_PORT=28108/);
  assert.match(script, /HTTP_PORT=28109/);
  assert.match(script, /WEB_PORT=28110/);
  assert.match(script, /API_PORT=28111/);
  assert.match(script, /local base=28108/);
  assert.match(webUi, /XRAY_API_PORT = 28111/);
  assert.match(webUi, /default=28110/);
  // Low port ranges stay reserved for other VPN clients on the same Mac.
  assert.doesNotMatch(script, /local base=10808/);
  assert.doesNotMatch(webUi, /127\.0\.0\.1:11810/);
});

test("macOS BEZ dashboard separates Local/Global/Update from Smart and reads hosts rootlessly", () => {
  const generated = macosBezWebUiPython(JSON.stringify("https://vpn.example.com"), JSON.stringify(CLIENT_TOKEN));
  assert.doesNotMatch(generated, /class="matrix"/);
  for (const id of ["mode-local", "mode-global", "mode-update", "routing-profile", "hosts-current-output", "hosts-source", "hosts-reload", "hosts-refresh", "update-apply"]) {
    assert.ok(generated.includes('id="' + id + '"'), "Missing dashboard control " + id);
  }
  assert.match(generated, /"\/api\/hosts-preview"/);
  assert.match(generated, /"\/api\/update"/);
  assert.match(generated, /HOSTS_CACHE_PATH = APP_DIR/);
  assert.match(generated, /def endpoint_transports\(config\):/);
  assert.match(generated, /id="fact-transport"/);
  assert.match(generated, /"transports": endpoint_transports\(config\)/);

  assert.match(generated, /Нельзя определить текущий edge/);
  assert.match(generated, /return run_cli\(\["hosts", target\] \+/);
  assert.match(generated, /<option value="ru">/);
  assert.match(generated, /<option value="custom">/);
});

test("macOS generated Python/JS parses and HTTP probes accept successful responses", async () => {
  const generated = macosBezWebUiPython(JSON.stringify("https://vpn.example.com"), JSON.stringify(CLIENT_TOKEN));
  const folder = await mkdtemp(join(tmpdir(), "bez-dashboard-regression-"));
  const path = join(folder, "web-ui.py");
  try {
    await writeFile(path, generated);
    const js = generated.match(/<script>([\s\S]*?)<\/script>/)?.[1];
    assert.ok(js, "Generated HTML contains JS");
    const jsCheck = spawnSync("node", ["--check", "--input-type=commonjs"], { input: js, encoding: "utf8", timeout: 15000 });
    assert.equal(jsCheck.status, 0, jsCheck.stderr);
    const run = spawnSync("python3", ["tests/fixtures/bez-dashboard-check.py", path, folder], { encoding: "utf8", timeout: 30000 });
    assert.equal(run.status, 0, run.stdout + "\n" + run.stderr);
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});


test("macOS VPN backend transitions verify the TUN and restore the previous connection on failure", () => {
  const cli = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const switchBackend = cli.slice(cli.indexOf("vpn_switch_backend() ("), cli.indexOf("vpn_tunnel_on() {"));
  const fixture = String.raw`
set -euo pipefail
NATIVE_RUNNER=/bin/true
vpn_native_configured() { [[ "$PREVIOUS" == xray ]]; }
vpn_legacy_loaded() { [[ "$PREVIOUS" == sing-box ]]; }
vpn_native_interface() { return 1; }
run_privileged() {
  if [[ "$1" == native-check ]]; then [[ "$AVAILABLE" == yes ]]; else echo "$1"; fi
}
vpn_restart_as() { echo "launch $1"; }
vpn_native_probe() { echo probe; [[ "$PROBE" == yes ]]; }
vpn_legacy_on() { echo legacy; }
`;
  function run(requested: string, previous: string, probe: string, available = "yes") {
    return spawnSync("bash", ["-s", "--", requested], {
      input: fixture + switchBackend + '\nvpn_switch_backend "$1"\n', encoding: "utf8",
      env: { ...process.env, PREVIOUS: previous, PROBE: probe, AVAILABLE: available },
    });
  }
  const migrated = run("xray", "sing-box", "yes");
  assert.equal(migrated.status, 0, migrated.stderr);
  assert.match(migrated.stdout, /vpn-off\nlaunch xray\nprobe\nbez: VPN tunnel enabled \(xray\)/);
  const failed = run("xray", "sing-box", "no");
  assert.notEqual(failed.status, 0);
  assert.match(failed.stdout, /launch xray\nprobe\nlaunch local\nlegacy/);
  const wasOff = run("xray", "off", "no");
  assert.notEqual(wasOff.status, 0);
  assert.match(wasOff.stdout, /launch xray\nprobe\nlaunch local/);
  assert.doesNotMatch(wasOff.stdout, /legacy/);
  const fallback = run("auto", "off", "no");
  assert.equal(fallback.status, 0, fallback.stderr);
  assert.match(fallback.stdout, /launch local\nlegacy/);
  assert.match(fallback.stderr, /fallback is active/);
  const legacyInstall = run("auto", "off", "no", "no");
  assert.equal(legacyInstall.status, 0, legacyInstall.stderr);
  assert.doesNotMatch(legacyInstall.stdout, /launch xray/);
  assert.match(legacyInstall.stdout, /legacy/);
  const forcedFallback = run("sing-box", "xray", "no");
  assert.equal(forcedFallback.status, 0, forcedFallback.stderr);
  assert.match(forcedFallback.stdout, /launch local\nlegacy/);
});

test("native VPN preserves rootless Xray's launchd label, config and listen ports", async () => {
  const cli = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const writePlist = cli.slice(cli.indexOf("write_plist() {"), cli.indexOf("write_web_ui() {"));
  const directory = await mkdtemp(join(tmpdir(), "bez-vpn-plist-"));
  try {
    const fixture = String.raw`
set -eu
BEZ_PYTHON=/usr/bin/python3
PLIST_PATH="$HOME/agent.plist"
LABEL=com.bezrabotnyi.bez
XRAY_BIN="$HOME/Test &, App/xray"
CONFIG_PATH="$HOME/Test &, App/config.json"
NATIVE_RUNNER="/Library/Application Support/BezVPN/runtime/bezvpn-engine"
LOG_PATH="$HOME/xray.log"
vpn_native_configured() { grep -Fq "$NATIVE_RUNNER" "$PLIST_PATH"; }
`;
    for (const backend of ["xray", "unchanged", "local"]) {
      const action = backend === "unchanged" ? "write_plist" : "write_plist " + backend;
      const make = spawnSync("bash", ["-s"], { input: fixture + writePlist + "\n" + action, encoding: "utf8", env: {...process.env, HOME: directory} });
      assert.equal(make.status, 0, make.stderr);
      const decode = spawnSync("python3", ["-c", "import json,plistlib,sys; print(json.dumps(plistlib.load(open(sys.argv[1], 'rb'))))", join(directory, "agent.plist")], { encoding: "utf8" });
      const plist = JSON.parse(decode.stdout);
      assert.equal(plist.Label, "com.bezrabotnyi.bez");
      assert.equal(plist.KeepAlive, true);
      const paths = [join(directory, "Test &, App/xray"), join(directory, "Test &, App/config.json")];
      assert.deepEqual(plist.ProgramArguments, backend === "local"
        ? [paths[0], "run", "-config", paths[1]]
        : ["/Library/Application Support/BezVPN/runtime/bezvpn-engine", "run", ...paths]);
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});


test("native health waits for its new utun and verifies the IPv4 HTTPS peer route", async () => {
  const cli = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  const probe = cli.slice(cli.indexOf("vpn_native_probe() {"), cli.indexOf("vpn_switch_backend() (")).replace("/sbin/route", "fixture_route");
  const directory = await mkdtemp(join(tmpdir(), "bez-native-readiness-"));
  try {
    const fixture = String.raw`
set -euo pipefail
vpn_native_interface() { [[ -f "$MARKER" ]] && echo utun17; }
sleep() { [[ "$1" == 0.25 ]]; touch "$MARKER"; }
curl() {
  [[ "$*" == *"-4 --noproxy *"* ]] || return 1
  echo "302 149.154.167.99"
}
fixture_route() { [[ "$*" == "-n get -inet 149.154.167.99" ]] && echo "interface: $ROUTE_INTERFACE"; }
`;
    for (const expected of ["utun17", "en0"]) {
      const marker = join(directory, expected);
      const result = spawnSync("bash", ["-s"], {input: fixture + probe + "\nvpn_native_probe\n", encoding: "utf8",
        env: {...process.env, MARKER: marker, ROUTE_INTERFACE: expected}});
      assert.equal(result.status, expected === "utun17" ? 0 : 1, result.stderr);
      assert.equal(await readFile(marker, "utf8"), "");
    }
  } finally {
    await rm(directory, {recursive: true, force: true});
  }
});

test("configured bootstrap fallback and physical home LAN are honored", () => {
  const script = bezMacInstallerScript("https://panel.fixture.example", CLIENT_TOKEN);
  assert.ok(script.includes('BASE_FALLBACK_IP="' + installerFixture.fallbackIp + '"'));
  assert.ok(script.includes('PROFILE="fixture-profile"'));
  for (const [variable, value] of [
    ["HOME_NETWORK_PROBE", installerFixture.homeNetwork.probeAddress],
    ["HOME_NETWORK_CIDR", installerFixture.homeNetwork.cidr],
    ["HOME_NETWORK_GATEWAY", installerFixture.homeNetwork.gateway],
  ]) assert.ok(script.includes(variable + '="' + value + '"'));

  const fallback = script.slice(script.indexOf("panel_fallback_matches()"), script.indexOf("# Check the configured physical home LAN"));
  const runFallback = (host: string, ip = installerFixture.fallbackIp) => spawnSync("bash", [
    "-c", fallback + '\npanel_fallback_matches "$1"', "fallback-fixture", host,
  ], { env: { ...process.env, BASE_FALLBACK_IP: ip }, encoding: "utf8" });
  assert.equal(runFallback("panel.fixture.example").status, 0);
  assert.equal(runFallback("fixture.example").status, 0);
  assert.equal(runFallback("unrelated.example").status, 1);
  assert.equal(runFallback("panel.fixture.example", "").status, 1);

  const home = script.slice(script.indexOf("physical_home_network()"), script.indexOf("\nnetwork_bez()"));
  const stubs = String.raw`
route() { [[ "$3" == "$HOME_NETWORK_PROBE" ]] || return 1; printf 'interface: %s\n' "$FIXTURE_INTERFACE"; }
ifconfig() { printf 'en0 utun0\n'; }
ipconfig() {
  if [[ "$1" == getifaddr ]]; then printf '%s\n' "$FIXTURE_ADDRESS";
  else printf '%s\n' "$FIXTURE_GATEWAY"; fi
}
`;
  const runHome = (overrides: NodeJS.ProcessEnv = {}) => spawnSync("bash", ["-c", stubs + home + "\nphysical_home_network"], {
    env: {
      ...process.env, BEZ_PYTHON: "python3", HOME_NETWORK_PROBE: installerFixture.homeNetwork.probeAddress,
      HOME_NETWORK_CIDR: installerFixture.homeNetwork.cidr, HOME_NETWORK_GATEWAY: installerFixture.homeNetwork.gateway,
      FIXTURE_ADDRESS: "10.23.45.9", FIXTURE_GATEWAY: installerFixture.homeNetwork.gateway, FIXTURE_INTERFACE: "en0",
      ...overrides,
    }, encoding: "utf8",
  });
  const matching = runHome();
  assert.equal(matching.status, 0, matching.stderr);
  assert.equal(matching.stdout.trim(), "en0 10.23.45.9");
  assert.equal(runHome({ FIXTURE_ADDRESS: "10.23.46.9" }).status, 1);
  assert.equal(runHome({ FIXTURE_GATEWAY: "10.23.45.253" }).status, 1);
  assert.equal(runHome({ FIXTURE_INTERFACE: "utun0" }).status, 1);
  assert.equal(runHome({ HOME_NETWORK_CIDR: "" }).status, 1);
});
