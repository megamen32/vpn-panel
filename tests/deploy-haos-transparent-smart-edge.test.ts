import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmod, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";

const root = process.cwd();
const deploy = path.join(root, "scripts/deploy-haos-transparent-smart-edge.sh");
const addOnRun = path.join(
  root,
  "deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin/run.sh",
);

async function fakeStandbyPolicy(dir: string): Promise<string> {
  const file = path.join(dir, "standby-policy");
  const users = JSON.stringify({ users: [{ username: "u", password: "p" }] });
  await writeFile(file, ["#!/bin/sh", "[ \"$1\" = --proxy-users ] || exit 2", "cat <<'JSON'", users, "JSON", ""].join("\n"), { mode: 0o700 });
  return file;
}

test("the add-on keeps the panel sync block and points it at the reachable control plane", async () => {
  const source = await readFile(addOnRun, "utf8");

  // The runtime projection used to drop the sync block, so the LAN edge kept
  // the policy of the last deploy and never pulled the panel state.
  assert.doesNotMatch(source, /del\(\.dotListen, \.tls, \.publicDnsListen, \.sync\)/);
  assert.match(source, /project-smartdns-config\.py/);
  const projector = await readFile(path.join(root, "deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin/project-smartdns-config.py"), "utf8");
  assert.match(projector, /smartdns_sync_url/);
  assert.doesNotMatch(projector, /10\.77\.0\.11:30130\/api\/internal\/smart-dns\/clients/);
});

test("the policy stream rewrites the copied sync URL to the reachable LAN address", async () => {
  const source = await readFile(deploy, "utf8");

  assert.match(
    source,
    /HAOS_SMART_EDGE_SYNC_URL:-http:\/\/10\.77\.0\.11:30130\/api\/internal\/smart-dns\/clients/,
  );
  assert.match(source, /if \.sync then \.sync\.url = \\\$sync_url else \. end/);
  assert.match(source, /apply-smartdns-policy\.py/);
  assert.match(source, /POLICY_RECEIPT/);
});

test("policy streaming passes the edge token through a pipe without local files or remote local-path references", async () => {
  const source = await readFile(deploy, "utf8");
  const streamPolicy = source.slice(source.indexOf("policy_payload()"), source.indexOf("reload_runtime_policy()"));
  const result = spawnSync("bash", ["-c", `
set -Eeuo pipefail
panel_policy_path=/panel-policy.json
policy_path=/policy.json
policy_exporter=/usr/local/lib/vpn-panel/bez-panel-server
policy_helper=/fixture/apply.py
smart_dns_sync_url=http://10.77.0.11:30130/api/internal/smart-dns/clients
panel_edge_auth_token() { printf '%s' 'fixture-edge-token'; }
mktemp() { echo 'unexpected local secret file' >&2; return 99; }
policy_ssh() {
  [[ "$*" == *"bez-panel-server' export-smart-dns-policy --file"* ]] || return 97
  [[ "$*" != *fixture-edge-token* && "$*" != *--rawfile* ]] || return 98
  printf '%s' '{"rules":[],"edgeAuth":{"token":"old"}}'
}
haos_ssh() { cat; }
${streamPolicy}
stream_policy fixture-container fixture-stamp
`], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  const policy = JSON.parse(result.stdout);
  assert.equal(policy.edgeAuth.token, "fixture-edge-token");
  assert.deepEqual(policy.rules, []);
});

test("deploy script supports transactional staging and live updates without local secret files", async () => {
  const source = await readFile(deploy, "utf8");
  assert.match(source, /root@10\.77\.0\.12/);
  assert.match(source, /HAOS_SMART_EDGE_PORT:-2228/);
  assert.match(source, /vpnuser@10\.77\.0\.40/);
  assert.match(source, /sudo -n cat -- '\$server44_config'/);
  assert.match(source, /vpnuser@10\.77\.0\.11/);
  assert.match(source, /HAOS_SMART_EDGE_POLICY_PORT:-22/);
  assert.match(source, /LAN_SMART_DNS_PUBLIC_EDGE_IP:-\$\(python3.*lan-dns-policy\.py/);
  const edge = spawnSync("python3", [path.join(root, "scripts/lan-dns-policy.py"), "--edge-ip"], { encoding: "utf8" });
  assert.equal(edge.status, 0, edge.stderr);
  assert.equal(edge.stdout.trim(), "203.0.113.1");
  assert.match(source, /\.edge_ipv4 = \$smart_dns_public_edge_ip/);
  assert.match(source, /grep -Fx ['"]?\$smart_dns_public_edge_ip/);
  assert.doesNotMatch(source, /edge_ipv4\":\"10\.77\.0\.10\"/);
  assert.match(source, /\/mnt\/data\/supervisor\/addons\/local/);
  assert.doesNotMatch(source, /\/mnt\/data\/supervisor\/apps\/local/);
  assert.match(source, /\/mnt\/data\/supervisor\/apps\/data/);
  assert.match(source, /transparent_smart_edge/);
  assert.match(source, /00000000_bezrabotnyi_transparent_smart_edge/);
  assert.match(source, /ha store reload/);
  assert.match(source, /ha apps (install|update)/);
  assert.match(source, /deploy-backups/);
  assert.match(source, /source\.before/);
  assert.match(source, /restore_transaction/);
  assert.match(source, /prepare-singbox-config\.sh/);
  assert.match(source, /de-regional/);
  assert.match(source, /us-regional/);
  assert.match(source, /telegram_outbound_tag(?:\\"|\")?[: =]+(?:\\"|\")?telegram-auto/);
  assert.match(source, /singbox_outbound_tag(?:\\"|\")?[: =]+(?:\\"|\")?world-auto/);
  assert.doesNotMatch(source, /telegram_outbound_tag(?:\\"|\")?[: =]+(?:\\"|\")?us-reality/);
  assert.match(source, /@10\.77\.0\.12 -p 1053 chatgpt\.com/);
  assert.match(source, /@10\.77\.0\.12 -p 1053 chatgpt\.com A \+tcp/);
  assert.match(source, /require_singbox_config\":true/);
  assert.match(source, /supervisor\/addons\/\$addon_slug\/options/);
  assert.doesNotMatch(source, /ha apps options/);
  assert.match(source, /chatgpt\.com:10443:10\.77\.0\.12/);
  assert.match(source, /--update-live/);
  assert.match(source, /--apply-transport/);
  assert.match(source, /--rollback-transport/);
  assert.match(source, /assert_runtime_groups/);
  assert.match(source, /preserved DNS/);
  assert.doesNotMatch(source, /--final|ha apps uninstall|10\.77\.0\.10:443/);
  assert.doesNotMatch(source, /mktemp|\/tmp\//);
  const runtimeOnly = source.slice(source.indexOf("run_transport_apply()"), source.indexOf("stream_transport()"));
  assert.match(runtimeOnly, /telegram-auto/);
  assert.match(runtimeOnly, /server44_ssh.*\/dev\/tcp\/\$ip\/443/);
  assert.doesNotMatch(runtimeOnly, /timeout 5 bash -c .*\/dev\/tcp/);
  assert.match(runtimeOnly, /backup_data/);
  assert.match(runtimeOnly, /restore_data/);
  assert.doesNotMatch(runtimeOnly, /ha store reload|ha apps update|install_source/);
});

test("--check performs only read-only remote capability and source checks", async () => {
  const fixture = path.join(root, ".tmp", "haos-deploy-check-test");
  const bin = path.join(fixture, "bin");
  const log = path.join(fixture, "ssh.log");
  await rm(fixture, { recursive: true, force: true });
  await mkdir(bin, { recursive: true });
  const fakeSsh = path.join(bin, "ssh");
  await writeFile(fakeSsh, `#!/bin/sh\nprintf '%s\\n' "$*" >>"$SSH_LOG"\ncat >/dev/null || true\n`, { mode: 0o700 });
  await chmod(fakeSsh, 0o700);
  try {
    const result = spawnSync("bash", [deploy, "--check"], {
      cwd: root,
      encoding: "utf8",
      env: { ...process.env, SSH_BIN: fakeSsh, SSH_LOG: log, HAOS_SMART_EDGE_TRANSPORT_RENDERER: "/bin/true" },
    });
    assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
    assert.match(result.stdout, /CHECK OK/);
    const calls = await readFile(log, "utf8");
    assert.match(calls, /root@10\.77\.0\.12/);
    assert.match(calls, /vpnuser@10\.77\.0\.40/);
    assert.match(calls, /vpnuser@10\.77\.0\.11/);
    assert.doesNotMatch(calls, /docker run|ha store reload|ha apps (install|rebuild|start|restart|options)/);
  } finally {
    await rm(fixture, { recursive: true, force: true });
  }
});

test("--check rejects a private SmartDNS edge alias before remote access", () => {
  const result = spawnSync("bash", [deploy, "--check"], {
    cwd: root,
    encoding: "utf8",
    env: { ...process.env, LAN_SMART_DNS_PUBLIC_EDGE_IP: "10.77.0.10" },
  });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /public SmartDNS edge IPv4 address must not be local/);
});

test("--staging uses helper source install, secure streams, staging options, and canaries", async () => {
  const fixture = path.join(root, ".tmp", "haos-deploy-staging-test");
  const bin = path.join(fixture, "bin");
  const log = path.join(fixture, "ssh.log");
  const secure = path.join(fixture, "secure.json");
  const panelEnv = path.join(fixture, "panel.env");
  await rm(fixture, { recursive: true, force: true });
  await mkdir(bin, { recursive: true });
  await writeFile(secure, JSON.stringify({
    nodes: [],
    server_configs: { "regional-relays": { fi_connect_address: "198.51.100.10", fi_relay_uuid: "test-uuid", fi_public_key: "test-key", fi_short_id: "test-id" } },
  }));
  await chmod(secure, 0o600);
  // Mock transports must not load a developer or production panel database.
  await writeFile(panelEnv, "DATABASE_URL=\nSMART_DNS_TOKEN=mock-edge-token\n", { mode: 0o600 });
  const fakeSsh = path.join(bin, "ssh");
  const fakeDig = path.join(bin, "dig");
  const fakeCurl = path.join(bin, "curl");
  await writeFile(fakeSsh, `#!/bin/sh
joined="$*"
printf '%s\\n' "$joined" >>"$SSH_LOG"
case "$joined" in
  *"bez-panel-server' export-smart-dns-policy --file"*"| jq -ec --slurpfile base"*) printf '%s\\n' '{"rules":[],"policyRevision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}' ;;
  *"http://supervisor/addons/00000000_bezrabotnyi_transparent_smart_edge/options"*) body="$(cat)"; printf 'PAYLOAD %s\\n' "$body" >>"$SSH_LOG"; printf '%s\\n' '{"result":"ok"}'; exit 0 ;;
  *"http://supervisor/addons/00000000_bezrabotnyi_transparent_smart_edge/info"*) printf '%s\\n' '{"result":"ok","data":{"state":"started","options":{"require_singbox_config":true,"dns_port":1053,"edge_port":10443}}}' ;;
  *"vpnuser@10.77.0.11"*"cat --"*) printf '%s\\n' '{"defaultClientId":"lan","clients":{"lan":{"enabled":true}},"rules":[]}' ;;
  *"vpnuser@10.77.0.40"*"cat --"*) printf '%s\\n' '{"outbounds":[]}' ;;
  *"cat /data/singbox.json"*) printf '%s\\n' '{"outbounds":[{"type":"vless","tag":"de-one"},{"type":"urltest","tag":"de-regional","outbounds":["de-one"]},{"type":"vless","tag":"us-one"},{"type":"urltest","tag":"us-regional","outbounds":["us-one"]}]}' ;;
  *"installed=0; running=0"*) printf '%s\\n' '0 0' ;;
  *"docker ps -a"*) printf '%s\\n' 'app_00000000_bezrabotnyi_transparent_smart_edge' ;;
esac
cat >/dev/null || true
`, { mode: 0o700 });
  await writeFile(fakeDig, "#!/bin/sh\nprintf '%s\\n' 203.0.113.1\n", { mode: 0o700 });
  await writeFile(fakeCurl, "#!/bin/sh\nprintf '%s' 403\n", { mode: 0o700 });
  try {
    const result = spawnSync("bash", [deploy, "--staging"], {
      cwd: root,
      encoding: "utf8",
      env: {
        ...process.env, SSH_BIN: fakeSsh, SMART_EDGE_STANDBY_POLICY_BIN: await fakeStandbyPolicy(path.dirname(fakeSsh)), SSH_LOG: log, DIG_BIN: fakeDig, CURL_BIN: fakeCurl,
        HAOS_SMART_EDGE_TRANSPORT_RENDERER: await fixtureRenderer(bin),
        VPN_PANEL_SECURE_CONFIG: secure, VPN_PANEL_ENV_PATH: panelEnv, DATABASE_URL: "",
        LAN_SMART_DNS_PUBLIC_EDGE_IP: "203.0.113.1",
      },
    });
    assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
    assert.match(result.stdout, /STAGING OK/);
    const calls = await readFile(log, "utf8");
    assert.match(calls, /docker run --rm -i.*supervisor\/addons\/local:\/apps/);
    assert.match(calls, /ha store reload/);
    assert.match(calls, /ha apps install '00000000_bezrabotnyi_transparent_smart_edge'/);
    assert.match(calls, /PAYLOAD .*dns_port":1053.*edge_port":10443/);
    assert.match(calls, /PAYLOAD .*edge_ipv4":"203\.0\.113\.1"/);
    assert.match(calls, /PAYLOAD .*require_singbox_config":true/);
    assert.match(calls, /PAYLOAD .*telegram_outbound_tag":"telegram-auto"/);
    assert.match(calls, /PAYLOAD .*singbox_outbound_tag":"world-auto"/);
    assert.match(calls, /prepare-singbox-config\.sh/);
    assert.match(calls, /ha apps restart/);
    assert.doesNotMatch(calls, /apps uninstall|dns_port":53|edge_port":443/);
  } finally {
    await rm(fixture, { recursive: true, force: true });
  }
});

test("failed staging canary restores data/source and stops a newly installed app without uninstall", async () => {
  const fixture = path.join(root, ".tmp", "haos-deploy-rollback-test");
  const bin = path.join(fixture, "bin");
  const log = path.join(fixture, "ssh.log");
  const secure = path.join(fixture, "secure.json");
  const panelEnv = path.join(fixture, "panel.env");
  await rm(fixture, { recursive: true, force: true });
  await mkdir(bin, { recursive: true });
  await writeFile(secure, JSON.stringify({
    nodes: [],
    server_configs: { "regional-relays": { fi_connect_address: "198.51.100.10", fi_relay_uuid: "test-uuid", fi_public_key: "test-key", fi_short_id: "test-id" } },
  }));
  await chmod(secure, 0o600);
  // Mock transports must not load a developer or production panel database.
  await writeFile(panelEnv, "DATABASE_URL=\nSMART_DNS_TOKEN=mock-edge-token\n", { mode: 0o600 });
  const fakeSsh = path.join(bin, "ssh");
  const fakeDig = path.join(bin, "dig");
  const fakeCurl = path.join(bin, "curl");
  await writeFile(fakeSsh, `#!/bin/sh
joined="$*"
printf '%s\\n' "$joined" >>"$SSH_LOG"
case "$joined" in
  *"bez-panel-server' export-smart-dns-policy --file"*"| jq -ec --slurpfile base"*) printf '%s\\n' '{"rules":[],"policyRevision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}' ;;
  *"http://supervisor/addons/00000000_bezrabotnyi_transparent_smart_edge/options"*) body="$(cat)"; printf 'PAYLOAD %s\\n' "$body" >>"$SSH_LOG"; printf '%s\\n' '{"result":"ok"}'; exit 0 ;;
  *"http://supervisor/addons/00000000_bezrabotnyi_transparent_smart_edge/info"*) printf '%s\\n' '{"result":"ok","data":{"state":"started","options":{"require_singbox_config":true,"dns_port":1053,"edge_port":10443}}}' ;;
  *"vpnuser@10.77.0.11"*"cat --"*) printf '%s\\n' '{"defaultClientId":"lan","clients":{"lan":{"enabled":true}},"rules":[]}' ;;
  *"vpnuser@10.77.0.40"*"cat --"*) printf '%s\\n' '{"outbounds":[]}' ;;
  *"cat /data/singbox.json"*) printf '%s\\n' '{"outbounds":[{"type":"vless","tag":"de-one"},{"type":"urltest","tag":"de-regional","outbounds":["de-one"]},{"type":"vless","tag":"us-one"},{"type":"urltest","tag":"us-regional","outbounds":["us-one"]}]}' ;;
  *"installed=0; running=0"*) printf '%s\\n' '0 0' ;;
  *"docker ps -a"*) printf '%s\\n' 'app_00000000_bezrabotnyi_transparent_smart_edge' ;;
esac
cat >/dev/null || true
`, { mode: 0o700 });
  await writeFile(fakeDig, "#!/bin/sh\nprintf '%s\\n' 203.0.113.9\n", { mode: 0o700 });
  await writeFile(fakeCurl, "#!/bin/sh\nprintf 'CURL %s\\n' \"$*\" >>\"$SSH_LOG\"\nprintf '%s' 000\n", { mode: 0o700 });
  try {
    const result = spawnSync("bash", [deploy, "--staging"], {
      cwd: root,
      encoding: "utf8",
      env: {
        ...process.env, SSH_BIN: fakeSsh, SMART_EDGE_STANDBY_POLICY_BIN: await fakeStandbyPolicy(path.dirname(fakeSsh)), SSH_LOG: log, DIG_BIN: fakeDig, CURL_BIN: fakeCurl,
        HAOS_SMART_EDGE_TRANSPORT_RENDERER: await fixtureRenderer(bin),
        VPN_PANEL_SECURE_CONFIG: secure, VPN_PANEL_ENV_PATH: panelEnv, DATABASE_URL: "",
        LAN_SMART_DNS_PUBLIC_EDGE_IP: "203.0.113.9",
      },
    });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Staging failed; restoring receipt/);
    const calls = await readFile(log, "utf8");
    assert.match(calls, /CURL .*--resolve chatgpt\.com:10443:10\.77\.0\.12 https:\/\/chatgpt\.com:10443\//);
    assert.match(calls, /docker run --rm -i.*supervisor\/apps\/data:\/apps-data.*sh -s -- '[0-9]{8}_[0-9]{6}_[0-9]+_[0-9]+'/);
    assert.match(calls, /source\.after/);
    assert.match(calls, /source\.before/);
    assert.match(calls, /ha store reload/);
    assert.match(calls, /ha apps stop '00000000_bezrabotnyi_transparent_smart_edge'/);
    assert.doesNotMatch(calls, /apps uninstall/);
  } finally {
    await rm(fixture, { recursive: true, force: true });
  }
});

async function fixtureRenderer(bin: string) {
  const renderer = path.join(bin, "bp-haos");
  await writeFile(renderer, `#!/bin/sh
test "$#" = 1 && test "$1" = "--env-file=$VPN_PANEL_ENV_PATH" || exit 2
jq -e 'select(.outbounds | length > 0)'
`, { mode: 0o700 });
  return renderer;
}
