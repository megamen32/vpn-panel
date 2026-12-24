import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

test('standby ports cannot collide with legacy server44 services or each other', () => {
  const options = JSON.parse(readFileSync(new URL('../deploy/server-44/smart-edge-standby/options.json', import.meta.url), 'utf8'));
  const regional = ['world', 'fi', 'us', 'de', 'ru'].map(region => options[`lan_${region}_proxy_port`]);
  const ports = [options.dns_port, options.doh_port, options.edge_port, options.singbox_internal_port, ...regional, ...regional.map(port => port + 40000)];
  assert.equal(new Set(ports).size, ports.length);
  for (const port of ports) assert.ok(![53, 80, 443, 3127, 3128, 12555, 9090, 9095].includes(port));
  assert.equal(options.telegram_tproxy_enabled, false);
  assert.equal(options.public_dns_enabled, false);
  assert.equal(options.require_singbox_config, true);
  assert.equal(options.smartdns_sync_url, 'http://10.77.0.11:30130/api/internal/smart-dns/clients');
  assert.equal(options.dns_listen_host, '10.77.0.40');
  assert.equal(options.edge_listen_host, '10.77.0.40');
  assert.equal(options.direct_dns_host, '8.8.8.8');
  assert.equal(options.fallback_dns_enabled, true);
  assert.equal(options.fallback_dns_host, '9.9.9.9');
  assert.equal(options.fallback_dns_port, 853);
});

test('standby release uses archived source, immutable image ID and target-owned private data', () => {
  const script = readFileSync(new URL('../scripts/deploy-server44-smart-edge-standby.sh', import.meta.url), 'utf8');
  const dockerfile = readFileSync(new URL('../deploy/server-44/smart-edge-standby/Dockerfile', import.meta.url), 'utf8');
  const gate = readFileSync(new URL('../deploy/server-44/smart-edge-standby/check-runtime.py', import.meta.url), 'utf8');
  assert.match(script, /source_repo="\$\{SMART_EDGE_STANDBY_SOURCE_REPOSITORY:-\$root\}"/);
  assert.match(script, /git -C "\$source_repo" archive "\$source_commit"/);
  assert.match(script, /standby_container=vpn-smart-edge-standby/);
  assert.match(script, /sing-box-1\.13\.14-linux-amd64\.tar\.gz/);
  assert.match(script, /export-smart-dns-policy --file/);
  assert.doesNotMatch(script, /node_modules|\.bin\/tsx/);
  assert.match(script, /target_config.*source_config/);
  assert.match(script, /image_id="\$target_image"/);
  assert.match(script, /existing.*direct_dns_host|direct_dns_host.*existing/);
  assert.match(script, /project-smartdns-config\.py/);
  assert.match(script, /actual_old.*expected_old/);
  assert.match(script, /replacement_started/);
  assert.match(script, /-v "\$base\/incoming-\$stamp:\/data" "\$image_id"/);
  assert.match(gate, /\("A", 1\), \("AAAA", 28\), \("HTTPS", 65\)/);
  assert.match(script, /STANDBY_RECEIPT/);
  assert.match(script, /SMART_EDGE_STANDBY_UPSTREAM_PROFILE/);
  assert.match(script, /data\/\\nsource\/\\ncanonical-policy\.json\\n/);
  assert.match(script, /--project-only --expected-revision "\$policy_revision"/);
  assert.match(script, /assert_current_policy_revision/);
  assert.match(gate, /status\.get\("appliedPolicyRevision"\) != self\.args\.expected_revision/);
  assert.match(script, /go build -buildvcs=false -trimpath/);
  assert.match(script, /phase target-isolated-runtime/);
  assert.match(script, /failed-container\.log/);
  assert.match(gate, /"--network", "bridge"/);
  assert.doesNotMatch(gate, /"--publish"|"--network", "host"/);
  assert.match(gate, /readiness_deadline = time\.monotonic\(\) \+ 60/);
  assert.match(script, /--memory 2g --memory-swap 2g --cpus 4 --pids-limit 256/);
  assert.match(dockerfile, /org\.opencontainers\.image\.revision/);
  assert.match(dockerfile, /build-receipt\.json/);
  assert.doesNotMatch(script, /cat \/usr\/local\/bin\/sing-box/);
});

test('standby runtime and release transactions preserve exact container ownership', () => {
  const result = spawnSync('python3', [fileURLToPath(new URL('./test_standby_runtime_gate.py', import.meta.url))], {
    encoding: 'utf8', timeout: 60_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.match(result.stderr, /Ran [1-9][0-9]* tests/);
});
