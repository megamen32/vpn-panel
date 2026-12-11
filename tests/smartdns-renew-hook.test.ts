import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import test from "node:test";
import path from "node:path";

test("unrelated certificate renewals cannot restart SmartDNS", () => {
  const script = path.join(process.cwd(), "scripts/smartdns-go/renew-certs.sh");
  // An empty PATH makes any attempted install/systemctl call fail. These
  // lineages must return successfully before touching the legacy deploy path.
  for (const lineage of ["/etc/letsencrypt/live/other-site", ""]) {
    const result = spawnSync("/bin/bash", [script], {
      encoding: "utf8", env: { ...process.env, PATH: "/nonexistent", RENEWED_LINEAGE: lineage },
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "");
    assert.equal(result.stderr, "");
  }
});

test("wildcard renewal delivers HAOS certificate without touching the legacy lineage", () => {
  mkdirSync(".tmp", { recursive: true });
  const dir = path.resolve(mkdtempSync(".tmp/cert-hook-test-"));
  try {
    const bin = path.join(dir, "bin");
    const certs = path.join(dir, "certs");
    const log = path.join(dir, "calls");
    mkdirSync(bin); mkdirSync(certs);
    writeFileSync(path.join(certs, "dot-privkey.pem"), "fixture");
    writeFileSync(path.join(certs, "dot-fullchain.pem"), "fixture");
    writeFileSync(path.join(bin, "install"), '#!/bin/sh\nprintf "install %s\\n" "$*" >> "$CALLS"\n', { mode: 0o755 });
    writeFileSync(path.join(bin, "sudo"), '#!/bin/sh\nprintf "sudo %s\\n" "$*" >> "$CALLS"\n', { mode: 0o755 });
    writeFileSync(path.join(bin, "systemctl"), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
    const result = spawnSync("/bin/bash", [path.resolve("scripts/smartdns-go/renew-certs.sh")], {
      encoding: "utf8",
      env: { ...process.env, PATH: bin + ":/usr/bin:/bin", CALLS: log,
        VPN_SMARTDNS_CERT_TARGET: certs, RENEWED_LINEAGE: "/etc/letsencrypt/live/vpn-smartdns-dot" },
    });
    assert.equal(result.status, 0, result.stderr);
    const calls = readFileSync(log, "utf8");
    assert.match(calls, /dot-privkey\.pem/);
    assert.match(calls, /dot-fullchain\.pem/);
    assert.match(calls, /docker exec/);
    assert.doesNotMatch(calls, /live\/dns\.example\.com/);
    writeFileSync(log, "");
    const legacy = spawnSync("/bin/bash", [path.resolve("scripts/smartdns-go/renew-certs.sh")], {
      encoding: "utf8",
      env: { ...process.env, PATH: bin + ":/usr/bin:/bin", CALLS: log,
        VPN_SMARTDNS_CERT_TARGET: certs, RENEWED_LINEAGE: "/etc/letsencrypt/live/dns.example.com" },
    });
    assert.equal(legacy.status, 0, legacy.stderr);
    const legacyCalls = readFileSync(log, "utf8");
    assert.match(legacyCalls, /live\/dns\.example\.com/);
    assert.doesNotMatch(legacyCalls, /sudo /);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
