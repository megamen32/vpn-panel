import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { macosPrivilegeRootSetupShell } from "../src/macos-privileges.js";

test("Smart DNS helper dispatch stays native, fixed and bound to the installing account", () => {
  const script = macosPrivilegeRootSetupShell("#!/bin/bash\nexit 0\n", ["192.0.2.17/32"]);
  assert.match(script, /exec "\$support\/runtime\/bezvpn-dns" "\$\{1#dns-\}" --owner-uid __BEZ_PROXY_UID__/);
  assert.match(script, /exec "\$support\/runtime\/bezvpn-dns" check --owner-uid __BEZ_PROXY_UID__/);
  const helper = script.split("<<'BEZ_HELPER'\n", 2)[1]?.split("\nBEZ_HELPER\n", 1)[0] ?? "";
  assert.ok(helper.includes('exec "$support/runtime/bezvpn-dns"'));
  assert.doesNotMatch(helper, /python=|smart-dns\.py|launchctl|exec \/bin\/bash/);
  assert.match(helper, /vpn-on\|vpn-off\|vpn-pause\)/);
  assert.match(script, /bez_native_dns_trusted/);
  assert.match(script, /-L "\$path"/);
  assert.match(script, /dns-service-on\|dns-service-off\|dns-sync-hosts\|dns-health-config/);
  assert.doesNotMatch(script, /smart-dns\.py/);
  assert.match(script, /rm -f "\$support\/smart-dns-preferences" "\$support\/bez-network-control"/);
  assert.doesNotMatch(script, /swiftc|BEZ_[A-Z_]*SWIFT/);
  assert.doesNotMatch(script, /sing-box|singbox/);
  assert.match(script, /exec "\$support\/runtime\/bezvpn-dns" "\$1" --owner-uid __BEZ_PROXY_UID__/);
  assert.match(script, /"schema":"bez\.native-hosts-policy\.v1"/);
  assert.match(script, /"ownerUid":__BEZ_NATIVE_UID__/);
  assert.match(script, /install_root 0644 "\$stage\/native-hosts-policy\.json"/);
  assert.doesNotMatch(script, /exec \/bin\/bash "\$support\/hosts"/);

  const syntax = spawnSync("/bin/bash", ["-n"], { input: script, encoding: "utf8" });
  assert.equal(syntax.status, 0, syntax.stderr);
});
