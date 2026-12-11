import test from "node:test";
import assert from "node:assert/strict";
import { useInfrastructureFixture } from "./infrastructure-fixture.js";
const controlCidr = "192.0.2.242/32";
const privilegedCidr = "198.51.100.242/32";
useInfrastructureFixture((config) => {
  config.routing.controlDirectCidrs = [controlCidr];
  config.routing.additionalPrivilegeDirectCidrs = [privilegedCidr];
});
const { bezMacInstallerScript } = await import("../src/macos-installer.js");

test("the installed native TUN broker uses a trusted Rust executable bound to the installing user", () => {
  const installer = bezMacInstallerScript("https://vpn.example.com", "test-token");
  assert.match(installer, /exec "\$support\/runtime\/bez-native-xray" lend --owner-uid __BEZ_PROXY_UID__/);
  assert.match(installer, /native-xray-policy\.json/);
  assert.match(installer, /"schema":"bez\.native-xray-policy\.v1"/);
  assert.match(installer, /"ownerUid":__BEZ_NATIVE_UID__/);
  assert.ok(installer.includes(JSON.stringify(controlCidr)));
  assert.ok(installer.includes(JSON.stringify(privilegedCidr)));
  assert.match(installer, /"192\.168\.0\.0\/16"/);
  const helper = installer.split("<<'BEZ_HELPER'\n", 2)[1]?.split("\nBEZ_HELPER\n", 1)[0] ?? "";
  assert.ok(helper.includes('exec "$support/runtime/bez-native-xray" lend'));
  assert.doesNotMatch(helper, /python=|native-xray\.py|launchctl/);
  assert.doesNotMatch(installer, /native-fd\) exec "\$python"/);
  assert.doesNotMatch(installer, /install_root 0644 "\$stage\/native-xray\.py"/);
  assert.match(installer, /bez_native_xray_trusted/);
  assert.match(installer, /-L "\$path"/);
});
