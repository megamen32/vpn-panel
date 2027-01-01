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
const { BEZ_CONTROL_DIRECT_CIDRS } = await import("../src/routing-rules.js");

// The token of the account the bootstrap is generated for.
const CLIENT_TOKEN = "client-token";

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
