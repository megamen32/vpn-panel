import { after } from "node:test";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getInfrastructureConfig, type InfrastructureConfig } from "../src/infrastructure-config.js";

/** Select a real protected JSON fixture before importing configuration consumers. */
export function useInfrastructureFixture(mutate: (config: InfrastructureConfig) => void): InfrastructureConfig {
  const config = structuredClone(getInfrastructureConfig());
  mutate(config);
  const previous = process.env.VPN_PANEL_INFRA_CONFIG;
  const directory = mkdtempSync(join(tmpdir(), "vpn-panel-infrastructure-fixture-"));
  const file = join(directory, "infrastructure.json");
  writeFileSync(file, JSON.stringify(config), { mode: 0o600 });
  process.env.VPN_PANEL_INFRA_CONFIG = file;
  after(() => {
    if (previous === undefined) delete process.env.VPN_PANEL_INFRA_CONFIG;
    else process.env.VPN_PANEL_INFRA_CONFIG = previous;
    rmSync(directory, { recursive: true, force: true });
  });
  return config;
}
