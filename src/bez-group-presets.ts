import { readFileSync } from "node:fs";
import { OPENAI_US_LAN_POLICY } from "./openai-lan-policy.js";

type Preset = { id: string; domainSelectors: string[]; otherDomainSelectors: string[]; ipSelectors: string[]; legacyTargets: string[] };
type Group = {
  id: string; name: string; routingTag: string; enabled: boolean; country: "auto" | "us"; strategy: "leastping" | "maxspeed";
  check: "chatgpt" | "telegram"; maxLatencyMs: number; minSpeedMbps: number;
  selection?: { mode: "sticky"; affinity: "egress-ip"; allowSystem: boolean };
};
/** The groups every client starts with. The Rust server reads the same file. */
const shared = JSON.parse(readFileSync(new URL("../config/client-groups.json", import.meta.url), "utf8")) as
  { revision: string; presets: Preset[]; groups: Group[] };

export const bezGroupsRevision = shared.revision;
/** The AI services are listed once, for the home network and the clients alike. */
export const bezGroupRoutePresets: readonly Preset[] = shared.presets.map(preset => preset.id !== "bez-ai-us" ? preset : {
  ...preset, domainSelectors: [
    ...OPENAI_US_LAN_POLICY.suffixes.map(domain => "domain:" + domain),
    ...OPENAI_US_LAN_POLICY.domains.map(domain => "full:" + domain),
  ],
});
export const bezDefaultGroups = shared.groups.map(({ id, name, routingTag, enabled, ...rules }) => ({
  id, name, routingTag, enabled,
  domains: bezGroupRoutePresets.find(preset => preset.id === id)!.domainSelectors.map(value => value.replace(/^(domain|full):/, "")),
  ...rules,
}));
