import { OPENAI_US_LAN_POLICY } from "./openai-lan-policy.js";

/** Compatibility and initial membership are data; the client executes every group alike. */
export const bezGroupRoutePresets = [
  {
    id: "bez-ai-us",
    domainSelectors: [
      ...OPENAI_US_LAN_POLICY.suffixes.map(domain => "domain:" + domain),
      ...OPENAI_US_LAN_POLICY.domains.map(domain => "full:" + domain),
    ],
    otherDomainSelectors: [] as string[],
    ipSelectors: [] as string[],
    legacyTargets: ["vusa"],
  },
  {
    id: "telegram",
    domainSelectors: ["telegram.org", "telegram.me", "t.me", "tdesktop.com", "telesco.pe", "telegra.ph"].map(domain => "domain:" + domain),
    otherDomainSelectors: ["geosite:telegram"],
    ipSelectors: [
      "91.108.56.0/22", "91.108.4.0/22", "91.108.8.0/22", "91.108.16.0/22",
      "91.108.12.0/22", "91.108.20.0/22", "91.105.192.0/23", "149.154.160.0/20",
      "185.76.151.0/24", "2001:67c:4e8::/48", "2001:b28:f23c::/48",
      "2001:b28:f23d::/48", "2001:b28:f23f::/48", "2a0a:f280::/32", "geoip:telegram",
    ],
    legacyTargets: [] as string[],
  },
] as const;

export const bezDefaultGroups = [
  {
    id: "bez-ai-us", name: "AI", routingTag: "bez-ai-us", enabled: true,
    domains: bezGroupRoutePresets[0].domainSelectors.map(value => value.replace(/^(domain|full):/, "")),
    country: "auto", strategy: "maxspeed", check: "chatgpt", maxLatencyMs: 2000, minSpeedMbps: 5,
    selection: {mode: "sticky", affinity: "egress-ip", allowSystem: false},
  },
  {
    id: "telegram", name: "Telegram", routingTag: "bez-user-telegram", enabled: true,
    domains: bezGroupRoutePresets[1].domainSelectors.map(value => value.replace(/^(domain|full):/, "")),
    country: "us", strategy: "leastping", check: "telegram", maxLatencyMs: 850, minSpeedMbps: 5,
  },
];
