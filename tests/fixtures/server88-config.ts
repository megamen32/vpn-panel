import type { XrayConfigWithRouting } from "../../src/lan-us-config.js";
import { renderServer88Config } from "../../src/server88-config.js";
import { loadTelegramTransparentLaneConfig } from "../../src/telegram-transparent-lane.js";

// Deliberately includes retired transports and stale policy. The production
// renderer must select the current pools and replace the Telegram lane.
export function server88FixtureInputs(): { base: XrayConfigWithRouting; regional: XrayConfigWithRouting } {
  const deTags = ["de-reality", "de-cdn", "de-cdn2", "de-grpc", "de-xhttp", "de-httpupgrade", "de-direct-ws", "de-xhttp-h2"];
  const usTags = ["to-us-reality", "to-us-cdn", "to-us-cdn2", "to-us-xhttp-h2", "to-us-grpc", "to-us-xhttp", "to-us-httpupgrade"];
  return {
    base: {
      inbounds: [
        { tag: "in-http-us", listen: "127.0.0.1", port: 3127, protocol: "http" },
        { tag: "in-http-all", listen: "127.0.0.1", port: 3128, protocol: "http" },
        { tag: "in-socks-us", listen: "127.0.0.1", port: 1080, protocol: "socks" },
        { tag: "in-socks-all", listen: "127.0.0.1", port: 1081, protocol: "socks" },
        { tag: "in-lan-smart-http", listen: "192.0.2.88", port: 80, protocol: "dokodemo-door" },
        { tag: "in-lan-smart-tls", listen: "192.0.2.88", port: 443, protocol: "dokodemo-door" },
        { tag: "in-tproxy-telegram", port: 12555, sniffing: { enabled: false } },
      ],
      outbounds: [{ tag: "direct", protocol: "freedom" }, ...deTags.map((tag) => ({ tag, protocol: "blackhole" }))],
      routing: {
        balancers: [{ tag: "proxy", selector: deTags, fallbackTag: "de-reality", strategy: { type: "leastPing" } }],
        rules: [
          { type: "field", inboundTag: ["in-http-us"], outboundTag: "us-xhttp-h2" },
          { type: "field", inboundTag: ["in-http-all"], balancerTag: "proxy" },
          { type: "field", inboundTag: ["in-lan-smart-http", "in-lan-smart-tls"], balancerTag: "proxy" },
          { type: "field", inboundTag: ["in-lan-smart-tls"], domain: ["domain:github.com"], outboundTag: "direct", comment: "vpn-panel:github-transparent-route" },
        ],
      },
      observatory: { subjectSelector: deTags, probeInterval: "30s" },
    },
    regional: {
      outbounds: usTags.map((tag) => ({ tag, protocol: "blackhole" })),
      routing: {
        balancers: [{ tag: "us-auto", selector: usTags, fallbackTag: "to-us-reality", strategy: { type: "leastPing" } }],
        rules: [],
      },
      observatory: { subjectSelector: usTags, probeInterval: "30s", probeUrl: "https://probe.example.test/" },
    },
  };
}

export async function server88FixtureConfig(): Promise<XrayConfigWithRouting> {
  const { base, regional } = server88FixtureInputs();
  return renderServer88Config(base, regional, { telegramLane: await loadTelegramTransparentLaneConfig() });
}
