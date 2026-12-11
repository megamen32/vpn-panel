export const BEZ_HOSTS_PROBE_URL = "https://chatgpt.com/robots.txt";
import { VPS_REGISTRY } from "./vps-registry.js";

/** The existing Bez edge domain policy, shared by all desktop generators. */
export const BEZ_HOSTS_DOMAINS = [
  "openai.com", "www.openai.com", "chatgpt.com", "www.chatgpt.com",
  "api.openai.com", "auth.openai.com", "platform.openai.com", "status.openai.com",
  "help.openai.com", "claude.ai", "www.claude.ai", "claude.com", "anthropic.com",
  "www.anthropic.com", "console.anthropic.com", "platform.claude.com",
  "api.anthropic.com", "statsig.anthropic.com", "s-cdn.anthropic.com",
  "assets-proxy.anthropic.com", "a.claude.ai", "status.anthropic.com",
] as const;

export const BEZ_HOSTS_BLOCK_BEGIN = "# >>> bez vpn2 sni hosts >>>";
export const BEZ_HOSTS_BLOCK_END = "# <<< bez vpn2 sni hosts <<<";
export const BEZ_HOSTS_LEGACY_WINDOWS_BEGIN = "# >>> bez xray sni hosts >>>";
export const BEZ_HOSTS_LEGACY_WINDOWS_END = "# <<< bez xray sni hosts <<<";

export function getBezHostsTargets(): Array<{ id: string; label: string; ip: string }> {
  return VPS_REGISTRY.map((entry) => ({
    id: entry.id === "finland" ? "fin" : entry.id,
    label: entry.label,
    ip: entry.publicIp,
  }));
}
