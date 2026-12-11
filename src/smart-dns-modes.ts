import type { SmartDnsRuntimeClient } from "./repository.js";

export function smartDnsModeClientId(clientId: string, mode: "full" | "smart"): string {
  return mode === "smart" ? `smart-${clientId}` : clientId;
}

export function smartDnsModeClients(client: SmartDnsRuntimeClient) {
  const base = { accountId: client.account_id, login: client.login, displayName: client.display_name, enabled: client.enabled };
  return [
    { ...base, clientId: client.client_id, mode: "non_ru_via_proxy", defaultRoute: "proxy" },
    { ...base, clientId: smartDnsModeClientId(client.client_id, "smart"), mode: "smart", defaultRoute: "direct" },
  ];
}
