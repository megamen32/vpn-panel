import { getInfrastructureConfig } from "./infrastructure-config.js";
import { randomBytes } from "node:crypto";

export type AppConfig = {
  databaseUrl: string;
  host: string;
  port: number;
  /** LAN address of the SmartDNS sync listener; empty keeps it disabled. */
  internalSyncHost: string;
  internalSyncPort: number;
  sessionSecret: string;
  adminLogin: string;
  adminPassword?: string;
  secureConfigPath: string;
  publicBaseUrl: string;
  healthApiKey: string;
  /** Bearer of the DNS-01 hook, kept apart from the health key on purpose. */
  certHookApiKey: string;
};

export function loadAppConfig(): AppConfig {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    throw new Error("DATABASE_URL is required");
  }

  return {
    databaseUrl,
    host: process.env.HOST || "127.0.0.1",
    port: Number(process.env.PORT || "3129"),
    internalSyncHost: process.env.VPN_PANEL_INTERNAL_SYNC_HOST || "",
    internalSyncPort: Number(process.env.VPN_PANEL_INTERNAL_SYNC_PORT || "30130"),
    sessionSecret:
      process.env.VPN_PANEL_SESSION_SECRET ||
      process.env.VPN_PANEL_SECRET ||
      randomBytes(32).toString("hex"),
    adminLogin: process.env.VPN_PANEL_ADMIN_LOGIN || "admin",
    adminPassword: process.env.VPN_PANEL_ADMIN_PASSWORD || process.env.VPN_PANEL_PASSWORD,
    secureConfigPath:
      process.env.VPN_PANEL_SECURE_CONFIG ||
      process.env.VPN_PANEL_CONFIG ||
      "/etc/vpn-panel/secure.json",
    publicBaseUrl: (process.env.VPN_PANEL_PUBLIC_BASE_URL || getInfrastructureConfig().app.publicBaseUrl).replace(/\/$/, ""),
    healthApiKey: process.env.VPN_PANEL_HEALTH_API_KEY || "",
    certHookApiKey: process.env.VPN_PANEL_CERT_HOOK_API_KEY || "",
  };
}
