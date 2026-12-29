export type VpsConnectionConfig = {
  host: string;
  port: number;
  username: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
};

export type VpsSystemStats = {
  hostname: string;
  os: string;
  uptime_seconds: number;
  cpu_count: number;
  cpu_model: string;
  cpu_load_1m: number;
  cpu_load_5m: number;
  cpu_load_15m: number;
  mem_total_mb: number;
  mem_used_mb: number;
  mem_available_mb: number;
  disk_total_gb: number;
  disk_used_gb: number;
  disk_available_gb: number;
  disk_use_percent: number;
};

export type XrayUserTraffic = {
  email: string;
  uplink_bytes: number;
  downlink_bytes: number;
  online: boolean;
};

export type XrayInboundTraffic = {
  tag: string;
  uplink_bytes: number;
  downlink_bytes: number;
};
