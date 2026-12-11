import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { loadSecureConfig } from "../src/secure-config.js";
import { syncCatalogFromSecureConfig } from "../src/migrations.js";
import { endpointExitGroup, orderPublicSubscriptionEndpoints } from "../src/subscriptions.js";
import type { DbPool } from "../src/db.js";
import type { Endpoint } from "../src/types.js";

test("two VPS behind one entry retain distinct identities through load, catalog sync and publication", async () => {
  const dir = await mkdtemp(join(tmpdir(), "vpn-exit-config-"));
  try {
    const path = join(dir, "secure.json");
    await writeFile(path, JSON.stringify({ nodes: [
      { id: "us-east-relay", address: "192.0.2.1", port: 443, public_catalog: true,
        exit_vps_id: "us-east", relay_entry: true },
      { id: "us-west-relay", address: "192.0.2.1", port: 443, public_catalog: true,
        exit_vps_id: "us-west", relay_entry: true },
    ] }), { mode: 0o600 });
    const secure = await loadSecureConfig(path);
    const stored: Endpoint[] = [];
    const pool = { query: async (sql: string, params: unknown[] = []) => {
      if (sql.includes("insert into endpoints")) {
        stored.push({
          id: params[0] as string, label: params[1] as string, kind: params[2] as string,
          address: params[4] as string, port: params[5] as number, profile_id: params[6] as string,
          enabled: params[7] as boolean, sort_order: params[8] as number,
          config: JSON.parse(params[9] as string),
        });
      }
      return { rows: [] };
    } } as unknown as DbPool;
    await syncCatalogFromSecureConfig(pool, secure);
    assert.deepEqual(stored.map(endpointExitGroup), ["vps:us-east", "vps:us-west"]);
    assert.ok(stored.every(endpoint => endpoint.config.relay_entry === true));
    const health = stored.map(endpoint => ({
      endpoint_id: endpoint.id, latency_ms: null, speed_mbps: null, exit_ip: null,
      pass_count: 3, fail_count: 0, checked_at: new Date().toISOString(), sites: [],
    }));
    assert.equal(orderPublicSubscriptionEndpoints(stored, [], health).length, 2);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
