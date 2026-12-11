import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { loadSecureConfig } from "../src/secure-config.js";
import { syncCatalogFromSecureConfig } from "../src/migrations.js";
import type { DbPool } from "../src/db.js";

test("secure configuration pin survives validation and catalog synchronization", async () => {
  const tempRoot = join(process.cwd(), ".tmp");
  await mkdir(tempRoot, { recursive: true });
  const dir = await mkdtemp(join(tempRoot, "subscription-pin-test-"));
  const path = join(dir, "secure.json");
  try {
    await writeFile(path, JSON.stringify({
      nodes: [
        { id: "us-hysteria2", kind: "hysteria2", address: "us.example.test", port: 443, public_catalog: true, subscription_pinned: true },
        { id: "us-cdn", address: "cdn.example.test", port: 443, public_catalog: true },
      ],
    }), { mode: 0o600 });
    const secure = await loadSecureConfig(path);
    const rows: { id: string; config: Record<string, unknown> }[] = [];
    const pool = { query: async (sql: string, params?: unknown[]) => {
      if (sql.includes("insert into endpoints")) rows.push({ id: String(params![0]), config: JSON.parse(String(params![9])) });
      return { rows: [] };
    } } as unknown as DbPool;
    await syncCatalogFromSecureConfig(pool, secure);
    assert.equal(rows.find(x => x.id === "us-hysteria2")?.config.subscription_pinned, true);
    assert.equal(rows.find(x => x.id === "us-cdn")?.config.subscription_pinned, false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
