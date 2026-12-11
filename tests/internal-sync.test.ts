import assert from "node:assert/strict";
import test from "node:test";
import { createInternalSyncApp, INTERNAL_SYNC_PATH } from "../src/internal-sync.js";

const HEALTH_KEY = "test-health-key";

async function withInternalSync(
  healthApiKey: string,
  run: (base: string) => Promise<void>,
): Promise<void> {
  const app = createInternalSyncApp({
    healthApiKey,
    buildPayload: async () => ({ ok: true, clients: [], policy: { rules: [] } }),
  });
  await app.listen({ host: "127.0.0.1", port: 0 });
  const address = app.server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  try {
    await run(`http://127.0.0.1:${port}`);
  } finally {
    await app.close();
  }
}

test("internal sync listener serves the client list to a caller with the health key", async () => {
  await withInternalSync(HEALTH_KEY, async (base) => {
    const response = await fetch(`${base}${INTERNAL_SYNC_PATH}`, {
      headers: { authorization: `Bearer ${HEALTH_KEY}` },
    });

    assert.equal(response.status, 200);
    const body = (await response.json()) as { ok?: boolean };
    assert.equal(body.ok, true);
  });
});

test("internal sync listener refuses a caller without the health key", async () => {
  await withInternalSync(HEALTH_KEY, async (base) => {
    const response = await fetch(`${base}${INTERNAL_SYNC_PATH}`);

    assert.equal(response.status, 401);
  });
});

test("internal sync listener refuses a caller with a wrong key", async () => {
  await withInternalSync(HEALTH_KEY, async (base) => {
    const response = await fetch(`${base}${INTERNAL_SYNC_PATH}`, {
      headers: { authorization: "Bearer wrong-key" },
    });

    assert.equal(response.status, 401);
  });
});

test("internal sync listener stays closed without a configured key", async () => {
  await withInternalSync("", async (base) => {
    const response = await fetch(`${base}${INTERNAL_SYNC_PATH}`, {
      headers: { authorization: "Bearer " },
    });

    assert.equal(response.status, 401);
  });
});

test("internal sync listener does not expose the rest of the panel", async () => {
  await withInternalSync(HEALTH_KEY, async (base) => {
    const admin = await fetch(`${base}/admin/secret`, {
      headers: { authorization: `Bearer ${HEALTH_KEY}` },
    });
    const other = await fetch(`${base}/anything-else`, {
      headers: { authorization: `Bearer ${HEALTH_KEY}` },
    });

    assert.equal(admin.status, 404);
    assert.equal(other.status, 404);
  });
});
