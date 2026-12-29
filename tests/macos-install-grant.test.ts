import assert from "node:assert/strict";
import test from "node:test";
import type { DbPool } from "../src/db.js";
import { issueMacosInstallGrant, MACOS_INSTALL_GRANT_TTL_SECONDS, redeemMacosInstallGrant } from "../src/macos-install-grant.js";

const T = 1795500000;
const keyA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const keyB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

function fixture() {
  const accounts = new Map([["16", { token: keyA, enabled: true }], ["17", { token: keyB, enabled: true }]]);
  const reads = { lookup: 0, bundle: 0, audits: 0 };
  const pool = {
    async query(sql: string, params: unknown[] = []) {
      if (sql.includes("select st.token") && sql.includes("join subscription_tokens st")) {
        reads.lookup++;
        const account = accounts.get(String(params[0]));
        return { rows: account?.enabled ? [{ token: account.token }] : [] };
      }
      if (sql.includes("from subscription_tokens st")) {
        reads.bundle++;
        const hit = [...accounts].find(([, a]) => a.enabled && a.token === params[0]);
        return { rows: hit ? [{ account_id: hit[0], client_id: "1", display_name: "Test", login: "test",
          endpoint_scope: "all", xray_uuid: "b7d2c4f2-7f0a-4683-beb0-6133e5c5c7c8", token: hit[1].token }] : [] };
      }
      if (sql.includes("update subscription_tokens")) reads.audits++;
      return { rows: [] };
    },
  } as unknown as DbPool;
  return { accounts, reads, pool };
}

test("a grant redeems to its enabled owner's actual token until its exact expiry", async () => {
  const { pool, reads } = fixture();
  const a = issueMacosInstallGrant("16", keyA, { now: T, ttlSeconds: 60 });
  const b = issueMacosInstallGrant("16", keyA, { now: T, ttlSeconds: 60 });
  assert.notEqual(a, b);
  assert.equal(a.includes(keyA), false);
  assert.equal(await redeemMacosInstallGrant(pool, a, T + 59), keyA);
  assert.deepEqual(reads, { lookup: 1, bundle: 1, audits: 1 });
  assert.equal(await redeemMacosInstallGrant(pool, a, T + 60), null);
  assert.equal(reads.lookup, 1);
});

test("rotation, disabled owners and tokens of another account invalidate the grant", async () => {
  const { pool, accounts, reads } = fixture();
  const grant = issueMacosInstallGrant("16", keyA, { now: T });
  assert.equal(await redeemMacosInstallGrant(pool, grant.replace(".16.", ".17."), T), null);
  assert.equal(await redeemMacosInstallGrant(pool, issueMacosInstallGrant("16", keyB, { now: T }), T), null);
  const forged = grant.slice(0, -1) + (grant.endsWith("a") ? "b" : "a");
  assert.equal(await redeemMacosInstallGrant(pool, forged, T), null);
  accounts.get("16")!.token = "new-key-for-rotation";
  assert.equal(await redeemMacosInstallGrant(pool, grant, T), null);
  accounts.get("16")!.token = keyA;
  accounts.get("16")!.enabled = false;
  assert.equal(await redeemMacosInstallGrant(pool, grant, T), null);
  accounts.delete("16");
  assert.equal(await redeemMacosInstallGrant(pool, grant, T), null);
  assert.equal(reads.bundle, 0);
  assert.equal(reads.audits, 0);
});

test("malformed, oversized, expired and implausibly future grants are rejected before DB lookup", async () => {
  const { pool, reads } = fixture();
  const grant = issueMacosInstallGrant("16", keyA, { now: T, ttlSeconds: 60 });
  const fragments = grant.split(".");
  for (const value of ["", "bogus", grant + "\n", grant + "x".repeat(8000), grant.replace(".16.", ".016."),
    grant.replace(".16.", ".9223372036854775808."), grant.replace(fragments[2], String(T)),
    grant.replace(fragments[2], String(T + MACOS_INSTALL_GRANT_TTL_SECONDS + 1)),
    grant.replace(fragments[3], "*".repeat(22)), grant.replace(fragments[4], "z".repeat(64))]) {
    assert.equal(await redeemMacosInstallGrant(pool, value, T), null);
  }
  assert.equal(reads.lookup, 0);
  assert.throws(() => issueMacosInstallGrant("16", keyA, { now: T, ttlSeconds: MACOS_INSTALL_GRANT_TTL_SECONDS + 1 }));
  assert.throws(() => issueMacosInstallGrant("016", keyA));
  assert.throws(() => issueMacosInstallGrant("9223372036854775808", keyA));
});
