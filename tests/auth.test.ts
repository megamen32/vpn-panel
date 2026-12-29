import test from "node:test";
import assert from "node:assert/strict";
import { accountForLogin } from "../src/auth.js";

test("accountForLogin resolves the fixed enabled profile without a password", async () => {
  const pool = {
    async query() {
      return { rows: [{ id: "7", login: "bootstrap", display_name: "Masha", password_hash: "not-used", role: "user", enabled: true }] };
    },
  } as never;

  const account = await accountForLogin(pool, "bootstrap", "user");
  assert.equal(account?.login, "bootstrap");
});
