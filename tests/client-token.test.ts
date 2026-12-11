import test from "node:test";
import assert from "node:assert/strict";
import { bearerToken, clientTokenValid, sameToken } from "../src/client-token.js";
import { MACOS_CONFIG_TOKEN } from "../src/macos-token.js";

test("a bearer header is read case-insensitively and only with the Bearer scheme", () => {
  assert.equal(bearerToken({ authorization: "Bearer abc" }), "abc");
  assert.equal(bearerToken({ authorization: "bearer abc" }), "abc");
  assert.equal(bearerToken({ authorization: "Basic abc" }), null);
  assert.equal(bearerToken({}), null);
});

test("tokens are compared by value and by length", () => {
  assert.equal(sameToken("abc", "abc"), true);
  assert.equal(sameToken("abc", "abd"), false);
  assert.equal(sameToken("abc", "abcd"), false);
  assert.equal(sameToken("", "abc"), false);
});

test("the capability token is a credential on its own and needs no database", async () => {
  const pool = {
    async query() { throw new Error("the capability token must not reach the database"); },
  } as never;
  assert.equal(await clientTokenValid(pool, MACOS_CONFIG_TOKEN), true);
  assert.equal(await clientTokenValid(pool, ""), false);
});

test("a subscription token is a credential only while it resolves to a client", async () => {
  const pool = {
    async query(sql: string, params?: unknown[]) {
      if (sql.includes("from subscription_tokens")) {
        if (params?.[0] !== "live-token") return { rows: [] };
        return { rows: [{ account_id: "1", client_id: "2", display_name: "Katya", login: "katya", xray_uuid: "uuid", token: "live-token" }] };
      }
      return { rows: [] };
    },
  } as never;
  assert.equal(await clientTokenValid(pool, "live-token"), true);
  assert.equal(await clientTokenValid(pool, "dead-token"), false);
});
