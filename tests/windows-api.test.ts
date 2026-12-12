import test from "node:test";
import assert from "node:assert/strict";
import fastify from "fastify";
import { registerWindowsRoutes } from "../src/windows-api.js";
import { bezWindowsInstallerScript } from "../src/windows-installer.js";
import { MACOS_CONFIG_TOKEN } from "../src/macos-token.js";

const CLIENT_TOKEN = "client-token";

/** A pool that knows one subscription token and nothing else. */
const pool = {
  async query(sql: string, params?: unknown[]) {
    if (sql.includes("from subscription_tokens")) {
      if (params?.[0] !== CLIENT_TOKEN) return { rows: [] };
      return { rows: [{ account_id: "7", client_id: "9", display_name: "Katya", login: "katya", xray_uuid: "uuid", token: CLIENT_TOKEN }] };
    }
    return { rows: [] };
  },
} as never;

test("the Windows bootstrap is served only to a request that presents a token", async () => {
  const app = fastify();
  registerWindowsRoutes(app, { baseUrl: "https://vpn.example.com", pool });

  const anonymous = await app.inject({ method: "GET", url: "/install/bez-windows" });
  assert.equal(anonymous.statusCode, 401);
  assert.equal(anonymous.headers["cache-control"], "no-store");
  assert.ok(!anonymous.body.includes("ConfigToken"));

  const unknown = await app.inject({ method: "GET", url: "/install/bez-windows?token=not-a-token" });
  assert.equal(unknown.statusCode, 401);

  const response = await app.inject({ method: "GET", url: `/install/bez-windows?token=${CLIENT_TOKEN}` });
  assert.equal(response.statusCode, 200);
  assert.equal(response.headers["content-type"], "text/plain; charset=utf-8");
  assert.equal(response.headers["cache-control"], "no-store");
  assert.equal(response.body, bezWindowsInstallerScript("https://vpn.example.com", CLIENT_TOKEN));
  assert.ok(response.body.includes("$BaseUrl = 'https://vpn.example.com'"));
  assert.ok(response.body.includes("function Install-Bez"));
  // The bootstrap carries the token of the client and never the panel one.
  assert.ok(response.body.includes(`$ConfigToken = '${CLIENT_TOKEN}'`));
  assert.ok(!response.body.includes(MACOS_CONFIG_TOKEN));
  await app.close();
});


test("native Windows provisioning returns only credentialed JSON and rejects URL tokens", async () => {
  const app = fastify();
  registerWindowsRoutes(app, {baseUrl: "https://vpn.example.com", pool});
  try {
    assert.equal((await app.inject("/install/bez-windows?format=native")).statusCode, 401);
    assert.equal((await app.inject("/install/bez-windows?format=native&token=" + CLIENT_TOKEN)).statusCode, 401);
    const response = await app.inject({url: "/install/bez-windows?format=native", headers: {authorization: "Bearer " + CLIENT_TOKEN}});
    assert.equal(response.statusCode, 200);
    assert.match(response.headers["content-type"], /application\/json/);
    assert.match(response.headers["cache-control"], /no-store/);
    assert.equal(response.headers["referrer-policy"], "no-referrer");
    const value = response.json();
    assert.equal(value.schema, "bez.native.provision.v1");
    assert.equal(value.baseUrl, "https://vpn.example.com");
    assert.equal(value.configToken, CLIENT_TOKEN);
    assert.equal(typeof value.version, "string");
    assert.deepEqual(Object.keys(value).sort(), ["baseUrl", "configToken", "schema", "version"]);
  } finally { await app.close(); }
});
