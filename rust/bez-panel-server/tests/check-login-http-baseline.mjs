// Invoke the exact GET /login Fastify callback with a synthetic resolved account.
// The actual account resolver is not executed and no credentials are supplied.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";

const require = process.env.VPN_PANEL_TEST_PACKAGE
  ? createRequire(process.env.VPN_PANEL_TEST_PACKAGE)
  : createRequire(import.meta.url);
const fastify = require("fastify");

const read = (path) => readFile(new URL("../../../src/" + path, import.meta.url), "utf8");
const server = await read("server.ts");
function exactFunction(source, start, end) {
  const beginning = source.indexOf(start);
  assert.notEqual(beginning, -1, start);
  const boundary = end === null ? source.length : source.indexOf(end, beginning + start.length);
  assert.notEqual(boundary, -1, end);
  return source.slice(beginning, boundary).trim();
}
// The packaged HTTP test checks real login HTML bytes separately. This fixture
// isolates the unchanged trusted resolver/redirect and framework semantics.
const loginPage = kind => "<p>resolved presentation: " + kind + "</p>";
const route = exactFunction(server, '  app.get("/login",', '  app.get("/account",');
const register = new Function("app", "pool", "accountFromRequest", "loginPage", route);
for (const [label, role, expected] of [
  ["anonymous", null, 200],
  ["user", "user", 302],
  ["admin", "admin", 200],
  ["lookup error", null, 500],
]) {
  const app = fastify({ logger: false });
  try {
    let lookups = 0;
    register(app, undefined, async () => {
      lookups++;
      if (label === "lookup error") throw new Error("fixture lookup failed");
      return role === null ? null : { role };
    }, loginPage);
    const result = await app.inject({ method: "GET", url: "/login" });
    assert.equal(result.statusCode, expected);
    assert.equal(lookups, 1);
    if (expected === 200) {
      assert.equal(result.headers["content-type"], "text/html");
      assert.equal(result.payload, loginPage("user"));
    } else if (expected === 302) {
      assert.equal(result.headers.location, "/account");
      assert.equal(result.payload, "");
    } else {
      assert.equal(result.json().statusCode, 500);
    }
    const post = await app.inject({ method: "POST", url: "/login" });
    assert.equal(post.statusCode, 404);
    assert.equal(lookups, 1);
    console.log("PASS exact Fastify login " + label);
  } finally {
    await app.close();
  }
}
