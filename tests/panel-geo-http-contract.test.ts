import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { fileURLToPath } from "node:url";
import Fastify from "fastify";
import { registerMacosRoutes, type MacosRouteDependencies } from "../src/macos-api.js";

type GeoCase = {
  method: "GET" | "HEAD";
  path: string;
  status: number;
  cache: string;
  type: string;
  length?: number;
  body: string;
};

test("actual Fastify public geo route matches the shared fixture", async (t) => {
  const cases: GeoCase[] = JSON.parse(await readFile(new URL("./fixtures/panel-geo/contract.json", import.meta.url), "utf8"));
  const app = Fastify();
  t.after(() => app.close());
  registerMacosRoutes(app, {
    baseUrl: "https://panel.fixture.invalid",
    geoDir: fileURLToPath(new URL("./fixtures/panel-geo/assets/", import.meta.url)),
    pool: {} as MacosRouteDependencies["pool"],
    secure: {} as MacosRouteDependencies["secure"],
  });

  for (const entry of cases) {
    const response = await app.inject({ method: entry.method, url: entry.path });
    const label = entry.method + " " + entry.path;
    assert.equal(response.statusCode, entry.status, label);
    assert.equal(response.headers["cache-control"], entry.cache, label);
    assert.equal(response.headers["content-type"], entry.type, label);
    if (entry.length !== undefined) {
      assert.equal(response.headers["content-length"], String(entry.length), label);
    }
    assert.equal(response.body, entry.body, label);
  }
});
