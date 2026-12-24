// In-process fixture only: never imports the server/SSH modules or talks to a router.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { createRequire, stripTypeScriptTypes } from "node:module";

const htmlSrc = new URL("../../../src/html.ts", import.meta.url);
const desyncSrc = new URL("../../../src/router-desync.ts", import.meta.url);
const asset = name => new URL("../src/presentation_assets/" + name + ".html", import.meta.url);
const adminBody = "__BEZ_ADMIN_BODY_697E__";
const active = "__BEZ_ADMIN_ACTIVE_697E__";
const errorMarker = "__BEZ_DESYNC_ERROR_697E__";

const [html, desync] = await Promise.all([readFile(htmlSrc, "utf8"), readFile(desyncSrc, "utf8")]);
const start = desync.indexOf("export function routerDesyncPage(");
const end = desync.indexOf("\n\n  const plan = status.plan;", start);
assert.ok(start >= 0 && end > start);
const unavailable = desync.slice(start, end) + "\n  throw new Error('not an unavailable fixture');\n}";
const layoutStart = html.indexOf("export function page(");
assert.ok(layoutStart > 0);
const pureModule = async source => import("data:text/javascript;base64," +
    Buffer.from(stripTypeScriptTypes(source)).toString("base64"));
const legacy = await pureModule(html + "\n" + unavailable);
const capture = await pureModule(html.slice(0, layoutStart) + "\n" + unavailable
  .replace('adminLayout(\n        "/admin/router/desync",', "captureBody(") +
  "\nconst page = (_title, body) => body;\nconst captureBody = body => body;");
const shell = legacy.adminLayout("__unknown__", adminBody)
  .replace("\n    \n", "\n__BEZ_ADMIN_PAD_697E__\n").replaceAll(
  'class="sidebar-link "', 'class="sidebar-link ' + active + '"',
);
assert.equal(shell.split(adminBody).length, 2);
assert.equal(shell.split(active).length, 9);
const body = capture.routerDesyncPage({ reachable: false, error: errorMarker });
assert.equal(body.split(errorMarker).length, 2);

const executable = process.argv[2];
if (executable === "--refresh-snapshot") {
  await Promise.all([writeFile(asset("admin-layout"), shell), writeFile(asset("router-desync-unavailable"), body)]);
} else {
  assert.equal(await readFile(asset("admin-layout"), "utf8"), shell);
  assert.equal(await readFile(asset("router-desync-unavailable"), "utf8"), body);
  if (executable) {
    const run = (...args) => execFileSync(executable, args, { encoding: "utf8" });
    for (const path of ["/admin", "/admin/tests", "/admin/vps", "/admin/devices", "/admin/network",
      "/admin/smart-dns", "/admin/router/desync", "/install", "unknown-route"]) {
      assert.equal(run("sidebar", path), legacy.adminLayout(path, "<p>fixture</p>"));
    }

    // Same Fastify GET response boundary as src/server.ts, but fixture status
    // models a request that has already passed auth; no real auth is exercised.
    const app = createRequire(import.meta.url)("fastify")({ logger: false });
    app.get("/admin/router/desync", (req, reply) => reply.type("text/html").send(
      legacy.routerDesyncPage({ reachable: false, error: req.query.error }),
    ));
    try {
      for (const error of [undefined, "", " ", "No route", "A < B & \"C\" 'D' > E __BEZ_ADMIN_BODY_697E__"]) {
        const path = "/admin/router/desync" +
          (error === undefined ? "" : "?error=" + encodeURIComponent(error));
        const res = await app.inject({ method: "GET", url: path });
        assert.equal(res.statusCode, 200);
        assert.equal(res.headers["content-type"], "text/html");
        assert.equal(res.body, run("unavailable", ...(error === undefined ? [] : [error])));
      }
    } finally { await app.close(); }
    console.log("Admin sidebar 8/8 and Fastify GET unavailable 5/5 byte-exact.");
  }
}
