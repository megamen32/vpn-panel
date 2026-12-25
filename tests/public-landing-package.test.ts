import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { installFixtures, invalidInstallOrigins } from "../rust/bez-panel-server/tests/check-install-parity.mjs";
import { loginAssets, loginFixtures } from "../rust/bez-panel-server/tests/check-login-parity.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
// Captured from the old Fastify string response on dfe0f7a, for two configured origins.
const legacyBodySha256 = "e2aedac8c0eb02a0f5a42ba639763832bb8ad18f44f15090cdab44b8f01c850a";
const packageProbe = String.raw`
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync, renameSync} from "node:fs";
import fastify from "fastify";
import {z} from "zod";
import {loadLoginPresentation, registerPublicInstallRoute, registerPublicLandingRoute} from "./dist/server.js";
const expected = readFileSync("./dist/public-landing.html");
const app = fastify();
await registerPublicLandingRoute(app);
// No asset I/O or dependency on cwd while serving HTTP.
renameSync("./dist/public-landing.html", "./dist/renamed-landing.html");
try {
  for (const host of ["panel-main.invalid", "alternate.invalid:9999"]) {
    const response = await app.inject({method:"GET", url:"/", headers:{host, origin:"https://other.invalid"}});
    assert.equal(response.statusCode, 200);
    assert.equal(response.headers["content-type"], "text/html");
    assert.equal(response.headers["content-length"], String(expected.length));
    assert.equal(createHash("sha256").update(response.rawPayload).digest("hex"), process.argv[1]);
    assert.deepEqual(response.rawPayload, expected);
  }
  const head = await app.inject({method:"HEAD", url:"/"});
  assert.equal(head.statusCode, 200);
  assert.equal(head.headers["content-type"], "text/html");
  assert.equal(head.headers["content-length"], String(expected.length));
  assert.equal(head.rawPayload.length, 0);
} finally {
  await app.close();
}
const [valid, invalid] = JSON.parse(process.argv[2]);
for (const [origin, bytes, sha] of valid) {
  const panel = fastify();
  await registerPublicInstallRoute(panel, origin);
  try {
    const response = await panel.inject({method:"GET", url:"/install", headers:{host:"untrusted.invalid"}});
    assert.equal(response.statusCode, 200);
    assert.equal(response.headers["content-type"], "text/html");
    assert.equal(response.headers["content-length"], String(bytes));
    assert.equal(createHash("sha256").update(response.rawPayload).digest("hex"), sha);
    const head = await panel.inject({method:"HEAD", url:"/install"});
    assert.equal(head.statusCode, 200);
    assert.equal(head.headers["content-length"], String(bytes));
    assert.equal(head.rawPayload.length, 0);
  } finally { await panel.close(); }
}
for (const origin of invalid) {
  const panel = fastify();
  await registerPublicLandingRouteAfterRename(panel);
  await registerPublicInstallRoute(panel, origin);
  try {
    const rejected = await panel.inject({method:"GET", url:"/install"});
    assert.equal(rejected.statusCode, 503);
    assert.equal(rejected.body, "Installation guide unavailable");
    assert.equal((await panel.inject({method:"GET", url:"/"})).statusCode, 200);
  } finally { await panel.close(); }
}
async function registerPublicLandingRouteAfterRename(panel) {
  // Restore only the test package to check that an invalid install URL doesn't affect GET /.
  renameSync("./dist/renamed-landing.html", "./dist/public-landing.html");
  try { await registerPublicLandingRoute(panel); }
  finally { renameSync("./dist/public-landing.html", "./dist/renamed-landing.html"); }
}
const loginPage = await loadLoginPresentation();
const server = readFileSync("./dist/server.js", "utf8");
const panel = fastify();
let state = null;
const credentials = [];
let reads = 0;
function mount(method, route, injected) {
  const start = server.indexOf('app.' + method + '("' + route + '",');
  const end = server.indexOf('\n    });', start);
  assert.ok(start >= 0 && end > start, route);
  new Function("app", ...Object.keys(injected), server.slice(start,end + '\n    });'.length))
    (panel, ...Object.values(injected));
}
const admission = {
  pool: undefined, loginPage,
  accountFromRequest: async () => {
    reads++;
    if (state === "failure") throw new Error("fixture resolver unavailable");
    return state === null ? null : {role: state};
  },
};
mount("get", "/login", admission);
mount("get", "/admin", admission);
for (const kind of ["admin", "user"]) {
  mount("post", "/api/" + kind + "/login", {
    pool: undefined, loginPage, z,
    loginAccount: async (_pool, login, password, requested) => {
      credentials.push([login, password, requested]);
      return null;
    },
    setSessionCookie: () => { throw new Error("must not issue a cookie"); },
  });
}
try {
  for (const [kind, error, bytes, sha] of JSON.parse(process.argv[3])) {
    const method = error ? "POST" : "GET";
    const url = error ? "/api/" + kind + "/login" : kind === "admin" ? "/admin" : "/login";
    const result = await panel.inject({
      method, url, ...(error ? { payload:{ login:"fixture-user", password:"fixture-denied" }} : {}),
    });
    assert.equal(result.statusCode, error ? 401 : 200);
    assert.equal(result.headers["content-type"], "text/html");
    assert.equal(result.headers["content-length"], String(bytes));
    assert.equal(result.headers["set-cookie"], undefined);
    assert.equal(result.headers.location, undefined);
    assert.equal(createHash("sha256").update(result.rawPayload).digest("hex"), sha);
  }
  assert.equal(reads, 2);
  assert.deepEqual(credentials, [["fixture-user", "fixture-denied", "admin"], ["fixture-user", "fixture-denied", "user"]]);
  state = "user";
  const accepted = await panel.inject({method:"GET", url:"/login"});
  assert.equal(accepted.statusCode, 302);
  assert.equal(accepted.headers.location, "/account");
  assert.equal(accepted.body, "");
  state = "admin";
  const adminUserPage = await panel.inject({method:"GET", url:"/login"});
  assert.equal(adminUserPage.statusCode, 200);
  assert.equal(adminUserPage.body, loginPage("user"));
  state = "failure";
  assert.equal((await panel.inject({method:"GET", url:"/login"})).statusCode, 500);
  assert.equal((await panel.inject({method:"POST", url:"/login"})).statusCode, 404);
  assert.equal(reads, 5);
} finally { await panel.close(); }

`;

test("normal compiled package serves canonical Rust public pages outside the checkout", () => {
  const parent = join(root, ".tmp");
  mkdirSync(parent, { recursive: true });
  const stage = mkdtempSync(join(parent, "landing-package-"));
  const packageRoot = mkdtempSync(join(tmpdir(), "bez-landing-http-"));
  try {
    execFileSync(process.execPath, ["scripts/build.mjs", "--outDir", relative(root, join(stage, "dist"))],
      { cwd: root, encoding: "utf8", timeout: 120_000 });
    cpSync(join(stage, "dist"), join(packageRoot, "dist"), { recursive: true });
    assert.deepEqual(readFileSync(join(packageRoot, "dist/public-landing.html")),
      readFileSync(join(root, "rust/bez-panel-server/src/presentation_assets/landing.html")));
    assert.deepEqual(readFileSync(join(packageRoot, "dist/public-install.html")),
      readFileSync(join(root, "rust/bez-panel-server/src/presentation_assets/install.html")));
    for (const [name] of loginAssets) {
      assert.deepEqual(readFileSync(join(packageRoot, "dist/public-" + name + ".html")),
        readFileSync(join(root, "rust/bez-panel-server/src/presentation_assets", name + ".html")));
    }
    // Existing server import-time public policy asset, part of the deployed tree.
    const policy = "deploy/haos/transparent-smart-edge-addon/rootfs/etc/transparent-smart-edge";
    mkdirSync(join(packageRoot, policy), { recursive: true });
    cpSync(join(root, policy, "openai-us-policy.json"), join(packageRoot, policy, "openai-us-policy.json"));
    mkdirSync(join(packageRoot, "deploy/smartdns"), { recursive: true });
    cpSync(join(root, "deploy/smartdns/protected-policy.json"), join(packageRoot, "deploy/smartdns/protected-policy.json"));
    symlinkSync(join(root, "node_modules"), join(packageRoot, "node_modules"), "junction");
    writeFileSync(join(packageRoot, "package.json"), '{"type":"module"}');
    const config = join(packageRoot, "public-fixture.json");
    writeFileSync(config, readFileSync(join(root, "config/infrastructure.example.json")), { mode: 0o600 });
    execFileSync(process.execPath, ["--input-type=module", "-e", packageProbe, legacyBodySha256, JSON.stringify([installFixtures, invalidInstallOrigins]), JSON.stringify(loginFixtures)], {
      cwd: packageRoot,
      env: { PATH: process.env.PATH, VPN_PANEL_INFRA_CONFIG: config },
      encoding: "utf8",
      timeout: 30_000,
    });
  } finally {
    rmSync(stage, { recursive: true, force: true });
    rmSync(packageRoot, { recursive: true, force: true });
  }
});
