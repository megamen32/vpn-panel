import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { join } from "node:path";
import net from "node:net";
import { randomInt } from "node:crypto";
import pg from "pg";
import { runMigrations } from "../src/migrations.js";
import { grantAllEndpointsToAllUsers, grantWorkingEndpointsToAllUsers, setUserEndpointScope } from "../src/repository.js";
import { scopeActor } from "../src/endpoint-scope-audit.js";

const bin = process.env.BEZ_TEST_POSTGRES_BIN || "/usr/lib/postgresql/18/bin";
const available = process.platform !== "win32" && existsSync(join(bin, "initdb")) && existsSync(join(bin, "postgres"));

async function unusedPort() {
  for (let attempt = 0; attempt < 40; attempt++) {
    const server = net.createServer();
    const port = randomInt(18101, 65000);
    try {
      server.listen(port, "127.0.0.1");
      await once(server, "listening");
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
      return port;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EADDRINUSE") throw error;
    }
  }
  throw new Error("No isolated PostgreSQL port available");
}

test("every endpoint_scope change is recorded with who, when, from where and how many", { skip: !available, timeout: 45000 }, async () => {
  // Never consumes DATABASE_URL or connects to the shared cluster.
  const root = join(process.cwd(), ".tmp");
  mkdirSync(root, { recursive: true });
  const directory = mkdtempSync(join(root, "scope-audit-pg-"));
  let server: ChildProcess | undefined;
  let pool: pg.Pool | undefined;
  try {
    const data = join(directory, "data");
    const init = spawnSync(join(bin, "initdb"), ["-D", data, "-U", "bez_fixture", "-A", "trust", "--no-locale", "--encoding=UTF8"], { encoding: "utf8", timeout: 15000 });
    assert.equal(init.status, 0, init.stderr);
    const port = await unusedPort();
    server = spawn(join(bin, "postgres"), ["-D", data, "-h", "127.0.0.1", "-p", String(port), "-c", "unix_socket_directories=", "-c", "max_connections=8", "-c", "shared_buffers=16MB", "-c", "fsync=off"], { stdio: ["ignore", "ignore", "pipe"] });
    let log = "";
    server.stderr!.on("data", (value) => { log = (log + String(value)).slice(-8000); });
    pool = new pg.Pool({ host: "127.0.0.1", port, user: "bez_fixture", database: "postgres", max: 3, connectionTimeoutMillis: 500, application_name: "vpn-panel-ts" });
    let ready = false;
    for (let i = 0; i < 80; i++) {
      try { await pool.query("select 1"); ready = true; break; } catch { if (server.exitCode !== null) break; await new Promise((resolve) => setTimeout(resolve, 50)); }
    }
    assert.ok(ready, log);
    await runMigrations(pool);
    await runMigrations(pool); // startup runs it again; the trigger must stay single
    await pool.query(`
      insert into accounts(id,login,display_name,password_hash,role) values
        (101,'fixture-admin','Fixture Admin','unused','admin'),
        (102,'fixture-one','One','unused','user'),
        (103,'fixture-two','Two','unused','user');
    `);
    const events = async () => (await pool!.query("select application, actor, accounts, account_ids::text[] ids, from_scopes, to_scopes from endpoint_scope_events order by id")).rows;

    await grantWorkingEndpointsToAllUsers(pool, scopeActor("fixture-admin", "203.0.113.7", "Firefox"));
    await setUserEndpointScope(pool, "102", "all", scopeActor("fixture-admin", "203.0.113.7", undefined));
    await grantAllEndpointsToAllUsers(pool);
    // A change outside the panel, as on 23 Dec: still recorded, without an actor.
    const outside = new pg.Client({ host: "127.0.0.1", port, user: "bez_fixture", database: "postgres", application_name: "some-script" });
    await outside.connect();
    await outside.query("update accounts set endpoint_scope='working' where role='user'");
    // Edits that leave the scope alone add nothing.
    await outside.query("update accounts set display_name=display_name||'!' where role='user'");
    await outside.end();

    const rows = await events();
    assert.equal(rows.length, 4, JSON.stringify(rows));
    assert.deepEqual(rows[0], { application: "vpn-panel-ts", actor: "admin:fixture-admin ip:203.0.113.7 ua:Firefox", accounts: 2, ids: ["102", "103"], from_scopes: ["all"], to_scopes: ["working"] });
    assert.deepEqual(rows[1], { application: "vpn-panel-ts", actor: "admin:fixture-admin ip:203.0.113.7 ua:-", accounts: 1, ids: ["102"], from_scopes: ["working"], to_scopes: ["all"] });
    assert.deepEqual(rows[2], { application: "vpn-panel-ts", actor: null, accounts: 1, ids: ["103"], from_scopes: ["working"], to_scopes: ["all"] });
    assert.deepEqual(rows[3], { application: "some-script", actor: null, accounts: 2, ids: ["102", "103"], from_scopes: ["all"], to_scopes: ["working"] });
    const meta = (await pool.query("select db_user, client_addr is not null addr, changed_at <= now() at_ok from endpoint_scope_events")).rows;
    assert.ok(meta.every((row) => row.db_user === "bez_fixture" && row.addr && row.at_ok));
    // The actor setting is local to its transaction and does not leak.
    assert.equal((await pool.query("select current_setting('bez.scope_actor', true) v")).rows[0].v || null, null);
  } finally {
    await pool?.end().catch(() => {});
    if (server && server.exitCode === null) {
      const ended = once(server, "exit");
      server.kill("SIGTERM");
      await ended;
    }
    rmSync(directory, { recursive: true, force: true });
  }
});
