import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { join } from "node:path";
import net from "node:net";
import { randomInt } from "node:crypto";
import { createInterface } from "node:readline";
import pg from "pg";

const bin = process.env.BEZ_TEST_POSTGRES_BIN || "/usr/lib/postgresql/18/bin";
const available = process.platform !== "win32" && existsSync(join(bin, "initdb")) && existsSync(join(bin, "postgres"));

async function unusedPort(): Promise<number> {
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

async function stop(child: ChildProcess | undefined): Promise<void> {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  const ended = once(child, "exit");
  child.kill("SIGTERM");
  const timeout = setTimeout(() => child.kill("SIGKILL"), 5000);
  timeout.unref();
  try { await ended; } finally { clearTimeout(timeout); }
}

// The Rust-only public tree no longer ships the Node pool or its child fixture.
const skip = !existsSync("src/db.ts") ? "Legacy Node panel is not in this checkout" : !available;
test("panel pool survives a terminated idle PostgreSQL connection and serves the next query", { skip, timeout: 60000 }, async () => {
  // Never consumes DATABASE_URL or connects to the shared cluster.
  const root = join(process.cwd(), ".tmp");
  mkdirSync(root, { recursive: true });
  const directory = mkdtempSync(join(root, "pool-error-pg-"));
  let server: ChildProcess | undefined;
  let child: ChildProcess | undefined;
  const admin = { pool: undefined as pg.Pool | undefined };
  try {
    const data = join(directory, "data");
    const init = spawnSync(join(bin, "initdb"), ["-D", data, "-U", "bez_fixture", "-A", "trust", "--no-locale", "--encoding=UTF8"], { encoding: "utf8", timeout: 15000 });
    assert.equal(init.status, 0, init.stderr);
    const port = await unusedPort();
    server = spawn(join(bin, "postgres"), ["-D", data, "-h", "127.0.0.1", "-p", String(port), "-c", "unix_socket_directories=", "-c", "max_connections=8", "-c", "shared_buffers=16MB", "-c", "fsync=off"], { stdio: ["ignore", "ignore", "pipe"] });
    let log = "";
    server.stderr!.on("data", (value) => { log = (log + String(value)).slice(-8000); });
    admin.pool = new pg.Pool({ host: "127.0.0.1", port, user: "bez_fixture", database: "postgres", max: 1, connectionTimeoutMillis: 500 });
    admin.pool.on("error", () => undefined);
    let ready = false;
    for (let i = 0; i < 80; i++) {
      try { await admin.pool.query("select 1"); ready = true; break; } catch { if (server.exitCode !== null) break; await new Promise((resolve) => setTimeout(resolve, 50)); }
    }
    assert.ok(ready, log);

    child = spawn(process.execPath, ["--import", "tsx", join("tests", "fixtures", "db-pool-idle-error-child.ts")], {
      env: { ...process.env, FIXTURE_DATABASE_URL: `postgres://bez_fixture@127.0.0.1:${port}/postgres` },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stderr = "";
    child.stderr!.on("data", (value) => { stderr = (stderr + String(value)).slice(-8000); });
    const lines = createInterface({ input: child.stdout! })[Symbol.asyncIterator]();
    const firstLine = await lines.next();
    assert.equal(firstLine.done, false, stderr);
    const { pid } = JSON.parse(String(firstLine.value)) as { pid: number };

    // Same server-side termination the production pool saw (57P01/08P01).
    const terminated = await admin.pool.query<{ ok: boolean }>("select pg_terminate_backend($1) as ok", [pid]);
    assert.equal(terminated.rows[0].ok, true);
    await new Promise((resolve) => setTimeout(resolve, 1500));
    assert.equal(child.exitCode, null, "panel process must stay alive after its idle connection is terminated: " + stderr);
    assert.match(stderr, /PostgreSQL pool client error/);

    child.stdin!.write("next\n");
    const secondLine = await lines.next();
    assert.equal(secondLine.done, false, stderr);
    assert.deepEqual(JSON.parse(String(secondLine.value)), { second: 2 });
    const [code] = await once(child, "exit");
    assert.equal(code, 0, stderr);
  } finally {
    await stop(child);
    await admin.pool?.end().catch(() => undefined);
    await stop(server);
    rmSync(directory, { recursive: true, force: true });
  }
});
