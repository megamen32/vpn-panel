// A PostgreSQL of its own for one test. It never reads DATABASE_URL.
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { once } from "node:events";
import { join } from "node:path";
import net from "node:net";
import pg from "pg";

const bin = process.env.BEZ_TEST_POSTGRES_BIN || "/usr/lib/postgresql/18/bin";
export const postgresAvailable = process.platform !== "win32" && ["initdb", "postgres"].every(name => existsSync(join(bin, name)));

async function unusedPort(): Promise<number> {
  const server = net.createServer().listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as net.AddressInfo;
  await new Promise(resolve => server.close(resolve));
  return port;
}

export async function withPostgres(use: (pool: pg.Pool) => Promise<void>): Promise<void> {
  const root = join(process.cwd(), ".tmp");
  mkdirSync(root, { recursive: true });
  const directory = mkdtempSync(join(root, "postgres-")), data = join(directory, "data");
  const init = spawnSync(join(bin, "initdb"), ["-D", data, "-U", "bez_fixture", "-A", "trust", "--no-locale", "--encoding=UTF8"], { encoding: "utf8", timeout: 15000 });
  if (init.status !== 0) throw new Error(init.stderr);
  const port = await unusedPort();
  const server = spawn(join(bin, "postgres"), ["-D", data, "-h", "127.0.0.1", "-p", String(port), "-c", "unix_socket_directories=", "-c", "shared_buffers=16MB", "-c", "fsync=off"], { stdio: "ignore" });
  const ended = once(server, "exit");
  const pool = new pg.Pool({ host: "127.0.0.1", port, user: "bez_fixture", database: "postgres", max: 4, connectionTimeoutMillis: 500 });
  pool.on("error", () => undefined);
  try {
    for (let left = 80; ; left--) {
      try { await pool.query("select 1"); break; } catch (error) { if (!left) throw error; await new Promise(resolve => setTimeout(resolve, 50)); }
    }
    await use(pool);
  } finally {
    await pool.end().catch(() => undefined);
    server.kill("SIGTERM");
    await ended;
    rmSync(directory, { recursive: true, force: true });
  }
}
