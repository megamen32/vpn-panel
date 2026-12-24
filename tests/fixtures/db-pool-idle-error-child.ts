// Child process for tests/db-pool-idle-error.test.ts: keeps an idle pooled
// connection, then reports whether the pool survives its server-side termination.
import { createPool } from "../../src/db.js";

const pool = createPool({ databaseUrl: process.env.FIXTURE_DATABASE_URL ?? "" });
const first = await pool.query<{ pid: number }>("select pg_backend_pid() as pid");
process.stdout.write(JSON.stringify({ pid: first.rows[0].pid }) + "\n");
process.stdin.once("data", () => {
  pool.query<{ value: number }>("select 2 as value").then(
    async (result) => {
      process.stdout.write(JSON.stringify({ second: result.rows[0].value }) + "\n");
      await pool.end();
      process.exit(0);
    },
    (error: unknown) => {
      process.stdout.write(JSON.stringify({ secondError: String(error) }) + "\n");
      process.exit(3);
    },
  );
});
