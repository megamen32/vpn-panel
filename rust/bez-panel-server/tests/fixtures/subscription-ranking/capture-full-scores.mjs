// Optional capture only while the original TypeScript source is still present.
import assert from "node:assert/strict";
import {existsSync, lstatSync, realpathSync} from "node:fs";
import {basename, dirname, join} from "node:path";
import {fileURLToPath} from "node:url";
import pg from "pg";

const root = realpathSync(process.argv[2]);
assert.equal(dirname(root), "/tmp");
assert.match(basename(root), /^bezvpn-rank-pg\./);
assert.ok(existsSync(join(root, ".bezvpn-disposable-rank-pg")));
const socket = join(root, "s");
assert.ok(lstatSync(join(socket, ".s.PGSQL.55443")).isSocket());
process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(new URL("../../../../../config/infrastructure.example.json", import.meta.url));
delete process.env.VPN_PANEL_ENDPOINT_SCORE_PLANNER;
const { getVpnTestEndpointScores } = await import("../../../../../src/vpn-test-telemetry.ts");
const pool = new pg.Pool({
  host: socket, port: 55443, user: "rank_fixture_reader", database: "postgres",
  max: 2, connectionTimeoutMillis: 2500, ssl: false,
});
try {
  assert.equal((await pool.query("show listen_addresses")).rows[0].listen_addresses, "");
  assert.equal((await pool.query("show default_transaction_read_only")).rows[0].default_transaction_read_only, "on");
  console.log(JSON.stringify(await getVpnTestEndpointScores(pool), null, 2));
} finally {
  await pool.end();
}
