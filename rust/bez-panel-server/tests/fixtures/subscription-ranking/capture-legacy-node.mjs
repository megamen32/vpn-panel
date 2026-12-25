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
const { endpointsForClient } = await import("../../../../../src/subscriptions.ts");
const pool = new pg.Pool({
  host: socket, port: 55443, user: "rank_fixture_reader", database: "postgres",
  max: 2, connectionTimeoutMillis: 2500, ssl: false,
});
const frozenNow = 1775304000001;
const previous = Date.now;
try {
  assert.equal((await pool.query("show listen_addresses")).rows[0].listen_addresses, "");
  assert.equal((await pool.query("show default_transaction_read_only")).rows[0].default_transaction_read_only, "on");
  Date.now = () => frozenNow;
  const cases = [];
  for (const id of ["9007199254740993", "9007199254740992", "9007199254740991", "9007199254740990"]) {
    const all = (await endpointsForClient(pool, id, "all")).map(row => row.id);
    const working = (await endpointsForClient(pool, id, "working")).map(row => row.id);
    cases.push({ id, all, working });
  }
  const icu = new Intl.Collator();
  assert.equal(icu.resolvedOptions().locale, "en-US");
  const ordered = [...new Set(cases.flatMap(x => x.all))].sort(icu.compare);
  const weights = {};
  let tier = 0;
  ordered.forEach((id, i) => {
    if (i && icu.compare(ordered[i - 1], id) !== 0) tier++;
    weights[id] = tier;
  });
  const date = (await pool.query("select checked_at from endpoint_health where endpoint_id = 'boundary'")).rows[0].checked_at;
  assert.ok(date instanceof Date);
  assert.notEqual(date.getTime(), Date.parse(date));
  console.log(JSON.stringify({locale:icu.resolvedOptions().locale, frozenNow,
    raw_boundary_ms:date.getTime(), parsed_boundary_ms:Date.parse(date), weights,cases}, null, 2));
} finally {
  Date.now = previous;
  await pool.end();
}
