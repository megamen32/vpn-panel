import assert from "node:assert/strict";
import {existsSync, lstatSync, realpathSync} from "node:fs";
import {basename, dirname, join} from "node:path";
import pg from "pg";
import {getVpnTestEndpointDetail} from "../../../../../src/vpn-test-telemetry.ts";

const root = realpathSync(process.argv[2]);
assert.equal(dirname(root), "/tmp");
assert.match(basename(root), /^bezvpn-rank-pg\./);
assert.ok(existsSync(join(root, ".bezvpn-disposable-rank-pg")));
const socket = join(root, "s");
assert.ok(lstatSync(join(socket, ".s.PGSQL.55443")).isSocket());
const pool = new pg.Pool({host:socket, port:55443, user:"rank_fixture_reader", database:"postgres",
  max:2, connectionTimeoutMillis:2500, ssl:false});
try {
  assert.equal((await pool.query("show listen_addresses")).rows[0].listen_addresses, "");
  assert.equal((await pool.query("show default_transaction_read_only")).rows[0].default_transaction_read_only, "on");
  const reports = await Promise.all(["quality-fixture","quality-missing"].map(id=>getVpnTestEndpointDetail(pool,id,3)));
  const cases = [null,"external-mac","external-wireless-android","lan-server44"].map(target=>{
    const rows = reports.map(({endpointId,summary,matrix})=>{
      const measurement = target ? matrix.find(row=>row.targetId===target && row.client==="xray") : summary;
      return {
        endpointId, observations:measurement?.effectiveObservations ?? 0,
        reliability:measurement?.effectiveObservations ? 100*measurement.passed/measurement.effectiveObservations : null,
        latencyMs:measurement?.stages.find(stage=>stage.stageId==="telegram")?.medianMs ?? null,
        mbps:measurement?.stages.find(stage=>stage.stageId==="throughput")?.medianMbps ?? null,
        source:target==="external-mac" ? "Mac" : target==="external-wireless-android" ? "Android" : target==="lan-server44" ? "LAN" : "Все сети",
      };
    });
    return {target,rows};
  });
  assert.equal(cases[1].rows[0].latencyMs,17,"select first matching xray after legacy ORDER BY");
  await assert.rejects(getVpnTestEndpointDetail(pool,"quality-other",3));
  console.log(JSON.stringify({cases},null,2));
} finally { await pool.end(); }
