import assert from "node:assert/strict";
import pg from "pg";
import {setUserEndpointScope,setUserRoutingEnabled} from "../src/repository.ts";
const config=JSON.parse(process.argv[2]);
assert.ok(config.host.startsWith("/var/tmp/bez-catalog-http-") && config.user==="fixture_owner");
const db=new pg.Pool(config);
try {
  await setUserEndpointScope(db,"21","all");
  await setUserRoutingEnabled(db,"21",false);
  await setUserEndpointScope(db,"21","working");
  const account=(await db.query("select endpoint_scope,routing_enabled from accounts where id=21")).rows[0];
  const profiles=(await db.query("select endpoint_id from client_profiles where client_id=211 order by endpoint_id")).rows.map(r=>r.endpoint_id);
  console.log(JSON.stringify({scope:account.endpoint_scope,routing:account.routing_enabled,profiles}));
}finally{await db.end();}
