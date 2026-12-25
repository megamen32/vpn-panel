// Synthetic database from the Python acceptance fixture only; never deployed.
import assert from "node:assert/strict";
import pg from "pg";
import { listVpnTestRuns,getVpnTestRunEvents,getVpnTestEndpointDetail,vpnTestRunFiltersSchema } from "../src/vpn-test-telemetry.ts";
const config=JSON.parse(process.argv[2]);
assert.ok(config.host.startsWith("/var/tmp/bez-catalog-http-") && config.user==="fixture_telemetry_reader");
const db=new pg.Pool(config);
try {
  const cases=["","client=xray&endpoint=endpoint-1","limit=1&offset=1","limit=1&offset=2",
    "from=2026-01-02T00:00:00Z","status=nonsense","limit=201","client=xray&client=sing-box",
    "from=2026-01-02T00:00Z","limit=0x1","limit=1.2","limit=x","endpoint=","target=a&target=b","from=bad","offset=-1","offset=9007199254740992"];
  const results=[];
  for(const query of cases){
    const object={};
    for(const [key,value] of new URLSearchParams(query)){
      if(!(key in object))object[key]=value;
      else object[key]=[].concat(object[key],value);
    }
    const result=vpnTestRunFiltersSchema.safeParse(object);
    results.push(result.success ? await listVpnTestRuns(db,result.data) : {error:"invalid filters",issues:result.error.issues});
  }
  console.log(JSON.stringify({results,events:{runId:"older",events:await getVpnTestRunEvents(db,"older")},
    summary3:await getVpnTestEndpointDetail(db,"endpoint-live",3),summary30:await getVpnTestEndpointDetail(db,"endpoint-live",30),
    unknownSummary:await getVpnTestEndpointDetail(db,"unknown",3)}));
}finally{await db.end();}
