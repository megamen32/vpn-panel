import {readFile} from "node:fs/promises";
import pg from "pg";
import {getEndpointHealth,listEndpoints} from "../src/repository.js";
import {getVpnTestEndpointScores} from "../src/vpn-test-telemetry.js";
import {setVpnTestTargetEnabled} from "../src/vpn-test-targets.js";
import {testsPage} from "../src/pages.js";
process.env.TZ="UTC";
const [root,port,action,id,enabled]=process.argv.slice(2);
if(action==="toggle"){
 const result=await setVpnTestTargetEnabled(id,enabled==="true",root+"/test-plan.json");
 process.stdout.write(JSON.stringify(result));
 process.exit(0);
}
const pool=new pg.Pool({host:root+"/socket",port:Number(port),user:"fixture_owner",database:"postgres"});
try{
 const endpoints=await listEndpoints(pool);
 const health=await getEndpointHealth(pool);
 const scores=await getVpnTestEndpointScores(pool);
 const {httpChecks,testTargets}=JSON.parse(await readFile(root+"/test-plan.json","utf8"));
 process.stdout.write(testsPage({endpoints,health,scores,httpChecks,testTargets}));
}finally{await pool.end()}
