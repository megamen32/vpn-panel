/** Acceptance helper: invoke the actual legacy writer in an independent process. */
import {saveServiceCatalog} from "../src/service-catalog.js";
async function probe(){
 if(process.argv[2]==="seed"){
  const saved=await saveServiceCatalog({schemaVersion:2,updatedAt:"2026-01-01T00:00:00.000Z",description:"legacy fixture",
    services:[{id:"fixture",label:"Fixture",enabled:true,probeUrl:"https://example.test/health",workIn:"both",
      domains:[{match:"exact",value:"example.test"}],routeTo:{kind:"direct"}}]});
  process.stdout.write(JSON.stringify(saved));return;
 }
 try{
  await saveServiceCatalog({schemaVersion:2,updatedAt:"2026-01-01T00:00:00.000Z",description:"legacy stale",services:[]});
 }catch(error){
  if(error instanceof Error && error.message==="native catalog owner fence is active"){
   process.stdout.write("legacy-write-denied\n");return;
  }
  throw error;
 }
 throw new Error("legacy writer unexpectedly succeeded");
}
probe().catch(error=>{console.error(error);process.exitCode=1;});
