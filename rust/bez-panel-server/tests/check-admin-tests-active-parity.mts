import {readFile,writeFile} from "node:fs/promises";
import {testsPage} from "../../../src/pages.ts";
process.env.TZ="UTC";
const base=JSON.parse(await readFile(new URL("./admin-tests-native-contract.json",import.meta.url),"utf8"));
const lines=[],ids=new Map();
const pack=(html)=>(html.match(/[^\n]*\n|[^\n]+$/g)??[]).map(line=>{if(!ids.has(line)){ids.set(line,lines.length);lines.push(line)}return ids.get(line)});
const cases=base.cases.map((c,i)=>{
 Date.now=()=>c.input.now_ms;
 const health=c.input.health.map(h=>({...h,checked_at:h.checked_at_ms==null?null:new Date(h.checked_at_ms).toISOString(),latency_ms:null,speed_mbps:null,sites:h.failed_labels.map(label=>({label,ok:false,code:"fixture-check"}))}));
 const endpoints=c.input.endpoints;
 const httpChecks=i===0?[]:[{id:"telegram",label:"Telegram & <check>",url:"https://target.invalid/check?a=1&b=2",group:"gate",enabled:false},{id:"reddit",label:"Reddit",url:"https://target.invalid/reddit",group:"world",enabled:false}];
 const testTargets=i===0?[]:[{id:"fixture-runner",label:"Synthetic & runner",runner:"ssh",sshHost:"fixture.invalid",sshPort:22,mode:"docker",engine:"xray"},{id:"fixture-android",label:"Android <test>",runner:"android-adb",sshHost:"fixture.invalid",sshPort:22,mode:"android",engine:"xray",enabled:false}];
 const scores=i===0?[]:[{endpointId:"fixture-a",score:90.25,passed:20,effectiveObservations:22,endpointFailures:2,runnerErrors:3,telegramMedianMs:250,telegramP95Ms:300},{endpointId:"fixture-failed",score:45.75,passed:15,effectiveObservations:33,endpointFailures:18,runnerErrors:0,telegramMedianMs:1000,telegramP95Ms:1000},{endpointId:"fixture-ok",score:89.5,passed:19,effectiveObservations:20,endpointFailures:1,runnerErrors:0,telegramMedianMs:240,telegramP95Ms:300},{endpointId:"fixture-z",score:99,passed:1,effectiveObservations:1,endpointFailures:0,runnerErrors:10,telegramMedianMs:null,telegramP95Ms:null},{endpointId:"fixture-last",score:null,passed:0,effectiveObservations:0,endpointFailures:0,runnerErrors:2,telegramMedianMs:null,telegramP95Ms:null}];
 const display=(value:string|null)=>value?new Date(value).toLocaleString("en-GB",{dateStyle:"short",timeStyle:"short"}):null;
 const matrix=c.matrix.map(row=>({...row,checked_at_display:display(health.find(h=>h.endpoint_id===row.id)?.checked_at??null)}));
 const latest=health.map(h=>h.checked_at).filter(Boolean).sort().at(-1)??null;
 return {...c,matrix,latest_check_display:display(latest),plan:{httpChecks,testTargets},scores,expected:pack(testsPage({endpoints,health,httpChecks,testTargets,scores}))};
});
await writeFile(new URL("./admin-tests-active-contract.json",import.meta.url),JSON.stringify({lines,cases})+"\n");
