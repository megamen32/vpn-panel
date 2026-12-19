import {spawnSync} from "node:child_process";
import assert from "node:assert/strict";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";

const scope = "198.18.254.249"; // dedicated synthetic IPv4 benchmark address, no probe traffic
const scopeInterface = "lo0";
const scopeGateway = "127.0.0.1"; // explicitly requested, unlike a platform-specific -interface encoding

export function exactHostRoute(table,destination) {
  const rows=table.split("\n").map(line=>line.trim().split(/\s+/))
    .filter(([prefix])=>prefix===destination||prefix===destination+"/32");
  if (rows.length===0) return {state:"absent"};
  if (rows.length!==1) return {state:"unknown"};
  const [prefix,gateway,flags,iface]=rows[0];
  if (!gateway||!flags||!iface) return {state:"unknown"};
  return {state:"present",prefix,gateway,flags,iface};
}
export function isConfirmedAbsent(row) { return row?.state==="absent"; }
export function mayRestoreAbsent(owned,current) {
  return owned?.state==="present" && current?.state==="present" &&
    owned.iface===scopeInterface && owned.gateway===scopeGateway && owned.flags.includes("H") && owned.flags.includes("G") &&
    ["prefix","gateway","flags","iface"].every(key=>current[key]===owned[key]);
}

export function describeRoute(row) {
  if(row?.state!=="present") return {state:row?.state==="absent"?"absent":"unknown"};
  const gateway=/^link#\d+$/.test(row.gateway)?"link":row.gateway==="127.0.0.1"?"loopback":"other";
  return {state:row.state,interface:row.iface===scopeInterface?"loopback":"not-loopback",gateway,
    flags:/^[A-Za-z0-9]{1,14}$/.test(row.flags)?row.flags:"unrecognized"};
}

function run(binary,args) {
  const r=spawnSync(binary,args,{encoding:"utf8",timeout:4000,maxBuffer:160*1024,
    env:{PATH:"/usr/bin:/bin:/usr/sbin:/sbin",LC_ALL:"C"}});
  if (r.error||r.status!==0) throw Error("owned route command failed: "+binary+" "+args.slice(0,2).join(" ")+" (status "+r.status+")");
  return r.stdout;
}
function table() {
  const output=run("/usr/sbin/netstat",["-rn","-f","inet"]);
  assert.match(output,/^Destination\s+Gateway\s+Flags\s+Netif/m,"must have complete native route table output");
  return output;
}
function defaultRoute(output) {
  const row=output.split("\n").map(line=>line.trim()).filter(line=>line.startsWith("default "));
  assert.ok(row.length>0,"default route evidence unavailable");
  return row.sort();
}
function fixture() {
  if(process.platform!=="darwin"||process.env.GITHUB_ACTIONS!=="true"||process.env.RUNNER_ENVIRONMENT!=="github-hosted"||
     process.env.GITHUB_REF!=="refs/heads/acceptance/macos-owned-network-restore") throw Error("disposable hosted native fixture only");
  const baseline=table();
  const before=exactHostRoute(baseline,scope), defaults=defaultRoute(baseline);
  assert.ok(isConfirmedAbsent(before),"foreign exact host route or uncertain baseline; no writes");
  let owned;
  try {
    run("/usr/bin/sudo",["-n","/sbin/route","-n","add","-host",scope,scopeGateway]);
    const current=table();
    owned=exactHostRoute(current,scope);
    assert.ok(mayRestoreAbsent(owned,owned),"exact candidate route not observed");
    assert.deepEqual(defaultRoute(current),defaults);
  } finally {
    const current=exactHostRoute(table(),scope);
    if (!isConfirmedAbsent(current)) {
      if (!mayRestoreAbsent(owned,current)) {
        console.error(JSON.stringify({owned:describeRoute(owned),current:describeRoute(current)}));
        throw Error("route changed or ownership unknown: no delete");
      }
      run("/usr/bin/sudo",["-n","/sbin/route","-n","delete","-host",scope,scopeGateway]);
    }
  }
  const restored=table();
  assert.ok(isConfirmedAbsent(exactHostRoute(restored,scope)),"exact owned host route absence not restored");
  assert.deepEqual(defaultRoute(restored),defaults);
  console.log(JSON.stringify({scopedRoute:"exact-preimage-absence-restored",defaultRoute:"unchanged",networkProbe:false}));
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url) fixture();
