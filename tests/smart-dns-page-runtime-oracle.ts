/** Synthetic runtime page oracle; caller supplies only private fixture paths. */
import {readFile,writeFile,mkdir} from "node:fs/promises";
import {join} from "node:path";
import {DEFAULT_SMART_DNS_POLICY,PROTECTED_PROXY_SUFFIXES,loadSmartDnsPolicy,checkSmartDnsRoute} from "../src/smart-dns-policy.js";
import {OPENAI_US_LAN_POLICY} from "../src/openai-lan-policy.js";
import {loadSmartEdgeConfig,serviceTargetCapabilities} from "../src/smart-edge-config.js";
import {loadRestrictedServicesCatalog,loadRestrictedServicesStatus} from "../src/restricted-services.js";
import {inspectGeoCatalog} from "../src/geo-catalog.js";
import {smartDnsPage} from "../src/pages.js";
const [mode,root,observedAt="",rawQuery=""]=process.argv.slice(2);
const file=(name:string)=>join(root!,name);
async function put(name:string,value:unknown){await writeFile(file(name),JSON.stringify(value),{mode:0o600});}
async function main(){
 if(mode==="prepare"){
  await mkdir(file("geo"));await writeFile(file("geo/geoip.dat"),"synthetic");
  await put("policy.json",{rules:[]});
  const policy=await loadSmartDnsPolicy(file("policy.json"));
  await put("delivery-receipt.json",{state:"applied",desiredRevision:policy.revision,requestedAt:"2026-01-01T00:00:00Z",
    updatedAt:"2026-01-01T00:00:00Z",targets:{haos:{appliedPolicyRevision:policy.revision},standby:{appliedPolicyRevision:policy.revision}}});
  await put("delivery-manifest.json",{schemaVersion:1,policyFile:file("policy.json"),deliveryStatusFile:file("delivery-receipt.json"),
    deliveryEnabled:true,defaultRules:DEFAULT_SMART_DNS_POLICY.rules,protectedProxySuffixes:PROTECTED_PROXY_SUFFIXES,
    openaiLanSuffixes:OPENAI_US_LAN_POLICY.suffixes,openaiLanDomains:OPENAI_US_LAN_POLICY.domains});
  await put("page-manifest.json",{schemaVersion:1,geoDirectory:file("geo"),restrictedStatusFile:file("restricted-status.json")});
  return;
 }
 if(mode!=="render")throw Error("unknown mode");
 process.env.VPN_PANEL_SMART_EDGE_TARGETS=file("overrides.json");
 process.env.VPN_PANEL_SMART_EDGE_STATE=file("edgeState.json");
 const policy=await loadSmartDnsPolicy(file("policy.json"));
 const secure=JSON.parse(await readFile(file("secure.json"),"utf8"));
 const smartEdge=await loadSmartEdgeConfig(secure);
 const restrictedCatalog=await loadRestrictedServicesCatalog(file("restrictedCatalog.json"));
 const generation=JSON.parse(await readFile(file("generation.json"),"utf8"));
 const geoCatalog=await inspectGeoCatalog(policy.rules,file("geo"));geoCatalog.generatedAt=observedAt;
 let status=null,restrictedServicesStatusError:string|undefined;
 try{status=await loadRestrictedServicesStatus(file("restricted-status.json"));}catch{
  restrictedServicesStatusError="Could not read the runtime status; the catalog is shown without measurements.";
 }
 const query=new URLSearchParams(rawQuery);
 const input=query.get("check");
 let check,error;
 if(input&&input.trim())try{check=checkSmartDnsRoute(input,policy);}catch(err){error=String(err instanceof Error?err.message:err);}
 const deliveryStatus=JSON.parse(await readFile(file("delivery-receipt.json"),"utf8"));
 process.stdout.write(smartDnsPage({policy,deliveryStatus,check,error,geoCatalog,smartEdge,
   serviceCatalog:{catalog:generation.draft,targets:serviceTargetCapabilities(smartEdge)},
   restrictedServices:{catalog:restrictedCatalog,status},restrictedServicesStatusError,
   edgeMessage:query.get("edgeMessage")??undefined,edgeError:query.get("edgeError")??undefined}));
}
main().catch(e=>{console.error(e);process.exitCode=1;});
