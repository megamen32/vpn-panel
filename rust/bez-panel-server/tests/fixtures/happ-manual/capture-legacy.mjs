import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
const path = mkdtempSync(join(tmpdir(),"happ-manual-oracle-"));
try {
  const infrastructure=JSON.parse(readFileSync(fileURLToPath(new URL("../../../../../config/infrastructure.example.json",import.meta.url)),"utf8"));
  const catalog={userFacing:["fixture-hysteria-catalog"],subscriptions:["fixture-reality-listed"]};
  infrastructure.catalog.endpointOrder=catalog.userFacing;
  infrastructure.catalog.subscriptionEndpointOrder=catalog.subscriptions;
  const config=join(path,"infra.json");
  writeFileSync(config,JSON.stringify(infrastructure),{mode:0o600});
  process.env.VPN_PANEL_INFRA_CONFIG=config;
  const {happJsonSubscription}=await import("../../../../../src/subscriptions.ts");
  const defaults={sni:"default.fixture.invalid",fingerprint:"chrome",flow:"legacy-flow"};
  const uuid="00000000-0000-4000-8000-000000000001";
  const ep=(id,kind,config,enabled=true)=>({id,label:id,kind,address:id+".invalid",port:443,profile_id:id,enabled,sort_order:0,config:{subscription_pinned:true,...config}});
  const endpoints=[
    ep("fixture-hysteria-catalog","hysteria2",{public_catalog:false,query:{sni:"hy-name.invalid"}}),
    ep("fixture-reality-listed","vless-reality",{flow:"override-flow",query:{pbk:"fixture-known-public",sid:"cd",sni:"reality-name.invalid"}}),
    ep("fixture-reality-listed","vless-reality",{public_key:"not-used-duplicate",short_id:"aa"}),
    ep("fixture-ws","vless-ws",{public_catalog:true,query:{type:"ws",host:"ws-host.invalid",path:"/v",sni:"tls-name.invalid"}}),
    ep("fixture-xhttp","vless-xhttp",{public_catalog:true,query:{type:"xhttp",path:"/x",mode:"packet-up",h2:"1"}}),
    ep("fixture-httpupgrade","vless-httpupgrade",{public_catalog:true,query:{type:"httpupgrade",security:"none"}}),
    ep("fixture-grpc","vless-grpc",{public_catalog:true,query:{type:"grpc",serviceName:"service",alpn:"h2",fp:"safari"}}),
    ep("fixture-unlisted","vless-ws",{query:{type:"ws"}}),
    ep("fixture-relay","vless-ws",{public_catalog:true,relay_entry:true,query:{type:"ws"}}),
    ep("fixture-disabled","vless-ws",{public_catalog:true,query:{type:"ws"}},false),
    ep("fixture-invalid","vless-reality",{public_catalog:true,query:{pbk:42,sid:"aa"}}),
    ep("fixture-unpinned","vless-ws",{public_catalog:true,subscription_pinned:false,query:{type:"ws"}}),
  ];
  const docs=happJsonSubscription({xrayUuid:uuid,endpoints},{defaults},{rules:[]});
  assert.equal(docs.length,6);
  console.log(JSON.stringify({defaults, catalog, uuid, endpoints, docs},null,2));
} finally { rmSync(path,{recursive:true,force:true}); }
