import assert from "node:assert/strict";
import {fileURLToPath} from "node:url";
process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(new URL("../../../../../config/infrastructure.example.json", import.meta.url));
const {happJsonSubscription} = await import("../../../../../src/subscriptions.ts");
const bundle = {accountId:"71401", clientId:"71401",displayName:"not used",login:"Override",
  xrayUuid:"00000000-0000-4000-8000-000000000000",token:"fixture-quality-allowed",
  endpoints:[{id:"quality-fixture",label:"quality",kind:"vless-ws",address:"quality.invalid",port:443,profile_id:"quality",
    enabled:true,sort_order:1,config:{subscription_pinned:true,public_catalog:true,query:{ws:"fixture",type:"ws",security:"tls",path:"/fixture-ws"}}},
    {id:"quality-missing",label:"absent",kind:"vless-reality",address:"absent.invalid",port:443,profile_id:"absent",enabled:true,sort_order:2,config:{}}]};
const secure = {defaults:{fingerprint:"chrome",flow:"xtls-rprx-vision",sni:"fixture.invalid",domain_strategy:"AsIs"},nodes:[],server_configs:{}};
const doc = happJsonSubscription(bundle,secure,{rules:[]},[{endpointId:"quality-fixture", observations:1,
  reliability:100,latencyMs:17,mbps:17.9,source:"Mac"}]);
assert.equal(doc.length,1);
assert.equal(doc[0].remarks,"quality");
console.log(JSON.stringify(doc,null,2));
