import assert from "node:assert/strict";
import {fileURLToPath} from "node:url";
process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(new URL("../../../../../config/infrastructure.example.json", import.meta.url));
const {singBoxSubscription} = await import("../../../../../src/subscriptions.ts");
const defaults={sni:"default.fixture.invalid", fingerprint:"chrome", flow:"legacy-flow"};
const uuid="00000000-0000-4000-8000-000000000001";
const endpoints = [
  ["fixture-hy","hysteria2","hy.fixture.invalid",{sni:"hy-sni.invalid",public_catalog:true}],
  ["fixture-reality","vless-reality","reality.fixture.invalid",{public_key:"fixture-stored-public",short_id:"abcd",relay_entry:true}],
  ["fixture-ws","vless-ws","ws.fixture.invalid",{query:{type:"ws",host:"host.fixture.invalid",path:"/ws",fp:12}}],
  ["fixture-upgrade","vless-httpupgrade","upgrade.fixture.invalid",{query:{type:"httpupgrade",path:"",sni:"override.fixture.invalid"}}],
  ["fixture-hy-pinned","hysteria2","pinned.fixture.invalid",{public_catalog:false,query:{sni:"pinned-sni.invalid"}}],
  ["fixture-unusable","vless-reality","none.fixture.invalid",{query:{pbk:"not-a-top-level-key",sid:"aa"}}],
].map(([id,kind,address,config],i)=>({id,kind,address,config,enabled:true,port:443,sort_order:i+1}));
const bundle={xrayUuid:uuid,endpoints};
const secure={defaults};
const publicBaseUrl="https://panel.fixture.invalid/";
const ru=singBoxSubscription(bundle,secure,{publicBaseUrl});
const all=singBoxSubscription(bundle,secure,{mode:"all",publicBaseUrl});
assert.deepEqual(ru.outbounds[1].outbounds,["fixture-hy","fixture-reality"]);
assert.equal(ru.outbounds[0].default,"auto");
assert.equal(all.route.rule_set,undefined);
console.log(JSON.stringify({defaults,publicBaseUrl,ru,all},null,2));
