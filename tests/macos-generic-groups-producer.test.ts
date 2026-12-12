import assert from "node:assert/strict";
import test from "node:test";
import { embeddedBezPublication, bezPublicationSchema, legacyBezPublication } from "../src/bez-recommended-policy.js";
import { macosXraySubscription, happJsonSubscription, type ClientBundle } from "../src/subscriptions.js";
import { normalizeSmartDnsPolicy } from "../src/smart-dns-policy.js";
import type { SecureConfig } from "../src/secure-config.js";

const secure: SecureConfig = { defaults: { fingerprint:"chrome", flow:"xtls-rprx-vision", sni:"example.org", domain_strategy:"IPIfNonMatch" }, nodes:[], server_configs:{} };
const bundle: ClientBundle = {
  accountId:"test", clientId:"test", displayName:"Fixture", login:"fixture", xrayUuid:"00000000-0000-4000-8000-000000000001", token:"fixture",
  endpoints:["de","us"].map((cc,index)=>({ id:cc+"-direct-ws", label:cc, kind:"vless-ws" as const, address:index?"203.0.113.20":"203.0.113.10", port:443, profile_id:cc+"-direct-ws", enabled:true, sort_order:index, config:{query:{type:"ws",security:"tls",path:"/test",sni:"example.org"}} })),
};
const policy = normalizeSmartDnsPolicy({ vusaProxySuffixes:["telegram.org","t.me","custom-us.example"], vusaProxyDomains:["api.telegram.org"], proxySuffixes:[], proxyDomains:[], directSuffixes:[], directDomains:[] });
type Generated = { bezPolicy:{schema:number;groups:Array<Record<string,any>>}; routing:{rules:Array<Record<string,any>>;balancers:Array<Record<string,any>>} };
const route = (config:Generated, domain:string) => config.routing.rules.find(r=>r.domain?.includes(domain));

test("AI and Telegram are ordinary enabled preset groups in schema2; old clients receive an isolated projection",()=>{
  const publication=embeddedBezPublication();
  assert.equal(publication.schema,2);
  assert.equal("ai" in publication,false);
  assert.equal("builtinGroups" in publication,false);
  const ai=publication.groups.find(g=>g.id==="bez-ai-us")!;
  const telegram=publication.groups.find(g=>g.id==="telegram")!;
  assert.ok(ai && telegram);
  assert.equal(ai.enabled,true);
  assert.equal(telegram.enabled,true);
  assert.equal(ai.routingTag,"bez-ai-us");
  assert.equal(telegram.routingTag,"bez-user-telegram");
  assert.ok(!ai.domains.includes("t.me"));
  assert.ok(telegram.domains.includes("t.me"));
  const old=legacyBezPublication(publication);
  assert.equal(old.schema,1);
  assert.deepEqual(old.ai,{country:"auto",maxLatencyMs:2000,minSpeedMbps:5});
  assert.ok(old.groups.every(g=>/^[a-f0-9]{12}$/.test(g.id) && !("routingTag" in g) && !("enabled" in g)));
});

test("subscription carries group metadata, separates Telegram and preserves exact source selectors",()=>{
  const config=macosXraySubscription(bundle,secure,policy,"smart") as unknown as Generated;
  assert.equal(config.bezPolicy.schema,1);
  assert.equal(route(config,"domain:t.me")?.balancerTag,"bez-user-telegram");
  assert.equal(route(config,"domain:telegram.org")?.balancerTag,"bez-user-telegram");
  assert.equal(route(config,"domain:openai.com")?.balancerTag,"bez-ai-us");
  assert.equal(route(config,"full:cdn.workos.com")?.balancerTag,"bez-ai-us");
  assert.equal(route(config,"domain:cdn.workos.com"),undefined);
  assert.equal(route(config,"domain:custom-us.example")?.balancerTag,"bez-ai-us");
  assert.ok(config.bezPolicy.groups.find(g=>g.id==="bez-ai-us")?.domains.includes("custom-us.example"));
});

test("any ordinary disabled group keeps membership but routes to main and creates no balancer",()=>{
  const defaults=embeddedBezPublication();
  const group={id:"work",name:"Work",domains:["work.example"],country:"us" as const,strategy:"maxspeed" as const,enabled:false,maxLatencyMs:850,minSpeedMbps:5,check:"neutral" as const};
  const publication=bezPublicationSchema.parse({...defaults,groups:[...defaults.groups.map(g=>({...g,enabled:false})),group]});
  for(const mode of ["smart","all","ru"] as const) {
    const config=macosXraySubscription(bundle,secure,policy,mode,publication) as unknown as Generated;
    const main=mode==="smart"?"bez-de":"bez-all";
    assert.equal(route(config,"domain:work.example")?.balancerTag,main);
    assert.equal(route(config,"domain:openai.com")?.balancerTag,main);
    assert.equal(route(config,"domain:t.me")?.balancerTag,main);
    assert.ok(!config.routing.balancers.some(b=>["bez-ai-us","bez-user-telegram","bez-user-work"].includes(b.tag)));
    assert.equal(config.bezPolicy.groups.find(g=>g.id==="work")?.enabled,false);
  }
});

test("group metadata cannot claim control routing tags or duplicate another group's wire identity",()=>{
  const p=embeddedBezPublication();
  for(const routingTag of ["bez-de","bez-all","bez-api","bez-canary-test","direct","../../escape"]) {
    assert.equal(bezPublicationSchema.safeParse({...p,groups:[{...p.groups[0],routingTag}]}).success,false,routingTag);
  }
  assert.equal(bezPublicationSchema.safeParse({...p,groups:[p.groups[0],{...p.groups[1],routingTag:p.groups[0].routingTag}]}).success,false);
});

test("nested membership keeps an enabled child above its disabled parent",()=>{
 const publication=bezPublicationSchema.parse({...embeddedBezPublication(),groups:[
  {id:"parent",name:"Parent",domains:["example.org"],country:"auto",strategy:"leastping",enabled:false},
  {id:"child",name:"Child",domains:["live.example.org"],country:"us",strategy:"leastping",enabled:true},
 ]});
 const config=macosXraySubscription(bundle,secure,policy,"smart",publication) as unknown as Generated;
 const host="video.live.example.org";
 const first=config.routing.rules.find(rule=>rule.domain?.some((selector:string)=>
  selector.startsWith("domain:") && (host===selector.slice(7)||host.endsWith("."+selector.slice(7)))));
 assert.equal(first?.balancerTag,"bez-user-child");
});

test("removed presets retain explicit main-route scopes without resurrecting groups",()=>{
 const publication=bezPublicationSchema.parse({...embeddedBezPublication(),groups:[]});
 const empty=normalizeSmartDnsPolicy({rules:[]});
 const config=macosXraySubscription(bundle,secure,empty,"smart",publication) as unknown as Generated;
 assert.equal(route(config,"domain:openai.com")?.balancerTag,"bez-de");
 assert.equal(route(config,"full:cdn.workos.com")?.balancerTag,"bez-de");
 assert.equal(route(config,"domain:t.me")?.balancerTag,"bez-de");
 assert.deepEqual(config.bezPolicy.groups,[]);
 assert.ok(!config.routing.balancers.some(group=>["bez-ai-us","bez-user-telegram"].includes(group.tag)));
});

test("legacy compatibility can represent valid fractional limits and a non-US preference",()=>{
 const p=embeddedBezPublication();
 p.groups[0].maxLatencyMs=0.1;
 p.groups[0].country="fi";
 assert.equal(legacyBezPublication(p).ai.maxLatencyMs,1);
 assert.equal(legacyBezPublication(p).ai.country,"auto");
});

test("Happ keeps its existing route contract when Telegram is absent from source policy",()=>{
 const hy={...bundle.endpoints[0],id:"us-hysteria2",kind:"hysteria2" as const,config:{public_catalog:true,sni:"example.org"}};
 const generated=happJsonSubscription({...bundle,endpoints:[hy]},secure,normalizeSmartDnsPolicy({rules:[]}))[0] as unknown as Generated;
 assert.equal("bezPolicy" in generated,false);
 assert.ok(!generated.routing.balancers.some(group=>group.tag==="bez-user-telegram"));
 assert.ok(!generated.routing.rules.some(rule=>rule.ip?.includes("149.154.160.0/20")));
});

test("inherited route metadata respects the same bounded group input as the native client",()=>{
 const p=embeddedBezPublication();
 assert.equal(bezPublicationSchema.safeParse({...p,groups:[{...p.groups[0],name:"   "}]}).success,false);
 const many=normalizeSmartDnsPolicy({vusaProxySuffixes:Array.from({length:129},(_,i)=>"host"+i+".example"),vusaProxyDomains:[],proxySuffixes:[],proxyDomains:[],directSuffixes:[],directDomains:[]});
 assert.throws(()=>macosXraySubscription(bundle,secure,many,"smart"),/128/);
});
