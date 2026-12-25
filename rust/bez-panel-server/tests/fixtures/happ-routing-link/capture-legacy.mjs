import assert from "node:assert/strict";
import {mkdtempSync, writeFileSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
process.env.VPN_PANEL_INFRA_CONFIG=fileURLToPath(new URL("../../../../../config/infrastructure.example.json",import.meta.url));
const {DEFAULT_SMART_DNS_POLICY,PROTECTED_PROXY_SUFFIXES,loadSmartDnsPolicy}=await import("../../../../../src/smart-dns-policy.ts");
const {OPENAI_US_LAN_POLICY}=await import("../../../../../src/openai-lan-policy.ts");
const {happRoutingLink}=await import("../../../../../src/subscriptions.ts");
const base="https://panel.fixture.invalid:9443/my-path///";
const nativeInputs={
  default_rules:DEFAULT_SMART_DNS_POLICY.rules,
  protected_proxy_suffixes:PROTECTED_PROXY_SUFFIXES,
  openai_lan_suffixes:OPENAI_US_LAN_POLICY.suffixes,
  openai_lan_domains:OPENAI_US_LAN_POLICY.domains,
};
const rule=(id,text,match,through,conditions=["vpn"])=>({id,text,match,through,conditions});
const cases=[
  ["unified",{rules:[
    rule("direct-first","first.fixture.invalid","exact",["direct"]),
    rule("direct-again","first.fixture.invalid","exact",["direct"]),
    rule("direct-explicit-ru","geosite:category-ru","set",["direct"]),
    rule("direct-ip","geoip:private","set",["direct"]),
    rule("direct-ip-again","geoip:private","set",["direct"]),
    rule("proxy-one","edge.fixture.invalid","suffix",["vusa","vpn2"]),
    rule("proxy-two","edge.fixture.invalid","suffix",["vpn2"]),
    rule("proxy-ip","geoip:fixture","set",["vpn2"]),
    rule("proxy-ip-repeat","geoip:fixture","set",["vusa"]),
    rule("internal-only","excluded.fixture.invalid","suffix",["vpn2"],["internalDns"]),
    rule("protected-must-not-be-direct",PROTECTED_PROXY_SUFFIXES[0],"suffix",["direct"],["vpn"]),
    rule("openai-vpn","openai.com","suffix",["vpn2"],["internalDns","vpn"]),
  ],updatedAt:"2026-04-04T11:30:00Z"}],
  ["old-shape",{directDomains:["first.fixture.invalid"],proxySuffixes:["edge.fixture.invalid"],
    localProxyDomains:["edge.fixture.invalid"],vusaProxyDomains:["third.fixture.invalid"]}],
  ["authoritative-missing",null],
];
const root=mkdtempSync(join(tmpdir(),"happ-route-oracle-"));
try {
  const fixtures=[];
  for(const [name,saved] of cases){
    const file=join(root,name+".json");
    if(saved!==null)writeFileSync(file,JSON.stringify(saved),{mode:0o600});
    const policy=await loadSmartDnsPolicy(file);
    const link=happRoutingLink(policy,base);
    const decoded=JSON.parse(Buffer.from(link.split("/").slice(4).join("/"),"base64"));
    if(name==="unified"){
      assert.deepEqual(decoded.DirectSites,["full:first.fixture.invalid","geosite:category-ru"]);
      assert.deepEqual(decoded.DirectIp,["geoip:private","geoip:ru"]);
      assert.equal(decoded.ProxySites.filter(x=>x==="domain:edge.fixture.invalid").length,2);
      assert.deepEqual(decoded.ProxyIp,["geoip:fixture","geoip:fixture"]);
    }
    fixtures.push({name,saved,link});
  }
  console.log(JSON.stringify({base,nativeInputs,fixtures},null,2));
}finally{rmSync(root,{recursive:true,force:true});}
