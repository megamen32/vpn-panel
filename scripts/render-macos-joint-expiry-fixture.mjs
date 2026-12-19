import {readFileSync,writeFileSync} from "node:fs";
import {join} from "node:path";
const [dir,uid]=process.argv.slice(2);
const read=name=>readFileSync(name,"utf8");
const backtick=String.fromCharCode(96);
const raw=(file,name)=>read(file).split("export const "+name+" = String.raw"+backtick)[1].split(backtick)[0];
const port=read("src/bez-smart-dns-core.ts").match(/BEZ_SMART_DNS_PORTS = \{ macos: ([0-9]+),/)?.[1];
if (!port || !/^[0-9]+$/.test(uid)) throw Error("cannot build fixed test artifacts");
const swift=raw("src/macos-smart-dns.ts","macosSmartDnsPreferences")
  .split('if CommandLine.arguments.dropFirst() == ["watchdog-preimage"]')[0]
  .replaceAll("$"+"{BEZ_DNS_RESOLVER_PORT}",port)
  .replace("func watchdogDnsPreimage()","func watchdogDnsPreimage(preferencesID: CFString? = nil)")
  .replace('SCPreferencesCreate(nil, "Bez guarded DNS readback" as CFString, nil)','SCPreferencesCreate(nil, "Bez guarded DNS readback" as CFString, preferencesID)');
writeFileSync(join(dir,"isolated-dns.swift"),swift+"\n"+read("scripts/desktop/MacJointExpiryDnsFixture.swift"));
const dst=((198<<24)|(18<<16)|(254<<8)|249)>>>0;
const complement=[];
for(let prefix=1;prefix<=32;prefix++){
  const m=(0xffffffff<<(32-prefix))>>>0;
  const n=((dst^((1<<(32-prefix))>>>0))&m)>>>0;
  complement.push([24,16,8,0].map(bits=>(n>>>bits)&255).join(".")+"/"+prefix);
}
writeFileSync(join(dir,"route-policy"),JSON.stringify({schema:"bez.native-xray-policy.v1",ownerUid:Number(uid),bypassCidrs:complement}));
