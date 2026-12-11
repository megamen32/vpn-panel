import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { macosBezWebUiPython } from "../src/macos-installer.js";

class Element {
  textContent="";disabled=false;hidden=false;onclick:any;children:Element[]=[];
  append(...children:Element[]){this.children.push(...children);}
  replaceChildren(...children:Element[]){this.children=children;}
}
const sources=[
  ["generated installer page",macosBezWebUiPython("https://bez.invalid","TEST")],
  ["embedded Rust page",readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html",import.meta.url),"utf8")],
] as const;
const clone=<T>(value:T):T=>JSON.parse(JSON.stringify(value));
function runtime(source:string){
  const start=source.indexOf("const tailscaleSmartView="), end=source.indexOf("// end tailscale smart controls",start);
  assert.ok(start>=0&&end>start,"shipped Tailscale Smart controls must exist");
  const elements=new Map<string,Element>();
  const get=(id:string)=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id)!;};
  let active=false,configured=false,ready=false,failure=false,verified=true;
  const calls:any[]=[];
  const data=()=>({active,configured,backendState:"Running",acceptRoutes:active,plan:{
    ready,blockers:ready?[]:["Шлюз пока не публикует маршрут"],gateway:"100.64.77.10",connectionType:"derp",
    domains:["claude.ai","example.org"],prefixes:["203.0.113.1/32"]}});
  const request=async(path:string,payload?:any)=>{
    assert.equal(path,"/api/tailscale-smart");calls.push(payload?clone(payload):null);
    if(failure)throw new Error("Состояние изменилось; повторите проверку");
    if(payload?.action==="apply"){active=verified;configured=true;return {applied:true};}
    if(payload?.action==="restore"){active=false;configured=false;return {restored:true};}
    return data();
  };
  const ctx:any={document:{getElementById:get,createElement:()=>new Element()},request,
    sectionNotice:(id:string,message:string)=>{get(id).textContent=message;}};
  runInNewContext(source.slice(start,end)+"\nglobalThis.api={loadTailscaleSmart,changeTailscaleSmart,state:()=>tailscaleSmartView};",ctx);
  return {get,api:ctx.api,calls,ready:(value:boolean)=>{ready=value;},verify:(value:boolean)=>{verified=value;},failure:(value:boolean)=>{failure=value;}};
}
for(const [name,source] of sources){
  test(name+" exposes Tailscale Smart as a scoped server-policy mode with an explicit plan",async()=>{
    assert.match(source,/id="tailscale-smart"/);
    assert.match(source,/Шлюз применяет серверные правила Smart/);
    assert.match(source,/Локальные настройки удержания IP/);
    assert.match(source,/Smart-домены из серверной политики/);
    assert.match(source,/Индивидуальные правила сайтов к шлюзу не передаются/);
    const ui=runtime(source);await ui.api.loadTailscaleSmart();
    assert.equal(ui.get("tailscale-smart-apply").disabled,true);
    assert.match(ui.get("tailscale-smart-blockers").textContent,/не публикует/);
    assert.match(ui.get("tailscale-smart-connection").textContent,/DERP/);
    assert.match(ui.get("tailscale-smart-gateway").textContent,/100\.64\.77\.10/);
    assert.deepEqual(ui.calls,[null]);
    ui.ready(true);await ui.api.changeTailscaleSmart("plan");
    assert.equal(ui.get("tailscale-smart-apply").disabled,false);
    assert.deepEqual(ui.calls.filter(Boolean),[{action:"plan"}]);
    assert.match(ui.get("tailscale-smart-state").textContent,/Можно включить/);
  });
  test(name+" reads back apply and restore without silently selecting an exit node",async()=>{
    const ui=runtime(source);ui.ready(true);await ui.api.loadTailscaleSmart();
    await ui.api.changeTailscaleSmart("apply");
    assert.match(ui.get("tailscale-smart-state").textContent,/Включён/);
    assert.equal(ui.get("tailscale-smart-restore").disabled,false);
    assert.equal(ui.get("tailscale-smart-apply").disabled,true);
    await ui.api.changeTailscaleSmart("restore");
    assert.match(ui.get("tailscale-smart-state").textContent,/Можно включить/);
    assert.equal(ui.get("tailscale-smart-restore").disabled,true);
    assert.deepEqual(ui.calls.filter(Boolean),[{action:"apply"},{action:"restore"}]);
    assert.equal(ui.calls.filter(value=>value===null).length,3);
  });
  test(name+" retains the observed state after a failed mutation",async()=>{
    const ui=runtime(source);ui.ready(true);await ui.api.loadTailscaleSmart();
    ui.failure(true);await ui.api.changeTailscaleSmart("apply");
    assert.match(ui.get("tailscale-smart-state").textContent,/Можно включить/);
    assert.match(ui.get("tailscale-smart-notice").textContent,/Состояние изменилось/);
    assert.equal(ui.get("tailscale-smart-apply").disabled,false);
    assert.equal(ui.api.state().busy,false);
  });
  test(name+" does not report a successful apply when the readback remains inactive",async()=>{
    const ui=runtime(source);ui.ready(true);await ui.api.loadTailscaleSmart();
    ui.verify(false);await ui.api.changeTailscaleSmart("apply");
    assert.match(ui.get("tailscale-smart-notice").textContent,/Не удалось подтвердить/);
    assert.doesNotMatch(ui.get("tailscale-smart-notice").textContent,/включён/);
    assert.equal(ui.get("tailscale-smart-restore").disabled,false);
  });

}
