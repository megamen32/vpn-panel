import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";
import {macosGroupsHtml, macosGroupsJs} from "../src/macos-groups-ui.js";
import {macosBezWebUiPython} from "../src/macos-installer.js";

test("group editor starts closed and puts deletion behind a separate confirmation", () => {
  assert.match(macosGroupsHtml,/id="group-editor"[^>]*hidden/);
  assert.match(macosGroupsHtml,/id="group-confirm-no"/);
});
test("group editor offers balanced Auto so groups migrated to it keep their strategy", () => {
  assert.match(macosGroupsHtml,/<option value="balanced">[^<]*Авто[^<]*<\/option>/);
  assert.match(macosGroupsJs,/g\.strategy==="balanced"\?"Задержка и скорость"/);
});
test("group draft keeps optional thresholds absent and preserves identity, enabled state and units", () => {
  const src=macosGroupsJs.slice(macosGroupsJs.indexOf("function groupThreshold("),macosGroupsJs.indexOf("async function changeGroup("));
  const values: Record<string,string>={"group-name":" Видео ","group-country":"fi","group-strategy":"maxspeed","group-domains":"youtube.com\ninstagram.com, youtube.com","group-latency":"","group-speed":"25.5","group-check":"neutral"};
  const draft=new Function("groupsView","groupEl",src+";return groupDraft;")({editId:"abcdef123456"},(id:string)=>({value:values[id],checked:false,valueAsNumber:values[id]?.trim()?Number(values[id]):NaN}));
  assert.deepEqual(draft(),{id:"abcdef123456",enabled:false,name:"Видео",country:"fi",strategy:"maxspeed",domains:["youtube.com","instagram.com"],maxLatencyMs:null,minSpeedMbps:25.5,check:"neutral"});
  values["group-latency"]="0"; assert.throws(draft,/положительные/);
});

class Element {
  textContent=""; hidden=false; disabled=false; checked=false; private rawValue=""; name=""; type="";
  get value(){return this.rawValue;}
  set value(value:any){this.rawValue=String(value);}
  className=""; dataset:Record<string,string>={}; attributes:Record<string,string>={};
  children:Element[]=[]; elements:Element[]=[];
  onclick:any; onsubmit:any; events:Record<string,any>={};
  constructor(public tagName="div"){}
  get valueAsNumber(){return this.value.trim()?Number(this.value):NaN;}
  get options(){return this.children;}
  get firstElementChild(){return this.children[0];}
  append(...nodes:Element[]){for(const node of nodes)this.children.push(...(node.tagName==="#fragment"?node.children:[node]));}
  replaceChildren(...nodes:Element[]){this.children=[];this.append(...nodes);}
  setAttribute(name:string,value:string){this.attributes[name]=value;}
  querySelectorAll(selector:string):Element[]{
    return this.children.flatMap(node=>[...(selector==="button"&&node.tagName==="button"?[node]:[]),...node.querySelectorAll(selector)]);
  }
  querySelector(selector:string){return this.querySelectorAll(selector)[0];}
  addEventListener(event:string,callback:any){this.events[event]=callback;}
  focus(){}
}
const clone=<T>(value:T):T=>JSON.parse(JSON.stringify(value));
function elements() {
  const nodes=new Map<string,Element>();
  const get=(id:string)=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id)!;};
  const document={getElementById:get,createElement:(tag:string)=>new Element(tag),createDocumentFragment:()=>new Element("#fragment")};
  const Option=function(this:Element,label:string,value:string){const node=new Element("option");node.textContent=label;node.value=value;return node;};
  return {nodes,get,document,Option};
}
const sources=[
  ["generated installer page",macosBezWebUiPython("https://bez.invalid")],
  ["embedded Rust page",readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html",import.meta.url),"utf8")],
] as const;
function groupRuntime(source:string){
  const dom=elements(), start=source.indexOf("const groupsView=");
  const finish=source.indexOf("\n};",source.indexOf('groupEl("groups-refresh").onclick=async()=>{',start))+4;
  assert.ok(start>=0&&finish>start,"shipped group code must exist");
  dom.get("group-editor").hidden=true;
  const model:any={revision:"r1",countries:[{code:"us",label:"США"}],checks:[{id:"chatgpt",label:"ChatGPT"},{id:"telegram",label:"Telegram"},{id:"neutral",label:"HTTPS"}],
    groups:[
      {id:"bez-ai-us",routingTag:"bez-ai-us",name:"Работа",domains:["chatgpt.com"],enabled:true,country:"us",strategy:"maxspeed",check:"chatgpt",maxLatencyMs:850,minSpeedMbps:5},
      {id:"telegram",routingTag:"bez-telegram",name:"Сообщения",domains:["t.me"],enabled:true,country:"auto",strategy:"leastping",check:"telegram"},
      {id:"abcdef123456",name:"Видео",domains:["video.test"],enabled:true,country:"auto",strategy:"maxspeed",check:"neutral"},
    ]};
  const writes:any[]=[];
  let reject=false;
  const request=async(path:string,payload?:any)=>{
    assert.equal(path,"/api/site-groups");
    if(payload){
      writes.push(clone(payload));
      if(reject||payload.revision!==model.revision)throw new Error("Правила изменились");
      if(payload.action==="save"){
        const index=model.groups.findIndex((g:any)=>g.id===payload.group.id);
        assert.ok(index>=0);model.groups[index]=clone(payload.group);
      }else if(payload.action==="delete"){model.groups=model.groups.filter((g:any)=>g.id!==payload.id);}
      else assert.fail("unexpected action");
      model.revision="r"+(Number(model.revision.slice(1))+1);
    }
    return clone(model);
  };
  const ctx:any={document:dom.document,Option:dom.Option,request,sectionNotice:(id:string,message:string)=>{dom.get(id).textContent=message;}};
  runInNewContext(source.slice(start,finish)+"\nglobalThis.api={renderGroups,loadGroups,openGroup,changeGroup,toggleGroup,state:()=>groupsView};",ctx);
  ctx.api.renderGroups(clone(model));
  return {...dom,api:ctx.api,model,writes,reject:(value:boolean)=>{reject=value;}};
}
function content(node:Element):string{return [node.textContent,...node.children.map(content)].join(" ");}

for(const [name,source] of sources){
  test(name+" persists every group toggle, preserves legacy identity and permits deletion",async()=>{
    const ui=groupRuntime(source);
    assert.doesNotMatch(source,/id="exit-country-ai"/);
    for(const id of ["bez-ai-us","telegram","abcdef123456"]){
      const before=clone(ui.model.groups.find((g:any)=>g.id===id));
      await ui.api.toggleGroup(id);
      assert.equal(ui.model.groups.find((g:any)=>g.id===id).enabled,false);
      assert.deepEqual(ui.writes.at(-1).group,{...before,enabled:false});
      await ui.api.loadGroups(true);
      assert.match(content(ui.get("group-list")),/Выключена · основной маршрут/);
      const saved=ui.api.state().data.groups.find((g:any)=>g.id===id);
      ui.api.openGroup(saved);
      assert.equal(ui.get("group-enabled").checked,false);
      ui.get("group-enabled").checked=true;
      await ui.api.changeGroup("save");
      const after=ui.model.groups.find((g:any)=>g.id===id);
      assert.equal(after.enabled,true);assert.equal(after.routingTag,before.routingTag);
      assert.deepEqual(after.domains,before.domains);
    }
    ui.api.openGroup(ui.api.state().data.groups.find((g:any)=>g.id==="bez-ai-us"));
    assert.equal(ui.get("group-delete").hidden,false);
    await ui.api.changeGroup("delete");
    assert.ok(!ui.model.groups.some((g:any)=>g.id==="bez-ai-us"));
  });
  test(name+" leaves persisted state unchanged on a stale toggle",async()=>{
    const ui=groupRuntime(source), before=clone(ui.model);
    ui.reject(true);await ui.api.toggleGroup("bez-ai-us");
    assert.deepEqual(ui.model,before);
    assert.equal(ui.api.state().data.groups[0].enabled,true);
    assert.equal(ui.get("groups-refresh").hidden,false);
    assert.match(ui.get("groups-notice").textContent,/Правила изменились/);
    assert.equal(ui.get("group-new").disabled,false);
  });
  test(name+" labels renamed preset history from metadata and explains disabled routing",()=>{
    const start=source.indexOf("function historyGroupLabel("), finish=source.indexOf("\nfunction historyPlan(",start);
    assert.ok(start>=0&&finish>start);
    const dom=elements(),ctx:any={document:dom.document,historyNode:(tag:string,text:string,cls?:string)=>{const el=new Element(tag);el.textContent=text||"";el.className=cls||"";return el;}};
    runInNewContext(source.slice(start,finish)+"\nglobalThis.api={historyGroupLabel,historyDecision};",ctx);
    assert.equal(ctx.api.historyGroupLabel("bez-ai-us",{"bez-ai-us":"Работа"}),"Работа");
    assert.equal(ctx.api.historyGroupLabel("bez-ai-us",{}),"bez-ai-us");
    ctx.api.historyDecision({groupEnabled:{"bez-ai-us":false},decisions:{"bez-ai-us":{status:"hold",reason:"old decision"}}},"bez-ai-us","old-route");
    assert.match(content(dom.get("history-decision")),/Группа выключена/);
    assert.match(content(dom.get("history-decision")),/основной маршрут/);
    assert.doesNotMatch(content(dom.get("history-decision")),/old decision|old-route/);
  });
  test(name+" saves main country without a separate group policy",async()=>{
    const start=source.indexOf("let exitCountryModel ="), finish=source.indexOf("\n});",source.indexOf('countryForm.addEventListener("submit"',start))+4;
    assert.ok(start>=0&&finish>start);
    const dom=elements(), writes:any[]=[];
    const button=new Element("button");dom.get("exit-country-form").append(button);
    const ctx:any={document:dom.document,Option:dom.Option,refresh:()=>{},request:async(path:string,payload:any)=>{writes.push({path,payload:clone(payload)});return {profile:"smart",main:"us",available:[{code:"us",label:"США"}],manual:false};}};
    runInNewContext(source.slice(start,finish)+"\nrenderExitCountry({exitCountry:{profile:'smart',main:'auto',available:[{code:'us',label:'США'}],manual:false}});",ctx);
    dom.get("exit-country").value="us";
    await dom.get("exit-country-form").events.submit({preventDefault(){}});
    assert.deepEqual(writes,[{path:"/api/exit-country",payload:{profile:"smart",main:"us"}}]);
  });
}

for(const [name,source] of sources){
  test(name+" preserves sticky and geographic guard settings through an ordinary group edit",async()=>{
    const ui=groupRuntime(source), current=ui.model.groups[0];
    current.selection={mode:"sticky",affinity:"egress-ip"};
    current.egressGuard={denyCountries:["RU","CN"],unknown:"block"};
    current.check="claude";
    ui.model.checks.push({id:"claude",label:"Claude"});
    ui.api.renderGroups(clone(ui.model));ui.api.openGroup(ui.api.state().data.groups[0]);
    assert.equal(ui.get("group-sticky").checked,true);
    assert.equal(ui.get("group-guard-enabled").checked,true);
    assert.equal(ui.get("group-guard-countries").value,"RU\nCN");
    assert.equal(ui.get("group-check").value,"claude");
    ui.get("group-name").value="Работа с Claude";
    await ui.api.changeGroup("save");
    assert.deepEqual(ui.writes.at(-1).group.selection,current.selection);
    assert.deepEqual(ui.writes.at(-1).group.egressGuard,current.egressGuard);
    assert.equal(ui.writes.at(-1).group.check,"claude");
    assert.match(content(ui.get("group-list")),/IP удерживается/);
  });
  test(name+" can turn sticky off and edit country restrictions independently",async()=>{
    const ui=groupRuntime(source), current=ui.model.groups[0];
    current.selection={mode:"sticky",affinity:"egress-ip"};
    current.egressGuard={denyCountries:["RU","CN"],unknown:"block"};
    ui.api.renderGroups(clone(ui.model));ui.api.openGroup(ui.api.state().data.groups[0]);
    ui.get("group-sticky").checked=false;ui.get("group-guard-countries").value="CN";
    await ui.api.changeGroup("save");
    assert.deepEqual(ui.writes.at(-1).group.selection,{mode:"adaptive",affinity:"egress-ip"});
    assert.deepEqual(ui.writes.at(-1).group.egressGuard,{denyCountries:["CN"],unknown:"block"});
  });
}

for(const [name,source] of sources){
  test(name+" edits arbitrary country and exit IP restrictions independently",async()=>{
    const ui=groupRuntime(source), current=ui.model.groups[0];
    current.egressGuard={denyCountries:["CN"],denyIps:["203.0.113.7"],unknown:"block"};
    ui.api.renderGroups(clone(ui.model));ui.api.openGroup(ui.api.state().data.groups[0]);
    assert.equal(ui.get("group-guard-enabled").checked,true);
    assert.equal(ui.get("group-guard-countries").value,"CN");
    assert.equal(ui.get("group-guard-ips").value,"203.0.113.7");
    assert.equal(ui.get("group-guard-fields").hidden,false);
    ui.get("group-guard-countries").value="fi, DE\nCN;fi";
    ui.get("group-guard-ips").value="2001:db8::7\n198.51.100.0/24, 2001:db8::7";
    await ui.api.changeGroup("save");
    const expected={denyCountries:["FI","DE","CN"],denyIps:["2001:db8::7","198.51.100.0/24"],unknown:"block"};
    assert.deepEqual(ui.writes.at(-1).group.egressGuard,expected);
    await ui.api.loadGroups(true);ui.api.openGroup(ui.api.state().data.groups[0]);
    assert.equal(ui.get("group-guard-countries").value,"FI\nDE\nCN");
    assert.equal(ui.get("group-guard-ips").value,"2001:db8::7\n198.51.100.0/24");
    assert.match(content(ui.get("group-list")),/198\.51\.100\.0\/24/);
  });
  test(name+" preserves restrictions on rename and supports IP-only, verified-only, and disabled guards",async()=>{
    const ui=groupRuntime(source), current=ui.model.groups[0];
    const original={denyCountries:["RU","CN"],denyIps:["203.0.113.7","2001:db8::/32"],unknown:"block"};
    current.egressGuard=clone(original);
    ui.api.renderGroups(clone(ui.model));ui.api.openGroup(ui.api.state().data.groups[0]);
    ui.get("group-name").value="Проверенный выход";
    await ui.api.changeGroup("save");
    assert.deepEqual(ui.writes.at(-1).group.egressGuard,original);
    ui.api.openGroup(ui.api.state().data.groups[0]);ui.get("group-guard-countries").value="";
    await ui.api.changeGroup("save");
    assert.deepEqual(ui.writes.at(-1).group.egressGuard,{...original,denyCountries:[]});
    ui.api.openGroup(ui.api.state().data.groups[0]);ui.get("group-guard-ips").value="";
    await ui.api.changeGroup("save");
    assert.deepEqual(ui.writes.at(-1).group.egressGuard,{denyCountries:[],unknown:"block"});
    ui.api.openGroup(ui.api.state().data.groups[0]);ui.get("group-guard-enabled").checked=false;
    await ui.api.changeGroup("save");
    assert.equal(ui.writes.at(-1).group.egressGuard,null);
    ui.api.openGroup(ui.api.state().data.groups[0]);
    assert.equal(ui.get("group-guard-enabled").checked,false);
    assert.equal(ui.get("group-guard-fields").hidden,true);
  });
  test(name+" rejects malformed country codes without changing saved restrictions",async()=>{
    const ui=groupRuntime(source), current=ui.model.groups[0];
    current.egressGuard={denyCountries:["CN"],denyIps:["203.0.113.7"],unknown:"block"};
    const before=clone(ui.model);
    ui.api.renderGroups(clone(ui.model));ui.api.openGroup(ui.api.state().data.groups[0]);
    ui.get("group-guard-countries").value="DE, USA";
    await ui.api.changeGroup("save");
    assert.equal(ui.writes.length,0);
    assert.deepEqual(ui.model,before);
    assert.match(ui.get("group-error").textContent,/двухбуквенные коды стран/);
  });
}

for(const [name,source] of sources){
  test(name+" separates declared topology from fresh and stale measured exits",()=>{
    const ui=groupRuntime(source);
    ui.model.routeCatalog={available:true,legacyFallback:false,revision:"a".repeat(64),routes:[
      {id:"custom-route",label:"Личный маршрут",transport:"hysteria2",bound:true,
        entry:{address:"192.0.2.16",port:24444,vpsId:"finland"},
        declared:{exitCountry:"DE",exitVpsId:"vpn2",expectedExitIpv4:["192.0.2.15"],expectedExitIpv6:[],relay:true,protocolScope:"tcp-primary"},
        observed:{ip:"192.0.2.10",country:"US",fresh:true,checkedAtUnixMs:1}},
      {id:"unbound-route",label:"<script>alert(1)</script>",bound:false,
        entry:{address:"entry.invalid",port:443,vpsId:null},
        declared:{exitCountry:"DE",exitVpsId:null,expectedExitIpv4:[],expectedExitIpv6:[],relay:null,protocolScope:"tcp-primary"},
        observed:{ip:"192.0.2.1",country:"RU",fresh:false,checkedAtUnixMs:1}},
      {id:"direct",label:"direct",bound:false,entry:null,declared:null,observed:null},
    ]};
    ui.api.renderGroups(clone(ui.model));
    const text=content(ui.get("route-catalog-rows"));
    assert.match(text,/192\.0\.2\.16:24444/);
    assert.match(text,/DE.*192\.0\.2\.15/);
    assert.match(text,/TCP.*US.*192\.0\.2\.10/);
    assert.match(text,/Устаревший замер.*RU/);
    assert.match(text,/Текущий выход неизвестен/);
    assert.match(text,/Не подтверждено для профиля/);
    assert.match(text,/Не проверен/);
    assert.match(text,/Реле настроено/);
    assert.match(content(ui.get("route-catalog-note")),/UDP.*IPv6.*не проверены/);
    const tags=(node:Element):string[]=>[node.tagName,...node.children.flatMap(tags)];
    assert.ok(!tags(ui.get("route-catalog-rows")).includes("script"));
  });
  test(name+" marks an absent server catalog as explicit legacy compatibility",()=>{
    const ui=groupRuntime(source);
    ui.model.routeCatalog={available:false,legacyFallback:true,routes:[]};
    ui.api.renderGroups(clone(ui.model));
    assert.match(content(ui.get("route-catalog-note")),/Сервер не передал каталог/);
    assert.match(content(ui.get("route-catalog-note")),/совместимости/);
  });
}

for(const [name,source] of sources){
  test(name+" preserves the verified system-route permission while changing sticky and allows explicit disabling",async()=>{
    const ui=groupRuntime(source), current=ui.model.groups[0];
    current.selection={mode:"sticky",affinity:"egress-ip",allowSystem:true};
    ui.api.renderGroups(clone(ui.model));ui.api.openGroup(ui.api.state().data.groups[0]);
    assert.equal(ui.get("group-system").checked,true);
    ui.get("group-sticky").checked=false;
    await ui.api.changeGroup("save");
    assert.deepEqual(ui.writes.at(-1).group.selection,{mode:"adaptive",affinity:"egress-ip",allowSystem:true});
    ui.api.openGroup(ui.api.state().data.groups[0]);
    ui.get("group-system").checked=false;
    await ui.api.changeGroup("save");
    assert.equal(ui.writes.at(-1).group.selection.allowSystem,false);
  });
}

for(const [name,source] of sources){
  test(name+" saves how much faster another server must be and keeps an unlisted value",async()=>{
    const ui=groupRuntime(source);
    ui.api.openGroup(ui.api.state().data.groups[0]);
    assert.equal(ui.get("group-gain").value,"");
    ui.get("group-gain").value="200";
    await ui.api.changeGroup("save");
    assert.deepEqual(ui.writes.at(-1).group.selection,{mode:"adaptive",affinity:"egress-ip",switchGainPercent:200});
    ui.api.openGroup(ui.api.state().data.groups[0]);
    assert.equal(ui.get("group-gain").value,"200");
    ui.get("group-gain").value="";
    await ui.api.changeGroup("save");
    assert.equal(ui.writes.at(-1).group.selection.switchGainPercent,null);
    ui.model.groups[0].selection={mode:"sticky",affinity:"egress-ip",switchGainPercent:75};
    ui.api.renderGroups(clone(ui.model));ui.api.openGroup(ui.api.state().data.groups[0]);
    await ui.api.changeGroup("save");
    assert.equal(ui.writes.at(-1).group.selection.switchGainPercent,75);
  });
}
