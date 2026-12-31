import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import vm from "node:vm";

const root = new URL("../../rust/bez-gateway/src/kvm-panel/", import.meta.url);
const script = new URL("page.js", root);
const html = new URL("index.html", root);
const good = {working:true,address:"192.168.10.2",countries:["DE"],telegram:null};
const proxy = {address:"192.168.10.2",port:21917,lanOnly:true};
const envelope = data => ({ok:true,status:200,json:async()=>({code:0,data})});
const guest = {ok:false,status:401};
const unexpectedGuest = envelope({files:[]});

async function view(responses) {
  const calls = [];
  const nodes = new Map();
  const element = id => {
    if (!nodes.has(id)) nodes.set(id, {hidden:true,textContent:"",href:"",addEventListener(_type,handler){this.click=handler},removeAttribute(key){delete this[key]}});
    return nodes.get(id);
  };
  const ctx=vm.createContext({
    document:{getElementById:element}, Intl, URLSearchParams, AbortSignal,
    fetch:async(path,init)=>{
      calls.push({path,init});
      if (!responses.length) throw Error("unexpected request");
      return responses.shift();
    },
  });
  const result = vm.runInContext(await readFile(script, "utf8"),ctx);
  await result;
  return {calls, element};
}

test("protected stock session executes only the fixed foreground script", async () => {
  const {calls,element}=await view([guest,envelope({files:["bezvpn-status.sh"]}),envelope({log:JSON.stringify(good)})]);
  assert.equal(calls.length,3);
  assert.equal(calls[0].path,"/api/vm/script");
  assert.equal(calls[0].init.credentials,"omit");
  assert.equal(calls[1].init.credentials,"same-origin");
  assert.equal(calls[2].path,"/api/vm/script/run");
  assert.deepEqual(JSON.parse(calls[2].init.body),{name:"bezvpn-status.sh",type:"foreground"});
  assert.ok(calls.every(({init})=>init.redirect==="error"&&init.cache==="no-store"));
  assert.equal(element("controls").hidden,false);
  assert.equal(element("status").textContent,"Работает");
  assert.match(element("router").textContent,/192\.168\.10\.2/);
  assert.equal(element("telegram").hidden,true);
});

test("stock auth disabled, missing script, or invalidated session refuse execution", async()=>{
  for (const responses of [[unexpectedGuest],[guest,envelope({files:[]})],[guest,guest]]) {
    const {calls,element}=await view(responses);
    assert.ok(calls.length<=2);
    assert.equal(element("controls").hidden,true);
    assert.equal(element("telegram").hidden,true);
  }
});

test("malformed reports fail closed, never display secrets or attacker links", async()=>{
  for (const log of [JSON.stringify({...good,secret:"fixture-secret"}),
    JSON.stringify({...good,address:"https://evil.invalid"}),
    JSON.stringify({...good,countries:["<script>"]}),
    JSON.stringify({...good,working:1}),"fixture-secret"]) {
    const {element}=await view([guest,envelope({files:["bezvpn-status.sh"]}),envelope({log})]);
    assert.equal(element("controls").hidden,true);
    assert.ok(!element("access").textContent.includes("fixture-secret"));
    assert.equal(element("telegram").hidden,true);
  }
});

test("Telegram link is fixed to a typed private address and the reported LAN-only port", async()=>{
  const {element}=await view([guest,envelope({files:["bezvpn-status.sh"]}),envelope({log:JSON.stringify({...good,telegram:proxy})})]);
  assert.equal(element("telegram").href,"tg://socks?server=192.168.10.2&port=21917");
  assert.equal(element("telegram").hidden,false);
});

test("no active write forms or uploaded executable request", async()=>{
  const contents=await readFile(html,"utf8");
  const js=await readFile(script,"utf8");
  assert.doesNotMatch(contents,/<form\b|type="password"/i);
  assert.doesNotMatch(js,/script\/upload|FormData|new Blob|localStorage|sessionStorage/);
  assert.match(contents,/Смена подписки и маршрутов пока недоступна/);
  assert.match(contents,/Sipeed NanoKVM/);
});

test("session loss on refresh clears previously displayed status and offers retry", async()=>{
  const listing=envelope({files:["bezvpn-status.sh"]});
  const responses=[guest,listing,envelope({log:JSON.stringify({...good,telegram:proxy})})];
  const {element}=await view(responses);
  assert.equal(element("controls").hidden,false);
  assert.ok(element("router").textContent.includes("192.168.10.2"));
  responses.push(guest,guest);
  await element("refresh").click();
  assert.equal(element("controls").hidden,true);
  assert.equal(element("status").textContent,"");
  assert.equal(element("region").textContent,"");
  assert.equal(element("router").textContent,"");
  assert.equal(element("telegram").href,undefined);
  assert.equal(element("refresh").disabled,false);
  responses.push(guest,listing,envelope({log:JSON.stringify(good)}));
  await element("refresh").click();
  assert.equal(element("controls").hidden,false);
});
test("retry remains outside the hidden authenticated controls", async()=>{
  const contents=await readFile(html,"utf8");
  assert.match(contents, /id="refresh"[^>]*>[^<]+<\/button>[\s\S]*<section id="controls" hidden>/);
});

test("Telegram refuses unavailable, malformed or non-LAN endpoint reports",async()=>{
  for (const telegram of [true,{...proxy,lanOnly:false},
    {...proxy,address:"8.8.8.8"},{...proxy,address:"192.168.10.3"},
    {...proxy,port:0},{...proxy,port:65536},{...proxy,port:"21917"},
    {...proxy,token:"fixture-secret"}]) {
    const {element}=await view([guest,envelope({files:["bezvpn-status.sh"]}),
      envelope({log:JSON.stringify({...good,telegram})})]);
    assert.equal(element("controls").hidden,true);
    assert.equal(element("telegram").hidden,true);
    assert.equal(element("telegram").href,undefined);
    assert.ok(!element("access").textContent.includes("fixture-secret"));
  }
  const {element}=await view([guest,envelope({files:["bezvpn-status.sh"]}),
    envelope({log:JSON.stringify({...good,working:false,countries:[],telegram:proxy})})]);
  assert.equal(element("telegram").hidden,true);
  assert.equal(element("controls").hidden,true);
});
