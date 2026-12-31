import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import vm from "node:vm";

const script = await readFile(new URL("../../rust/bez-gateway/src/kvm/page.js", import.meta.url), "utf8");

// Both tags use the same Go response envelope and string log. Only 2.5.4
// also checks the terminal permission after authenticating the session.
const firmware = [
  { version: "1.4.3", checksTerminalPermission: false },
  { version: "2.5.4", checksTerminalPermission: true },
];
const fixture = ({
  stock = firmware[0], signedIn = true, requiresLogin = true, terminal = true, ram = true
} = {}) => {
  const calls = [];
  const nodes = new Map();
  let uploaded;
  let id;
  const element = () => ({
    hidden: true, textContent: "", value: "", handlers: {},
    addEventListener(event, fn) { this.handlers[event] = fn; },
    replaceChildren(...children) { this.children = children; },
    removeAttribute(name) { delete this[name]; }
  });
  const node = key => {
    if (!nodes.has(key)) nodes.set(key, element());
    return nodes.get(key);
  };
  const success = data => ({ok:true,status:200,json:async () => ({code:0,msg:"success",data})});
  const guest = { ok:false, status:401, json:async () => "unauthorized" };
  const fetch = async (path, init) => {
    calls.push({path,init});
    if (init.credentials === "omit") return requiresLogin ? guest : success({});
    if (!signedIn) return guest;
    if (stock.checksTerminalPermission && !terminal) {
      return {ok:false,status:403,json:async () => "forbidden"};
    }
    assert.equal(init.credentials, "same-origin");
    if (path === "/api/vm/script") return success({files:["bezvpn.sh"]});
    if (path === "/api/vm/script/upload") {
      assert.equal(init.method, "POST");
      const file = init.body.get("file");
      id = /^bezvpn-inbox-([a-f0-9]{32})\.sh$/.exec(file.name)[1];
      uploaded = await file.text();
      return success({file:file.name});
    }
    assert.equal(path, "/api/vm/script/run");
    assert.equal(init.method, "POST");
    assert.equal(init.headers["Content-Type"], "application/json");
    assert.deepEqual(JSON.parse(init.body), {name:"bezvpn.sh",type:"foreground"});
    return success({log:JSON.stringify({
      address:"10.77.0.20", working:true, countries:["DE"], telegram:true,
      outcomes:id ? {[id]:true} : {}, sites:{}, subscription:ram
    }) + "\n"});
  };
  const ctx = vm.createContext({
    document:{getElementById:node,querySelectorAll:() => [],createElement:element},
    fetch, AbortSignal, TextEncoder, FormData, Blob, Uint8Array, URLSearchParams, URL,
    crypto:globalThis.crypto, btoa, setTimeout:(callback) => queueMicrotask(callback)
  });
  const run = text => vm.runInContext(text, ctx);
  const started = run(script);
  return { started, node, run, calls, upload:() => uploaded };
};

test("unknown session, missing terminal permission, and login-disabled Sipeed fail closed", async () => {
  for (const options of [
    ...firmware.flatMap(stock => [{stock,signedIn:false},{stock,requiresLogin:false}]),
    {stock:firmware[1],terminal:false}
  ]) {
    const page = fixture(options);
    await page.started;
    await page.run('save({action:"site",host:"example.org",proxy:true})');
    assert.equal(page.node("controls").hidden, true);
    assert.ok(page.calls.every(({path}) => path === "/api/vm/script"));
  }
});

for (const stock of firmware) {
  test(`Sipeed ${stock.version}: stock login, foreground log and typed upload`, async () => {
    const page = fixture({stock});
    await page.started;
    assert.equal(page.node("controls").hidden, false);
    assert.equal(page.node("status").textContent, "Работает");
    assert.match(page.node("region").textContent, /Германия/);
    assert.equal(page.node("telegram").href, "tg://socks?server=10.77.0.20&port=21908");
    await page.run('save({action:"site",host:"example.org",proxy:true})');
    const data = /^# bezvpn-v1 ([A-Za-z0-9+/=]+)\n$/.exec(page.upload())[1];
    assert.deepEqual(JSON.parse(Buffer.from(data,"base64")), {
      action:"site",host:"example.org",proxy:true
    });
    const paths = page.calls.map(({path}) => path);
    assert.equal(paths[paths.indexOf("/api/vm/script/upload")+1], "/api/vm/script/run");
    assert.equal(page.node("feedback").textContent, "Сохранено.");
  });
}

test("subscription input is hidden without RAM storage and never uploaded there", async () => {
  const page = fixture({ram:false});
  await page.started;
  assert.equal(page.node("subscription").hidden, true);
  await page.run('save({action:"subscription",link:"https://example.org/sub/example"})');
  assert.equal(page.upload(), undefined);
});

test("a fresh RAM inbox receives a replacement without rendering the link", async () => {
  const page = fixture();
  await page.started;
  const link = "https://example.org/sub/example";
  await page.run(`save({action:"subscription",link:${JSON.stringify(link)}})`);
  assert.equal(page.node("subscription").hidden, false);
  assert.equal(page.node("feedback").textContent, "Сохранено.");
  assert.equal(page.upload().includes(link), false);
  const bytes = page.upload().slice("# bezvpn-v1 ".length).trim();
  assert.deepEqual(JSON.parse(Buffer.from(bytes,"base64")), {action:"subscription",link});
});
