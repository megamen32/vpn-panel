import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import vm from "node:vm";
import { BEZ_CONFIRMATION_JS } from "../src/bez-confirmation-ui.js";
import { BEZ_DESKTOP_CONTRACT } from "../src/bez-desktop-contract.js";
import { BEZ_DASHBOARD_HTML } from "../src/bez-web-ui.js";
import { macHostsScript, macosBezWebUiPython } from "../src/macos-installer.js";

test("shared dashboard confirms once, cancels without replay and never offers to bypass hard errors", async () => {
  const request = BEZ_DASHBOARD_HTML.slice(BEZ_DASHBOARD_HTML.indexOf("async function request("), BEZ_DASHBOARD_HTML.indexOf("function showPage()"));
  for (const scenario of ["cancel", "escape", "continue", "repeat-warning", "hard-error", "unrelated-warning"]) {
    const posts: any[] = [], dialogs: any[] = [];
    const document = {
      body: { append() {} },
      createElement(tag: string) {
        const handlers: Record<string, () => void> = {};
        return {
          tag, children: [] as any[], style: { cssText: "" }, returnValue: "", removed: false,
          append(...nodes: any[]) { this.children.push(...nodes); },
          addEventListener(event: string, fn: () => void) { handlers[event] = fn; },
          showModal() {
            dialogs.push(this);
            this.returnValue = scenario === "cancel" ? "cancel" : scenario === "escape" ? "" : "continue";
            handlers.close();
          },
          remove() { this.removed = true; },
        };
      },
    };
    const context = vm.createContext({
      document,
      fetch: async (_path: string, options: any) => {
        posts.push(JSON.parse(options.body));
        const warning = posts.length === 1 || scenario === "repeat-warning";
        const status = scenario === "hard-error" ? 400 : warning ? 409 : 200;
        return {
          status, ok: status === 200,
          json: async () => status === 200 ? { ok: true } : {
            code: status === 409 ? "confirmation_required" : "invalid_config",
            confirmation: scenario === "unrelated-warning" ? "hosts-unverified" : "profile-cache",
            error: "fixture failure",
          },
        };
      },
    });
    vm.runInContext('var csrf="fixture";\n' + BEZ_CONFIRMATION_JS + request, context);
    const result = vm.runInContext('request("/api/v1/actions",{action:"profile",value:"full"})', context);
    if (scenario === "continue") { assert.equal((await result).ok, true); }
    else { await assert.rejects(result); }
    const confirmable = !["hard-error", "unrelated-warning"].includes(scenario);
    assert.equal(dialogs.length, confirmable ? 1 : 0, scenario);
    assert.equal(posts.length, ["continue", "repeat-warning"].includes(scenario) ? 2 : 1, scenario);
    if (posts.length === 2) { assert.deepEqual(posts[1], { action: "profile", value: "full", confirmation: "profile-cache" }); }
    if (dialogs.length) {
      assert.equal(dialogs[0].removed, true);
      const buttons = dialogs[0].children[2].children;
      assert.equal(buttons[0].autofocus, true, "Enter defaults to cancel");
      assert.deepEqual(buttons.map((b: any) => b.textContent), [BEZ_DESKTOP_CONTRACT.confirmationUi.cancel, BEZ_DESKTOP_CONTRACT.confirmationUi.proceed]);
    }
  }
});

test("Mac HTTP returns 409 without applying changes and accepts only a matching confirmed action with CSRF", () => {
  const fixture = String.raw`
import ast, base64, contextlib, io, json, os, re, secrets, sys, tempfile, threading, types
from pathlib import Path
from urllib.parse import urlparse
from http.server import BaseHTTPRequestHandler
tree=ast.parse(sys.stdin.read())
nodes=[n for n in tree.body if
       isinstance(n,ast.FunctionDef) and (n.name.startswith(("bez_desktop_", "bez_connection_")) or n.name in ("bez_rust_binary","desktop_action","desktop_rust_action_plan","run_cli","apply_hosts")) or
       isinstance(n,ast.ClassDef) and n.name in ("Handler","BezConfirmationRequired","BezConnectionFailure") or
       isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and (t.id=="BEZ_DESKTOP_CONTRACT" or t.id.startswith("BEZ_CONNECTION_")) for t in n.targets)]
ns=dict(globals(),_bez_contract_base64=base64)
exec(compile(ast.Module(body=nodes,type_ignores=[]),"<actual-agent>","exec"),ns)
calls=[];writes=[];hard_failure=False
def fake_run(arguments,**kwargs):
    calls.append(arguments[1:])
    if hard_failure: return types.SimpleNamespace(returncode=1,stdout="Xray rejected invalid config")
    command=arguments[1]
    flag="--use-cached" if command=="profile" else "--accept-unverified"
    if flag not in arguments:
        marker="PROFILE_CACHE" if command=="profile" else "HOSTS_UNVERIFIED"
        return types.SimpleNamespace(returncode=75,stdout="BEZ_CONFIRM_"+marker+": unavailable")
    writes.append(arguments[1:])
    return types.SimpleNamespace(returncode=0,stdout="confirmed")
state={"running":True,"capabilities":{"profiles":["smart","full"],"connections":["off","local","global"],"transports":[],"actions":["profile","hosts-target","off"]},"hosts":{"targets":[{"id":"fin"},{"id":"off"}],"groups":[]},"endpoint":{"candidates":[]}}
with tempfile.TemporaryDirectory() as folder:
    cli=Path(folder)/"bez";cli.touch()
    ns.update(CLI_PATH=cli,SITE_MUTATION_LOCAL=types.SimpleNamespace(fd=None),
              subprocess=types.SimpleNamespace(run=fake_run,PIPE=-1,STDOUT=-2,TimeoutExpired=TimeoutError),
              PROFILE_COMMAND_LOCK=threading.Lock(),COMMAND_LOCK=threading.Lock(),
              desktop_state_payload=lambda *args:state,status_payload=lambda:{},CSRF_TOKEN="fixture")
    def post(payload,csrf="fixture"):
        raw=json.dumps(payload).encode()
        handler=ns["Handler"].__new__(ns["Handler"])
        handler.headers={"Host":"127.0.0.1:28110","Origin":"http://127.0.0.1:28110","X-Bez-CSRF":csrf,"Content-Length":str(len(raw))}
        handler.path="/api/v1/actions";handler.rfile=io.BytesIO(raw);replies=[]
        handler.send_json=lambda status,body:replies.append((status,body))
        handler.do_POST()
        assert len(replies)==1
        return replies[0]
    for action,value,code in [("profile","full","profile-cache"),("hosts-target","fin","hosts-unverified")]:
        payload={"action":action,"value":value}
        before=len(writes)
        status,body=post(payload)
        assert status==409 and body["code"]=="confirmation_required" and body["confirmation"]==code,(status,body)
        assert len(writes)==before
        before_calls=len(calls)
        wrong={**payload,"confirmation":"hosts-unverified" if code=="profile-cache" else "profile-cache"}
        assert post(wrong)[0]==400 and len(calls)==before_calls
        confirmed={**payload,"confirmation":code}
        assert post(confirmed,csrf="stale")[0]==403 and len(writes)==before
        assert post(confirmed)[0]==200 and len(writes)==before+1
    before=len(writes);hard_failure=True
    assert post({"action":"profile","value":"full","confirmation":"profile-cache"})[0]==400
    assert len(writes)==before
print("HTTP warnings and consent accepted")
`;
  const result = spawnSync("python3", ["-c", fixture], { input: macosBezWebUiPython('"https://vpn.example.invalid"', '"fixture"'), encoding: "utf8", timeout: 15000 });
  assert.equal(result.status, 0, result.stderr + result.stdout);
});

test("Mac hosts confirmation preserves manual entries and cannot override a failed certificate check", () => {
  const directory = mkdtempSync(join(tmpdir(), "bez-hosts-confirm-"));
  try {
    const hosts = join(directory, "hosts");
    const original = "127.0.0.1 localhost\n::1 localhost\n192.0.2.77 private.example chatgpt.com # manual owner\n";
    let script = macHostsScript("203.0.113.9", "203.0.113.10").replaceAll("/etc/hosts", hosts);
    script = script.split("\n").filter(line => !line.includes("macOS only") && !line.includes("run with sudo")).join("\n");
    script = script.replace("flush_dns() { dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true; }", "flush_dns() { :; }\ndscacheutil() { printf 'ip_address: 203.0.113.10\\n'; }");
    for (const [code, confirmed, expected] of [[1, false, 75], [1, true, 0], [2, true, 1]] as const) {
      writeFileSync(hosts, original);
      const fixture = script.replace("edge_https_reachable() {", "edge_https_reachable() { return " + code + "; }\nunused_preflight() {");
      const args = ["-c", fixture, "bez-hosts-test", "vusa", ...(confirmed ? ["--accept-unverified"] : [])];
      const result = spawnSync("bash", args, { cwd: directory, encoding: "utf8", timeout: 10000 });
      assert.equal(result.status, expected, result.stderr);
      const after = readFileSync(hosts, "utf8");
      if (expected !== 0) { assert.equal(after, original); }
      else { assert.ok(after.startsWith(original)); assert.match(after, /203\.0\.113\.10\s+chatgpt\.com/); }
    }
  } finally { rmSync(directory, { recursive: true, force: true }); }
});
