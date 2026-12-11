import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { runInNewContext } from "node:vm";
import { macosBezWebUiPython } from "../src/macos-installer.js";

const generated = () => macosBezWebUiPython(JSON.stringify("https://vpn.example.com"), JSON.stringify("test-client-token"));

function dashboardRequest(fetch: (...args: any[]) => Promise<any>) {
  const source = generated();
  const start = source.indexOf("const desktopContract =");
  const end = source.indexOf("\nfunction formatEndpointTransport", start);
  assert.ok(start >= 0 && end > start);
  return runInNewContext('let csrf = "old-session";\n' + source.slice(start, end) + "\nrequest", { fetch });
}

const response = (status: number, data: unknown) => ({ ok: status >= 200 && status < 300, status, json: async () => data });

test("Mac dashboard refreshes a restarted local session once before the rejected site check", async () => {
  const calls: Array<{ path: string; options: any }> = [];
  const request = dashboardRequest(async (path: string, options: any) => {
    calls.push({ path, options });
    if (calls.length === 1) return response(403, { code: "csrf_mismatch", error: "session changed" });
    if (path === "/api/v1/session") return response(200, { csrfToken: "current-session" });
    return response(200, { result: { host: "mcp.example.com", route: "direct" } });
  });
  const result = await request("/api/site-rule", { address: "mcp.example.com", action: "check" });
  assert.equal(result.route, "direct");
  assert.deepEqual(calls.map(call => call.path), ["/api/v1/actions", "/api/v1/session", "/api/v1/actions"]);
  assert.equal(calls[0].options.headers["X-Bez-CSRF"], "old-session");
  assert.equal(calls[2].options.headers["X-Bez-CSRF"], "current-session");
  assert.equal(calls[0].options.body, calls[2].options.body);
});

test("Mac dashboard never replays host rejection, network failure or repeated session rejection", async () => {
  for (const failure of ["host", "origin", "network", "repeated"]) {
    let calls = 0;
    const request = dashboardRequest(async (path: string) => {
      calls++;
      if (failure === "network") throw new Error("connection interrupted");
      if (failure === "host") return response(403, { code: "invalid_host", error: "host rejected" });
      if (failure === "origin") return response(403, { code: "invalid_origin", error: "origin rejected" });
      return path === "/api/v1/session"
        ? response(200, { csrfToken: "current-session" })
        : response(403, { code: "csrf_mismatch", error: "session changed" });
    });
    await assert.rejects(request("/api/site-rule", { address: "mcp.example.com", action: "check" }));
    assert.equal(calls, failure === "repeated" ? 3 : 1);
  }
});

test("Mac local contract and session endpoints preserve Host, Origin and CSRF protection", () => {
  const fixture = String.raw`
import ast, base64, contextlib, io, json, secrets, sys, threading
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
tree = ast.parse(sys.stdin.read())
handler = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Handler")
contract = next(node for node in tree.body if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "BEZ_DESKTOP_CONTRACT" for target in node.targets))
calls = []
def site_edit(payload):
    calls.append(payload)
    return {"host": payload["address"], "route": "direct"}
namespace = dict(BaseHTTPRequestHandler=BaseHTTPRequestHandler, json=json, secrets=secrets, _bez_contract_base64=base64,
                 urlparse=urlparse, parse_qs=parse_qs, CSRF_TOKEN="current-session",
                 PROFILE_COMMAND_LOCK=threading.Lock(), COMMAND_LOCK=threading.Lock(),
                 site_runtime_guard=contextlib.nullcontext, site_edit=site_edit)
exec(compile(ast.Module(body=[contract, handler], type_ignores=[]), "<handler>", "exec"), namespace)
def invoke(method, host, token=None, path=None, origin=None):
    obj = namespace["Handler"].__new__(namespace["Handler"])
    obj.headers = {"Host": host}
    if origin is not None: obj.headers["Origin"] = origin
    if token is not None: obj.headers["X-Bez-CSRF"] = token
    obj.path = path or ("/api/v1/session" if method == "GET" else "/api/site-rule")
    body = json.dumps({"address": "mcp.example.com", "action": "check"}).encode()
    obj.headers["Content-Length"] = str(len(body))
    obj.rfile = io.BytesIO(body)
    result = []
    obj.send_json = lambda status, payload: result.append((status, payload))
    getattr(obj, "do_" + method)()
    return result[0]
assert invoke("GET", "127.0.0.1:28110") == (200, {"csrfToken": "current-session"})
assert invoke("GET", "foreign.example:28110")[0] == 403
contract_result = invoke("GET", "127.0.0.1:28110", path="/api/v1/contract", origin="http://127.0.0.1:28110")
assert contract_result == (200, namespace["BEZ_DESKTOP_CONTRACT"])
assert contract_result[1]["schema"] == "bez.desktop.contract.v1"
for method in ("GET", "POST"):
    rejected = invoke(method, "127.0.0.1:28110", "current-session", origin="https://foreign.example")
    assert rejected[0] == 403 and rejected[1]["code"] == "invalid_origin"
assert invoke("GET", "localhost:28110", origin="http://localhost:28110")[0] == 200
assert invoke("GET", "127.0.0.1:28110", origin="http://127.0.0.1:9999")[0] == 403
for token in (None, "stale-session"):
    result = invoke("POST", "127.0.0.1:28110", token)
    assert result[0] == 403 and result[1]["code"] == "csrf_mismatch"
assert not calls
assert invoke("POST", "foreign.example:28110", "current-session")[1]["code"] == "invalid_host"
assert not calls
assert invoke("POST", "127.0.0.1:28110", "current-session")[0] == 200
assert len(calls) == 1 and calls[0]["action"] == "check"
print("session guard and site dispatch passed")
`;
  const result = spawnSync("python3", ["-c", fixture], { input: generated(), encoding: "utf8", timeout: 10000 });
  assert.equal(result.status, 0, result.stderr + result.stdout);
});

test("Mac dashboard basic controls share the v1 action dispatcher while specialized routes remain compatible", async () => {
  const calls: Array<{path: string; body: any}> = [];
  const request = dashboardRequest(async (path: string, options: any) => {
    calls.push({path, body: options.body ? JSON.parse(options.body) : undefined});
    if (path === "/api/v1/actions") return response(200, {
      message: "done", status: {legacy: true}, state: {schema: "bez.desktop.state.v1"},
      operation: {state: "running"}, result: {route: "direct"},
    });
    return response(200, {compatible: true, currentVersion: "1.2.0"});
  });
  const cases: Array<[string, unknown, unknown]> = [
    ["/api/profile", {profile: "all"}, {action: "profile", value: "full"}],
    ["/api/profile", {profile: "ru"}, {action: "profile", value: "except-ru"}],
    ["/api/profile", {profile: "smart"}, {action: "profile", value: "smart"}],
    ["/api/connection", {mode: "socks"}, {action: "connection", value: "global", transport: "socks"}],
    ["/api/connection", {mode: "local"}, {action: "connection", value: "local"}],
    ["/api/endpoint", {endpoint: "edge-a"}, {action: "endpoint", value: "edge-a"}],
    ["/api/endpoint", {endpoint: "auto", strategy: "maxspeed"}, {action: "endpoint-auto-speed"}],
    ["/api/endpoint", {endpoint: "auto"}, {action: "endpoint-auto-ping"}],
    ["/api/off", {}, {action: "off"}],
    ["/api/update", {}, {action: "update"}],
    ["/api/diagnostics/run", {}, {action: "check"}],
    ["/api/cli-update", {install: true}, {action: "upgrade"}],
    ["/api/cli-update", {enabled: false}, {action: "auto-update", value: false}],
    ["/api/hosts", {target: "vpn2"}, {action: "hosts-target", value: "vpn2"}],
    ["/api/site-rule", {address: " mcp.example.com ", action: "check"}, {action: "route-check", value: "mcp.example.com"}],
  ];
  for (const [path, body, expected] of cases) {
    calls.length = 0;
    const result = await request(path, body);
    assert.equal(calls[0].path, "/api/v1/actions", path);
    assert.deepEqual(calls[0].body, expected);
    assert.ok(result);
    assert.ok(!calls.some(call => call.path === "/api/status"), "post-action dashboard status uses the same observation");
  }
  for (const [path, body] of [
    ["/api/profile", {profile: "all", scope: "local"}],
    ["/api/policy", {policy: {rules: []}, apply: true}],
    ["/api/vpn", {enabled: true, backend: "sing-box"}],
    ["/api/diagnostics/run", {endpoint: "edge-a"}],
    ["/api/site-rule", {address: "https://example.com/path", action: "check"}],
    ["/api/hosts", {target: "refresh"}],
    ["/api/cli-update", {check: true}],
  ] as Array<[string, unknown]>) {
    calls.length = 0;
    assert.equal((await request(path, body)).compatible, true);
    assert.equal(calls[0].path, path);
    assert.equal(calls.length, 1);
  }
});
