import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { macosBezWebUiPython } from "../src/macos-installer.js";
import { macosConnectionControlPython, macosConnectionCliPython } from "../src/macos-connection-control.js";

test("a stalled Global CLI returns an HTTP error within its budget and reaps the child", () => {
  const fixture = String.raw`
import ast, base64, contextlib, fcntl, io, json, math, os, pathlib, secrets, select, signal, socket, stat, subprocess, sys, tempfile, threading, time
from pathlib import Path
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
tree = ast.parse(sys.stdin.read())
names = {"run_cli", "BezConfirmationRequired", "BezConnectionFailure", "Handler"}
nodes = []
for node in tree.body:
    if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and (node.name in names or node.name.startswith("bez_connection_")):
        nodes.append(node)
    elif isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and
            (target.id == "BEZ_DESKTOP_CONTRACT" or target.id.startswith("BEZ_CONNECTION_")) for target in node.targets):
        nodes.append(node)
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    cli, pid_file = root / "bez", root / "child-pid"
    cli.write_text("#!/usr/bin/env python3\nimport os,time,pathlib\npathlib.Path(" + repr(str(pid_file)) + ").write_text(str(os.getpid()))\ntime.sleep(60)\n")
    cli.chmod(0o700)
    namespace = dict(globals(), CLI_PATH=cli, APP_DIR=root, _bez_contract_base64=base64,
                     CSRF_TOKEN="fixture-session", SITE_MUTATION_LOCAL=threading.local(),
                     COMMAND_LOCK=threading.Lock(), PROFILE_COMMAND_LOCK=threading.Lock())
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "<shipped-web>", "exec"), namespace)
    namespace["BEZ_CONNECTION_SECONDS"] = 2.0
    namespace["BEZ_CONNECTION_KILL_GRACE"] = 0.5
    def unexpected_state():
        raise AssertionError("failed connection must not wait for a success status")
    namespace["status_payload"] = unexpected_state
    handler = namespace["Handler"].__new__(namespace["Handler"])
    body = json.dumps({"mode": "global"}).encode()
    handler.path = "/api/connection"
    handler.headers = {"Host": "127.0.0.1:28110", "Origin": "http://127.0.0.1:28110",
                       "X-Bez-CSRF": "fixture-session", "Content-Length": str(len(body))}
    handler.rfile = io.BytesIO(body)
    replies = []
    handler.send_json = lambda status, payload: replies.append((status, payload))
    def overdue(*_):
        raise AssertionError("connection action exceeded its deadline")
    signal.signal(signal.SIGALRM, overdue)
    signal.setitimer(signal.ITIMER_REAL, 8)
    started = time.monotonic()
    try:
        handler.do_POST()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    assert time.monotonic() - started < 6.0
    assert replies and replies[0][0] == 503, replies
    assert replies[0][1]["code"] == "connection_timeout", replies
    assert pid_file.exists(), "fixture child was not actually started"
    try:
        os.kill(int(pid_file.read_text()), 0)
    except ProcessLookupError:
        pass
    else:
        raise AssertionError("expired connection left its child alive")
`;
  const result = spawnSync("python3", ["-c", fixture], {
    input: macosBezWebUiPython(JSON.stringify("https://example.test"), JSON.stringify("fixture-token")),
    encoding: "utf8", timeout: 15000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr + result.stdout);
});

test("Global native supervision preserves rollback ownership and never substitutes missing root authority", () => {
  const result = spawnSync("python3", ["tests/macos_connection_deadline_fixtures.py"], {
    input: JSON.stringify({common: macosConnectionControlPython, cli: macosConnectionCliPython}),
    encoding: "utf8", timeout: 90000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr + result.stdout);
});
