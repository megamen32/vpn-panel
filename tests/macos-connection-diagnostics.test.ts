import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { macosConnectionDiagnosticsPython } from "../src/macos-connection-diagnostics.js";
import { bezMacInstallerScript } from "../src/macos-installer.js";

function verify(body: string) {
  const python = `import datetime, json, subprocess, tempfile, threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
` + macosConnectionDiagnosticsPython + "\n" + body;
  const result = spawnSync("python3", ["-c", python], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
}

test("manual comparison respects the active physical resolver and uses the configured local SOCKS port", () => {
  verify(`
is_running = lambda: True
smart_dns_state = lambda _: {"configured": True, "running": False}
read_value = lambda path, name, default: "29208"
PORT_STATE = None
utc_now = lambda: "test"
calls = []
def compare_probe(key, label, options):
    calls.append((key, options))
    return {"id": key, "state": "ok"}
report = connection_compare_payload()
assert not report["smartDnsActive"]
assert [r["id"] for r in report["rows"]] == ["smart_dns", "socks", "upstream"]
assert report["rows"][0]["state"] == "skipped"
assert dict(calls)["socks"] == ["--noproxy", "", "--socks5-hostname", "127.0.0.1:29208"]
assert set(dict(calls)) == {"socks", "upstream"}
smart_dns_state = lambda _: {"configured": True, "running": True}
calls.clear()
assert connection_compare_payload()["smartDnsActive"]
assert dict(calls)["smart_dns"] == ["--noproxy", "*"]
is_running = lambda: False
smart_dns_state = lambda _: {"configured": False, "running": False}
assert connection_compare_payload()["rows"][1]["state"] == "skipped"
`);
});

test("bounded curl timings remain separate from HTTP availability and DoH DNS response validation", () => {
  verify(`
from types import SimpleNamespace
def mock_curl(code, data, rc=0, body=b""):
    def mock(argv, **kwargs):
        assert argv[:2] == ["/usr/bin/curl", "-q"]
        assert "--max-time" in argv and "--max-filesize" in argv and kwargs["timeout"] < 10
        if body:
            assert kwargs["input"] == COMPARE_DNS_QUERY
            Path(argv[argv.index("--output")+1]).write_bytes(body)
        return SimpleNamespace(stdout=(code + " " + data).encode(), returncode=rc)
    return mock
timings = "0.012 0.042 0.077 0.105 0.108"
subprocess.run = mock_curl("403", timings)
r = compare_probe("smart_dns", "Smart DNS", ["--noproxy", "*"])
assert r["state"] == "limited" and r["httpCode"] == 403 and r["totalMs"] == 108
assert (r["dnsMs"], r["tcpMs"], r["tlsMs"], r["firstByteMs"]) == (12,30,35,105)
for http_code, curl_code in (("403", 63), ("451", 28), ("302", 18)):
    subprocess.run = mock_curl(http_code, timings, rc=curl_code)
    row = compare_probe("smart_dns", "Smart DNS", [])
    assert row["state"] == "limited" and row["httpCode"] == int(http_code), row
subprocess.run = mock_curl("200", timings, rc=28)
assert compare_probe("socks", "SOCKS", [])["state"] == "error"
subprocess.run = mock_curl("200", timings)
assert compare_probe("smart_dns", "Smart DNS", [])["state"] == "ok"
subprocess.run = mock_curl("000", "0.012 0.000 0.000 0.000 4.002", rc=28)
r = compare_probe("smart_dns", "Smart DNS", [])
assert r["state"] == "error" and r["totalMs"] == 4002 and r["tlsMs"] is None and r["httpCode"] is None
subprocess.run = mock_curl("200", timings, body=b"not a DNS response")
assert compare_probe("upstream", "DNS", [])["state"] == "error"
valid = COMPARE_DNS_QUERY[:2] + bytes.fromhex("81800001000100000000") + COMPARE_DNS_QUERY[12:] + bytes.fromhex("c00c000100010000003c00045db8d822")
subprocess.run = mock_curl("200", timings, body=valid)
assert compare_probe("upstream", "DNS", [])["state"] == "ok"
`);
});

test("the local comparison uses the normal CSRF protected POST handler", () => {
  const script = bezMacInstallerScript("https://test.invalid", "test");
  assert.match(script, /def connection_compare_payload\(/);
  assert.match(script, /if path == "\/api\/connection-compare":\s+self.send_json\(200, connection_compare_payload\(\)\)/);
  assert.ok(script.lastIndexOf("def do_POST(self):", script.indexOf('if path == "/api/connection-compare"')) >= 0);
});
