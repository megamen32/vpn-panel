#!/usr/bin/env python3
"""Exercise generated macOS BEZ Python on Linux with pure mocks, never touching live hosts."""
import importlib.util
import json
import sys
from pathlib import Path
from unittest import mock
from types import SimpleNamespace

source = sys.argv[1]
folder = Path(sys.argv[2])
spec = importlib.util.spec_from_file_location("bez_web_test_module", source)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

http = "  HTTPEnable : 1\n  HTTPProxy : 127.0.0.1\n  HTTPPort : 29209\n"
socks = "  SOCKSEnable : 1\n  SOCKSProxy : 127.0.0.1\n  SOCKSPort : 29208\n"
scoped_http = "  __SCOPED__ : <dictionary> {\n    en9 : <dictionary> {\n"
scoped_http += "".join("    " + line for line in http.splitlines(keepends=True)) + "    }\n  }\n"
proxy = {"http": "127.0.0.1:29209", "socks": "127.0.0.1:29208"}
for running, vpn, settings, expected in (
    (True, False, http, "http"),
    (True, False, http.replace("HTTP", "HTTPS"), "http"),
    (True, False, socks, "socks"),
    (True, True, http, "vpn"),
    (False, False, http, "off"),
    (True, False, http.replace("29209", "8080"), "off"),
    (True, False, http.replace("HTTPEnable : 1", "HTTPEnable : 0"), "off"),
    (True, False, scoped_http, "off"),
):
    output = "<dictionary> {\n" + settings + "}\n"
    with mock.patch.object(module.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=output)):
        assert module.active_proxy_state(running, vpn, proxy) == expected, (settings, expected)

with mock.patch.object(module.subprocess, "run", side_effect=OSError):
    assert module.active_proxy_state(True, False, proxy) is None

module.PORT_STATE = folder / "ports"
module.PORT_STATE.write_text("http=29209\nsocks=29208\n", encoding="utf8")
with mock.patch.object(module, "is_running", return_value=True), \
     mock.patch.object(module, "vpn_state", return_value={"running": False}), \
     mock.patch.object(module, "proxy_mode_state", return_value="http"), \
     mock.patch.object(module.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=socks)):
    status = module.status_payload()
    assert status["activeProxy"] == "socks" and status["proxyMode"] == "http", status

with mock.patch.object(module, "auto_curl", side_effect=[("401", .2, .3, 0), ("204", .4, .5, 0)]):
    sample = module.auto_measure("bez-ai-us", "route", 9012)
    assert sample["reachable"] and sample["latencyMs"] == 300 and sample["checkedAt"], sample
with mock.patch.object(module, "auto_curl", side_effect=[(None, 0, 0, 0), ("204", .4, .5, 0)]):
    fail = module.auto_measure("bez-de", "route", 9012)
    assert not fail["reachable"] and fail["latencyMs"] is None and "t.me" in fail["error"], fail

module.DIAGNOSTICS_HISTORY_PATH = folder / "history.json"
module.DIAGNOSTICS_LEGACY_PATH = folder / "legacy.json"
module.DIAGNOSTICS_HISTORY_LIMIT = 3
module.DIAGNOSTICS_HISTORY = None
module.DIAGNOSTICS_LEGACY_PATH.write_text(json.dumps({"finishedAt": module.utc_now(),
                                                     "results": [{"endpoint": "legacy", "ok": True}]}))
assert module.diagnostics_payload()["selected"] == "legacy"
module.record_diagnostics("manual", lambda rows: rows.append(sample))
previous_id = module.diagnostics_payload()["selected"]
module.record_diagnostics("leastping", lambda rows: rows.append(fail))
module.DIAGNOSTICS_HISTORY = None
history = module.diagnostics_payload()
assert [run["source"] for run in history["runs"]] == ["leastping", "manual", "manual"], history
assert history["results"] == [fail] and module.diagnostics_payload(previous_id)["results"] == [sample]
assert module.DIAGNOSTICS_HISTORY_PATH.stat().st_mode & 0o777 == 0o600
module.record_diagnostics("maxspeed", lambda rows: rows.append(sample))
assert len(module.diagnostics_payload()["runs"]) == 3
assert all(run["id"] != "legacy" for run in module.diagnostics_payload()["runs"])

outbounds = [
    {"tag": "us-cloudflare", "protocol": "vless",
     "settings": {"vnext": [{"users": [{"id": "must-never-appear"}]}]},
     "streamSettings": {"network": "ws", "security": "tls"}},
    {"tag": "us-reality", "protocol": "vless",
     "streamSettings": {"network": "tcp", "security": "reality"}},
]
transports = module.endpoint_transports({"outbounds": outbounds})
assert transports["us-cloudflare"] == {"network": "ws", "security": "tls"}, transports
assert transports["us-reality"]["security"] == "reality", transports
assert "must-never-appear" not in str(transports), transports

module.CONFIG_PATH = folder / "xray-config.json"
module.BASE_CONFIG_PATH = folder / "server-base.json"
module.BASE_CONFIG_PATH.write_text(json.dumps({"routing": {"rules": []}}), encoding="utf8")
module.CONFIG_PATH.write_text(json.dumps({
    "outbounds": outbounds + [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
    "routing": {"rules": [
        {"ruleTag": "bez-canary-test", "inboundTag": ["bez-canary-test"], "balancerTag": "test"},
        {"outboundTag": "bez-api"},
        {"ruleTag": "bez-custom-block", "domain": ["full:blocked.example"], "outboundTag": "block"},
        {"ruleTag": "bez-custom-direct", "domain": ["domain:local.example"], "outboundTag": "direct"},
        {"domain": ["domain:local.example", "domain:panel.example"], "ip": ["geoip:ru"], "outboundTag": "us-cloudflare"},
        {"network": "tcp,udp", "balancerTag": "bez-de"},
    ]},
}), encoding="utf8")
with mock.patch.object(module, "is_running", return_value=True):
    rows = module.xray_policy_payload()["rules"]
assert [row["action"] for row in rows] == ["block", "direct", "proxy", "proxy"], rows
assert [row["custom"] for row in rows] == [True, True, False, False], rows
assert rows[2]["match"]["domain"] == ["domain:local.example", "domain:panel.example"], rows
assert rows[2]["target"] == "us-cloudflare" and rows[3]["target"] == "bez-de", rows
assert "must-never-appear" not in str(rows), rows
assert module.xray_routing_revision()
module.CONFIG_PATH.unlink()
assert "error" in module.xray_policy_payload()

panel_policy = {"rules": [{"text": "panel.example", "match": "suffix", "through": ["vpn2"], "conditions": ["vpn"]}]}
with mock.patch.object(module, "fetch_server_policy", return_value=panel_policy) as fetch:
    assert module.server_policy_payload()["policy"] == panel_policy
    assert module.server_policy_payload()["policy"] == panel_policy
    assert fetch.call_count == 1
    module.server_policy_payload(force=True)
    assert fetch.call_count == 2

module.HOSTS_SOURCE_PATH = folder / "etc-hosts"
module.HOSTS_CACHE_PATH = folder / "cached-hosts.json"
original = "127.0.0.1 localhost\n# hello\n"
module.HOSTS_SOURCE_PATH.write_text(original, encoding="utf8")
live = module.hosts_preview()
assert live["source"] == "live" and live["fullText"] == original, live
assert any(item["domain"] == "localhost" and item["ip"] == "127.0.0.1" for item in live["records"]), live
assert set(live["plans"]) == {"vpn2", "vusa", "fin"}, live
module.HOSTS_SOURCE_PATH.unlink()
cached = module.hosts_preview()
assert cached["source"] == "cache" and cached["fullText"] == original and cached["warning"], cached
module.HOSTS_CACHE_PATH.unlink()
try:
    module.hosts_preview()
except RuntimeError as error:
    assert "Нет доступа" in str(error)
else:
    raise AssertionError("Missing hosts and cache must report error")
print("Regression OK: live/cache hosts, real HTTP codes, quorum, generated module")
