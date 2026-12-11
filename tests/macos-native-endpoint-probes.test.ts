import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { bezMacInstallerScript, macosBezWebUiPython } from "../src/macos-installer.js";
import { BEZ_CONTROL_DIRECT_CIDRS } from "../src/routing-rules.js";

test("automatic and pinned profiles measure each endpoint in the user's running Xray", async () => {
  const dir = await mkdtemp(join(tmpdir(), "bez-main-probes-"));
  try {
    const cli = bezMacInstallerScript("https://example.test", "test-token");
    const block = cli.match(/materialize_config\(\) \{[\s\S]*?<<'PY'\n([\s\S]*?)\nPY\n/);
    assert.ok(block);
    await writeFile(join(dir, "materialize.py"), block[1]);
    await writeFile(join(dir, "dashboard.py"), macosBezWebUiPython('"https://example.test"', '"test-token"'));
    const result = spawnSync("python3", ["-c", `
import json, pathlib, runpy, subprocess, sys
from unittest.mock import patch
p = pathlib.Path.cwd()
base = {"inbounds": [], "outbounds": [{"tag": "direct", "protocol": "freedom"},
        {"tag": "a", "protocol": "vless"}, {"tag": "b", "protocol": "hysteria2"}],
        "routing": {"balancers": [{"tag": "bez-de", "selector": ["a"]}],
                    "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "bez-de"}]}}
(p / "base").write_text(json.dumps(base))
dashboard = runpy.run_path(str(p / "dashboard.py"))
probe = dashboard["EndpointProbeXray"]()
for selection in ["auto", "a"]:
    (p / "endpoint").write_text(selection)
    subprocess.run([sys.executable, "materialize.py", "base", "heal", "custom",
                    "endpoint", "29111", "0", "active"], check=True)
    config = json.loads((p / "active").read_text())
    rules = config["routing"]["rules"]
    protected = [rule for rule in rules if rule.get("ruleTag") == "bez-control-direct"]
    expected_control_cidrs = ${JSON.stringify(BEZ_CONTROL_DIRECT_CIDRS)}
    assert len(protected) == (1 if expected_control_cidrs else 0)
    if protected:
        assert rules[1] == protected[0]
        assert protected[0]["ip"] == expected_control_cidrs
    with patch.dict(probe.ensure.__globals__, is_running=lambda: True), \\
         patch.object(subprocess, "Popen", side_effect=AssertionError("spawned a second Xray")):
        probe.ensure(config, ("en0",))
    assert set(probe.ports) == {"a", "b"}
    for endpoint, port in probe.ports.items():
        listener = next(i for i in config["inbounds"] if i["port"] == port)
        assert listener["listen"] == "127.0.0.1"
        route = next(r for r in rules if r.get("inboundTag") == [listener["tag"]])
        assert route["outboundTag"] == endpoint
`], { cwd: dir, env: { ...process.env, HOME: dir }, encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
