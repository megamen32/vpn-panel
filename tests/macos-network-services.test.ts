import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { macNetworksPython } from "../src/macos-network-services.js";
import { macosSmartDnsController } from "../src/macos-smart-dns.js";
import { bezMacInstallerScript } from "../src/macos-installer.js";

function verify(source: string) {
  const result = spawnSync("python3", ["-"], {input: source, encoding: "utf8"});
  assert.equal(result.status, 0, result.stderr);
}

test("service edit addresses a stable service ID and touches only the requested setting", () => {
  verify(`from pathlib import Path
APP_DIR = Path("/tmp/bez-test")
` + macNetworksPython + `
PORT_STATE = "ports"
calls = []
read_value = lambda *args: "28108"
network_command = lambda args, timeout=12: calls.append(args)
run_cli = lambda args: calls.append(args)
row = {"id":"usb", "name":"iPhone USB USB", "canProxy":True, "canDns":True, "dns":[], "dnsPort":53}
network_payload = lambda: {"services":[dict(row, id="wifi"), row], "scopedDns":True}
change_service({"id":"usb", "action":"proxy", "mode":"socks"})
assert calls == [["service-prepare"], [NETWORK_TOOL, "proxy", "usb", "socks", "28108"]]
calls.clear()
change_service({"id":"usb", "action":"dns", "mode":"custom", "addresses":["1.1.1.1","::1"]})
assert calls == [[NETWORK_TOOL, "dns", "usb", "custom", "1.1.1.1", "::1"]]
calls.clear()
for bad in [dict(id="missing", action="proxy", mode="off"),dict(id="usb", action="dns", mode="custom", addresses=["8.8.8.8 bad"])]:
    try: change_service(bad)
    except ValueError: pass
    else: raise AssertionError("accepted invalid input")
assert not calls
change_service(dict(id="usb",action="dns",mode="smart"))
assert calls == [["service-smart-dns","usb"]]
`);
});

test("removing Smart DNS on one service keeps the shared resolver for another", () => {
  verify(macosSmartDnsController.replace('if __name__ == "__main__":','if False:') + `
with tempfile.TemporaryDirectory() as d:
    SNAPSHOT = Path(d) / "snapshot"
    SNAPSHOT.write_bytes(plistlib.dumps({"wifi": {}, "usb": {}}))
    calls = []
    def change_preferences(action, service):
        calls.append((action,service))
        saved = plistlib.loads(SNAPSHOT.read_bytes()); del saved[service]
        SNAPSHOT.write_bytes(plistlib.dumps(saved))
    flush_dns = lambda: None
    disable_dns("usb")
    assert calls == [("restore","usb")]
    assert plistlib.loads(SNAPSHOT.read_bytes()) == {"wifi": {}}
`);
});

test("the shipped web API and editor share the per-service endpoint", () => {
  const cli = bezMacInstallerScript("https://example.test", "mock-token");
  assert.match(cli, /<section id="networks">/);
  assert.match(cli, /network_command\(\[NETWORK_TOOL, "list"\]\)/);
  assert.match(cli, /with COMMAND_LOCK:\n +change_service\(payload\)/);
  assert.match(cli, /service-smart-dns\) \[\[ \$# == 2/);
});
