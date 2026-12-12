import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { macosAutoPython } from "../src/macos-auto.js";
import { macosCountryPolicyPython, macosCountryWebPython, macosCountryShell } from "../src/macos-exit-country.js";
import { bezMacInstallerScript } from "../src/macos-installer.js";

function verify(body: string) {
  const python = "import json, tempfile\nfrom pathlib import Path\n" + macosCountryPolicyPython + "\n" + macosCountryWebPython + "\n" + body;
  const result = spawnSync("python3", ["-c", python], {encoding:"utf8"});
  assert.equal(result.status, 0, result.stderr);
}
test("exact exit catalog and the profile grant restrict only the main group, including old network cache", () => {
  verify(`
known=["de-hysteria2","full-de-relay","fi-hysteria2","fi-helsinki-relay","us-hysteria2","us-looking-unknown","full-de-relay-mobile","direct","block"]
cfg={"outbounds":[{"tag":tag,"protocol":"freedom" if tag=="direct" else "blackhole" if tag=="block" else "vless"} for tag in known],
     "routing":{"rules":[{"balancerTag":"bez-de"},{"balancerTag":"bez-ai-us"}],
     "balancers":[{"tag":"bez-de","selector":["de-hysteria2","full-de-relay","fi-hysteria2","fi-helsinki-relay"],"fallbackTag":"de-hysteria2"},
                  {"tag":"bez-ai-us","selector":["us-hysteria2"],"fallbackTag":"fi-hysteria2"}]}}
assert country_exit_tags(cfg,"us") == ["us-hysteria2"]
assert set(main_country_options(cfg)) == {"de","fi"}
assert main_country_options(cfg)["de"] == ["de-hysteria2","full-de-relay","full-de-relay-mobile"]
assert country_route_map(cfg).get("us-looking-unknown") is None
old_ai=dict(cfg["routing"]["balancers"][1])
apply_main_country(cfg,"fi")
main,ai=cfg["routing"]["balancers"]
assert main["selector"]==["fi-hysteria2","fi-helsinki-relay"] and main["fallbackTag"]=="fi-hysteria2" and ai==old_ai
assert country_exit_tags(cfg,"de",["us-hysteria2"])==[]
cfg["outbounds"].append({"tag":"fi-helsinki-relay-custom","protocol":"vless"})
assert country_exit_tags(cfg,"fi")==["fi-hysteria2"], "prefix collision could select an unknown exit"
apply_main_country(cfg,"us")
assert main["selector"]==["block"] and main["fallbackTag"]=="block" and ai==old_ai
`);
});
test("main country is per profile; AI thresholds are strict input data with independent defaults", () => {
  verify(`
with tempfile.TemporaryDirectory() as d:
    APP_DIR=Path(d)
    assert ai_country_preferences()=={"country":"auto","maxLatencyMs":2000,"minSpeedMbps":5}
    p=APP_DIR/"exit-country.json"
    p.write_text(json.dumps({"profiles":{"smart":"fi","all":"de"},"ai":{"country":"auto","maxLatencyMs":550,"minSpeedMbps":12.5}}))
    assert stored_main_country(APP_DIR,"smart")=="fi" and stored_main_country(APP_DIR,"all")=="de"
    assert stored_main_country(APP_DIR,"custom")=="auto" and ai_country_preferences()["minSpeedMbps"]==12.5
    for change in ({"country":"xx"},{"maxLatencyMs":True},{"maxLatencyMs":0},{"minSpeedMbps":float("nan")},{"minSpeedMbps":True}):
        try: validate_ai_country({**ai_country_preferences(),**change})
        except ValueError: pass
        else: raise AssertionError(change)
`);
});
test("installer materializes country inside the validated config and exposes a CSRF-protected local write", () => {
  const script=bezMacInstallerScript("https://test.invalid","test");
  assert.match(script,/apply_main_country\(config, stored_main_country\(base_path.parent, profile\)\)/);
  assert.match(script,/if path == "\/api\/exit-country"/);
  assert.match(script,/exit-country\) shift; country_preferences_bez/);
  assert.match(script,/id="exit-country"/);
});

test("normal country CLI validates the active profile, writes atomically and restores the previous choice on refresh failure", () => {
  const shell = `set -eu
BEZ_PYTHON=/usr/bin/python3
APP_DIR=$(mktemp -d)
trap 'rm -rf "$APP_DIR"' EXIT
BASE_CONFIG_PATH="$APP_DIR/config-base.json"
ENDPOINT_STATE="$APP_DIR/endpoint"
CLI_PATH="$APP_DIR/refresh"
export APP_DIR
cat > "$BASE_CONFIG_PATH" <<'FIXTURE'
{"outbounds":[{"tag":"de-hysteria2","protocol":"hysteria"},{"tag":"fi-hysteria2","protocol":"hysteria"},{"tag":"us-hysteria2","protocol":"hysteria"},{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[{"balancerTag":"bez-de"},{"balancerTag":"bez-ai-us"}],"balancers":[{"tag":"bez-de","selector":["de-hysteria2","fi-hysteria2"],"fallbackTag":"de-hysteria2"},{"tag":"bez-ai-us","selector":["us-hysteria2"],"fallbackTag":"fi-hysteria2"}]}}
FIXTURE
cat > "$CLI_PATH" <<'REFRESH'
#!/bin/sh
test "$1" = routes-refresh || exit 1
echo apply >> "$APP_DIR/calls"
if test -f "$APP_DIR/fail-once"; then rm "$APP_DIR/fail-once"; exit 1; fi
REFRESH
chmod 700 "$CLI_PATH"
die(){ echo "$*" >&2; exit 1; }
state_mode(){ echo smart; }
` + macosCountryShell + `
ai='{"country":"us","maxLatencyMs":850,"minSpeedMbps":5}'
echo auto-maxspeed > "$ENDPOINT_STATE"
country_preferences_bez smart fi "$ai"
test "$(wc -l < "$APP_DIR/calls")" -eq 1
cp "$APP_DIR/exit-country.json" "$APP_DIR/expected"
country_preferences_bez smart fi "$ai"
test "$(wc -l < "$APP_DIR/calls")" -eq 1
if country_preferences_bez all fi "$ai"; then exit 2; fi
if country_preferences_bez smart us "$ai"; then exit 3; fi
cmp "$APP_DIR/expected" "$APP_DIR/exit-country.json"
touch "$APP_DIR/fail-once"
if country_preferences_bez smart de "$ai"; then exit 4; fi
cmp "$APP_DIR/expected" "$APP_DIR/exit-country.json"
test "$(wc -l < "$APP_DIR/calls")" -eq 3
echo us-hysteria2 > "$ENDPOINT_STATE"
if country_preferences_bez smart de "$ai"; then exit 5; fi
country_preferences_bez smart fi '{"country":"auto","maxLatencyMs":600,"minSpeedMbps":10}'
test "$(wc -l < "$APP_DIR/calls")" -eq 3
`;
  const result = spawnSync("bash", ["-c", shell], {encoding:"utf8",timeout:10000});
  assert.equal(result.status, 0, result.stderr);
});

test("Auto recovery filters a persisted main country while keeping the factory AI emergency candidate", () => {
  const start = macosAutoPython.indexOf("def probe_endpoints(config):");
  const end = macosAutoPython.indexOf("def routing_call(");
  verify("AUTO_PROBE_PROTOCOLS={'vless','hysteria','hysteria2'}\n" + macosAutoPython.slice(start,end) + `
import copy
cfg={"outbounds":[{"tag":t,"protocol":"vless"} for t in ("de-hysteria2","fi-hysteria2","us-hysteria2","full-de-relay")],
     "routing":{"rules":[{"balancerTag":"bez-de"},{"balancerTag":"bez-ai-us"}],
     "balancers":[{"tag":"bez-de","selector":["de-hysteria2","fi-hysteria2"],"fallbackTag":"de-hysteria2"},
                  {"tag":"bez-ai-us","selector":["us-hysteria2"],"fallbackTag":"fi-hysteria2"}]}}
installed=copy.deepcopy(cfg)
apply_main_country(installed,"fi")
installed["routing"]["balancers"][1]["fallbackTag"]="us-hysteria2"
groups=effective_auto_groups(installed,cfg)
assert groups["bez-de"]==["fi-hysteria2"],groups
assert groups["bez-ai-us"]==["us-hysteria2","fi-hysteria2"],groups
`);
});
