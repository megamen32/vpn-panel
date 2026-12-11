import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import {normalizeRoutingRules} from "../src/routing-rules.js";

test("canonical gateway policy revision uses the same normalized rule serialization as the server",()=>{
  const fixture=JSON.parse(readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/native_cli/tailscale/fixtures/gateway-policy.json",import.meta.url),"utf8"));
  const rules=normalizeRoutingRules(fixture.rules);
  assert.equal(createHash("sha256").update(JSON.stringify(rules)).digest("hex"),fixture.revision);
  assert.deepEqual(rules.filter(row=>row.conditions.includes("internalDns")&&row.through[0]!=="direct"&&row.match!=="set")
    .map(row=>row.text).sort(),["claude.ai","youtube.com"]);
});
