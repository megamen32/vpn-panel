import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// Execute only the comparison expressions from the exact TS source. Do not
// import the CLI or run the DB, network, command or logging adapters.
const legacy = readFileSync(
  new URL("../../../src/cli/check-subscription-consistency.ts", import.meta.url),
  "utf8",
);
function between(start, end) {
  const offset = legacy.indexOf(start);
  const last = legacy.indexOf(end, offset);
  assert(offset >= 0 && last > offset, "legacy comparison boundary changed");
  return legacy.slice(offset, last);
}
const equals = between("function mustEqual", "\nconst { token").replace(
  "errors: string[], label: string, actual: unknown, expected: unknown",
  "errors, label, actual, expected",
);
const comparisons = between("  if (!client.token_enabled)", "\n  if (errors.length)")
  .split("\n")
  .filter((line) => !line.trimStart().startsWith("console.log(JSON.stringify({ name:"))
  .join("\n")
  .replaceAll("(candidate: any)", "(candidate)");
assert(!/\b(?:console|process|request|readFileSync|import|require|spawnSync|fetch)\b/.test(comparisons));
const run = new Function(
  "client", "links", "endpoints", "inbounds", "errors",
  equals + "\nconst endpointsByLabel = new Map(endpoints.map((row) => [row.label, row]));\n" + comparisons,
);

const endpointA = { id: "smart-de-relay", label: "Example", address: "old.invalid", port: 444, kind: "vless-reality", config: { short_id: "fixture-short-id" } };
const endpointB = { id: "fixture-duplicate-label", label: "Example", address: "edge.invalid", port: 443, kind: "vless-reality", config: { public_key: "fictional-public-metadata", sni: "" } };
const endpointC = { id: "fixture-later-label", label: "Later", address: "later.invalid", port: 443, kind: "fixture-other" };
const endpoints = [endpointA, endpointB, endpointC];
const relayIds = ["smart-de-relay", "full-de-relay", "smart-us-relay", "full-us-relay"];
const client = { xray_uuid: "fictional-client", token_enabled: true, client_enabled: true };
const ok = { id: client.xray_uuid };
const firstMissing = { tag: relayIds[0], settings: { clients: [] } };
const inbounds = [
  firstMissing,
  ...relayIds.map((tag, index) => ({
    tag,
    settings: { clients: [ok] },
    streamSettings: { realitySettings: { shortIds: index === 0 ? ["fixture-short-id"] : [] } },
  })),
];
const plainQuery = { pbk: "fictional-public-metadata", sni: "ya.ru", flow: "xtls-rprx-vision" };
const good = [
  { name: "Example Later", uuid: client.xray_uuid, host: "edge.invalid", port: 443, query: plainQuery },
  { name: "Later only", uuid: client.xray_uuid, host: "later.invalid", port: 443, query: {} },
];
const bad = [
  { name: "Example Later", uuid: "fictional-other", host: "unexpected.invalid", port: 444, query: { sid: "unexpected-short-id" } },
  { name: "Unknown", uuid: client.xray_uuid, host: "unexpected.invalid", port: 443, query: {} },
];

function report(name, selectedClient, links, selectedInbounds) {
  const errors = [];
  run(selectedClient, links, endpoints, new Map(selectedInbounds.map((x) => [x.tag, x])), errors);
  const prefixes = {
    "token is disabled": "token-disabled",
    "client is disabled": "client-disabled",
    "Example Later uuid:": "link:0:Client",
    "fixture-duplicate-label address:": "link:0:Host",
    "fixture-duplicate-label port:": "link:0:Port",
    "fixture-duplicate-label pbk:": "link:0:PublicKey",
    "fixture-duplicate-label sid:": "link:0:ShortId",
    "fixture-duplicate-label sni:": "link:0:ServerName",
    "fixture-duplicate-label flow:": "link:0:Flow",
    "Unknown: no matching DB endpoint by label": "link:1:Endpoint",
    "smart-de-relay: xray inbound does not include client": "relay:0:Client",
    "smart-de-relay: xray shortIds": "relay:0:ShortId",
    ...Object.fromEntries(relayIds.map((tag, index) => [tag + ": missing in xray config", "relay:" + index + ":Inbound"])),
  };
  console.log(name);
  for (const error of errors) {
    const mapped = Object.entries(prefixes).find(([key]) => error.startsWith(key));
    assert(mapped, "legacy comparison returned an unknown fixture verdict");
    console.log(mapped[1]);
  }
}
report("parity-pass", client, good, inbounds);
report("drift", { ...client, token_enabled: false, client_enabled: false }, bad, [firstMissing]);
report("empty-links", client, [], inbounds);
