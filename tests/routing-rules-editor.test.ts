import test from "node:test";
import assert from "node:assert/strict";
import { useInfrastructureFixture } from "./infrastructure-fixture.js";
const controlCidrs = ["192.0.2.230/32", "198.51.100.230/32"];
useInfrastructureFixture((config) => { config.routing.controlDirectCidrs = controlCidrs; });
const { routingRulesEditor, ruleSummary } = await import("../src/routing-rules-editor.js");
import type { RoutingRule } from "../src/routing-rules.js";

const rules: RoutingRule[] = [
  { id: "protected:ua", text: "ua", match: "suffix", through: ["vpn2"], conditions: ["externalDns", "internalDns", "vpn"] },
  { id: "runtime:vpn-direct:cloudflare.com", text: "cloudflare.com", match: "suffix", through: ["direct"], conditions: ["vpn"] },
  { id: "direct:githubusercontent.com", text: "githubusercontent.com", match: "suffix", through: ["direct"], conditions: ["externalDns", "internalDns", "vpn"] },
  { id: "vusa:telegram.org", text: "telegram.org", match: "suffix", through: ["vusa"], conditions: ["externalDns", "internalDns", "vpn"] },
  { id: "geo:ru", text: "geoip:ru", match: "set", through: ["vpn2"], conditions: ["vpn"] },
  { id: "long:discord", text: "discord-attachments-uploads-prd.storage.googleapis.com", match: "suffix", through: ["vpn2"], conditions: ["externalDns", "internalDns", "vpn"] },
];

const html = routingRulesEditor({ rules });

function rows(source = html): string[] {
  const body = source.split('<template data-role="template">')[0];
  return body.split(/<div class="rule(?: is-locked)?" data-routing-row/).slice(1);
}

test("routing editor renders one editable block per policy rule", () => {
  assert.equal(rows().length, rules.length);
  for (const rule of rules) {
    assert.ok(html.includes(`data-id="${rule.id}"`), `missing rule id ${rule.id}`);
    assert.ok(html.includes(`data-domain="${rule.text}"`), `missing domain ${rule.text}`);
  }
});

test("routing editor keeps the full domain instead of a truncated fragment", () => {
  assert.ok(html.includes('value="discord-attachments-uploads-prd.storage.googleapis.com"'));
  assert.ok(html.includes('title="discord-attachments-uploads-prd.storage.googleapis.com"'));
});

test("routing editor replaces the multi select with one explicit route choice", () => {
  assert.equal(html.includes("multiple"), false);
  for (const label of ["Прямой", "VPN 2", "VUSA", "VPN 2 → VUSA", "VUSA → VPN 2"]) {
    assert.ok(html.includes(`>${label}</option>`), `missing route option ${label}`);
  }
  assert.ok(html.includes('<option value="vpn2" selected>VPN 2</option>'));
  assert.ok(html.includes('<option value="direct" selected>Прямой</option>'));
});

test("routing editor explains when a rule applies instead of stacking raw checkboxes", () => {
  assert.ok(html.includes("Применять, когда"));
  assert.ok(html.includes(">Из локальной сети</span>"));
  assert.ok(html.includes(">Из внешней сети</span>"));
  assert.ok(html.includes(">При включённом VPN</span>"));
  assert.ok(html.includes('data-condition="internalDns" checked'));
  assert.ok(html.includes('data-condition="externalDns" checked'));
});

test("routing editor locks rules that the policy pins to VPN 2", () => {
  const protectedRow = rows().find((row) => row.includes('data-id="protected:ua"'));
  assert.ok(protectedRow, "protected rule row is missing");
  assert.ok(protectedRow.includes("защищено"));
  assert.ok(protectedRow.includes('data-locked="1"'));
  assert.ok(protectedRow.includes('data-field="through" disabled'));
  assert.ok(protectedRow.includes('data-field="text"'), "protected rule keeps a readonly domain field");
  assert.equal(protectedRow.includes('data-role="remove"'), false);
});

test("routing editor locks geo selectors to the set match and the VPN condition", () => {
  const geoRow = rows().find((row) => row.includes('data-id="geo:ru"'));
  assert.ok(geoRow, "geo rule row is missing");
  assert.ok(geoRow.includes("geo-набор"));
  assert.ok(geoRow.includes('<option value="set" selected>Набор</option>'));
  assert.ok(geoRow.includes('data-condition="vpn" checked disabled'));
  assert.ok(geoRow.includes('data-condition="internalDns" disabled'));
});

test("routing editor gives every rule a human readable sentence", () => {
  assert.ok(html.includes("cloudflare.com → напрямую, без туннеля, только при включённом VPN"));
  assert.ok(html.includes("telegram.org → через VUSA, применяется всегда"));
  assert.equal(ruleSummary({ text: "a.com", through: ["vpn2", "vusa"], conditions: ["internalDns", "vpn"] }), "a.com → сначала VPN 2, при сбое VUSA, только в локальной сети и при включённом VPN");
});

test("routing editor posts the policy to the existing endpoint", () => {
  assert.ok(html.includes('action="/api/admin/smart-dns/policy"'));
  assert.ok(html.includes('id="routing-rules-form"'));
  assert.ok(html.includes('name="rules"'));
  assert.ok(html.includes("submitRoutingRules"));
});

test("routing editor shows search, filters and an explicit save state", () => {
  assert.ok(html.includes('data-role="search"'));
  assert.ok(html.includes('data-filter="vpn2"'));
  assert.ok(html.includes('data-filter="direct"'));
  assert.ok(html.includes('data-filter="custom"'));
  assert.ok(html.includes("Нет несохранённых изменений"));
  assert.ok(html.includes("Несохранённые изменения"));
  assert.ok(html.includes("Вернуть всё как было"));
  assert.ok(html.includes("Сохранить правила"));
});

test("routing editor says that the list continues and offers a domain check", () => {
  assert.ok(html.includes('data-role="more"'));
  assert.ok(html.includes('data-role="verdict"'));
  assert.ok(html.includes("/api/admin/smart-dns/check"));
});

test("routing editor filter shows the rules that can actually be changed", () => {
  // The "Можно менять" filter must keep editable rows and drop locked ones, not the other way round.
  assert.ok(html.includes("filter === 'custom' && row.getAttribute('data-locked') === '1'"));
  assert.equal(html.includes("filter === 'custom' && row.getAttribute('data-locked') !== '1'"), false);
});

test("routing editor keeps the whitespace check intact in the shipped page", () => {
  // A single backslash collapses inside a TypeScript template literal: /\s/ would reach the browser as /s/
  // and then every host containing the letter "s" would be rejected before the route check.
  assert.ok(html.includes("/\\s/.test(host)"), "the shipped page must test for whitespace, not for the letter s");
  assert.equal(html.includes("/s/.test(host)"), false);
});

test("routing editor states that the row order does not decide the route", () => {
  assert.ok(html.includes("Номер строки на маршрут не влияет"));
  assert.ok(html.includes("самое специфичное"));
  assert.equal(html.includes('data-role="up"'), false, "move arrows contradict the honest ordering note");
});

test("the protected Mac IP is searchable and separate from editable DNS rules", () => {
  for (const cidr of controlCidrs) {
    assert.ok(html.includes(`data-system-route data-domain="${cidr}" data-route="direct" data-conditions="vpn" data-locked="1"`));
  }
  assert.equal((html.match(/data-system-route data-domain=/g) ?? []).length, controlCidrs.length);
  assert.ok(html.includes("controlCidrs.find"), "IP search checks every configured protected address");
  assert.equal(rows().length, rules.length);
});
