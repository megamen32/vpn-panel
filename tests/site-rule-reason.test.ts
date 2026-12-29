import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

test("site inspection explains the matching rule without relying on list positions", () => {
  const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
  const source = page.slice(page.indexOf("function siteReason("), page.indexOf("function showSite("));
  const explain = runInNewContext(source + "\nsiteReason");
  const rule = { number: 75, tag: "bez-ru-direct", selector: "domain:ru" };
  assert.equal(explain({ matchedRule: rule }), "Все сайты в зоне .ru");
  assert.equal(explain({ matchedRule: { ...rule, selector: "domain:xn--p1ai" } }), "Все сайты в зоне .рф");
  assert.equal(explain({ matchedRule: { tag: "", fallback: true } }), "Правило по умолчанию для сайтов без отдельных настроек");
  assert.equal(explain({ source: "site", matchedRule: { tag: "bez-site-direct", selector: "full:www.ozon.ru" } }), "Ваше правило только для www.ozon.ru");
  assert.equal(explain({ group: "AI", matchedRule: { tag: "", selector: "domain:chatgpt.com" } }), "Группа «AI» включает chatgpt.com и его поддомены");
});

test("a site is offered only the choices that change how it opens now", () => {
  const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
  const source = page.slice(page.indexOf("const siteLabels="), page.indexOf("function showSiteAnswer("));
  const { siteChoices, siteAnswer } = runInNewContext(source + "\n({siteChoices, siteAnswer})");
  const choices = (result: unknown) => [...siteChoices(result)];
  assert.deepEqual(choices({ route: "proxy" }), ["direct"]);
  assert.deepEqual(choices({ route: "direct" }), ["proxy"]);
  assert.deepEqual(choices({ route: "proxy", override: "proxy" }), ["direct", "default"]);
  assert.deepEqual(choices({ route: "direct", override: "direct" }), ["proxy", "default"]);
  assert.deepEqual(choices({ route: "conditional" }), ["proxy", "direct"]);
  assert.deepEqual(choices({ route: "block" }), ["proxy", "direct"]);
  assert.equal(siteAnswer({ host: "a.example", route: "proxy" }, true), "a.example · Через VPN");
  assert.equal(siteAnswer({ host: "a.example", route: "proxy" }, false), "a.example · BezVPN выключен. Когда включите: через VPN");
  assert.equal(siteAnswer({ host: "a.example", route: "direct" }, undefined), "a.example · Напрямую");
});
