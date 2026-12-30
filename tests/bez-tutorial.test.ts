// Protects: the tutorial opens once, follows what the person has really done,
// and speaks about the Chrome extension only where it can be installed.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const asset = (name: string) => readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/" + name, import.meta.url), "utf8");
const script = asset("tutorial.js"), page = asset("advanced.html");
const { tutorialView, tutorialOpensItself } = runInNewContext(script.slice(0, script.indexOf("let tutorialStage")) + "\n({tutorialView,tutorialOpensItself})", {});
const site = (route: string, override: string | null = null) => ({ host: "example.org", route, override });

test("the first two steps follow the site itself", () => {
  const start = tutorialView("site", { site: null, extension: "not-prepared" });
  assert.deepEqual([start.number, start.total, start.next, start.nextLabel], [1, 3, "extension", "Пропустить шаг"]);
  const direct = tutorialView("site", { site: site("direct"), extension: "not-prepared" });
  assert.deepEqual([direct.number, direct.done, direct.next], [2, false, "extension"]);
  assert.match(direct.text, /идёт напрямую.*«Открывать через VPN»/);
  assert.match(tutorialView("site", { site: site("proxy"), extension: null }).text, /идёт через VPN.*«Открывать напрямую»/);
  const chosen = tutorialView("site", { site: site("proxy", "proxy"), extension: "not-prepared" });
  assert.equal(chosen.done, true);
  assert.equal(chosen.title, "example.org открывается через VPN");
});
test("a site with no plain way still gets both choices, and a removed rule is not called done", () => {
  for (const route of ["conditional", "block"]) assert.equal(tutorialView("site", { site: site(route), extension: null }).done, false);
  assert.equal(tutorialView("site", { site: site("block", "block"), extension: null }).done, false);
});
test("a device without the extension finishes after the site", () => {
  const view = tutorialView("site", { site: site("direct"), extension: null });
  assert.deepEqual([view.total, view.next, view.nextLabel], [2, null, "Готово"]);
  assert.equal(tutorialView("extension", { site: null, extension: null }).number, 1);
});
test("the extension step says what is left and ends when Chrome answers", () => {
  const step = (extension: string) => tutorialView("extension", { site: null, extension });
  assert.match(step("not-prepared").text, /«Подготовить расширение»/);
  assert.match(step("not-installed").text, /В магазине Chrome его пока нет/);
  assert.match(step("no-access").title, /доступ к сайтам/);
  for (const state of ["not-prepared", "not-installed", "no-access", "silent", "unknown"]) assert.equal(step(state).done, false);
  assert.equal(step("works").done, true);
});
test("it opens by itself only for a connected newcomer on the first page", () => {
  const newcomer = { seen: false, running: true, page: "dashboard", hidden: false };
  assert.equal(tutorialOpensItself(newcomer), true);
  for (const change of [{ seen: true }, { seen: null }, { running: false }, { running: undefined }, { page: "settings" }, { hidden: true }])
    assert.equal(tutorialOpensItself({ ...newcomer, ...change }), false);
});
test("the words name buttons that the page has", () => {
  for (const label of ["Проверить", "Открывать напрямую", "Открывать через VPN", "Подготовить расширение"]) {
    assert.ok(script.includes("«" + label + "»"), label);
    assert.ok(page.includes(">" + label + "</button>"), label);
  }
  for (const id of ["site-check", "browser-recovery-section"]) assert.ok(page.includes(`id="${id}"`), id);
});
