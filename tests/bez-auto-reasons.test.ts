import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

test("native dashboard keeps explicit Auto evidence separate from missing and stale checks", () => {
  const html = readFileSync("rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", "utf8");
  const source = html.slice(html.indexOf("function historyNode("), html.indexOf("function historyPlan("));
  const { historyDecision, checkLabel, historyNum } = runInNewContext(
    source + "\n({historyDecision, checkLabel, historyNum})",
    { document: { createElement: () => ({}) } },
  );
  assert.equal(checkLabel({}), "Нет замера");
  assert.equal(checkLabel({ reachable: false }), "Проверка не прошла");
  assert.equal(historyNum(12.3456, 2), "12,35");
  const failedChecks = [{ endpoint: "demo", probeFailures: [{ host: "chatgpt.com", reason: "timeout" }] }];
  const profile = {
    choices: { g: { tone: "good", title: "Auto", detail: "Маршрут сохранён" } },
    decisions: { g: { status: "hold", reason: "Нет подходящей замены", failedChecks } },
  };
  const lines: string[] = [];
  const append = (...nodes: { textContent: string }[]) => lines.push(...nodes.map(n => n.textContent));
  const card = { dataset: {}, append, replaceChildren(...nodes: { textContent: string }[]) {
    lines.length = 0;
    append(...nodes);
  } };
  historyDecision(profile, "g", "demo", card, true);
  assert.match(lines.join(" "), /Нет подходящей замены.*chatgpt\.com — Время ожидания истекло/);
  historyDecision({ ...profile, decisionWarning: "Проверка устарела" }, "g", "demo", card, true);
  assert.match(lines.join(" "), /Проверка устарела/);
  assert.doesNotMatch(lines.join(" "), /chatgpt|замены/);
});
