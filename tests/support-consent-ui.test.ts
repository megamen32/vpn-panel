// Protects: the client asks once whether it may send its state, never answers
// for the person, and a report is offered only by a client that can build it.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { BEZ_SUPPORT_BANNER_HTML, BEZ_SUPPORT_HTML, BEZ_SUPPORT_JS } from "../src/bez-support-ui.js";

type Element = { hidden: boolean; textContent: string; clicks: Array<() => unknown>; [key: string]: unknown };

function page(answer: (path: string, body?: unknown) => unknown) {
  const elements = new Map<string, Element>();
  const sent: Array<{ path: string; body?: unknown }> = [];
  const element = (): Element => {
    const clicks: Array<() => unknown> = [];
    return {
      hidden: true, textContent: "", clicks, click: () => {}, setAttribute: () => {},
      addEventListener: (_: string, run: () => unknown) => { clicks.push(run); },
    };
  };
  const byId = (id: string) => elements.get(id) ?? (elements.set(id, element()), elements.get(id)!);
  const context = {
    document: { getElementById: byId, createElement: element },
    window: { confirm: () => true }, refresh: () => {}, setTimeout: () => 0,
    URL: { createObjectURL: () => "blob:report", revokeObjectURL: () => {} }, Blob,
    request: async (path: string, body?: unknown) => { sent.push({ path, body }); return answer(path, body); },
  };
  const render = runInNewContext(BEZ_SUPPORT_JS + "\nrenderSupport;", context) as (settings: unknown) => void;
  return { byId, sent, render };
}

test("the question stays until the person answers and nothing is sent before that", async () => {
  const { byId, sent, render } = page(() => ({ support: { telemetryEnabled: false, telemetryAsked: true } }));
  render({ telemetryEnabled: false, telemetryAsked: false });
  assert.equal(byId("telemetry-question").hidden, false);
  assert.deepEqual(sent, []);
  await byId("telemetry-decline").clicks[0]!();
  assert.deepEqual(JSON.parse(JSON.stringify(sent)), [{ path: "/api/support-settings", body: { telemetryEnabled: false } }]);
  assert.equal(byId("telemetry-question").hidden, true);
  await byId("telemetry-accept").clicks[0]!();
  assert.deepEqual(JSON.parse(JSON.stringify(sent[1])), { path: "/api/support-settings", body: { telemetryEnabled: true } });
});

test("an older client shows neither the question nor the report", () => {
  const { byId, render } = page(() => ({}));
  render({ telemetryEnabled: false });
  assert.equal(byId("telemetry-question").hidden, true);
  assert.equal(byId("support-report-row").hidden, true);
});

test("the report is saved as a file and names it", async () => {
  const { byId, sent, render } = page(() => ({ name: "BezVPN-отчёт-2026-12-24.txt", text: "Отчёт" }));
  render({ telemetryEnabled: false, telemetryAsked: true });
  assert.equal(byId("support-report-row").hidden, false);
  await byId("support-report").clicks[0]!();
  assert.equal(sent[0]!.path, "/api/report");
  assert.match(byId("support-notice").textContent, /^Отчёт сохранён в загрузки: BezVPN-отчёт-2026-12-24\.txt$/);
});

test("the page shipped inside the client carries the same question", () => {
  const shipped = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
  for (const id of ["telemetry-question", "telemetry-accept", "telemetry-decline", "support-report"]) {
    assert.equal((BEZ_SUPPORT_BANNER_HTML + BEZ_SUPPORT_HTML).split('id="' + id + '"').length, 2, id);
    assert.equal(shipped.split('id="' + id + '"').length, 2, id);
  }
  assert.match(BEZ_SUPPORT_BANNER_HTML, /Адреса сайтов, трафик и ключи не уходят/);
});
