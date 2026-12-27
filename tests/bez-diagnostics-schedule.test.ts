import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

test("the native diagnostics distinguishes next check, an active check and an unavailable engine", () => {
  const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
  const start = page.indexOf("function diagnosticsScheduleText");
  const end = page.indexOf("function renderAutoHeal", start);
  assert.ok(start >= 0 && end > start);
  const describe = runInNewContext(page.slice(start, end) + "\ndiagnosticsScheduleText", {
    formatChecked: (value: string) => value,
  });
  assert.match(describe({ status: "waiting", nextCheckAt: "12:04" }), /12:04/);
  assert.match(describe({ status: "waiting", nextCheckAt: "12:04", deferredGroups: 3 }), /Не проверено групп в последнем раунде: 3.*12:04/);
  assert.match(describe({ status: "running" }), /Идёт/);
  assert.match(describe({ status: "disabled" }), /выключены/);
  assert.match(describe({ status: "paused" }), /паузе/);
  assert.match(describe({ status: "engine-stopped" }), /ждёт включения Xray/);
  assert.doesNotMatch(describe({ status: "unconfigured" }), /Следующая/);
  assert.equal(describe(undefined), "");
});

test("diagnostic speed cells round measured and estimated rates without splitting units", () => {
  const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
  const start = page.indexOf("const diagnosticNumber =");
  const end = page.indexOf("let diagnosticsSort =", start);
  assert.ok(start >= 0 && end > start);
  const label = runInNewContext(page.slice(start, end) + "\ndiagnosticSpeedLabel");
  assert.equal(label({speedStatus: "short"}), "Нет замера");
  assert.equal(label({speedMbps: 29.396888809456225}), "29,4\u00a0Мбит/с");
  assert.equal(label({speedMbps: 27.90695693830841}, "precise"), "27,91\u00a0Мбит/с · 4 МиБ");
  assert.equal(label({speedMbps: 0}), "0\u00a0Мбит/с");
  assert.equal(label({speedStatus: "short", speedEstimateMbps: 27.43876933543983, speedProbeBytes: 1025}), "≈ 27,44\u00a0Мбит/с · 1\u00a0КиБ");
  assert.equal(label({speedStatus: "failed"}), "Замер не удался");
  assert.equal(label({speedProbeStatus: "budget-limited"}), "Пропущен по лимиту");
});

test("balanced selection uses the same native action as the tray", () => {
  const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
  const action = runInNewContext(page.slice(page.indexOf("function desktopActionForRequest"), page.indexOf("async function desktopLegacyResponse")) + "\ndesktopActionForRequest");
  assert.equal(action("/api/endpoint", {endpoint:"auto", strategy:"balanced"})?.action, "endpoint-auto-balanced");
});
