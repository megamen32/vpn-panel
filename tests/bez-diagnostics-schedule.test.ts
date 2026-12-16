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
