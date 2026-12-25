import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
const start = page.indexOf("async function renewDesktopState");
const source = page.slice(start, page.indexOf("function renderBrowserRecovery", start));

/** The page with a client that answers `data`; `during` happens while it is asked. */
async function renewed(data: unknown, during = "", first = "{}") {
  assert.ok(start >= 0);
  const shown: unknown[] = [];
  await runInNewContext(`let bezDesktopState = ${first}, browserRecoveryBusy = false, wslBusy = false, bezDesktopBusy = false, changingConnection = false;
    const applyDesktopCapabilities = data => { bezDesktopState = data; }, renderWsl = () => {}, renderBrowserRecovery = data => shown.push(data);
    const request = async () => { ${during}; return answer(); };
    ${source}; renewDesktopState()`, { shown, answer: () => data });
  return shown;
}

test("an open page shows what changed outside it", async () => {
  const works = { browserRecovery: { extension: { state: "works" } } };
  assert.deepEqual(await renewed(works), [works]);
});
test("an answer older than an action or a running action changes nothing", async () => {
  assert.deepEqual(await renewed({}, "bezDesktopState = {newer: true}"), []);
  assert.deepEqual(await renewed({}, "browserRecoveryBusy = true"), []);
  assert.deepEqual(await renewed({}, "throw Error('no client')"), []);
  assert.deepEqual(await renewed({}, "", "null"), []);
});
