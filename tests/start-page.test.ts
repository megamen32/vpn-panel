import { invitePage } from "../src/invite-page.js";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

// Protects: everybody sees the file for the computer in front of them first, and
// nobody is offered a file that is not published.
const asset = (name: string) => readFileSync(new URL("../rust/bez-panel-server/src/presentation_assets/" + name, import.meta.url), "utf8");
const start = asset("start.html").replace("__CHOOSE__", () => asset("choose.js"));
const all = "windows-x64 windows-arm64 macos-arm64 macos-x64 linux-x64 linux-arm64";

type Facts = { architecture: string } | "refused";
async function page(userAgent: string, ready = all, facts?: Facts, maxTouchPoints = 0, html = start) {
  const script = html.slice(html.indexOf("<script>") + 8, html.indexOf("</script>"));
  type Part = { hidden: boolean; textContent: string; className: string; href: string; open?: boolean; parts: Part[]; append(part: Part): void };
  const part = (hidden: boolean): Part => ({ hidden, textContent: "", className: "", href: "", parts: [], append(child) { this.parts.push(child); } });
  const byId = new Map([...html.matchAll(/<\w+[^>]* id="([\w-]+)"[^>]*>/g)].map(found => [found[1], part(/ hidden/.test(found[0]))]));
  const get = (id: string) => byId.get(id) ?? assert.fail("no " + id);
  vm.runInNewContext(script, {
    document: { getElementById: get, createElement: () => part(false), body: { dataset: { ready, site: "https://panel.example", state: "fresh" } } },
    location: { pathname: "/join/0ABC-DEFG-HJKM-NPQR", origin: "https://panel.example", hash: "" }, crypto: globalThis.crypto,
    navigator: { userAgent, maxTouchPoints, ...(facts ? { userAgentData: { getHighEntropyValues: async () => { if (facts === "refused") throw new Error("no"); return facts; } } } : {}) },
  });
  await new Promise(setImmediate);
  const list = (id: string) => get(id).parts.map(link => `${link.className}: ${link.href.split("/").at(-1)}`);
  return { get, main: list("downloads"), choice: byId.has("computer-others") ? list("computer-others") : [], note: byId.get("computer-note")?.textContent ?? "", others: byId.has("other-downloads") ? list("other-downloads") : [], shown: [...byId].filter(([, item]) => !item.hidden).map(([id]) => id) };
}

test("a computer gets its own file first", async () => {
  const windows = await page("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
  assert.deepEqual(windows.main, ["button main: windows-x64", "button: windows-arm64"]);
  assert.deepEqual(windows.others.length, 4);
  assert.ok(windows.shown.includes("computer") && !windows.shown.includes("linux") && !windows.shown.includes("phone"));
  assert.equal((await page("(Windows NT 10.0)", all, { architecture: "arm" })).main[0], "button main: windows-arm64");
});

// Protects: a file that may not start is never the confident offer. The user
// agent of every Mac says "Intel".
for (const [name, html] of [["the start page", () => start], ["the page of a link", (ready: string) => invitePage("fresh", ready.split(" "))]] as const) test(`${name} offers a Mac only what fits it`, async () => {
  const open = (agent: string, ready = all, facts?: Facts) => page(agent, ready, facts, 0, html(ready));
  const mac = (ready?: string, facts?: Facts) => open("(Macintosh; Intel Mac OS X 10_15_7)", ready, facts);
  assert.deepEqual((await mac(all, { architecture: "arm" })).main, ["button main: macos-arm64", "button: macos-x64"]);
  assert.deepEqual((await mac(all, { architecture: "x86" })).main, ["button main: macos-x64", "button: macos-arm64"]);
  for (const unknown of [undefined, "refused", { architecture: "" }] as const) {
    const asked = await mac(all, unknown);
    assert.deepEqual([asked.main, asked.choice], [[], ["button: macos-arm64", "button: macos-x64"]]);
    assert.match(asked.note, /«Чип Apple» или «Процессор Intel»/);
  }
  const intel = await mac("macos-arm64", { architecture: "x86" });
  assert.deepEqual([intel.main, intel.choice], [[], ["button: macos-arm64"]]);
  assert.equal(intel.note, "Для Mac с Intel установщика пока нет.");
  assert.deepEqual((await mac("macos-arm64")).main, []);
  assert.match((await open("(Windows NT 10.0)", "windows-x64", { architecture: "arm" })).note, /Для Windows на ARM установщика пока нет/);
  assert.equal((await open("(Windows NT 10.0)", all, "refused")).main[0], "button main: windows-x64");
});

test("Linux gets a command, a phone gets words, others get every file", async () => {
  const linux = await page("(X11; Linux x86_64)");
  assert.equal(linux.get("linux-command").textContent, "curl -fsSL 'https://panel.example/install/linux' | sh");
  assert.ok(linux.shown.includes("linux") && !linux.shown.includes("computer"));
  for (const phone of [await page("(Linux; Android 15)"), await page("(Macintosh; Intel Mac OS X 10_15_7)", all, undefined, 5)]) {
    assert.ok(phone.shown.includes("phone") && !phone.shown.includes("linux") && !phone.shown.includes("computer"));
    assert.equal(phone.others.length, 6);
  }
  assert.equal((await page("(PlayStation)")).get("others").open, true);
});

test("a file that is not published is not offered", async () => {
  const nothing = await page("(Windows NT 10.0)", "");
  assert.deepEqual([nothing.main, nothing.others], [[], []]);
  assert.match(nothing.note, /ещё готовится/);
  assert.ok(!nothing.shown.includes("others"));
  assert.ok(!(await page("(X11; Linux x86_64)", "macos-x64")).shown.includes("linux"));
});
