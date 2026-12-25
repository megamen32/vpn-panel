import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

// Protects: everybody sees the file for the computer in front of them first, and
// nobody is offered a file that is not published.
const html = readFileSync(new URL("../rust/bez-panel-server/src/presentation_assets/start.html", import.meta.url), "utf8");
const script = html.slice(html.indexOf("<script>") + 8, html.indexOf("</script>"));
const all = "windows-x64 windows-arm64 macos-arm64 macos-x64 linux-x64 linux-arm64";

async function page(userAgent: string, ready = all, facts?: { architecture: string }, maxTouchPoints = 0) {
  type Part = { hidden: boolean; textContent: string; className: string; href: string; open?: boolean; parts: Part[]; append(part: Part): void };
  const part = (hidden: boolean): Part => ({ hidden, textContent: "", className: "", href: "", parts: [], append(child) { this.parts.push(child); } });
  const byId = new Map([...html.matchAll(/<\w+[^>]* id="([\w-]+)"[^>]*>/g)].map(found => [found[1], part(/ hidden/.test(found[0]))]));
  const get = (id: string) => byId.get(id) ?? assert.fail("no " + id);
  vm.runInNewContext(script, {
    document: { getElementById: get, createElement: () => part(false), body: { dataset: { ready, site: "https://panel.example" } } },
    navigator: { userAgent, maxTouchPoints, ...(facts ? { userAgentData: { getHighEntropyValues: async () => facts } } : {}) },
  });
  await new Promise(setImmediate);
  const list = (id: string) => get(id).parts.map(link => `${link.className}: ${link.href.replace("https://panel.example/install/bez-package/", "")}`);
  return { get, main: list("downloads"), others: list("other-downloads"), shown: [...byId].filter(([, item]) => !item.hidden).map(([id]) => id) };
}

test("a computer gets its own file first", async () => {
  const windows = await page("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
  assert.deepEqual(windows.main, ["button main: windows-x64", "button: windows-arm64"]);
  assert.deepEqual(windows.others.length, 4);
  assert.ok(windows.shown.includes("computer") && !windows.shown.includes("linux") && !windows.shown.includes("phone"));
  assert.equal((await page("(Windows NT 10.0)", all, { architecture: "arm" })).main[0], "button main: windows-arm64");
  const mac = "(Macintosh; Intel Mac OS X 10_15_7)";
  assert.equal((await page(mac)).main[0], "button main: macos-arm64");
  assert.equal((await page(mac, all, { architecture: "x86" })).main[0], "button main: macos-x64");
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
  assert.match(nothing.get("computer-after").textContent, /ещё готовится/);
  assert.ok(!nothing.shown.includes("others"));
  assert.ok(!(await page("(X11; Linux x86_64)", "macos-x64")).shown.includes("linux"));
});
