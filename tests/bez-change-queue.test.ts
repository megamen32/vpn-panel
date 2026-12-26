// Protects: while one change of the connection is under way, a person can still
// stop BezVPN and choose the next exit. Only the last exit waits, nothing
// overtakes a stop, and two changes never run at once.
import test from "node:test";
import assert from "node:assert/strict";
import { createContext, runInContext } from "node:vm";
import { readFileSync } from "node:fs";

const PAGE = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");

/** The code of the page from `start` to the end of the function `last`. */
const slice = (start: string, last = start) => {
  const from = PAGE.indexOf(start), end = PAGE.indexOf("\n}", PAGE.indexOf(last, from));
  assert.ok(from >= 0 && end > from, start);
  return PAGE.slice(from, end + 2);
};
const turn = () => new Promise(resolve => setImmediate(resolve));

function page() {
  type Handler = (this: unknown, event: unknown) => void;
  const node = (name: string, kinds: string[], data = {}) => ({ name, disabled: false, dataset: data as Record<string, string>, press: (() => {}) as Handler,
    matches: (selector: string) => kinds.some(kind => selector.includes(kind)), getAttribute: () => "true",
    addEventListener(_type: string, handler: Handler) { this.press = handler; } });
  // The page still shows what was there before the change: off, and the exit FI.
  const off = node("stop", ['[data-connection="off"]'], { connection: "off" });
  const list = node("list", []);
  const nodes = [off, node("exit", ["[data-endpoint]"]), node("mode", [])];
  const asked: { path: string; body: any; end: (error?: string) => Promise<void> }[] = [];
  const notices: string[] = [];
  const context: any = createContext({
    current: { endpoint: { mode: "manual", selected: "fi" } }, updating: false, updateView: false, render() {}, refresh() {}, watchTransition() {}, notice() {}, applyDesktopCapabilities() {},
    sectionNotice: (_id: string, text: string) => notices.push(text),
    document: { querySelectorAll: (selector: string) => selector.startsWith(".mode-tab") ? [off] : nodes,
      getElementById: (id: string) => id === "candidate-list" ? list : { dataset: {} } },
    request: (path: string, body: any) => new Promise((resolve, reject) => asked.push({ path, body, async end(error) {
      if (error) reject(new Error(error)); else resolve({ status: {}, message: "готово" });
      await turn();
    } })),
  });
  runInContext(["let statusEpoch = 0, changingConnection = false;", slice("let profilePending = false;", "function setBusy("), slice("async function mutate("),
    slice('document.querySelectorAll(".mode-tab[data-connection]").forEach(function (button) {\n  button.addEventListener("click"') + ");", slice('document.getElementById("candidate-list").addEventListener') + ");"].join("\n"), context);
  const pressExit = (endpoint: string) => list.press({ target: { closest: () => ({ dataset: { endpoint } }) } });
  const exit = (endpoint: string) => context.mutate("/api/endpoint", { endpoint }, "…");
  const usable = () => nodes.filter(item => !item.disabled).map(item => item.name).join(" ");
  return { asked, notices, exit, usable, pressExit, pressOff: () => off.press.call(off, {}), stop: () => context.mutate("/api/off", {}, "Выключаю…"), mode: (mode: string) => context.mutate("/api/connection", { mode }, "…"),
    profile: (profile: string) => context.mutate("/api/profile", { profile }, "…") };
}
const paths = (asked: { path: string; body: any }[]) => asked.map(({ path, body }) => body.endpoint || body.mode || path.slice(5)).join(" ");

test("the last exit waits for the change under way", async () => {
  const it = page();
  it.mode("global");
  assert.equal(it.usable(), "stop exit");
  it.exit("fi"); it.exit("us"); it.mode("local");
  assert.equal(paths(it.asked), "global");
  assert.equal(it.notices.at(-1), "Следом сменю выход.");
  await it.asked[0].end();
  assert.equal(paths(it.asked), "global us");
  await it.asked[1].end();
  assert.equal(paths(it.asked), "global us");
  assert.equal(it.usable(), "stop exit mode");
});

test("a stop replaces the exit that waits and is not replaced", async () => {
  const it = page();
  it.mode("global"); it.exit("fi"); it.stop(); it.exit("us");
  assert.equal(it.notices.at(-1), "Выключу сразу после текущего изменения.");
  assert.equal(it.usable(), "");
  await it.asked[0].end("не вышло");
  assert.equal(paths(it.asked), "global off", "a failure before it does not cancel a stop");
});

test("after a failure the next exit is not tried behind the person's back", async () => {
  const it = page();
  it.mode("global"); it.exit("fi");
  await it.asked[0].end("не вышло");
  assert.equal(paths(it.asked), "global");
  assert.equal(it.notices.at(-1), "не вышло");
  assert.equal(it.usable(), "stop exit mode");
});

test("a change of the profile is stopped at once, and what waited is forgotten", async () => {
  const it = page();
  it.profile("all"); it.exit("fi"); it.stop();
  assert.equal(paths(it.asked), "profile off");
  await it.asked[1].end(); await it.asked[0].end();
  assert.equal(paths(it.asked), "profile off");
  assert.equal(it.usable(), "stop exit mode");
});

test("the buttons that still show the state before the change can be pressed again", async () => {
  const it = page();
  it.pressExit("fi"); it.pressOff();
  assert.equal(paths(it.asked), "", "nothing to do: this is what is chosen now");
  it.pressExit("us"); it.pressExit("fi");
  await it.asked[0].end();
  assert.equal(paths(it.asked), "us fi", "back to the exit that the page still shows");
  it.pressOff();
  await it.asked[1].end();
  assert.equal(paths(it.asked), "us fi off");
});
