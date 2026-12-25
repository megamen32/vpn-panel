import assert from "node:assert/strict";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { readFileSync } from "node:fs";

// Hovering anywhere over a history chart must show the nearest real sample:
// native <title> tips on 2 px dots never appeared in the client's web view.
function historySource(): string {
  const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
  const start = page.indexOf("const historyView = {");
  const end = page.indexOf('document.getElementById("history-group").addEventListener', start);
  assert.ok(start >= 0 && end > start);
  return page.slice(start, end);
}
function node(tag: string): any {
  return {tag, textContent: "", children: [] as any[], dataset: {}, style: {}, attrs: {} as Record<string,string>, className: "", hidden: false,
    classList: {add() {}, toggle() {}},
    append(...items: any[]) { this.children.push(...items); },
    replaceChildren(...items: any[]) { this.children = items; },
    setAttribute(k: string, v: unknown) { this.attrs[k] = String(v); },
    getBoundingClientRect() { return tag === "svg" ? {left: 20, top: 40, width: 840, height: 320} : {left: 0, top: 0, width: 900, height: 400}; }};
}
const text = (n: any): string => [n.textContent, ...(n.children || []).map(text)].join(" ");

test("history chart shows the nearest sample, value and time wherever the pointer is", () => {
  const document = {createElement: node, createElementNS: (_: string, tag: string) => node(tag), getElementById: () => node("div")};
  const c: any = {document};
  runInNewContext(historySource() + "\nplot=historyPlot([[1000,10],[2000,20.25],[3000,30]],'Скорость','Мбит/с','#abc',900,4000,[[3500,0]]);", c);
  const svg = c.plot.children.find((n: any) => n.tag === "svg");
  const tip = c.plot.children.find((n: any) => n.className === "history-tip");
  assert.ok(svg && tip, "chart has a tooltip next to the svg");
  assert.equal(tip.hidden, true);
  assert.equal(typeof svg.onpointermove, "function");
  // viewBox is 420 wide and drawn 840 px wide: time 2100 is near the second sample.
  const left = 43, pw = 420 - 43 - 12, scale = 2;
  const at = (t: number) => 20 + (left + (t - 900) / 3100 * pw) * scale;
  svg.onpointermove({clientX: at(2100), clientY: 100});
  assert.equal(tip.hidden, false);
  assert.match(text(tip), /20,3 Мбит\/с/);
  assert.match(tip.style.left, /px$/);
  const guide = svg.children.find((n: any) => n.attrs.class === "hover-guide");
  assert.equal(guide.attrs.visibility, "visible");
  svg.onpointermove({clientX: at(3450), clientY: 100});
  assert.match(text(tip), /Сервер не отвечал/);
  svg.onpointerleave({});
  assert.equal(tip.hidden, true);
  assert.equal(guide.attrs.visibility, "hidden");
});

test("a chart of the connection names the server, breaks where it was silent and tells why it changed", () => {
  const document = {createElement: node, createElementNS: (_: string, tag: string) => node(tag), getElementById: () => node("div")};
  const c: any = {document};
  runInNewContext(historySource() + `
const story={changes:[{at:1500,from:"a",to:"b",why:"прежний сервер перестал отвечать"}],name:id=>id.toUpperCase()};
plot=historyPlot([[1000,10,"a"],[1200,11,"a"],[1500,30,"b"],[1600,31,"b"]],'Задержка','мс','#abc',900,4000,[[1500,false,"a"],[1500,true,"b"]],false,"",story);`, c);
  const svg = c.plot.children.find((n: any) => n.tag === "svg");
  const tip = c.plot.children.find((n: any) => n.className === "history-tip");
  const line = svg.children.find((n: any) => n.attrs.class === "trend-line").attrs.d;
  assert.equal(line.split("M").length - 1, 2, "the line does not cross the silence");
  assert.equal(svg.children.filter((n: any) => n.attrs.class === "server-change").length, 1);
  assert.equal(svg.children.filter((n: any) => /не отвечал/.test(text(n))).length, 1);
  const at = (t: number) => 20 + (43 + (t - 900) / 3100 * (420 - 43 - 12)) * 2;
  svg.onpointermove({clientX: at(1510), clientY: 100});
  assert.match(text(tip), /30 мс/);
  assert.match(text(tip), /A → B\. Прежний сервер перестал отвечать\./);
  svg.onpointermove({clientX: at(1000), clientY: 100});
  assert.match(text(tip), /10 мс.* A$/);
  assert.doesNotMatch(text(tip), /→/);
});
