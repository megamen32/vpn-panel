import assert from "node:assert/strict";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { macosBezWebUiPython } from "../src/macos-installer.js";

// Hovering anywhere over a history chart must show the nearest real sample:
// native <title> tips on 2 px dots never appeared in the client's web view.
function historySource(): string {
  const python = macosBezWebUiPython(JSON.stringify("https://candidate.invalid"), JSON.stringify("placeholder"));
  const start = python.indexOf("const historyView = {");
  const end = python.indexOf('document.getElementById("history-group").addEventListener', start);
  assert.ok(start >= 0 && end > start);
  return python.slice(start, end);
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
  assert.match(text(tip), /Маршрут недоступен/);
  svg.onpointerleave({});
  assert.equal(tip.hidden, true);
  assert.equal(guide.attrs.visibility, "hidden");
});
