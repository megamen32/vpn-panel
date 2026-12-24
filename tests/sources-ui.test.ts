// Protects: a person sees every added subscription with what works, what does
// not and why, and text from a provider is shown as text and never as markup.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
class Node {
  children: Node[] = []; dataset: Record<string, string> = {}; hidden = false; value = ""; className = "";
  constructor(readonly tag: string, private own = "") {}
  set textContent(value: string) { this.own = value; this.children = []; }
  get textContent(): string { return this.own + this.children.map(child => child.textContent).join("\n"); }
  append(...items: Node[]) { this.children.push(...items); }
  replaceChildren(...items: Node[]) { this.own = ""; this.children = items; }
  all(tag: string): Node[] { return this.children.flatMap(child => [...(child.tag === tag ? [child] : []), ...child.all(tag)]); }
}
const start = page.indexOf("function sourceButton(");
const source = page.slice(start, page.indexOf("async function loadSources()", start));
const show = (data: unknown) => {
  const nodes = new Map<string, Node>();
  const byId = (id: string) => nodes.get(id) ?? nodes.set(id, new Node(id)).get(id)!;
  runInNewContext(source + "\nrenderSources(data);", {
    data, Option: class extends Node { constructor(label: string, value: string) { super("option", label); this.value = value; } },
    document: { getElementById: byId, createElement: (tag: string) => new Node(tag) },
  });
  return byId;
};
const one = {
  id: "source-1", name: "Друг <b>", host: "sub.example", encrypted: true, updatedAtMs: 1_798_100_000_000, failure: null, inUse: 1,
  servers: [{ tag: "import-1", name: "Берлин <img src=x>", protocol: "Trojan", note: null }],
  skipped: [{ name: "Токио", reason: "протокол TUIC пока не поддерживается" }],
};

test("a subscription shows its servers, the skipped ones and the reasons", () => {
  const byId = show({ account: true, choice: "source-1", sources: [one] });
  const text = byId("source-list").textContent;
  for (const part of ["Друг <b>", "sub.example", "используется 1 из 1", "Берлин <img src=x> · Trojan", "Токио: протокол TUIC"]) assert.ok(text.includes(part), part);
  assert.deepEqual(byId("source-list").all("button").map(button => button.dataset.sourceAction), ["refresh", "rename", "remove"]);
  assert.equal(byId("source-choice").value, "source-1");
  assert.equal(byId("source-choice").children.length, 3);
  assert.doesNotMatch(source, /innerHTML|insertAdjacentHTML/);
});
test("a failed refresh, a plain address and pasted servers are told apart", () => {
  const broken = show({ account: false, choice: "all", sources: [{ ...one, encrypted: false, failure: "нет связи" }] });
  assert.match(broken("source-list").textContent, /Обновить не получилось: нет связи\. Работают прежние серверы/);
  assert.match(broken("source-list").textContent, /без шифрования/);
  assert.equal(broken("source-choice").children.length, 2);
  const pasted = show({ account: true, choice: "all", sources: [{ ...one, host: null, skipped: [] }] });
  assert.match(pasted("source-list").textContent, /добавлена текстом/);
  assert.deepEqual(pasted("source-list").all("button").map(button => button.dataset.sourceAction), ["rename", "remove"]);
  assert.equal(show({ account: true, choice: "all", sources: [] })("source-choice-row").hidden, true);
});
