import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");

class Node {
  textContent = "";
  className = "";
  scope = "";
  children: Node[] = [];
  constructor(readonly tag: string) {}
  append(...nodes: Node[]) { this.children.push(...nodes); }
  get text(): string { return [this.textContent, ...this.children.map(child => child.text)].filter(Boolean).join(" "); }
}
const draw = (found: unknown): string[] => {
  const source = page.slice(page.indexOf("function siteNode("), page.indexOf("async function explainSite("));
  const nodes = runInNewContext(source + "\ndiagnosisNodes", { document: { createElement: (tag: string) => new Node(tag) } });
  return [...nodes(found)].map((node: Node) => node.text);
};

test("the page shows every fault, the path and the servers as the client told them", () => {
  const shown = draw({
    title: "claude.ai идёт через VPN, сервер «США»",
    problems: [{ code: "slow-server", title: "Сервер медленный", detail: "0,4 Мбит/с" }],
    path: [{ label: "Правило", text: "Группа Claude" }],
    servers: [
      { name: "США", active: true, latencyMs: null, speedMbps: 0.4 },
      { name: "Финляндия", active: false, latencyMs: 80, speedMbps: 39.2 },
    ],
  });
  assert.deepEqual(shown, [
    "claude.ai идёт через VPN, сервер «США»",
    "Сервер медленный 0,4 Мбит/с",
    "Правило Группа Claude",
    "Сервер Ответ Скорость США сейчас — 0,4 Мбит/с Финляндия 80 мс 39 Мбит/с",
  ]);
});

test("a site without faults says so and one server is not compared", () => {
  const shown = draw({ title: "ya.ru идёт напрямую, без VPN", problems: [], path: [], servers: [] });
  assert.deepEqual(shown, ["ya.ru идёт напрямую, без VPN", "Проблем не видно.", ""]);
});
