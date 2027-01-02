import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");

class Node {
  textContent = "";
  className = "";
  scope = "";
  readonly styles = new Map<string, string>();
  readonly style = { setProperty: (name: string, value: string) => this.styles.set(name, value) };
  children: Node[] = [];
  constructor(readonly tag: string) {}
  append(...nodes: Node[]) { this.children.push(...nodes); }
  get text(): string { return [this.textContent, ...this.children.map(child => child.text)].filter(Boolean).join(" "); }
}
const drawNodes = (found: unknown): Node[] => {
  const source = page.slice(page.indexOf("function siteNode("), page.indexOf("async function explainSite("));
  const nodes = runInNewContext(source + "\ndiagnosisNodes", { document: { createElement: (tag: string) => new Node(tag) } });
  return [...nodes(found)];
};
const draw = (found: unknown): string[] => drawNodes(found).map(node => node.text);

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

const withTiming = (routeTiming: unknown) =>
  drawNodes({ host: "example.org", title: "Проверка сайта", problems: [], path: [], servers: [], routeTiming })[1];

test("VPN shows both parts, marks the difference as approximate and caps the shift", () => {
  const diagram = withTiming({ server: "Финляндия · VLESS", toServerMs: 48, afterServerMs: 420, wholeMs: 468, speedMbps: 11.3 });
  assert.equal(diagram.text, "Вы 48 мс Финляндия · VLESS около 420 мс example.org Весь путь: 468 мс · 11,3 Мбит/с");
  assert.equal(diagram.children[0].styles.get("--site-first"), "35fr");
  assert.equal(withTiming({ server: "VPN", toServerMs: 420, afterServerMs: 48 }).children[0].styles.get("--site-first"), "65fr");
});

test("a missing number leaves a plain line, centers the server and omits the missing total", () => {
  const diagram = withTiming({ server: "Финляндия · VLESS", toServerMs: 48 });
  assert.equal(diagram.text, "Вы 48 мс Финляндия · VLESS example.org");
  assert.equal(diagram.children.length, 1);
  assert.equal(diagram.children[0].styles.get("--site-first"), "50fr");
  assert.equal(withTiming({ server: "VPN", wholeMs: 468 }).text, "Вы VPN example.org Весь путь: 468 мс");
});

test("direct sites have just one segment", () => {
  const diagram = withTiming({ wholeMs: 24 });
  assert.equal(diagram.children[0].children.length, 3);
  assert.equal(diagram.text, "Вы 24 мс example.org Весь путь: 24 мс");
  assert.equal(withTiming({}).text, "Вы example.org");
});
