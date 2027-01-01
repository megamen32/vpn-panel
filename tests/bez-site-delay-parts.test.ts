import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
type Node = {
  tag: string;
  children: Node[];
  styles: Map<string, string>;
  textContent: string;
  readonly lastChild: Node | undefined;
  append: (...nodes: Node[]) => number;
  style: { setProperty: (key: string, value: string) => Map<string, string> };
};
function element(tag: string): Node {
  const children: Node[] = [];
  const styles = new Map<string, string>();
  return {
    tag, children, styles, textContent: "",
    get lastChild(): Node | undefined { return children.at(-1); },
    append: (...nodes: Node[]) => children.push(...nodes),
    style: { setProperty: (key: string, value: string) => styles.set(key, value) },
  };
}

const start = page.indexOf("function siteNode(");
const end = page.indexOf("async function explainSite", start);
const render = runInNewContext(page.slice(start, end) + "\n diagnosisNodes",
  { document: { createElement: element } });
const diagnose = (routePicture: object) => render({
  host: "example.org", title: "example.org", problems: [], path: [], servers: [], routePicture,
})[1] as Node;
const labels = (node: Node) => node.children.map(child => child.textContent);

test("VPN picture labels both delays, the estimate and the whole way", () => {
  const figure = diagnose({
    server: { label: "Финляндия · VLESS", connectMs: 48, approximateRemainingMs: 420 },
    firstByteMs: 468, downloadMbps: 11.3,
  });
  const [track, caption] = figure.children;
  assert.deepEqual(labels(track), ["Вы", "48 мс", "Финляндия · VLESS", "около 420 мс", "сайт"]);
  assert.equal(track.styles.get("--first"), "35fr");
  assert.equal(track.styles.get("--second"), "65fr");
  assert.equal(caption.textContent, "Весь путь: 468 мс · 11,3 Мбит/с");

  const shorterSecond = diagnose({
    server: { label: "Финляндия · VLESS", connectMs: 420, approximateRemainingMs: 48 },
  });
  assert.equal(shorterSecond.children[0].styles.get("--first"), "65fr");
});

test("direct picture has one leg; missing values add no labels or fake totals", () => {
  const direct = diagnose({ firstByteMs: 468 });
  assert.deepEqual(labels(direct.children[0]), ["Вы", "468 мс", "сайт"]);
  assert.equal(direct.children[1].textContent, "Весь путь: 468 мс");

  const partial = diagnose({ server: { label: "Сервер" }, firstByteMs: 468 });
  assert.deepEqual(labels(partial.children[0]), ["Вы", "", "Сервер", "", "сайт"]);
  assert.equal(partial.children[0].styles.get("--first"), "50fr");
  assert.equal(partial.children[1].textContent, "Весь путь: 468 мс");

  const unknown = diagnose({ server: { label: "Сервер" } });
  assert.equal(unknown.children.length, 1);
  assert.deepEqual(labels(unknown.children[0]), ["Вы", "", "Сервер", "", "сайт"]);
});
