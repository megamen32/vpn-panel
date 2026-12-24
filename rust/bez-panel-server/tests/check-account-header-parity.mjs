// Isolate the exact /account header from the currently shipped TS renderer.
// Synthetic names and injected booleans only; no route, subscriptions, credentials or data IO.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";

const load = (name) => readFile(new URL("../../../src/" + name, import.meta.url), "utf8");
const [pageSource, htmlSource] = await Promise.all([load("pages.ts"), load("html.ts")]);
const account = pageSource.indexOf("export function accountPage(");
assert.ok(account >= 0);
const first = pageSource.indexOf("  const initials = ", account);
const firstEnd = pageSource.indexOf("  const slotsHtml", first);
const count = pageSource.indexOf("  const availableCount = ", firstEnd);
const countEnd = pageSource.indexOf("\n", count);
const header = pageSource.indexOf('<div class="page-header" style="display:flex;align-items:center;gap:16px">', countEnd);
const headerEnd = pageSource.indexOf('\n\n    \x24{input.token', header);
assert.ok(first >= 0 && firstEnd > first && count > firstEnd && countEnd > count && header > countEnd && headerEnd > header);
const markup = pageSource.slice(header, headerEnd);
const escapeStart = htmlSource.indexOf("export function escapeHtml(");
const escapeEnd = htmlSource.indexOf("export function sidebarHtml(", escapeStart);
assert.ok(escapeStart >= 0 && escapeEnd > escapeStart);
const source = [
  htmlSource.slice(escapeStart, escapeEnd),
  "export function render(input) {",
  pageSource.slice(first, firstEnd),
  pageSource.slice(count, countEnd),
  "return \x60" + markup + "\x60;",
  "}",
].join("\n");
const { render } = await import("data:text/javascript;base64," + Buffer.from(stripTypeScriptTypes(source)).toString("base64"));
const markers = [
  ['\x24{escapeHtml(initials)}', '__BEZ_ACCOUNT_AVATAR__'],
  ['\x24{escapeHtml(input.displayName)}', '__BEZ_ACCOUNT_NAME__'],
  ['\x24{availableCount}', '__BEZ_ACCOUNT_AVAILABLE__'],
  ['\x24{input.slots.length}', '__BEZ_ACCOUNT_TOTAL__'],
];
const template = markers.reduce((str, [tag, marker]) => {
  assert.equal(str.split(tag).length, 2, tag);
  return str.replace(tag, marker);
}, markup);
const cases = [
  ["", []],
  ["Nikita", [true]],
  ["  Иван  Петров ", [true, false, true]],
  ["A < B & \"C\" 'D' > E __BEZ_ACCOUNT_TOTAL__", [false, false]],
  ["ß a", [true, true, true]],
  ["😀 Smile", [false, true]],
  ["a\tb", [false]],
].map(([name, slots]) => ({
  name,
  slots,
  html: Buffer.from(render({ displayName: name, slots: slots.map(available => ({ available })) }), "utf8").toString("utf8"),
}));
const templatePath = new URL("../src/presentation_assets/account-header.html", import.meta.url);
const fixturePath = new URL("./account-header-contract.json", import.meta.url);
if (process.argv[2] === "--refresh-fixtures") {
  await Promise.all([writeFile(templatePath, template), writeFile(fixturePath, JSON.stringify(cases, null, 2) + "\n")]);
} else {
  assert.equal(await readFile(templatePath, "utf8"), template);
  assert.deepEqual(JSON.parse(await readFile(fixturePath, "utf8")), cases);
  console.log("Exact current TypeScript account header matches all seven saved fixtures.");
}
