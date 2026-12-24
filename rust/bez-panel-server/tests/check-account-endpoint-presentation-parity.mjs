// Compare the unavailable-only rows and empty state extracted from the actual
// TypeScript /account renderer. Entire fixture is label/reason strings, no URLs.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";

const src = (name) => readFile(new URL("../../../src/" + name, import.meta.url), "utf8");
const [pageSource, htmlSource] = await Promise.all([src("pages.ts"), src("html.ts")]);
const account = pageSource.indexOf("export function accountPage(");
const branch = pageSource.indexOf("if (!slot.available || !slot.url)", account);
const cardStart = pageSource.indexOf('return \x60<div class="link-item">', branch) + "return ".length;
const cardEnd = pageSource.indexOf("\x60;", cardStart + 1);
const sectionContent = pageSource.indexOf('<div class="card-header"><h3>Individual links</h3></div>', cardEnd);
const sectionStart = pageSource.lastIndexOf('<div class="card">', sectionContent);
const sectionEnd = pageSource.indexOf('\n\n    \x24{qrModal()}', sectionContent);
assert.ok(account >= 0 && branch > account && cardStart > branch && cardEnd > cardStart);
assert.ok(sectionStart > cardEnd && sectionContent > sectionStart && sectionEnd > sectionContent);
const card = pageSource.slice(cardStart + 1, cardEnd);
const section = pageSource.slice(sectionStart, sectionEnd);
const fallbackPattern = /\x24\{slotsHtml \|\| '([^']+)'\}/;
const fallback = section.match(fallbackPattern);
assert.ok(fallback);
const replaceTag = (text, tag, marker) => {
  assert.equal(text.split(tag).length, 2, tag);
  return text.replace(tag, marker);
};
const cardTemplate = replaceTag(
  replaceTag(card, '\x24{escapeHtml(slot.label)}', '__BEZ_ACCOUNT_SLOT_LABEL__'),
  '\x24{escapeHtml(slot.reason || "not configured")}', '__BEZ_ACCOUNT_SLOT_REASON__',
);
const sectionTemplate = replaceTag(section, fallback[0], '__BEZ_ACCOUNT_SLOT_LIST__');
const escapeStart = htmlSource.indexOf("export function escapeHtml(");
const escapeEnd = htmlSource.indexOf("export function sidebarHtml(", escapeStart);
assert.ok(escapeStart >= 0 && escapeEnd > escapeStart);
const source = [
  htmlSource.slice(escapeStart, escapeEnd),
  "const renderRow = (slot) => \x60" + card + "\x60;",
  'export function render(rows) { const slotsHtml = rows.map(renderRow).join("");',
  "return \x60" + section + "\x60; }",
].join("\n");
const { render } = await import("data:text/javascript;base64," + Buffer.from(stripTypeScriptTypes(source)).toString("base64"));
const fixtures = [
  [],
  [{ label: "Frankfurt" }],
  [{ label: "Хельсинки", reason: "не настроено" }],
  [{ label: "", reason: "" }],
  [{ label: "A & <B> 'C' \"D\" __BEZ_ACCOUNT_SLOT_REASON__", reason: "E & <F> 'G' \"H\" __BEZ_ACCOUNT_SLOT_LIST__" }],
  [{ label: "First", reason: " " }, { label: "Second", reason: "offline" }, { label: "Third" }],
].map((rows) => ({ rows, html: render(rows) }));
const assets = [
  ["../src/presentation_assets/account-unavailable-card.html", cardTemplate],
  ["../src/presentation_assets/account-endpoint-section.html", sectionTemplate],
  ["../src/presentation_assets/account-endpoint-empty.html", fallback[1]],
  ["./account-endpoint-presentation-contract.json", JSON.stringify(fixtures, null, 2) + "\n"],
];
for (const [location, value] of assets) {
  const path = new URL(location, import.meta.url);
  if (process.argv[2] === "--refresh-fixtures") {
    await writeFile(path, value);
  } else {
    assert.equal(await readFile(path, "utf8"), value, location);
  }
}
if (process.argv[2] !== "--refresh-fixtures") {
  console.log("Exact current TypeScript unavailable/empty endpoint section matches all six saved fixtures.");
}
