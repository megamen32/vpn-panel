// Compare pure /account composition slices; no real links, authentication or data.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";

const src = (name) => readFile(new URL("../../../src/" + name, import.meta.url), "utf8");
const [pageSource, htmlSource] = await Promise.all([src("pages.ts"), src("html.ts")]);
const accountStart = pageSource.indexOf("export function accountPage(");
const accountEnd = pageSource.indexOf("\nfunction textList(", accountStart);
assert.ok(accountStart >= 0 && accountEnd > accountStart);
const source = pageSource.slice(accountStart, accountEnd);
const slice = (start, end) => {
  const a = source.indexOf(start);
  const b = source.indexOf(end, a + start.length);
  assert.ok(a >= 0 && b > a, start);
  return source.slice(a, b);
};
const decisions = slice("  const initials = ", "  const subDeeplink = ");
const navigation = slice('<nav class="nav">', '\n\n    <div class="page-header"');
const heading = slice('<div class="page-header"', '\n\n    \x24{input.token');
const sectionLast = slice('<div class="card-header"><h3>Individual links</h3></div>', '\n\n    \x24{qrModal()}');
const links = '<div class="card">\n      ' + sectionLast;
const decisionAvailable = decisions.lastIndexOf('return \x60<div class="link-item">');
const availStart = decisionAvailable + "return ".length + 1;
const availEnd = decisions.indexOf("\x60;", availStart);
assert.ok(decisionAvailable > decisions.indexOf("if (!slot.available || !slot.url)") && availEnd > availStart);
const available = decisions.slice(availStart, availEnd);
const count = (big, needle) => big.split(needle).length - 1;
assert.equal(count(available, '\x24{escapeHtml(slot.label)}'), 1);
assert.equal(count(available, '\x24{escapeHtml(slot.url)}'), 2);
const card = available
  .replace('\x24{escapeHtml(slot.label)}', '__BEZ_ACCOUNT_SLOT_LABEL__')
  .replace('\x24{escapeHtml(slot.url)}', '__BEZ_ACCOUNT_SLOT_LINK_TEXT__')
  .replace('\x24{escapeHtml(slot.url)}', '__BEZ_ACCOUNT_SLOT_LINK_COPY__');
const escapeStart = htmlSource.indexOf("export function escapeHtml(");
const escapeEnd = htmlSource.indexOf("export function sidebarHtml(", escapeStart);
assert.ok(escapeStart >= 0 && escapeEnd > escapeStart);
const legacy = [
  htmlSource.slice(escapeStart, escapeEnd),
  "export function render(input) {",
  decisions,
  "return { heading: \x60" + heading + "\x60, individualLinks: \x60" + links + "\x60 }; }",
].join("\n");
const { render } = await import("data:text/javascript;base64," + Buffer.from(stripTypeScriptTypes(legacy)).toString("base64"));
const fixtures = [
  {name: "", slots: []},
  {name:"Иван Петров", slots: [{label:"Berlin", available:true, url:"https://berlin.invalid/fixture"}]},
  {name:"Nikita <&", slots: [
    {label:"A <B> 'C' & D", available:true, url:"https://example.invalid/fixture?mode=all&view=%27"},
    {label:"Finland", available:false, reason:"not ready"},
    {label:"Expected but omitted", available:true, reason:"link missing"},
  ]},
  {name:"😀 Smile", slots:[
    {label:"Must hide supplied link", available:false, url:"https://hidden.invalid/fixture", reason:"disabled"},
    {label:"Second", available:true, url:"https://second.invalid/fixture"},
  ]},
  {name:"ß A", slots:[
    {label:"VLESS copy", available:true, url:"vless://node.invalid/fixture?type=tcp#demo"},
    {label:"Other < & '", available:false, reason:""},
  ]},
  {name:"HY2 demo", slots:[
    {label:"HY2 copy", available:true, url:"hysteria2://test-node.invalid:443/?sni=host.invalid#demo"},
  ]},
].map((input) => {
  const output = render({ displayName: input.name, slots: input.slots });
  return { ...input, navigation, ...Object.fromEntries(Object.entries(output).map(([field, value]) => [field, Buffer.from(value, "utf8").toString("utf8")])) };
});
assert.ok(fixtures[1].individualLinks.includes('tag-success">Available'));
assert.ok(fixtures[2].individualLinks.includes("mode=all&amp;view=%27"));
assert.ok(fixtures[2].heading.includes("2 of 3 endpoints available"));
assert.ok(fixtures[2].individualLinks.includes("link missing"));
assert.ok(!fixtures[3].individualLinks.includes("hidden.invalid"));
const assets = [
  ["../src/presentation_assets/account-navigation.html", navigation],
  ["../src/presentation_assets/account-available-card.html", card],
  ["./account-page-view-contract.json", JSON.stringify(fixtures, null, 2) + "\n"],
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
  console.log("Exact current TypeScript /account navigation, heading and individual links match six composed fixtures.");
}
