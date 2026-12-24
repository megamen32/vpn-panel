// Compare the actual /account Smart DNS block using no real profile or DNS identifiers.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";

const src = (name) => readFile(new URL("../../../src/" + name, import.meta.url), "utf8");
const [pageSource, htmlSource] = await Promise.all([src("pages.ts"), src("html.ts")]);
const accountStart = pageSource.indexOf("export function accountPage(");
const start = pageSource.indexOf('\x24{input.smartDnsClient ? \x60', accountStart);
const end = pageSource.indexOf('\n\n    <div class="card">\n      <div class="card-header"><h3>Individual links</h3></div>', start);
const escapeStart = htmlSource.indexOf("export function escapeHtml(");
const escapeEnd = htmlSource.indexOf("export function sidebarHtml(", escapeStart);
assert.ok(accountStart >= 0 && start > accountStart && end > start && escapeStart >= 0 && escapeEnd > escapeStart);
const legacy = [
  htmlSource.slice(escapeStart, escapeEnd),
  "export function render(input) { return \x60" + pageSource.slice(start, end) + "\x60; }",
].join("\n");
const { render } = await import("data:text/javascript;base64," + Buffer.from(stripTypeScriptTypes(legacy)).toString("base64"));
const retiredStatus = (state, profile, label) => render({
  smartDnsClient: state === "absent" ? null : { enabled: state !== "disabled", client_id: label },
  smartDnsMobileconfigUrl: profile,
});
const disabled = retiredStatus("disabled");
const withoutProfile = retiredStatus("enabled-without-profile");
const markerHref = "__BEZ_ACCOUNT_DNS_HREF__";
const markerLabel = "__BEZ_ACCOUNT_DNS_LABEL__";
const withProfile = retiredStatus("enabled-with-profile", markerHref, markerLabel);
assert.equal(withProfile.split(markerHref).length - 1, 4);
assert.equal(withProfile.split(markerLabel).length - 1, 2);
const fixtures = [
  { state: "absent" },
  { state: "disabled" },
  { state: "enabled-without-profile" },
  { state: "enabled-with-profile", label: "fixture-01", profile: "https://profiles.invalid/sub/fixture/smart-dns.mobileconfig" },
  { state: "enabled-with-profile", label: "fixture-02", profile: "https://profiles.invalid:9443/fixture-%25&check/sub/demo/smart-dns.mobileconfig" },
].map(({ state, profile, label }) => ({ state, profile, label, html: retiredStatus(state, profile, label) }));
assert.ok(fixtures[0].html.length === 0);
assert.ok(fixtures[1].html.includes('tag-error">Disabled'));
assert.ok(fixtures[2].html.includes('tag-success">Enabled'));
assert.ok(fixtures[3].html.includes('smart-dns.mobileconfig?mode=smart'));
assert.ok(fixtures[3].html.includes('smart-fixture-01.dns.example.com'));
const encodeStaticIndent = (markup) => markup.replace(/ +$/gm, (lineIndent) => {
  assert.ok([4, 6].includes(lineIndent.length));
  return "__BEZ_DNS_INDENT_" + lineIndent.length + "__";
});
const assets = [
  ["../src/presentation_assets/account-dns-disabled.html", encodeStaticIndent(disabled)],
  ["../src/presentation_assets/account-dns-without-profile.html", encodeStaticIndent(withoutProfile)],
  ["../src/presentation_assets/account-dns-with-profile.html", encodeStaticIndent(withProfile)],
  ["./account-smart-dns-contract.json", JSON.stringify(fixtures, null, 2) + "\n"],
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
  console.log("Exact current TypeScript /account Smart DNS block matches five saved fixtures.");
}
