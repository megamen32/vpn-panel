// Compare complete authorized-account markup against the actual legacy renderer.
// Only .invalid URLs, synthetic identifiers and inert commands. No DOM/browser,
// databases, grant issuance, network requests, QR generation, or authentication.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
const src = (name) => readFile(new URL("../../../src/" + name, import.meta.url), "utf8");
const [pageSource, htmlSource, linksSource, installSource, installerSource] = await Promise.all([
  src("pages.ts"), src("html.ts"), src("subscriptions.ts"), src("bez-desktop-install-ui.ts"), src("bez-desktop-installers.ts"),
]);
function exact(source, start, end) {
  const a = source.indexOf(start);
  const b = end === null ? source.length : source.indexOf(end, a + start.length);
  assert.ok(a >= 0 && b > a, start);
  return source.slice(a, b).trim();
}
const account = exact(pageSource, "export function accountPage(", "\nfunction textList(");
const legacyQr = exact(pageSource, "function qrModal(", "function flagForEndpoint(");
const desktop = exact(installSource, "export function inviteSection(", null);
const invite = (await readFile(new URL("../src/presentation_assets/account-invite.html", import.meta.url), "utf8")).trimEnd();
const links = exact(linksSource, "export function v2boxManagedSubscriptionUrl(", "export function happInstallDeeplink(");
const platforms = exact(installerSource, "export const desktopPlatforms = ", "export type DesktopPlatform");
const escape = exact(htmlSource, "export function escapeHtml(", "export function sidebarHtml(");
const shell = exact(htmlSource, "export function page(", null);
const moduleText = [
  'const Buffer = globalThis.Buffer;',
  escape, links, legacyQr, platforms, desktop, account,
  shell.replace("export function page(", "export function oldPage("),
  'let prepared, calls, title;',
  'const INVITE_DAYS = 3, BEZ_CLIENT_VERSION = "", invite = ' + JSON.stringify(invite) + ';',
  'function readsInvites() { return Boolean(prepared.invites); }',
  'function page(t, body) { title=t; return body; }',
  'function issueMacosInstallGrant(account) { assertFixtureAccount(account); calls.push("issue-macos"); return "fixture-mac-grant"; }',
  'function issueWindowsInstallGrant(account) { assertFixtureAccount(account); calls.push("issue-windows"); return "fixture-win-grant"; }',
  'function assertFixtureAccount(account) { if (account !== "fixture-account" || !prepared) throw new Error("not a prepared fixture"); }',
  'function desktopInstallerAvailable(platform) { calls.push("availability:" + platform); return prepared.ready[desktopPlatforms.indexOf(platform)]; }',
  'function bezInstallerCommand(base, grant) { if (base !== "https://install.invalid" || grant !== "fixture-mac-grant") throw new Error("unexpected mac input"); calls.push("prepare-macos"); return prepared.mac; }',
  'function bezWindowsInstallerCommand(base, grant) { if (base !== "https://install.invalid" || grant !== "fixture-win-grant") throw new Error("unexpected windows input"); calls.push("prepare-windows"); return prepared.win; }',
  'export function fixture(data) {',
  'prepared=data.desktop; calls=[];',
  'const body=accountPage({displayName:data.name,slots:data.slots,subUrl:data.subscription,token:data.qr,',
  '  accountId:prepared ? "fixture-account" : undefined,baseUrl:prepared ? "https://install.invalid" : undefined,',
  '  smartDnsClient:data.dns.state==="absent" ? null : { enabled:data.dns.state!=="disabled",client_id:data.dns.label },',
  '  smartDnsMobileconfigUrl:data.dns.profile});',
  'return {title,body,calls}; }',
  'export function modal() { return qrModal(); }',
].join("\n");
const { fixture, modal, oldPage } = await import("data:text/javascript;base64," + Buffer.from(stripTypeScriptTypes(moduleText)).toString("base64"));
const fixtures = [
  {name:"", slots:[], subscription:"https://panel.invalid/sub/fixture-a/plain", dns:{state:"absent"}},
  {name:"Иван <Петров>", slots:[
    {label:"Online",available:true,url:"vless://fixture.invalid/a?mode=all&view=%27"},
    {label:"Missing",available:true,reason:"no link"},
    {label:"Hidden",available:false,url:"https://hidden.invalid/fixture",reason:"disabled"},
  ], subscription:"https://panel.invalid/base/sub/fixture-b/v2ray?view=all&mode=smart", qr:"fixture-qr-b",
  dns:{state:"enabled-with-profile",label:"fixture-b",profile:"https://profiles.invalid/sub/fixture-b/smart-dns.mobileconfig"},
  desktop:{ready:[true,false,true,false],mac:"inert-mac <fixture> & '\"'",win:"inert-windows <fixture> & '\"'"}},
  {name:"😀 User", slots:[{label:"Off",available:false}], subscription:"https://panel.invalid/sub/fixture-c/happ-json", qr:"fixture-qr-c",
  dns:{state:"disabled"}, desktop:{invites:true,ready:[true,false,true,true],mac:"fixture mac command only",win:"fixture win command only"}},
  {name:"ß A", slots:[{label:"HY2",available:true,url:"hysteria2://fixture.invalid:443/?sni=host.invalid#demo"}],
  subscription:"https://panel.invalid/sub/fixture-d/unchanged", qr:"fixture-qr-d",dns:{state:"absent"}},
].map((input) => {
  const {title,body,calls} = fixture(input);
  assert.deepEqual(calls, input.desktop ? [
    "issue-macos","prepare-macos","issue-windows","prepare-windows",
    "availability:macos-arm64","availability:macos-x64","availability:windows-x64","availability:windows-arm64",
  ] : []);
  assert.equal(title,"VPN Account");
  if (input.desktop) assert.ok(body.indexOf("Установка BezVPN") < body.indexOf("Subscription URL"));
  if (input.dns.state !== "absent") assert.ok(body.indexOf("Smart DNS</h3>") < body.indexOf("Individual links</h3>"));
  assert.equal(body.includes(">QR Code</button>"), Boolean(input.qr));
  assert.ok(body.endsWith(modal()));
  return { ...input, title, body: Buffer.from(body, "utf8").toString("utf8") };
});
const templateShell = await readFile(new URL("../src/presentation_assets/page-shell.html", import.meta.url), "utf8");
for (const {title,body} of fixtures) {
  assert.equal(templateShell.replace("__BEZ_PAGE_TITLE_45B4__", title).replace("__BEZ_PAGE_BODY_45B4__", body), oldPage(title, body));
}
const sectionStart = account.indexOf('<div class="card">\n      <div class="card-header"><h3>Subscription URL</h3></div>');
const sectionEnd = account.indexOf('\n\n    \x24{input.smartDnsClient ?', sectionStart);
assert.ok(sectionStart >= 0 && sectionEnd > sectionStart);
let section = account.slice(sectionStart, sectionEnd);
const qrStartMarker = '\x24{input.token ? \x60';
const qrStart = section.indexOf(qrStartMarker);
const qrEnd = section.indexOf('\x60 : ""}', qrStart);
assert.ok(qrStart >= 0 && qrEnd > qrStart);
const button = section.slice(qrStart + qrStartMarker.length, qrEnd)
  .replace('\x24{escapeHtml(input.token)}', '__BEZ_ACCOUNT_QR_REF__');
section = section.slice(0, qrStart) + "__BEZ_ACCOUNT_QR_BUTTON__" + section.slice(qrEnd + '\x60 : ""}'.length);
for (const [needle, mark] of [
  ['\x24{escapeHtml(input.subUrl)}','__BEZ_ACCOUNT_SUB_TEXT__'],
  ['\x24{escapeHtml(managedV2BoxDeeplink)}','__BEZ_ACCOUNT_V2BOX_HREF__'],
  ['\x24{escapeHtml(managedV2BoxUrl)}','__BEZ_ACCOUNT_V2BOX_COPY__'],
  ['\x24{escapeHtml(input.subUrl)}','__BEZ_ACCOUNT_LEGACY_COPY__'],
  ['\x24{escapeHtml(subDeeplink)}','__BEZ_ACCOUNT_HAPP_COPY__'],
]) {
  assert.ok(section.includes(needle), needle);
  section=section.replace(needle, mark);
}
assert.ok(!section.includes('\x24{'));
const assets = [
  ["../src/presentation_assets/account-subscription.html", section],
  ["../src/presentation_assets/account-qr-modal.html", modal()],
  ["../src/presentation_assets/account-qr-button.html", button],
  ["./complete-account-contract.json", JSON.stringify(fixtures,null,2)+"\n"],
];
for (const [location,value] of assets) {
  const path = new URL(location,import.meta.url);
  if (process.argv[2] === "--refresh-fixtures") await writeFile(path,value);
  else assert.equal(await readFile(path,"utf8"),value,location);
}
if (process.argv[2] !== "--refresh-fixtures") console.log("Exact TypeScript complete /account, shared shell, and grant adapter order match four archived fixtures.");
