// Compare only the retained exact TypeScript header; changed read-only
// settings/device cards are not claimed equal to action-bearing controls.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
const src=(name)=>readFile(new URL("../../../src/"+name,import.meta.url),"utf8");
const [pageSource,html]=await Promise.all([src("pages.ts"),src("html.ts")]);
const user=pageSource.indexOf("export function userDetailPage(");
const a=pageSource.indexOf("  const initials = ",user);
const b=pageSource.indexOf("  const slotsHtml",a);
const first=pageSource.indexOf('<div class="page-header" style="display:flex;align-items:center;gap:16px">',b);
const last=pageSource.indexOf('\n\n    <div class="two-col">',first);
const escape=html.indexOf("export function escapeHtml(");
const escapeEnd=html.indexOf("export function sidebarHtml(",escape);
assert.ok(user>=0&&a>user&&b>a&&first>b&&last>first&&escape>=0&&escapeEnd>escape);
const text=[
  html.slice(escape,escapeEnd),
  "export function render(input) { const isActive = input.user.enabled && input.user.client_enabled;",
  pageSource.slice(a,b),
  "return \x60"+pageSource.slice(first,last)+"\x60;}",
].join("\n");
const {render}=await import("data:text/javascript;base64,"+Buffer.from(stripTypeScriptTypes(text)).toString("base64"));
const fixtures=JSON.parse(await readFile(new URL("./admin-user-readonly-contract.json",import.meta.url),"utf8"));
for (const row of fixtures) {
  const result=render({user:{
    display_name:row.display_name,login:row.login,enabled:row.account_enabled,client_enabled:row.client_enabled,
  }});
  assert.equal(Buffer.from(result,"utf8").toString("utf8"),row.header);
}
console.log("Admin user read-only header: all prepared synthetic bytes match exact legacy output.");
