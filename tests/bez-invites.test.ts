import assert from "node:assert/strict";
import test from "node:test";
import { newInviteCode, readInviteCode, readsInvites } from "../src/bez-invites.js";
import { inviteSection } from "../src/bez-desktop-install-ui.js";

test("a code survives the way a person types it", () => {
  const code = newInviteCode(new Uint8Array(16).map((_, index) => index * 7));
  assert.match(code, /^([0-9A-HJKMNP-TV-Z]{4}-){3}[0-9A-HJKMNP-TV-Z]{4}$/);
  const kept = readInviteCode(code);
  assert.equal(kept, code.replaceAll("-", ""));
  assert.equal(readInviteCode(code.toLowerCase()), kept);
  assert.equal(readInviteCode("OIL0".repeat(4)), "0110".repeat(4));
  for (const wrong of ["", "ABCD", "U".repeat(16), code + "A", "../../etc/passwd"]) assert.equal(readInviteCode(wrong), null, wrong);
  assert.notEqual(newInviteCode(), newInviteCode());
});

test("an installer that does not know invitations is not offered", () => {
  assert.deepEqual(["1.4.4", "1.4.10", "1.5.0", "1.10.0", "2.0.0"].filter(readsInvites), ["1.5.0", "1.10.0", "2.0.0"]);
});

test("the button of the cabinet shows the link it was given", async () => {
  const html = inviteSection("self"), script = /<script>([\s\S]+)<\/script>/.exec(html)![1];
  assert.match(html, /data-invite="\/api\/user\/invite\/self"/);
  assert.doesNotMatch(inviteSection('"><img>'), /<img>/);
  const form = { profile: "all", follow: "self" };
  let sent: any;
  class FormData { constructor(from: object) { return Object.entries(from) as any; } }
  const press = async (answer: unknown) => {
    const link = { textContent: "" }, copy = { dataset: {} as Record<string, string>, hidden: false }, place = { children: [link, copy], hidden: true };
    const button = { form, nextElementSibling: place, disabled: false, dataset: { invite: "/x", failed: "Ссылка не создалась" } };
    await new Function("fetch", "button", "FormData", script + "; return makeInvite(button);")(async (_: string, request: unknown) => { sent = request; return answer; }, button, FormData);
    return { link: link.textContent, copy, hidden: place.hidden, disabled: button.disabled };
  };
  const made = await press({ ok: true, json: async () => ({ link: "https://vpn.example/join/A" }) });
  assert.deepEqual(made, { link: "https://vpn.example/join/A", copy: { dataset: { copy: "https://vpn.example/join/A" }, hidden: false }, hidden: false, disabled: false });
  assert.deepEqual([sent.method, JSON.parse(sent.body)], ["POST", form]);
  const place = { href: "" }, file = { disabled: false, dataset: { invite: "/x", platform: "windows-x64" } };
  await new Function("fetch", "location", "button", script + "; return personalFile(button);")(async () => ({ ok: true, json: async () => ({ link: "https://vpn.example/join/A" }) }), place, file);
  assert.deepEqual([place.href, file.disabled], ["https://vpn.example/join/A/download/windows-x64", false]);
  const failed = await press({ ok: false, json: async () => ({ error: "Sign in first" }) });
  assert.equal(failed.link, "Ссылка не создалась: Sign in first");
  assert.equal(failed.copy.hidden, true);
});
