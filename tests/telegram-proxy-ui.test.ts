// Protects: the Telegram button uses the port the client reports, never sends
// the address to the internet, and is not offered where it cannot work.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const asset = (name: string) => readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/" + name, import.meta.url), "utf8");
const script = asset("telegram.js"), page = asset("advanced.html");
const { telegramView, telegramPort } = runInNewContext(script + "\n({telegramView,telegramPort})", {});
const now = { platform: "macos", running: true, connection: "local", socks: "127.0.0.1:31234" };

test("the link carries the client's own port and nothing else", () => {
  for (const connection of ["local", "smart-dns", "global", "vpn"])
    assert.equal(telegramView({ ...now, connection }).link, "tg://socks?server=127.0.0.1&port=31234");
  assert.equal(script.includes("t.me/"), false);
  assert.match(telegramView({ ...now, connection: "vpn" }).text, /все программы/);
  assert.match(telegramView(now).text, /«Выключен»/);
});
test("a port that is not a local one is not used", () => {
  for (const good of [28108, "127.0.0.1:28108", "socks5h://127.0.0.1:28108"]) assert.equal(telegramPort(good), 28108);
  for (const bad of [null, undefined, "", 0, "70000", "192.0.2.1:1080", "socks5h://192.0.2.1:1080", "socks5h://127.0.0.1:1&user=x"]) {
    assert.equal(telegramPort(bad), null);
    assert.equal(telegramView({ ...now, socks: bad }).link, null);
  }
});
test("a stopped proxy is not offered and the person learns why Telegram is silent", () => {
  for (const running of [false, null, undefined]) {
    const view = telegramView({ ...now, running });
    assert.equal(view.link, null);
    assert.match(view.text, /без связи/);
  }
});
test("nothing is shown on Android or before the platform is known", () => {
  assert.equal(telegramView({ ...now, platform: "android" }), null);
  assert.equal(telegramView({ ...now, platform: undefined }), null);
});
test("the page has every part that the code fills", () => {
  for (const [, id] of script.matchAll(/getElementById\("([^"]+)"\)/g)) assert.ok(page.includes(`id="${id}"`), id);
  for (const words of ["На телефоне эта ссылка не сработает", "«Отключить прокси»"]) assert.ok(page.includes(words), words);
});
