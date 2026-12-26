// Protects: an invitation gives one account to one device, for three days, and
// neither the page nor the link holds the subscription itself.
import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Fastify from "fastify";
import cookie from "@fastify/cookie";
import { desktopInstallerAvailable, desktopPlatforms, registerDesktopInstallerRoutes } from "../src/bez-desktop-installers.js";
import { newInviteCode, readInviteCode, readsInvites, registerInviteRoutes } from "../src/bez-invites.js";
import { inviteSection } from "../src/bez-desktop-install-ui.js";
import { hashPassword } from "../src/passwords.js";
import { runMigrations } from "../src/migrations.js";
import { BEZ_CLIENT_VERSION } from "../src/bez-version.js";
import { postgresAvailable, withPostgres } from "./fixtures/isolated-postgres.js";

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

test("the way of an invitation", { skip: !postgresAvailable, timeout: 45000 }, () => withPostgres(async pool => {
  await runMigrations(pool);
  await runMigrations(pool);
  await pool.query(`
    insert into accounts(id,login,display_name,password_hash,role) values
      (101,'admin','Admin','unused','admin'),(102,'user','User','unused','user'),(103,'other','Other','unused','user');
    insert into vpn_clients(id,account_id,xray_uuid) values
      (201,102,'d08d03ee-a9d4-44d5-929f-9e9223379174'),(202,103,'b789bdf8-11cd-4abe-92c5-99ad971a7a60');
    insert into subscription_tokens(client_id,token) values (201,'token-of-user'),(202,'token-of-other');
    insert into sessions(id,account_id,expires_at) values
      ('admin-session',101,now()+interval '1 hour'),('user-session',102,now()+interval '1 hour');
  `);
  const folder = mkdtempSync(join(tmpdir(), "bez-invites-")), previous = process.env.BEZ_DESKTOP_INSTALLERS_DIR;
  process.env.BEZ_DESKTOP_INSTALLERS_DIR = folder;
  const publish = (file: string, platform: string) => {
    const bytes = Buffer.from("installer of " + platform);
    mkdirSync(join(folder, BEZ_CLIENT_VERSION), { recursive: true });
    writeFileSync(join(folder, BEZ_CLIENT_VERSION, file), bytes);
    writeFileSync(join(folder, BEZ_CLIENT_VERSION, file + ".json"), JSON.stringify({ schema: "bez.desktop.installer.v1", sourceCommit: "a".repeat(40), version: BEZ_CLIENT_VERSION, platform, file, size: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") }));
  };
  const app = Fastify();
  await app.register(cookie);
  registerInviteRoutes(app, { pool, baseUrl: "https://vpn.example/", installers: () => desktopPlatforms.filter(desktopInstallerAvailable) });
  registerDesktopInstallerRoutes(app, { pool, baseUrl: "https://vpn.example/" });
  const origin = "https://vpn.example";
  const invite = (account: string, session?: string, from = origin) =>
    app.inject({ method: "POST", url: "/api/user/invite/" + account, headers: { origin: from }, cookies: session ? { vpn_panel_sid: session } : {} });
  const page = (url: string) => app.inject({ method: "GET", url });
  const take = (path: string, device: string) => app.inject({ method: "POST", url: path, payload: { device } });
  try {
    // Who may make a link, and for whom.
    assert.equal((await invite("self")).statusCode, 401);
    assert.equal((await invite("self", "user-session", "https://foreign.example")).statusCode, 403);
    assert.equal((await invite("103", "user-session")).statusCode, 403);
    assert.equal((await invite("101", "admin-session")).statusCode, 404);
    assert.equal((await invite("103", "admin-session")).statusCode, 200);
    const made = await invite("self", "user-session");
    assert.equal(made.statusCode, 200);
    assert.match(made.headers["cache-control"] as string, /no-store/);
    const { link, expiresAt } = made.json(), path = new URL(link).pathname, code = path.split("/").pop()!;
    assert.match(link, /^https:\/\/vpn\.example\/join\/[0-9A-Z-]{19}$/);
    assert.ok(Math.abs(Date.parse(expiresAt) - Date.now() - 3 * 86_400_000) < 60_000);
    const saved = JSON.stringify((await pool.query("select * from bez_invites")).rows);
    assert.ok(!saved.includes(code) && !saved.includes(code.replaceAll("-", "")), "the code itself is kept");

    // Looking takes nothing: messengers open every link they carry.
    for (let look = 0; look < 3; look++) {
      const shown = await page(path);
      assert.equal(shown.statusCode, 200);
      assert.match(shown.body, /data-state="fresh" data-ready=""/);
      assert.doesNotMatch(shown.body, /token-of-user/);
      assert.equal(shown.headers["referrer-policy"], "no-referrer");
    }
    assert.match((await page(path + "/qr")).body, /^<svg/);

    // The same file for everybody under a name of its own.
    assert.equal((await page(path + "/download/windows-x64")).statusCode, 404);
    publish(`BezVPN-${BEZ_CLIENT_VERSION}-windows-x64.exe`, "windows-x64");
    publish(`BezVPN-${BEZ_CLIENT_VERSION}-linux-x64.tar.gz`, "linux-x64");
    assert.match((await page(path)).body, /data-ready="windows-x64 linux-x64"/);
    const file = await page(path + "/download/windows-x64");
    assert.equal(file.body, "installer of windows-x64");
    assert.equal(file.headers["content-disposition"], `attachment; filename="BezVPN-${code}.exe"`);
    assert.equal((await page(path + "/download/linux-x64")).headers["content-disposition"], `attachment; filename="BezVPN-${code}.tar.gz"`);
    assert.equal((await page(path + "/download/..%2f..%2fetc")).statusCode, 404);
    const script = (await page(path + "/linux")).body;
    assert.ok(script.includes(`link='${link}'`));
    assert.equal(spawnSync("sh", ["-n"], { input: script }).status, 0);

    // One device, however often it asks.
    assert.equal((await take(path, "short")).statusCode, 400);
    const first = "device-of-the-person-1", second = "device-of-somebody-else";
    const answers = await Promise.all([take(path, first), take(path, second), take(path, first)]);
    const winner = answers[0].statusCode === 200 ? first : second, loser = winner === first ? second : first;
    assert.deepEqual((await take(path, winner)).json(), { schema: "bez.native.provision.v1", version: BEZ_CLIENT_VERSION, baseUrl: origin, configToken: "token-of-user" });
    const refused = await take(path, loser);
    assert.equal(refused.statusCode, 410);
    assert.match(refused.json().error, /уже подключила другое устройство/);
    assert.doesNotMatch(refused.body, /token-of/);
    assert.match((await page(path)).body, /data-state="used"/);
    assert.equal((await page(path + "/download/windows-x64")).statusCode, 410);
    const told = spawnSync("sh", [], { input: (await page(path + "/linux")).body, encoding: "utf8" });
    assert.equal(told.status, 1);
    assert.match(told.stderr, /уже подключила другое устройство/);

    // A phone gets the subscription only after the button.
    const forPhone = new URL((await invite("self", "user-session")).json().link).pathname;
    assert.equal((await app.inject({ method: "POST", url: forPhone + "/phone" })).statusCode, 403);
    const agent = { origin, "user-agent": "the same model of a phone" };
    const add = (device?: string) => app.inject({ method: "POST", url: forPhone + "/phone", headers: agent, payload: device ? { device } : {} });
    assert.equal((await add()).statusCode, 400);
    assert.equal((await add("phone-number-one-1")).statusCode, 200);
    assert.equal((await add("phone-number-two-2")).statusCode, 410);
    const phone = await add("phone-number-one-1");
    assert.match(phone.json().link, /^https:\/\/vpn\.example\/sub\/token-of-user\//);
    assert.match(phone.json().v2box, /^v2box:/);
    assert.equal((await take(forPhone, first)).statusCode, 410);

    // Old and invented ones.
    const late = new URL((await invite("self", "user-session")).json().link).pathname;
    await pool.query("update bez_invites set expires_at = now() - interval '1 second' where used_at is null");
    assert.match((await take(late, first)).json().error, /Срок этой ссылки вышел/);
    assert.match((await page(late)).body, /data-state="expired"/);
    const unknown = "/join/" + newInviteCode();
    assert.equal((await page(unknown)).statusCode, 404);
    assert.equal((await take(unknown, first)).statusCode, 404);

    // The spare way in: the client's own page asks for a login and a password.
    await pool.query("update accounts set password_hash = $1 where id = 102", [await hashPassword("a password")]);
    const signIn = (password: string) => app.inject({ method: "POST", url: "/install/bez-activate", payload: { login: "user", password, platform: "client" } });
    assert.deepEqual((await signIn("a password")).json(), { schema: "bez.native.provision.v1", version: BEZ_CLIENT_VERSION, baseUrl: origin, configToken: "token-of-user" });
    assert.equal((await signIn("another")).statusCode, 401);

    // A switched off account gives nothing.
    const last = new URL((await invite("self", "user-session")).json().link).pathname;
    await pool.query("update accounts set enabled = false where id = 102");
    assert.equal((await take(last, first)).statusCode, 404);
  } finally {
    await app.close();
    rmSync(folder, { recursive: true, force: true });
    if (previous === undefined) delete process.env.BEZ_DESKTOP_INSTALLERS_DIR; else process.env.BEZ_DESKTOP_INSTALLERS_DIR = previous;
  }
}));

test("the button of the cabinet shows the link it was given", async () => {
  const html = inviteSection("self"), script = /<script>([\s\S]+)<\/script>/.exec(html)![1];
  assert.match(html, /data-invite="\/api\/user\/invite\/self"/);
  assert.doesNotMatch(inviteSection('"><img>'), /<img>/);
  const press = async (answer: unknown) => {
    const link = { textContent: "" }, copy = { dataset: {} as Record<string, string>, hidden: false }, place = { children: [link, copy], hidden: true };
    const button = { nextElementSibling: place, disabled: false, dataset: { invite: "/x", failed: "Ссылка не создалась" } };
    await new Function("fetch", "button", script + "; return makeInvite(button);")(async () => answer, button);
    return { link: link.textContent, copy, hidden: place.hidden, disabled: button.disabled };
  };
  const made = await press({ ok: true, json: async () => ({ link: "https://vpn.example/join/A" }) });
  assert.deepEqual(made, { link: "https://vpn.example/join/A", copy: { dataset: { copy: "https://vpn.example/join/A" }, hidden: false }, hidden: false, disabled: false });
  const place = { href: "" }, file = { disabled: false, dataset: { invite: "/x", platform: "windows-x64" } };
  await new Function("fetch", "location", "button", script + "; return personalFile(button);")(async () => ({ ok: true, json: async () => ({ link: "https://vpn.example/join/A" }) }), place, file);
  assert.deepEqual([place.href, file.disabled], ["https://vpn.example/join/A/download/windows-x64", false]);
  const failed = await press({ ok: false, json: async () => ({ error: "Sign in first" }) });
  assert.equal(failed.link, "Ссылка не создалась: Sign in first");
  assert.equal(failed.copy.hidden, true);
});
