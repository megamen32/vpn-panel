import type { FastifyInstance, FastifyReply } from "fastify";
import { createReadStream, readFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import QRCode from "qrcode";
import type { DbPool } from "./db.js";
import { accountFromRequest } from "./auth.js";
import { bundleByAccount, happDeeplink, subscriptionUrl, v2boxDeeplink } from "./subscriptions.js";
import { clientProvision, desktopInstallerAvailable, desktopInstallerPath, desktopPlatforms, type DesktopPlatform } from "./bez-desktop-installers.js";
import { BEZ_CLIENT_VERSION } from "./bez-version.js";
import { invitePage } from "./invite-page.js";

/** Without letters and digits that look alike, so a code may also be read aloud. */
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const LENGTH = 16;
export const INVITE_DAYS = 3;

/** The first client whose installer finds the code in its own name. */
export function readsInvites(version: string): boolean {
  const [major, minor] = version.split(".").map(Number);
  return major > 1 || (major === 1 && minor >= 5);
}
const publishedInstallers = (): DesktopPlatform[] =>
  readsInvites(BEZ_CLIENT_VERSION) ? desktopPlatforms.filter(desktopInstallerAvailable) : [];

export const BEZ_INVITES_SQL = `
    create table if not exists bez_invites (
      code_hash text primary key check (code_hash ~ '^[a-f0-9]{64}$'),
      account_id bigint not null references accounts(id) on delete cascade,
      created_at timestamptz not null default now(),
      expires_at timestamptz not null,
      used_at timestamptz,
      device_hash text
    );
    create index if not exists bez_invites_account_idx on bez_invites(account_id, created_at desc);
`;

export function newInviteCode(bytes: Uint8Array = randomBytes(LENGTH)): string {
  return written(Array.from(bytes.slice(0, LENGTH), byte => ALPHABET[byte % ALPHABET.length]).join(""));
}
const written = (code: string) => code.match(/.{4}/g)!.join("-");
/** The code as it is kept, or null when it cannot be one. */
export function readInviteCode(text: string): string | null {
  const code = text.toUpperCase().replace(/-/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  return code.length === LENGTH && Array.from(code).every(letter => ALPHABET.includes(letter)) ? code : null;
}
const digest = (text: string) => createHash("sha256").update(text).digest("hex");

export type InviteState = "fresh" | "used" | "expired" | "unknown";
const REFUSALS: Record<Exclude<InviteState, "fresh">, string> = {
  used: "Эта ссылка уже подключила другое устройство. Попросите новую.",
  expired: "Срок этой ссылки вышел. Попросите новую.",
  unknown: "Такой ссылки нет. Проверьте, целиком ли она скопирована.",
};

/** The codes themselves are not kept, only what recognizes them. */
export async function createInvite(pool: DbPool, accountId: string): Promise<{ code: string; expiresAt: Date }> {
  const code = newInviteCode(), expiresAt = new Date(Date.now() + INVITE_DAYS * 86_400_000);
  await pool.query("delete from bez_invites where expires_at < now() - interval '30 days'");
  await pool.query("insert into bez_invites(code_hash, account_id, expires_at) values ($1, $2, $3)",
    [digest(readInviteCode(code)!), accountId, expiresAt]);
  return { code, expiresAt };
}
export async function inviteState(pool: DbPool, text: string): Promise<InviteState> {
  const code = readInviteCode(text);
  if (!code) return "unknown";
  const found = await pool.query<{ used: boolean; expired: boolean }>(
    "select used_at is not null as used, expires_at <= now() as expired from bez_invites where code_hash = $1", [digest(code)]);
  const row = found.rows[0];
  return !row ? "unknown" : row.used ? "used" : row.expired ? "expired" : "fresh";
}
/**
 * Gives the account of a code to one device. The same device may ask again: its
 * first answer could have been lost on the way.
 */
export async function takeInvite(pool: DbPool, text: string, device: string): Promise<{ accountId: string } | { refused: Exclude<InviteState, "fresh"> }> {
  const code = readInviteCode(text);
  if (!code) return { refused: "unknown" };
  const taken = await pool.query<{ account_id: string }>(
    `update bez_invites set used_at = coalesce(used_at, now()), device_hash = coalesce(device_hash, $2)
      where code_hash = $1 and expires_at > now() and (used_at is null or device_hash = $2)
      returning account_id::text`, [digest(code), digest(device)]);
  if (taken.rows[0]) return { accountId: taken.rows[0].account_id };
  const state = await inviteState(pool, text);
  return { refused: state === "fresh" ? "unknown" : state };
}

const script = readFileSync(new URL("../scripts/desktop/join-linux.sh", import.meta.url), "utf8");

export function registerInviteRoutes(app: FastifyInstance, deps: { pool: DbPool; baseUrl: string; installers?: () => DesktopPlatform[] }) {
  const { pool, installers = publishedInstallers } = deps, base = new URL(deps.baseUrl).origin;
  const closed = (reply: FastifyReply) => reply.header("cache-control", "private, no-store")
    .header("referrer-policy", "no-referrer").header("x-content-type-options", "nosniff").header("x-robots-tag", "noindex");
  const refuse = (reply: FastifyReply, why: Exclude<InviteState, "fresh">) =>
    closed(reply).code(why === "unknown" ? 404 : 410).send({ error: REFUSALS[why], reason: why });
  const deviceOf = (request: { body: unknown }) => {
    const device = (request.body as { device?: unknown } | null)?.device;
    return typeof device === "string" && /^[a-zA-Z0-9_-]{16,128}$/.test(device) ? device : null;
  };
  const codeOf = (request: { params: unknown }) => (request.params as { code: string }).code;

  app.post("/api/user/invite/:account", { bodyLimit: 1024 }, async (request, reply) => {
    closed(reply);
    // Another site must not be able to make a link in the name of who is signed in.
    if (request.headers.origin !== base) return reply.code(403).send({ error: "Origin rejected" });
    const caller = await accountFromRequest(pool, request);
    if (!caller) return reply.code(401).send({ error: "Sign in first" });
    const { account } = request.params as { account: string };
    const id = account === "self" ? caller.id : account;
    if (!/^[1-9][0-9]{0,18}$/.test(id) || (caller.role !== "admin" && id !== caller.id)) return reply.code(403).send({ error: "Access denied" });
    if (!(await bundleByAccount(pool, id))) return reply.code(404).send({ error: "VPN account unavailable" });
    const invite = await createInvite(pool, id);
    return { link: `${base}/join/${invite.code}`, expiresAt: invite.expiresAt.toISOString() };
  });

  app.get("/join/:code", async (request, reply) => {
    const state = await inviteState(pool, codeOf(request));
    return closed(reply).code(state === "unknown" ? 404 : 200).type("text/html; charset=utf-8")
      .send(invitePage(state, installers()));
  });
  app.get("/join/:code/qr", async (request, reply) => {
    const code = readInviteCode(codeOf(request));
    if (!code) return refuse(reply, "unknown");
    return closed(reply).type("image/svg+xml").send(await QRCode.toString(`${base}/join/${written(code)}`, { type: "svg", margin: 1 }));
  });
  // The same file for everybody; the installer reads the code from its own name.
  app.get("/join/:code/download/:platform", async (request, reply) => {
    const { code, platform } = request.params as { code: string; platform: string };
    const state = await inviteState(pool, code);
    if (state !== "fresh") return refuse(reply, state);
    const found = installers().find(name => name === platform);
    if (!found) return closed(reply).code(404).send({ error: "Установщик для этой системы ещё не опубликован." });
    const file = desktopInstallerPath(found), ending = /(\.tar)?\.[a-z]+$/.exec(file)![0];
    const name = "BezVPN-" + written(readInviteCode(code)!) + ending;
    return closed(reply).type("application/octet-stream").header("content-disposition", `attachment; filename="${name}"`).send(createReadStream(file));
  });
  app.get("/join/:code/linux", async (request, reply) => {
    const code = readInviteCode(codeOf(request)), state = await inviteState(pool, codeOf(request));
    closed(reply).type("text/plain; charset=utf-8");
    // `curl -f | sh` shows nothing of a refusal, so the answer itself says it.
    if (!code || state !== "fresh") return `echo 'BezVPN: ${REFUSALS[state === "fresh" ? "unknown" : state]}' >&2; exit 1\n`;
    return script.replace("__LINK__", `${base}/join/${written(code)}`).replace("__PACKAGES__", `${base}/join/${written(code)}/download`);
  });
  app.post("/join/:code/phone", { bodyLimit: 1024 }, async (request, reply) => {
    if (request.headers.origin !== base) return closed(reply).code(403).send({ error: "Откройте ссылку в браузере телефона." });
    const device = deviceOf(request);
    if (!device) return closed(reply).code(400).send({ error: "Обновите страницу и попробуйте ещё раз." });
    const taken = await takeInvite(pool, codeOf(request), "phone:" + device);
    if ("refused" in taken) return refuse(reply, taken.refused);
    const bundle = await bundleByAccount(pool, taken.accountId);
    if (!bundle) return refuse(reply, "unknown");
    const link = subscriptionUrl(base, bundle.token);
    return closed(reply).send({ link, v2box: v2boxDeeplink(link), happ: happDeeplink(link) });
  });
  /** A client signs in: what it gets is the same as from the installer. */
  app.post("/join/:code", { bodyLimit: 1024 }, async (request, reply) => {
    const device = deviceOf(request);
    if (!device) return closed(reply).code(400).send({ error: "Bad device" });
    const taken = await takeInvite(pool, codeOf(request), device);
    if ("refused" in taken) return refuse(reply, taken.refused);
    const bundle = await bundleByAccount(pool, taken.accountId);
    if (!bundle) return refuse(reply, "unknown");
    return closed(reply).send(clientProvision(base, bundle.token));
  });
}
