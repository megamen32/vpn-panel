import { randomBytes } from "node:crypto";

/** Without letters and digits that look alike, so a code may also be read aloud. */
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const LENGTH = 16;
export const INVITE_DAYS = 3;

/** The first client whose installer finds the code in its own name. */
export function readsInvites(version: string): boolean {
  const [major, minor] = version.split(".").map(Number);
  return major > 1 || (major === 1 && minor >= 5);
}

export const BEZ_INVITES_SQL = `
    create table if not exists bez_invites (
      code_hash text primary key check (code_hash ~ '^[a-f0-9]{64}$'),
      account_id bigint not null references accounts(id) on delete cascade,
      created_at timestamptz not null default now(),
      expires_at timestamptz not null,
      used_at timestamptz,
      device_hash text,
      settings jsonb
    );
    alter table bez_invites add column if not exists settings jsonb;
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

export type InviteState = "fresh" | "used" | "expired" | "unknown";
