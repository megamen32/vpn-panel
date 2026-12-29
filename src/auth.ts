import type { DbPool } from "./db.js";
import type { Account, AccountRole } from "./types.js";

export async function accountForLogin(pool: DbPool, login: string, role: AccountRole): Promise<Account | null> {
  const result = await pool.query<Account>(
    `select id::text, login, display_name, password_hash, role, enabled
     from accounts where login = $1 and role = $2`,
    [login, role],
  );
  const account = result.rows[0];
  return account && account.enabled ? account : null;
}
