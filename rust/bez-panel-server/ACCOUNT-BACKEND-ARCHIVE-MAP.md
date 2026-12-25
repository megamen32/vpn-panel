# Proposed archive map: account, session, and API authorization

No TypeScript file is ready to move in this lane. The release tree must keep
the current source, not import an archive as executable code.

| Active source | Proposed Rust boundary | Remaining before archive |
| --- | --- | --- |
| `src/auth.ts` | `session_admission.rs`, `session_sqlx.rs`, `session_issuance_sqlx.rs` | Keep. Login verifier and secure session token generator are trusted production dependencies, the Rust HTTP adapter is not mounted, and other routes still import Basic, cookie, and credential helpers. |
| `src/api-key.ts` and `src/internal-sync.ts` | Dedicated detached bearer-header admission and trusted verifier port | Keep. Existing consumers (internal sync, health, desktop installers, and other API boundaries) remain active. |
| `src/repository.ts` and `src/db.ts` | `account_update.rs`, `account_mutation.rs`, `account_pg_port.rs`, `account_sqlx.rs` | Keep. This slice is only admin account updates, not creation/deletion, account queries, migrations, other domain state, or PM/runtime integration. |
| `src/server.ts` | Opt-in Rust route modules with shared production policy | Keep. Still the active gateway for nonported routes; no mutation or login route has been switched by this lane. |
| `src/passwords.ts`, `src/tokens.ts` | Reuse existing vetted verifier/generator via typed ports | Keep. No new cryptographic implementation and no change to deployed credential formats. |

Archive only after all imports and build/deploy references for the particular
file are removed, the common release build and isolated boundary tests are
green, and the active route is verified to select the Rust implementation.
Current test-only TypeScript and synthetic replay files remain evidence; they
are not production alternatives.
