# Panel runtime parity

Run `rust/bez-panel-server/tests/runtime_matrix.sh` from the repository root as an ordinary Linux user with Rust, Python 3, curl, PostgreSQL 18 and `pg_virtualenv`. The runner builds the SQLx binary, uses disposable clusters, and substitutes local scripts and HTTP fixtures for external actions. No Node process, production environment file or running panel is required.

Use the bounded per-user `pg_virtualenv` launcher installed in `~/.local/bin`, or set `BEZ_PG_VIRTUALENV_LAUNCHER` to an absolute executable guarded launcher. The runtime matrix and deployment PostgreSQL test resolve it before clearing their environments, keeping their isolated `HOME` and `PATH`. A missing local guard is an error; only the disposable GitHub-hosted runner may fall back to its system `pg_virtualenv`.

## HTTP inventory at c58db685

`routes.txt` freezes the 144 public method/path pairs at c58db685. Update it deliberately when the API changes. The runner prints each anonymous status and checks the private listener separately. Counts exclude implicit HEAD and framework fallbacks.

| Public source | GET | POST | PUT | PATCH | DELETE |
| --- | ---: | ---: | ---: | ---: | ---: |
| server | 61 | 48 | 1 | 2 | 2 |
| macos-api | 9 | 1 | | | |
| ↳ bez-native-runtime | 2 | | | | |
| ↳ bez-releases | 2 | | | | |
| windows-api | 1 | | | | |
| bez-desktop-installers | 1 | 2 | | | |
| bez-invites | 4 | 3 | | | |
| bez-support | | 4 | | | |
| Total | 80 | 58 | 1 | 2 | 2 |

| Listener | Rust registration | Acceptance |
| --- | --- | --- |
| Panel loopback (deployment 30129) | `main.rs` + `sessions::configure` | All 144 method/path pairs including the shared sync endpoint |
| Optional SmartDNS (default 30130) | `sessions.rs` sync router | Only GET `/api/internal/smart-dns/clients`; missing key 401, fixture bearer 200, POST 405, other panel paths 404 |

Both ports are ephemeral loopback ports in the test. The public sweep uses anonymous requests and verifies dispatch, including 404 responses from a matched handler via an unsupported verb. It does not certify response bodies or successful privileged operations on every route. The four nested runtime/release GETs disappear without `BEZ_NATIVE_RUNTIMES_DIR` and `BEZ_RELEASES_DIR`; the test supplies both plus package, bootstrap and secure catalog fixtures.

## Worker evidence

Disposable PostgreSQL 18 run: 143/143 registered, internal isolation passed. Anonymous statuses: 200 × 5, 302 × 1, 400 × 8, 401 × 105, 403 × 3, 404 × 18, 415 × 2, 503 × 1. The engine upgrade fixture required owner-only permissions and explicit empty catalog fields; its four routes passed after correction. Router refresh passed both simulated failure and recovery.

| HTTP responsibility | Rust | Disposable check |
| --- | --- | --- |
| Startup migration and catalog sync | `startup`, `catalog_sync` | `accounts_http.py`: legacy VPS migration and endpoint order |
| Resume pending SmartDNS delivery, apply policy | `dns_delivery` | Seed pending file before bind; require applied revision and exercise two-target receipts |
| Endpoint check, benchmark and selected targets | `checks`, `health` | Job status, failure handling and saved latency |
| Probe subprocess and log interval | `probe` | Busy rejection, SSE completion and idle status |
| Router refresh | `router_desync` | `router-desync-http.sh`: fake SSH and disposable DB |
| Deployment and engine updates | `admin_deploy`, `engine_upgrade` | `admin_deploy_http.py`, `engine_upgrade_http.py`: fixture scripts, logs, overlap and recovery |

Scope is jobs launched by the panel. External schedulers and the internals of replaced scripts are outside this check. Rollback: revert the test commit; there is no runtime change.
