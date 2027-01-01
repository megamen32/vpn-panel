# Xray client membership

`bez-xray-sync` reconciles enabled accounts and VPN clients from their enabled
VLESS `client_profiles`. It does not publish endpoints or change routing.
Install the panel schema update before enabling the timer. The panel retains
deleted UUIDs so that revocation can remove legacy copies on an offline
target when it returns. UUIDs absent from both current and deleted panel
records belong to the operator and are left alone. Review any stale users
deleted *before* this schema update separately; their ownership is unknown.

Build the binary with the panel's `subscription-pg-sqlx` feature. Set
`VPN_PANEL_XRAY_SYNC_CONFIG` to the path of a protected operator-only JSON file
in both the timer environment and the panel environment if using the admin
button. The timer connects with `BEZ_PANEL_DATABASE_URL`, falling back to
`DATABASE_URL`, and reruns the same reconciliation after each interval.
Creation, disabling, assignment changes and deletion need no manual sync.
The admin button applies the same operation: its optional `vps` value is a
target ID in the inventory; with no filter, it covers the fleet.

Example structure (replace all tags, endpoint IDs, paths and target details
privately; do not check in a live inventory):

```json
{
  "targets": {
    "exit-example": {
      "remote": {
        "host": "operator@exit.example.org",
        "worker": "/usr/local/lib/vpn-panel/bez-xray-sync",
        "ssh_options": []
      },
      "config": {
        "path": "/usr/local/etc/xray/config.json",
        "xray": "/usr/local/bin/xray",
        "api": "127.0.0.1:10085"
      },
      "inbounds": {
        "tcp-reality-example": {
          "endpoints": ["public-reality-example"],
          "flow": "xtls-rprx-vision"
        },
        "ws-example": {
          "endpoints": ["public-ws-example", "alias-ws-example"]
        }
      }
    },
    "relay-example": {
      "config": {
        "path": "/etc/xray/relay.json",
        "xray": "/usr/local/bin/xray",
        "api": "127.0.0.1:10086"
      },
      "inbounds": {
        "relay-entry-example": { "endpoints": ["public-relay-example"] }
      }
    }
  }
}
```

List every fleet member and every panel-managed VLESS inbound explicitly,
including relays. Map aliases sharing a listener to that listener; any one
assigned endpoint grants access. Set Vision flow only where clients actually
use it. Tags not mapped are never changed. Treat removal of a mapping as a
separate decommissioning step (revoke access before dropping the mapping).

Omit `remote` for local execution. For remote targets install the same
`bez-xray-sync` binary at `worker`, with strict SSH host-key verification
and permissions to validate, back up and replace the active JSON file.
The worker receives membership on stdin, not via a process argument or log.
The config must be a regular, single active JSON file (not a symlink or an
Xray config directory); do not run the initial rollout concurrently with a
separate config deploy or edit. The service account needs the certificate and
asset access required by `xray run -test` as well as file replacement access.

When the config declares HandlerService, set `api` to its loopback socket.
The reconciler requires `xray api inbounduser` for readback, applies only the
difference via `adu`/`rmu`, and never falls back to a restart on API failure.
Revocation denies new VLESS sessions; Xray does not terminate streams that
were already authenticated. API-managed clients need a unique nonempty
email so Xray can remove them. Managed users use `bez-panel:<login>:<uuid>` so multiple
clients of one account and case-equivalent logins do not collide. Reserve
`bez-panel:` for the reconciler. The first sync replaces old login-only
labels, so Xray's per-email statistics start under the new labels. If a target has no HandlerService, omit `api` and use an
explicit restart command array (for example `["/usr/bin/systemctl", "restart",
"xray.service"]`) that succeeds only on a successful restart. A failed
restart is recorded for retry even if the config already matches.

A changed file is validated then backed up to `<file>.clients.bak` (0600)
before atomic replacement. Panel config saves and the worker take the same
`<file>.clients.lock` flock on the target. Other config writers must take
that lock too or run separately, and must not remove the lock file. Run the
worker and panel SSH save as the same target user to share the private lock.
If live apply fails, the validated file remains
the desired restart state and the next pass reads live state to retry.
A fleet pass reports any failed targets and continues with the others.
`bez-xray-sync` without `--apply` only reads the inventory and database;
`--target=ID` restricts either mode to one target. No unit is installed or
enabled by the build. Configure and verify the fleet in a separate rollout.

## Disposable staging acceptance

From `rust/bez-panel-server`, with Xray 26.6.1 (or a compatible newer version),
OpenSSL and PostgreSQL's `pg_virtualenv` on `PATH`:

```sh
cargo build --locked --features subscription-pg-sqlx --bins
pg_virtualenv python3 tests/xray_sync_staging.py target/debug/bez-panel-server target/debug/bez-xray-sync
```

The fixture runs the scheduled command on a short interval, creates,
disables and deletes users over the real panel HTTP API, and checks Xray
membership and actual VLESS authentication on two exits and a relay.
All listeners and the test echo destination are loopback-only.
