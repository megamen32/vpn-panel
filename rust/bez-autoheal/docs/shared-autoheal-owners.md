# Shared autoheal policy ownership

This matrix records the source boundaries and the runtime inventory checked on
2026-12-13. It supplements `functional-migration-map.md`; it does not claim that
every desktop, transport, or installer migration package is complete. A source
integration and a successful deployment receipt are separate facts.

## One decision core, existing effect owners

The shared core is `bez-domain`. Its functions receive typed observations,
explicit time and previous state, then return new state and a plan. The same
library is used by native desktop code and the bounded `bez-plan` JSON boundary.
It does not run network probes, write selectors, restart services, or add a new
daemon. Existing device loops remain responsible for measurement, durable state,
generation/readback checks and applying a permitted effect.

| Contour | Existing effect owner | Pure policy | Boundary and preserved behavior |
|---|---|---|---|
| Telegram TCP gateway | `scripts/proxy5_auto_gateway.py` with `scripts/telegram_gateway_adapter.py`, existing refresh | `telegram.rs`, protocol probe in `bez-probes` | Protocol readiness is separate from general HTTP/geo health. A verified reserve changes new connections; existing streams are preserved. No stack restart on remote Telegram failure. |
| General US/DE/FI/WORLD gateway | `GeoState` in `scripts/proxy5_auto_gateway.py`, same refresh | `geo.rs` through `geo-plan --json` | Country eligibility, tier/cost ranking, hysteresis, history and bounded sampling are Rust-owned. Python performs catalogue/cache/endpoint I/O and network measurements. Evidence is bound to the exact endpoint fingerprint. |
| HAOS regional UDP lanes | `deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin/route-health.sh`, existing 45-second loop | `infrastructure.rs`, `regional` | Sticky healthy Telegram route; measured reserve after failure. The exit is chosen by the rule in `gain.rs` that the client uses. All failed lanes preserve the selector and do not restart the stack. |
| HAOS OpenAI route | `rootfs/usr/lib/bez/openai_route.py` under the same addon | `openai.rs`, `openai_route` | The route keeps its address by the same rule in `gain.rs`: a failed route is left at once, a healthy one only for a lane three times faster in two rounds in a row. Provider-capacity unknowns, generation checks, promotion verification and measured rollback are distinct from transport failure. Python is the I/O adapter. |
| HAOS Codex upload route | `smartedge/cmd/codex-route-health/main.go` under the same addon | `codex.rs`, `codex_route` | Upload evidence, quarantine/recovery, parent preference and bounded probe scheduling are Rust-owned. Go owns HTTP/selector I/O and factual receipts. |
| HAOS local stack and DNS | `scripts/telegram-lane-self-heal.sh` | `infrastructure.rs`, `local_repair/haos_stack` | Two confirmed local failures and a durable 900-second cooldown. Remote MTProto/TCP failure alone cannot restart a healthy local stack. |
| HAOS local TPROXY policy | `rootfs/usr/bin/telegram-tproxy-watchdog.sh` under the addon | `infrastructure.rs`, `local_repair/haos_tproxy_policy` | Reconcile measured local drift only; preserve the existing ownership/cadence. |
| Router Telegram table 100 | `deploy/router/telegram-transparent-lane.sh`, existing 10-second watchdog | `infrastructure.rs`, `local_repair/router_telegram_lane` | Sole automatic writer of this table. Repair local drift while HAOS is reachable; preserve steering when the edge is down. |
| Generic router Smart Edge | `deploy/router/transparent-smart-edge/failover.sh` | `infrastructure.rs`, `dual_edge` | Shared lock, dual DNS mapping, UCI transaction and readback remain. It never writes Telegram table 100. A dead active backup may escape after two confirmed failures; a shared upstream outage cannot manufacture primary recovery. |
| Server 44 local Codex proxy | `deploy/server-44/codex-proxy-autoheal/codex-proxy-autoheal.sh` | `infrastructure.rs`, `local_repair/codex_proxy` | Restart only for confirmed local unit/listener failure with prerequisite evidence and cooldown. Upstream-only failure preserves the tunnel. |
| Private ordered VPS lane | `deploy/vps-lane/controller.go`, existing 10-second loops on server 44 and HAOS | `infrastructure.rs`, `ordered_lane` | The first measured healthy candidate in configured order wins. Two definitive failures are required to leave a failed active path; missing local listener, stale evidence and all-failed rounds preserve selection. Go owns SSH-greeting probes, durable state, topology/selector checks and verified Xray `api bo` effects. |
| Native desktop/monitor | Native `bez`/`bez-web` runtime; tray submits typed commands | Existing `reduce`, `macos_reducer` and runtime plans | No second shell/Python decision loop is introduced. Native transport processes remain separate dataplane owners. |

The first Telegram TCP implementation was already accepted live before this
continuation. The remaining rows describe the reviewed migration source; their
live version must be established by the integrator's exact-source deployment
and readback receipts. The inventory found the corresponding HAOS/router/server
loops; it is not evidence that a newly built binary has already replaced them.

## Active measurements and retained inactive assets

| Surface | Observed disposition | Consequence |
|---|---|---|
| `xray-autoheal-transports.service` on server 100 | Enabled and running as native `/usr/local/bin/xray run -config /etc/vpn-panel/autoheal/transports.json`. Eight loopback SOCKS listeners have fixed outbound routes; the inspected config has no observatory or balancer, and the unit has no timer or script loop. | Transport dataplane used by the gateway, not an independent repair/selection policy. `Restart=on-failure` is process supervision. Preserve this dependency; do not disable it merely because its name contains autoheal. |
| Mac launch agents | `bez-web` and `bez-tray` were the current native owners; no Python or standalone autoheal launch agent was active. | Embedded `macosAutoPython` and the old web surface are recovery assets. `web_start_native` removes the pre-migration jobs. Do not create a second active implementation by porting an unused rollback entrypoint. |
| `deploy/ocx-codex-route-health/ocx-codex-route-watch.py` | Active watcher on the Codex host. It requests the existing HAOS controller's refresh after a confirmed stall and runs a canary. | Measurement/notification caller, not an independent selector writer. |
| `scripts/github-route-autoheal.sh` | Timer remains enabled but dormant: `active/elapsed`, next monotonic deadline infinity, last trigger on December 3; its service is inactive. It can become eligible after reboot and call the broad `deploy-all.sh server-88` repair. | Planned retirement during final deployment: explicitly disable and stop this obsolete timer, record before/after state, and preserve its files. The current HAOS/router path owns the live route. This row records the plan, not completed retirement; require the deployment receipt before claiming it retired. |
| Existing `vps-lane-controller` container | The pre-migration Go selector was confirmed active on server 44 and HAOS; its Xray and capture siblings are dataplane owners. | This active policy is included in `ordered_lane`, not excluded as a passive service. The controller-only release must prove the new source/planner and per-target Xray readback while preserving Xray/capture identities. The inventory does not claim that deployment has already happened. |
| Gateway `PoolState` | `main()` instantiates `GeoState`; `PoolState` remains for compatibility and focused tests. | Not a live parallel geo selector. |
| Old router Telegram DC failover | Disabled/inert after the single-writer correction. | Keep it inactive; table 100 belongs to the dedicated lane watchdog. |
| Installer/update and recovery assets | Explicit entrypoints or rollback paths, not periodic route decisions. | Preserve until their replacement entrypoint is proven. File presence alone does not establish a live owner. |

Public-ingress/HAProxy recovery, USB checks and test watchdogs have separate
responsibilities and are outside the VPN selector consolidation. They must not
be folded into a new route daemon merely because they contain a health check.

## Evidence and admission

The new pure-domain fixtures cover stale/future evidence, replay, changed
endpoints, selection stability, all-unavailable behavior, state bounds and the
absence of hidden restart intents. Router/server-44 adapter fixtures execute the
real planner with mocked I/O and verify reservation before effects, missing
engine behavior, cooldown import, CAS and owned rollback. Exact final-source
CI and native acceptance remain the integrator's deployment gate.

Deployment must verify the planner's `engine-version.source_revision` and the
shared helper against the reviewed source. An unavailable or invalid planner
holds the current route; it must not reactivate the old decision policy. A
persisted plan is not evidence that an effect succeeded: adapters still require
selector/service readback before recording success.

## Updating existing router controllers

Use the controller-only release paths for an already active HAOS lane:

```sh
BEZ_PLAN_DEPLOY_REVISION=<reviewed-source-sha> \
  TELEGRAM_TPROXY_LIVE_APPROVED=1 \
  bash scripts/deploy-telegram-transparent-lane.sh --update-controller

BEZ_PLAN_DEPLOY_REVISION=<reviewed-source-sha> \
  SMART_EDGE_POLICY_REVISION=<canonical-policy-revision> \
  bash scripts/deploy-smart-edge-failover.sh --update-controller
```

The planner/helper must first pass their own exact-source installation gate.
The SmartDNS revision comes from the canonical policy exporter; both consumers
are checked afresh before staging, before activation, and after the update.
Packaging that revision permits execution from a Mac without copying a database
or installing Node dependencies there. The integrator also checks that the
canonical revision did not change during the release.

These modes replace only the controller and its safe procd init definition.
They preserve existing enablement and verify the actual HAOS table-100 gateway,
TLS target, firewall, dual DNS and public-ingress artifacts before and after.
The transaction stops only the managed process through ubus, avoiding an older
init's route-removing stop hook. Receipts capture source hashes and readbacks;
rollback restores only still-owned artifacts and never overwrites a later
owner. A failed rollback is left stopped with its receipt for review.

Full `--apply` modes retain their broader installation/migration behavior and
are separate from this controller refresh.
