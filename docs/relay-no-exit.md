# Relay-only cutover — coordinator handoff

Do not change live services from this PR. Coordinate exclusive access with
`bez-frankfurt-relay-lane`; do not book the rollout until that work has
released the host and the HAOS update at **04:30 MSK on 1 January** is
complete and verified. Keep addresses, credentials and configs out of Git.

## What moves at Home Assistant

`deploy/vps-lane/install.py`, `capture.sh` and `controller.go` describe the
HAOS/server-44 ordered recovery lane: captured TCP to configured VPS
transport destinations uses the first viable candidate (direct, tailnet
relay, other VPS peers, then tailnet fallback). This lane helps clients
reach the VPN transport when its direct path fails. The relay candidate
also sees the controller's probes. It is not the normal HAOS Internet
exit; do not move SmartDNS, Telegram TPROXY, or general home traffic.

This is source evidence, not attribution of the ~190 reported connections.
Before installing, privately compare accepted destination/port counters,
the effective capture sets and selected paths from HAOS and server-44;
separate real flows from probes and identify any other consumers. Record
counts by role, not raw logs. Stop if destinations do not match reviewed
VPS transports; don't widen the new lane to cover unknown traffic.

Move only the **onward leg of that relay candidate** to an authenticated
VLESS transport on a verified DE or FI exit, never another public entry
nor a path that loops back into this lane. Choose DE or FI by the HAOS
canary. The allowed lane destinations are exact reviewed IPs, not arbitrary
domains; the private-IP deny runs before the lane allow rule.

## Installation order

1. Re-read the owners' infrastructure runbooks and reconcile current
   runtime. Privately save timestamped backups of both relay configs,
   images/container arguments, geo assets, and the HAOS/server-44 client
   configs and selector state. Check the baseline probes and home traffic.
2. On the true exit, create a separate lane credential and restrict it to
   the reviewed destination IPs and ports. The current controller's
   SSH-greeting probe also connects to TCP port 22 on each reviewed
   target IP. Permit that port only on those targets if the existing
   probe is required, or validate an approved replacement probe before
   switching its candidate. For regional traffic the true
   exit must enforce its deny of private/loopback/link-local/metadata and
   overlay destinations **after DNS resolution**, including aliases; use
   the exit's egress controls. The relay uses `AsIs` and blocks private
   literal IPs without resolving client names itself. Exit-side filtering
   is a rollout prerequisite, not a live change made by this PR.
3. Stage a parallel tailnet-only lane listener. Run
   `bp-relays render:vps-lane INPUT NEW_OUTPUT` in a protected directory.
   `INPUT` is owner-only JSON: `inbound` is the saved VLESS inbound with
   the canary port, `exit` is a single reviewed DE/FI VLESS outbound,
   `pins` maps its tag to an approved literal transport IP, and `targets`
   lists reviewed destination IPs. `NEW_OUTPUT` must not exist. Validate
   with `xray run -test -config NEW_OUTPUT` and matching geo assets; limit
   ingress to intended tailnet identities and new connections from the
   relay process to the approved exit socket.
4. Force the new candidate in a HAOS canary without changing the existing
   capture. Verify each needed VPS transport, real home flows, failure of
   off-list/private probes, and traffic emitted only by the true exit.
   Check controller probes and userspace tailnet dialing if applicable.
   Switch consumers one by one, including server-44 if used, and drain old
   sessions. **Only then** retire the freedom-backed listener. If returning
   to its original port, render and validate again before switching clients.
5. For public relays, prepare a new protected secure config containing
   `relay_exit_pins` under each required relay `server_configs` role.
   Existing files without pins remain valid legacy input, not deployment
   instructions for the relay-only writer. Create a reviewed owner-only
   JSON map of generated outbound tags to approved literal exit transport
   IPs. Use the staged migration command; it validates the exact role
   and generated outbounds before writing a new owner-only file, refuses
   to overwrite an existing output, and never writes the original config
   or contacts PostgreSQL:

   ```sh
   VPN_PANEL_SECURE_CONFIG=SOURCE_SECURE_FILE bp-relays stage:relay-exit-pins REVIEWED_MAP STAGED_SECURE_FILE regional-relays
   ```

   Repeat for each deployed relay role, using the previous staged copy as
   source and another new private file as output. Never invent a pin from
   DNS or fall back to freedom when approval is absent.
   Reviewed tailnet peers are allowed as transport sockets only, not as
   arbitrary client destinations. Keep ports, SNI, Host headers and
   country paths. The strict writer refuses unverified local SOCKS/SSH/
   AIVPN helpers; prove a reviewed replacement before retiring a live
   path. Reality camouflage must use a fixed local listener which cannot
   proxy arbitrary traffic.
   Before enabling the new binary or using the panel's Deploy action, run
   `VPN_PANEL_SECURE_CONFIG=STAGED_SECURE_FILE bp-relays check:xray-relay-config regional-relays`.
   Use the same private inventory and options intended for deployment.
   Preflight does not contact PostgreSQL or write files; it reports only the
   relay role and number of approved transports. Missing or incompatible
   pins are a hard stop, not an instruction to restart or fall back to the
   old writer. Stage the reviewed secure config with the binary and keep the
   previous deployment path in place until both the check and the canary pass.
6. Generate the explicit regional role into a private staging directory
   (never the default canonical live path), selecting the staged secure file
   again for the writer:

   ```sh
   VPN_PANEL_SECURE_CONFIG=STAGED_SECURE_FILE bp-relays write:xray-relay-config PRIVATE_STAGE_DIR/regional-relays.json regional-relays
   ```

   Validate the final primary and standby projections with the deployed Xray and
   geo assets; read back both revisions independently. Keep network egress
   restricted to approved exit sockets and the fixed local camouflage.
   Check Smart/Full source IP, private denial and exit-down failure. Check
   that Smart clients or the home gateway send a Russian hostname and a
   Russian IP directly before switching; a bare link without client
   routing is not a Smart profile. Keep DNS and Telegram recovery intact.

## Rollback

Before switch, remove only the parallel canary. After switch, restore the
saved client config and selector state and verify real traffic and probes.
If retired, the old listener can only be restored with explicit coordinator
approval: restoring it temporarily reopens direct egress. Prefer reverting
to a verified exit-backed path. For a regional failure restore the exact
saved per-host config/image/network policy set, rather than regenerating
with the new code; validate, restart only the affected relay and recheck
Smart/Full and the unchanged recovery lanes.

## Isolated acceptance

`unshare -Urn python3 tests/relay-no-exit-lab.py PATH_TO_BP_RELAYS` runs
real Xray client, relay and TLS exit against local test origins. It checks
the source address seen by the origin, off-list/private rejection, and no
direct fallback when the exit stops. CI tests the generated relay role and
fail-closed pinning. This does not replace the live consumer inventory,
exit enforcement review, or HAOS canary.
