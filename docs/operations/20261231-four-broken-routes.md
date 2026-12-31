# Four DE direct endpoint failures — 31 December 2026

Scope: the four IDs that failed at both measurement points in [PR #86](https://github.com/megamen32/vpn-panel/pull/86). Readback and client A/B tests at 22:26–22:32 MSK; no live settings or catalog entries changed. “Both failed” identified the profiles to investigate, not the cause.

| Endpoint | Cause and evidence | Recommendation |
| --- | --- | --- |
| `de-direct` | The DE Xray Reality inbound is listening, but its target is the local nginx TLS listener without PROXY protocol, while Xray sends PROXY v1 (`xver: 1`). With the published client, both the origin's nginx stream front and the Xray inbound directly on origin loopback failed before VLESS (`tls: first record does not look like a TLS handshake`). Plain TLS to the target negotiated TLS 1.3/h2; prepending PROXY v1 reproduced `WRONG_VERSION_NUMBER`. The on-disk Reality public key, short ID, SNI, diagnostic UUID and flow matched the client. The private generator target also differs from the origin's on-disk target; merely redeploying the current private config is not the fix. Changing only the client dial host did not help. | **Fix R + C** below: use the existing Reality name's TLS endpoint as target with `xver: 0`, and use the DE origin as the client dial host. The target passed name/chain verification and negotiated TLS 1.3/h2 from the DE origin. A disposable Xray pair on server-100 with fresh credentials passed authenticated HTTPS with `xver: 0` and failed with `xver: 1`. The repaired production Reality path still needs its rollout canary. Roll back R and this row of C together. |
| `de-direct-ws` | The subscription sends the alias as the WebSocket Host; the DE inbound expects the origin hostname, and nginx forwards the received Host. With the alias, the client failed both remotely and via origin loopback. Changing just the dial host did not help. On loopback, changing only the WebSocket Host passed. From home and abroad, the corrected dial host + WebSocket Host passed full health with unchanged TLS SNI and ALPN. | **Fix C** for this row. Preserve `/direct-ws` and HTTP/1.1 ALPN; canary and rollback C below. |
| `de-xhttp` | The subscription's XHTTP Host disagrees with the DE inbound; nginx preserves that mismatched authority. The loopback client failed with the published authority and passed with only the authority changed. A dial-only change still failed from both networks; changing dial host + XHTTP Host passed full health at both. | **Fix C** for this row, preserving the public HTTPS front, path and mode; canary and rollback C below. |
| `de-xhttp-h2` | The subscription sends the alias as XHTTP authority; the direct TLS listener expects the origin hostname. The mismatch reproduced on origin loopback, without nginx in the path. Changing only the XHTTP Host on loopback passed; changing dial host + XHTTP Host passed full health from home and abroad, keeping SNI, h2, path and stream-up mode. | **Fix C** for this row. Keep the direct listener; do not move it under the HTTPS front. Canary and rollback C below. |

The old alias resolved to the DE origin on the foreign probe; the three TLS profiles still failed there. The origin served a current certificate covering the alias, and name/chain verification passed on both TLS listeners from abroad. Xray and nginx were active and the expected sockets were listening. This is not a certificate renewal or firewall fix. `full-de-relay` passed full health from both networks, but depends on a relay and is not an equivalent independent direct entry. The stock `de-grpc` passed abroad but not at home. No already-working like-for-like replacement was verified; in particular, the two XHTTP entries use different front doors and are not interchangeable under port filtering.

## Coordinator handoff (stage only)

**C — private catalog candidate.** On a protected copy of the active secure configuration, use the existing exit VPS record as the source of the dial hostname. Apply per endpoint via `ROUTE` so a canary or rollback need not move all four at once. The filter keeps IDs, publication, assignment, SNI, credentials and other transport settings. It intentionally does not rewrite DNS or nginx.

```sh
umask 077
jq -e --arg route "$ROUTE" '
  def tls_route: . == "de-direct-ws" or . == "de-xhttp" or . == "de-xhttp-h2";
  if ($route == "de-direct" or ($route | tls_route)) then . else error("unexpected route") end
  | ([.nodes[] | select(.id == $route)] | if length == 1 then .[0] else error("expected one route") end) as $node
  | ($node.exit_vps_id | if type == "string" then gsub("^\\s+|\\s+$"; "") else "" end) as $exit
  | (if $exit == "" then error("expected an exit VPS ID") else . end)
  | ([.vps_list[] | select(.id == $exit) | .host]
      | if length == 1 and (.[0] | type == "string" and length > 0) then .[0]
        else error("expected one origin hostname") end) as $origin
  | (.nodes[] | select(.id == $route)) |=
      (.address = $origin | if ($route | tls_route) then .query.host = $origin else . end)
' "$SECURE_BEFORE" > "$SECURE_CANDIDATE"
```

**R — origin Reality candidate.** In the protected catalog candidate for `de-direct`, set the generator settings below. Use the same values on the origin's staged Xray config at `inbounds[tag=de-reality].streamSettings.realitySettings`: set `dest` and `xver`, remove `target` if also present so it cannot override `dest`. Do not deploy unrelated generator drift. This does not change listener bindings, SNI, keys, client list or flow.

```sh
jq -e '
  .server_configs.de |= (
    (.server_names | if length == 1 and (.[0] | type == "string" and length > 0)
      then .[0] else error("expected one existing Reality name") end) as $name
    | .dest = ($name + ":443") | .xver = 0
  )
' "$SECURE_CANDIDATE" > "$SECURE_WITH_REALITY"
```

**Canary and rollback.** Snapshot the private source and the origin deployment inputs before the rollout, preserving file modes and a known restorable running revision (the origin config file was newer than the running Xray process). Review a redacted diff of rendered artifacts. For R, verify the target TLS name/chain and h2 from the origin, validate staged server JSON with `xray run -test -config "$STAGED_XRAY"`, and check the Reality listener over origin loopback before accepting the public path. For C, use the supported Rust panel catalog sync and read back a fresh authenticated diagnostic subscription; confirm the edited fields and that no route membership changed. Catalog sync also adds missing `client_profiles` rows for eligible clients, so before the first sync compare the expected assignments with that table and save its rows. On rollback, resync first and only then remove the rows the syncs added, because the rollback sync can add them too (as can any later sync). Require the native `health` profile from home and an independent foreign host: expected DE HTTPS exit, Telegram primary DC gate and eligibility, including the unchanged working DE relay as a control. Do not mark Reality green on the disposable fixture alone. If R regresses, restore the saved origin revision and the saved DE generator values, validate and reload using the normal DE deployment path. If C regresses, restore the saved `address` and, for the TLS rows, `query.host` of the affected node only, resync and read back the subscription. No route deletion or live rollout is part of this note.

## Probe sanity: Hysteria2

The exploration job's home artifact used `xray-native`; its three Hysteria2 failures had successful Xray preflight and no runner error. The runner's Xray path retains the selected `hysteria` / TLS outbound and routes TCP and UDP SOCKS traffic to it; it does not convert it to VLESS. The installed Xray 26.6.1 passed `run -test` with all three real diagnostic outbounds. More importantly, the unmodified `de-hysteria2-direct`, `de-hysteria2` and `fi-hysteria2` all passed the full native `health` profile on the independent foreign host, with expected exits and native Telegram checks, while the paired HTTPS probes failed at home. That demonstrates actual Hysteria2 interoperability, not just parsing or a listener check. Do not classify these three as globally broken or use the separate VLESS-only sing-box adapter to judge them.
