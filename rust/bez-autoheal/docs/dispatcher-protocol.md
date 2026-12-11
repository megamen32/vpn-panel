# One-shot dispatcher protocol

`bez-dispatch` is the first production seam for the canonical scheduler. It is
an ordinary short-lived process: one JSON request on stdin, one JSON plan on
stdout, non-zero exit on invalid input. It does not own systemd cadence, file
locks, candidate state, route switching, or telemetry delivery.

## Request

```json
{
  "schema_version": 1,
  "node": "server-100",
  "network": {
    "kind": "cellular4g",
    "interface": "wwan0",
    "fingerprint": "4g-router-a",
    "mtu": 1420,
    "ipv6": false
  },
  "generation": 42,
  "candidates": ["fi-panel-auto", "de-panel-auto"],
  "kinds": ["tcp", "tls", "http", "codex_upload"]
}
```

The scheduler must provide a sanitized fingerprint. Raw SSID, MAC, carrier
identity, IP address, cookies, or credentials never belong in this request.
The dispatcher rejects the placeholder `unknown` fingerprint so a missing
network identity cannot train a known network profile.

## Response

The response contains a bounded list of `ProbeSpec` jobs. The existing
`unified_runner.py` executes those jobs and keeps its current JSON state and
file lock. It then maps observations into the Rust `ProbeObservation` contract
and sends the current telemetry event schema to the existing endpoint.

The dispatcher caps the input at 256 KiB, candidates at 32, probe kinds at 8,
and text labels at 128 bytes. Duplicate candidates and probe kinds are removed
before job creation. Candidate order is deterministic, which makes replay and
decision diffs stable.

## Invocation boundary

```bash
printf '%s\n' "$REQUEST_JSON" |
  rust/bez-autoheal/target/release/bez-dispatch \
  > "$RUN_DIR/bez-probe-plan.json"
```

`run-target-probe-scheduler.py` remains the owner of the timer and lock. A
failed dispatcher is fail-open for the existing runner: record a telemetry
error and leave the prior scheduler state intact. This is intentionally a
one-shot call, not a second five-second heal daemon.
