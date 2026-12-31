# Offline Windows Rust/Xray worker candidates (not installable)

Existing connection modes, installer, and recovery are unchanged.

- The Smart DNS plan reuses the native Rust DNS resolver. Only selected names
  receive `203.0.113.1` or a reversible slot in `198.18.0.0/15`. Selected
  AAAA/HTTPS/SVCB do not expose a public address around the selected route;
  unrelated DNS remains direct. The plan requires TCP and UDP listeners on
  both loopbacks, scopes system DNS changes to physical adapters with a default
  route, and must leave both default route sets unchanged.
- The separate Full TUN candidate requires fresh IPv4 **and** IPv6 TCP
  **and** UDP proof on the same owned Xray process/listener. Apply exact `/32`
  and `/128` upstream/control-plane exclusions through the original gateways
  before considering either default. DNS on the owned interface must be
  intercepted on TCP and UDP by a Rust adapter and sent to the fixed DoH
  endpoint via owned Xray. There is no direct Xray fallback.
- The fixed request only permits the operation, request ID, and (for Smart
  DNS) domain rules and health mode. No paths, commands, config blobs, ports,
  SIDs or bypass addresses come from the request. The adapter must independently
  authenticate the protected channel and owner SID, compare the architecture
  and protected binaries with release pins, verify fixed start/recovery
  registration, and bind the SOCKS listener to the expected executable and
  process creation time. A JSON receipt does not establish any of these facts.
  Activation requires a current correlated receipt and independent effective
  readback; stop requires a drained rollback journal and restored or no-longer
  owned networking. A later owner must not be overwritten.

To stage the fixed inputs offline, use:

```sh
node scripts/stage-windows-native-worker.mjs windows-x64 INPUT NEW_DIR RUNTIME_MANIFEST_SHA256 ENGINE_MANIFEST_SHA256
```

Use `windows-arm64` for ARM64. Obtain both manifest SHA-256 pins independently
from admitted release/build evidence, not from `INPUT`. The script checks
the manifests, the architecture-specific upstream Xray archive pin, hashes,
and PE machine types. Only `bezvpn-dns.exe` and `xray.exe` are copied; the
non-installable provenance manifest is written last in a new directory.
The stage cannot authorize an install. There is no protected Windows native
worker registration or Windows TUN adapter wired to these plans yet.
The installed launcher must reject `windows-native-worker smart-dns` and
`windows-native-worker full-tun` before touching settings, requesting
elevation, starting the engine, or taking a network lock.

The offline before/active/after receipt verifier requires both default-route
families, per-adapter GUID/IPv4/IPv6 resolver order and origin (including
unowned adapters), selected A plus empty AAAA/HTTPS records, selected HTTPS
and direct HTTPS, and exact post-stop route/WinINET/DNS restoration. It ignores
enumeration order, not resolver priority. To check three independently
collected snapshots, run:

```sh
node tests/fixtures/verify-windows-native-smart-dns-receipt.mjs before.json active.json after.json
```

See `tests/windows-native-worker.test.ts` for snapshot fields and positive
and negative examples. For future live acceptance, derive adapter scope
from `Get-NetAdapter -Physical` and active default routes, record both
families' DHCP/static origin separately from their effective resolver order,
and capture full active-route identities and WinINET state. Use an owned
dual-stack canary and an explicit no-proxy HTTPS check for the selected site
and Google's connectivity check. Verify the browser with default
local-network protections and no site permission grant. Offline fixtures
aren't Windows live acceptance.
