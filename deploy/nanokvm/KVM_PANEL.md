# Integrated read-only Sipeed panel candidate

This source has no separate HTTP server, password store, new login, or
subscription receiver. It is an opt-in static panel for the stock Sipeed
NanoKVM web UI, with separate branding/menubar integration. It is **not**
a verified device release. Never run the install command against a device
without an authorized deployment and readback.

## Pinned vendor contract

Sipeed NanoKVM v1.4.3, commit
[3b2ba7c0c1214f44da9d328f90bbdd025fac0413](https://github.com/sipeed/NanoKVM/tree/3b2ba7c0c1214f44da9d328f90bbdd025fac0413):

- server/router/vm.go places GET /api/vm/script and POST
  /api/vm/script/run under stock CheckToken. server/middleware/jwt.go
  returns HTTP 401 without a valid stock cookie, except when the device
  explicitly disables authentication. The page checks an omitted-credentials
  request first and refuses if it does not get 401.
- server/service/vm/script.go accepts a request via the existing form parser.
  Foreground run passes the selected script to the shell and returns its
  combined output in data.log; the stock web client submits a name and a
  type. We use only the fixed bezvpn-status.sh name and "foreground".
  The script never interpolates browser data into shell source. The UI
  requires the exact status script to be present in the authenticated
  listing before it calls run.
- For actual vendor update/recovery the explicit bez-gateway
  kvm-install-panel command embeds three static files under
  /kvmapp/server/web/bezvpn and the fixed script in /etc/kvm/scripts. It
  refuses alternate home/root ownership and conflicting initial files,
  and records an opt-in marker in /opt/bezvpn. The keeper checks the marker
  once a minute and restores only the three static assets and fixed script;
  it does not edit the vendor index or the branding assets. Gateway updates
  preserve the marker; uninstall removes only exact owned assets. Branding
  has its own source owner and rollback. Auth must remain enabled in stock.
- The script executes bez-gateway kvm-status. The existing gateway DNS and
  HTTPS health path is projected to a bounded JSON report with an IPv4
  address and boolean health; raw diagnostics, subscription, configuration,
  keys and account details are not printed. Country and SOCKS availability
  remain explicitly unconfirmed, never inferred from configured server tags.
  Add them only when live selected-route evidence and LAN-restricted SOCKS
  readback exist. The Telegram endpoint is null until such proof exists.
  The browser accepts an endpoint only as an object containing the reported
  private IPv4 address, an integer port from 1 to 65535 and lanOnly=true. It
  does not invent a default port or offer a link based on a boolean flag.

## Why subscription and site writes are intentionally not activated

The same vendor implementation accepts uploaded filenames ending in
.sh/.py. UploadScript saves directly to /etc/kvm/scripts, then marks the
file executable; upload and run are distinct requests. A base64 comment
or structured JSON comment is data to our parser, but **not** confidential
storage or an atomic transaction. A browser disconnect, request timeout,
keeper crash, or loss of power after upload can leave the subscription
on the device indefinitely. A fixed run action cannot securely bind
a second distinct upload to the same authenticated session/request from
the vendor API. The prior working-tree proposal also read and deleted
pending files by pathname, allowing an upload/consume race. Setting a
directory mode or removing an item on successful processing does not prove
failure-path deletion or continuous authentication. No upload control,
password input, site rule mutator, or pending-request consumer is included.

Keep the existing protected owner provisioning/SSH channel for updates
until a reviewed stock extension or a safe vendor API can provide a
non-executable, protected, request-scoped atomic handoff, bounded input,
exclusive same-inode claim, authenticated write authorization, definitive
receipt/readback and cleanup/recovery across failure and restart. Tests
must cover upload interruption, authentication disabled/revoked, simultaneous
requests, stale/duplicated receipt, symlink/replacement, and a real cleanup
check after forced termination. Do not silently use the stock arbitrary
shell runner as a new browser command construction surface.

Run node --test deploy/nanokvm/test_kvm_panel.mjs. It uses a synthetic DOM and
stock API responses (not a live browser/device). Rust JSON report tests
are authored in kvm_panel.rs; actual native build, device session gating,
real DNS/TLS probe, KVM behavior and measure-before/after RAM await the
authorized full acceptance. Sipeed source/license acknowledgement resides
in the separate branding assets. No changes were made to vendor code.
