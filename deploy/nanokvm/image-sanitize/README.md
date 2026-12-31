# NanoKVM 1.4.3 / BezVPN 0.1.1: offline clean-image staging

**Do not run on the NanoKVM, Mac, a raw image, SD card, block device or mount.**
This is a source-only Linux/Python 3 staging tool. It never mounts, copies,
flashes, joins a network, generates a key, invokes a gateway, or starts a service.
It does not certify a whole image; it checks/removes a fixed set of verified paths.
The nine tests use temporary fictional files only.

## Safe staging contract

Start from an independently verified official Sipeed 1.4.3 factory image and the
trusted BezVPN 0.1.1 package. Prefer a fresh factory extraction plus the immutable
package rather than exporting a used device. Work with an exclusively owned,
unmounted **ordinary directory** on a Linux host. The owner must verify the image
and package hashes separately; ELF architecture and source markers are not a
cryptographic package verification. No donor user-data partition should be copied.

The structure is:

    /absolute/staging/workspace/
      stage.json       # copy stage.example.json after independently verifying target
      rootfs/          # extracted root filesystem as ordinary files, NOT a mount
      bootfs/          # separate extracted boot partition, NOT rootfs/boot or a mount
      factory/etc/     # exact passwd, shadow, group, hostname, hosts, resolv.conf
                       # from the VERIFIED pristine factory rootfs; gshadow if present

The factory files are used only for equality checks; their contents and hashes
are never printed and they are never copied into the candidate. A changed donor
password/host/resolver or missing pristine template is a refusal, not an automatic
reset of system authentication. Rebuild the affected base from the clean official
image. Keep factory and candidate local and protected; never archive this working
tree or include it with the source artifact. No device data is part of this package.

    python3 sanitize.py --workspace /absolute/staging/workspace
    python3 sanitize.py --workspace /absolute/staging/workspace --apply
    python3 sanitize.py --workspace /absolute/staging/workspace --check

Default is dry-run: lists only fixed paths, never their contents or hashes.
Review it before explicit apply. Check exits 2 if known generated state remains.
Unknown manifest, missing target source markers, non-RISC-V ELF headers, a mount
at/below workspace, unknown files in protected application/SSH/enrollment state,
a changed factory auth template, unsafe special/shared/symlink files or unknown
activation link refuse before deletion. Known Buildroot volatile aliases are
resolved **inside the staged root**, never into the running host. All deletes are
relative to open no-follow directory handles, with a second identity/mount check.
Do not modify the stage concurrently. If apply reports a possible partial change,
discard and re-extract from the verified clean input; no backup copies of secrets
are made. This is logical unlink only, **not secure erase of raw disk blocks**.
Never distribute an old raw donor card image with unallocated data.

## Exact scope

* Gateway install writes settings.json, stored.json, config.json and atomic .new
  files; runtime may write config.next.json/config.next.new. These fixed names are
  removed under /opt/bezvpn, .new, .last and .before (the latter may hold unknown
  pre-existing data, in which case refuse). Preserve bez-gateway, xray, service
  and the exact bez-keeper symlink; remove only known empty generated backup
  directories. Remove the exact installer activation symlink S99bezvpn pointing
  to /opt/bezvpn/service; the next installer creates it.
* Sipeed S95nanokvm generates /device_key from hardware UID. S50sshd calls
  ssh-keygen -A when the host RSA key is absent. Remove exact standard OpenSSH
  host identity pairs and root client identity pairs/known_hosts, not admin
  authorized_keys, public key templates, SSH configuration or base permissions.
  Do not disable/enable SSH or change authentication settings. Machine IDs are
  optional legacy Linux generated files; no claim that this Buildroot image has
  a systemd/D-Bus regeneration service.
* Sipeed S30eth/S30wifi and network/dns.go define boot static network/Wi-Fi/DNS,
  device Wi-Fi/DHCP lease and pid/cache files. Remove their fixed generated paths
  and boot hostname. Preserve base hostname/hosts/resolver matching factory.
  S98tailscaled specifies /var/lib/tailscale/tailscaled.state; remove only that
  identity and refuse unknown contents. Sipeed server config creates server.yaml
  and per-device pwd; remove these generated files, not any system auth database.
* The separate reverse-SSH reference defines /etc/nanokvm-reverse-ssh/tunnel.conf,
  device_key and known_hosts; remove these and device_key.pub, preserve example
  templates. No relay code copied/changed. Separate firstboot enrollment source
  e67b6b3 defines /etc/bezvpn-enroll/device-id, pending-id, subscription,
  attempted-id, installed-id; remove these and the empty generated directory.
  An existing .lock refuses; do not treat uncertain state as idle.
* No recursive deletion, arbitrary glob deletion, raw image/device I/O,
  Tailscale/SSH login or enrollment. Unknown TLS key locations refuse instead
  of guessing a cleanup contract. Other unverified donor data is **not certified**.

## Firstboot boundary

The common archive may also contain its fixed public LICENSE.xray and
executable acceptance.sh (0644 and 0755 respectively). They are preserved
as immutable package members only; an unexpected subscription or other
personal file inside either package directory is still a refusal. The
separate package verifier checks the complete archive and exact public
source bytes before staging.

The cleanup report distinguishes installed-home-not-firstboot-ready from
package-only-not-enrolled. The source-only enrollment wrapper at e67b6b3 requires
no /opt/bezvpn, .new, .last, .before, S99bezvpn or enrollment directory and trusted
root-owned package in /opt/bezvpn-package with its exact wrapper files. The
sanitizer preserves an installed application's immutable files rather than
silently deleting them. For the actual master image, use the pristine factory
rootfs plus the trusted immutable package layout; the firstboot wrapper and
actual enrollment remain subject to their own acceptance. Nothing in this tool
starts or enrolls a device.

**Before any network exposure**, provision unique per-device authentication,
SSH host key, outbound tunnel identity, subscription and registration through
the approved firstboot workflow. Removing the generated NanoKVM pwd returns to
factory account behavior, so the cleaned extract must not be booted on a shared
network as a ready-to-use device. Admin public key/template is retained, no
private keys or subscription values are copied. Do not copy donor password
hashes, DHCP leases, device keys or raw free-space blocks.

## Source evidence

* Sipeed NanoKVM v1.4.3, `3b2ba7c0c1214f44da9d328f90bbdd025fac0413`:
  [S01fs](https://github.com/sipeed/NanoKVM/blob/3b2ba7c0c1214f44da9d328f90bbdd025fac0413/kvmapp/system/init.d/S01fs),
  [S50sshd](https://github.com/sipeed/NanoKVM/blob/3b2ba7c0c1214f44da9d328f90bbdd025fac0413/kvmapp/system/init.d/S50sshd),
  [S95nanokvm](https://github.com/sipeed/NanoKVM/blob/3b2ba7c0c1214f44da9d328f90bbdd025fac0413/kvmapp/system/init.d/S95nanokvm),
  S30eth, S30wifi, S98tailscaled, server/config/config.go, server/service/auth/account.go,
  server/service/vm/hostname.go, server/service/network/dns.go.
* BezVPN build source: vpn-panel `9bdc47b`, rust/bez-gateway/src/install.rs,
  device.rs, serve.rs, service.sh, main.rs. Per-device firstboot source
  `e67b6b3a84d159888a9b318d32b357754c8d7951`, deploy/nanokvm/firstboot-enroll-lib.sh.
* Reverse-SSH reference source is independent; its exact config paths are read
  from its checked reference README and worker, not installed or activated.

## Test

    python3 -B test_sanitize.py

Actual test-first: before source, positive tests failed because script/module did
not exist (2 failures, 1 import error). After implementation, all 9 tests pass:
dry-run, exact cleanup/idempotence, package-only scope, unknown target/device,
factory mismatch, symlink/hardlink/activation refusal, synthetic mountinfo,
donor-data/lock refusal, wrong architecture, confined Buildroot /var/run alias.
No physical card, boot, network, external service, actual secret or live
root filesystem was tested.


New six-member common releases also include the public
`protected-metadata.sha256` file, mode 0644. The staging checker verifies its
exact digest against the staged regular single-link gateway executable,
without executing it; protected-metadata.sh and stock-firstboot-guard-lib.sh
are fixed protected source files accepted only within a package stage that
also contains the verified pin. Legacy already staged five-member packages
may still be inspected, but they have no native metadata helper/pin and
cannot satisfy the new firstboot bootstrap.
