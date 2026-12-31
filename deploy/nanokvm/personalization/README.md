# Protected per-card NanoKVM personalization (staging only)

The common factory/package image must remain credential-free. Do not copy
an already configured gateway. The coordinator supplies a protected,
owner-only directory containing one subdirectory per unique card hostname.
Each card directory is mode 0700, with exactly these seven single-link
regular files mode 0600, owned by the invoking provisioning account:

* hostname (one canonical lowercase host label)
* subscription (one canonical HTTPS subscription for that card)
* tunnel.conf (exact SERVER_HOST, SERVER_PORT, SERVER_USER, REMOTE_PORT)
* device_key (that device's separate OpenSSH Ed25519 key)
* known_hosts (verified relay host key at the exact configured endpoint)
* authorized_keys (owner administrator's public Ed25519 key only)
* kvm_password (unique initial stock KVM password; protected staging format)

The script checks file/directory custody, exact allowlist, input format,
unique hostname, tunnel user/port, subscription, device public identity
and initial password across the entire batch before output. It derives
the device public key using the trusted system OpenSSH inspector on the
same protected open inode; no key generation, no SSH login and no key,
password, subscription, endpoint or digest output. It checks the relay
pin, the distinct device/admin/relay key roles and one shared owner
administrator public key. The coordinator, not this script, verifies
remote host identity, issues device credentials and binds subscriptions.

Run on the coordinator's protected offline provisioning host with a
new output directory beneath a separate existing mode-0700 directory:

```sh
python3 prepare.py --inputs /protected/coordinator-batch --output /protected/new-batch
```

The output is mode 0700, with neutral card-01, card-02, ... directories
(mode 0700) containing the same seven protected regular files (0600).
The protected overlay-manifest.json maps each card to the intended
hostname and **fixed ext4 rootfs** destination /etc/bezvpn-enroll
(root:root 0700, files root:root 0600). It is written last. No archive
duplicates are made, no plaintext credential is written to the Mac-visible
FAT boot partition, no raw image is read or written. An incomplete
output has no valid final manifest; refuse/review rather than retrying
over existing output. Keep all input/output local and protected, never
commit/archive/send it. Only the separately authorized offline ext4
injector may consume these directories into distinct verified clean
card copies and check root ownership/modes and byte equality privately.
The general package manifest/validator must never accept these files.

## Stock behavior and activation gate

Stock Sipeed 1.4.3 source at 3b2ba7c0c1214f44da9d328f90bbdd025fac0413:
server/service/auth/password.go uses the authenticated vendor password
change operation, bcrypt account update, and the same password through
the stock root passwd command. Merely changing /etc/kvm/pwd or an SSH
key would not complete that operation. The staging password format
(12-64 printable ASCII characters, distinct per card) is a conservative
input check, not vendor acceptance. Do not keep a shared default password,
disable password checks, or claim a forced change until the stock path
is verified and applied normally. server/service/vm/hostname.go writes
both boot and rootfs hostname files and hosts; do not assume FAT-only
hostname causes a correct boot-time rename.

The existing firstboot production enrollment entrypoint explicitly
refuses enrollment pending runtime diagnostics/activation review.
These outputs are explicitly STAGED_ONLY, not ready to gift or flash.
They do not change Sipeed authentication, install administrator keys,
start the reverse SSH tunnel, or enroll the gateway. The later trusted
firstboot path must create a unique local device ID, bind its matching
pending-id and apply the normal vendor hostname/password operation
and coordinator-approved management keys without logging, then perform
cold-boot acceptance before any handoff. An independently cloned
already-personalized card cannot be detected by an offline uniqueness
check; never clone a personalized card.

```sh
python3 test_prepare.py -q
```

The tests use fictional bytes and a synthetic key inspector for positive
cases, plus actual local OpenSSH refusal of an invalid fictional file.
No actual credential, image, device, transfer or network is used.
