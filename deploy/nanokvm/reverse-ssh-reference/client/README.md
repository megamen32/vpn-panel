# NanoKVM SG2002: reference reverse SSH supervisor

Source-only reference for Sipeed 1.4.3 / Buildroot riscv64, observed OpenSSH 9.6 at `/usr/bin/ssh`. No external endpoint selected; no device, server, key, port, account or DNS created. `autossh` is absent and no verified riscv64-musl artifact has been supplied, so this uses only installed OpenSSH plus a POSIX-shell supervisor. Do not fetch an unverified binary.

## Preconditions after the owner chooses a server

* On NanoKVM, verify root-owned persistent overlay for `/etc` and `/usr/libexec`, SysV `/etc/init.d/S*` execution, `/run`, `/proc/uptime`, `/proc/PID/stat`, `sh`, `find` with `-prune -type -user -perm -print`, `id`, `sha256sum`, `cat`, `mkdir -m`, `rmdir`, `sleep`, `kill`, and local SSH TCP/22. Abort if any unavailable. Sipeed 1.4.3 BusyBox 1.36.1 lacks stat -c and find -links. The common pinned gateway binary now checks exact owner/mode/type and regular-file link count natively. Stage the newly verified six-member common package under the fixed root-owned /opt/bezvpn-package, including its 0644 protected-metadata.sha256 pin and protected-metadata.sh library. The trusted startup first verifies the protected package location and binary/pin with supported find predicates, checks exact binary hash, then verifies binary and pin's native single-link metadata before sourcing any protected script. Missing sha256sum or required stock predicates refuses; the rebuilt binary has not yet been accepted on the device. This source reference has not been run on the NanoKVM itself.
* The selected server must have a dedicated restricted tunnel account and a unique non-privileged remote loopback port per device. The device's own outbound key pair is distinct per device. Provision only its public key on that account; do not copy/export the private key. The common administrator public key belongs in the device SSH server's authorized keys, separately from the outbound device key. Retain normal device login controls.
* Build the device `known_hosts` file from the selected server's independently verified host key, with the exact host and port syntax OpenSSH expects. Never use an accept-new/TOFU or blind keyscan policy. The template refuses placeholder values; no default server or port is inferred.
* Server-side restriction is essential. For the selected dedicated account, review an exact sshd Match stanza with `AllowTcpForwarding remote`, `GatewayPorts no`, `PermitListen 127.0.0.1:<REMOTE_PORT>`, `PermitTTY no`, `AllowAgentForwarding no`, `X11Forwarding no`, and disabled session shell (e.g. `ForceCommand /bin/false`). Test via normal `sshd -t` and authorized staging before activation. In that account's authorized_keys use only its unique device public key, with `restrict,port-forwarding,permitlisten="127.0.0.1:<REMOTE_PORT>"`. Never enable a wildcard public bind or reuse admin credentials for the tunnel. This is a review template only, not a server change.

## Installation after these preconditions are confirmed

Install these exact files as root, keeping the init script outside `/etc/init.d` until the initial manual acceptance succeeds:

```
mkdir -p /usr/libexec/nanokvm-reverse-ssh
chmod 0755 /usr/libexec/nanokvm-reverse-ssh
install -m 0644 supervisor.sh /usr/libexec/nanokvm-reverse-ssh/supervisor.sh
install -m 0644 ../../protected-metadata.sh /opt/bezvpn-package/protected-metadata.sh
install -m 0755 nanokvm-reverse-ssh-worker /usr/libexec/nanokvm-reverse-ssh/nanokvm-reverse-ssh-worker
install -m 0755 S95nanokvm-reverse-ssh /usr/libexec/nanokvm-reverse-ssh/S95nanokvm-reverse-ssh
mkdir -p /etc/nanokvm-reverse-ssh
chmod 0700 /etc/nanokvm-reverse-ssh
```

Provision `tunnel.conf` (from the template with approved values), device private key (`device_key` only on this device), and pinned `known_hosts` through the established secure owner workflow; root-owned regular files mode 0600, no symlinks/hard links. Do not print their contents. If `install` is not present, use the device's normal authorized package/file installer; do not bypass the checks. Then explicitly invoke the staged init script `start`, `status`, and `stop`. Status confirms the supervisor only, not tunnel or public availability. Owner checks selected server only has `127.0.0.1:<REMOTE_PORT>` listening and can reach the expected NanoKVM SSH identity through that local port. Simulate an authorized temporary link interruption, verify reconnect; `stop` should remove the tunnel. Only after that succeeds and owner approves boot persistence, install init script as `/etc/init.d/S95nanokvm-reverse-ssh` and start. To disable, stop and remove init entry; credentials/account revoke independently.

Keepalive interval 20 seconds, count 3, initial reconnect delay 2 seconds, doubling to max 60; only a session lasting >=60 monotonic seconds resets the delay. Failures never spawn Shell or other forwarding. The run directory `/run/nanokvm-reverse-ssh` uses atomic mkdir, private PID/start-time state. Stale or uncertain state refuses; inspect, do not delete while a supervisor is alive. No automatic logging of host names, endpoint credentials, or key bytes. Stdout/stderr from ssh are suppressed; manual diagnostics after approval should not print secrets.

## Synthetic verification

`python3 -B test_reference.py` and `python3 -B ../../test_protected_metadata.py -q` use only a temporary fake `ssh`, never real network. Checks exact argv/no session/loopback/host pin/keepalive, invalid/duplicate placeholders, reconnect delay, TERM child stop. `sh -n` verifies all scripts parse on the test host. This is NOT physical NanoKVM, BusyBox/SysV boot, server sshd configuration, actual connectivity or key acceptance verification.
