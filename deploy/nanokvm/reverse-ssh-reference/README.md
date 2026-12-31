# Combined NanoKVM reverse SSH acceptance fixture

This standalone source archive combines the exact client supervisor reference and the exact separate K3s-intended relay template, unchanged in `client/` and `relay/`. `acceptance.py` is an actual OpenSSH integration fixture, **not** a deployment script. It deliberately refuses to run as host root, outside a newly created user/mount/network namespace, without existing subordinate UID/GID mappings, or if the isolated network has anything except loopback/no default route. There is no Kubernetes command, no public IP, no DNS, no host port, no actual device or account. Never grant new subordinate IDs or privilege to make it run; a missing prerequisite is a blocker.

## Run with already authorized rootless Linux environment

Required `unshare` user/mount/net namespace support, `newuidmap`/`newgidmap` (already assigned >=1024 subordinate IDs for the executing user, setgroups permitted), `mount`, `ip`, `ss`, Python3, local `/usr/sbin/sshd`, `/usr/bin/ssh`, `ssh-keygen`, and an existing `/run/sshd` mount point. The script only verifies the executing user's existing allocations and uses the existing rootless mapping helpers, never modifies host accounts. OpenSSH server8.9p1 was verified in this fixture; the device source reference uses installed 9.6, not tested here on physical hardware.

```
python3 -B acceptance.py
(cd client && python3 -B test_reference.py)
(cd relay && python3 -B test_relay.py)
```

The fixture establishes distinct synthetic UNIX users via private bind-mounted temporary passwd/group/shadow/NSS files, not host file changes. It creates temporary synthetic keys (never authorized outside this namespace), two actual sshd processes with device/admin configurations, and a tiny TCP echo service at isolated loopback TCP22 instead of a real NanoKVM SSH server. It validates expected refusal messages in OpenSSH, not merely nonzero exit. Both device supervisors start from the exact client `supervisor.sh` with separate fake credentials, both loopback reverse listeners deliver real bytes through the isolated admin sshd. It then signals only the exact synthetic supervisor's verified child SSH PID, verifies disappearance and reconnect of the listener plus successful byte transfer, stops device A independently of B, then stops B. No wildcard binds accepted. Cleanup terminates own processes and deletes the temporary synthetic files/keys; no host configuration, accounts, ports or authorization changed.

Actual RED→GREEN: first live isolated test could not establish the tunnel because test-only authorized key path was not under the synthetic home used by StrictModes. Fixed synthetic home fixture only, preserved StrictModes and both reference sources. Final 13 recorded assertions passed in approximately 5.5 seconds, including actual two-device/admin byte-path and self-recovery. Source-only client 3/3 and relay 3/3 can be rerun independently.

## Remaining physical acceptance

This is Linux-rootless integration, not K3s/image/CNI admission or NanoKVM Boot/SysV/device SSH identity proof. Actual server still requires chosen endpoint, independently verified host keys, approved per-device account/port assignments, pinned reviewed sshd image and separate ingress decision; no live account/credential/port is provisioned. The device's own local SSH authorization and actual boot/reboot/physical link interruption remain to be tested on that device. The relay admin access is verified here to an echo service via actual remote/local SSH forwarding, not to any real device shell. Keep those acceptance claims separate.

## Image definition extension

`relay/Dockerfile` and `relay/entrypoint.py` add pinned official Debian linux/amd64 base, fixed signed snapshot package source, immutable inventory preparation/init and root-owned read-only NSS/key config mounts. `relay/test_image.py` is the new synthetic test suite. The same actual isolated `acceptance.py` now invokes image preparation from validated inventory before mounting synthetic identity files, differing only in the temporary synthetic home location and known local privilege-separation account IDs, then exercises the exact existing client + relay behavior. Actual image build has not been performed: no separately authorized rootless builder selected, no shared daemon/K3s access, no image pull/push. See relay README for build and acceptance gate.
