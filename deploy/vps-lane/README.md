# Recovering the userspace VPS lane after a restart

The Tailscale app owns its LocalAPI socket. A container restart can invalidate
the bind that the lane controller got at creation, even when the path string
stays the same. `unless-stopped` alone cannot fix that bind. The Tailscale app
does not export a socket through a supported persistent mount.

Enable `vps-lane-tail-reconcile@PROFILE.timer` on the existing management host,
using the **private** `vpsLane.hosts.PROFILE` with `userspaceTailnet: true` and
the explicit `tailnetContainer` name. The timer and service templates are in
`deploy/server-100/systemd/`. In the service instance drop-in set `User=`,
`WorkingDirectory=` (the deployed checkout), and
`Environment=VPN_PANEL_INFRA_CONFIG=…` for the existing management account and
its protected config. Use the existing SSH key and pinned known-host entry.
The target needs `python3`, Docker CLI and the already authorized local Docker
socket (same root boundary as `controller_release.py`). There is no Docker
socket or additional privilege in the lane controller, and no new listener.
An unavailable management host or SSH path delays repair until it returns.

Use `python3 deploy/vps-lane/tail_reconcile.py PROFILE` as the one-shot
activation before enabling the timer. Existing controllers need no full
installer run. Stop the timer before any full lane reinstall. The first run may replace the controller to record the app
generation; repeating with the same generation leaves it alone. The rebind
takes the release lock, retains the stopped controller under its reserved
`vps-lane-controller-tail-reconcile-previous` name during the transition, and
copies the exact image and container configuration except for the socket
source and recovery labels. Xray, capture, the app and lane files are not
changed. The next invocation can resume after an interruption; do not rename
or remove the reserved backup while the timer is enabled.

Live acceptance (operator rollout): after each of a Tailscale app restart and
a host reboot, read the timer journal for `rebound` or `running`, confirm the
canonical controller is running and advances lane-selection observations,
and run the existing relay-only probe. Record its result separately from the
timer status; the status is not a data-plane verdict. Stop/disable the timer
to suspend automated changes. If a repair is interrupted, prefer re-running
it once the app is ready instead of manually restoring an obsolete bind.
