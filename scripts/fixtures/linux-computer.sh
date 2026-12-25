# Sourced by the tests of the whole Linux client. A computer that starts under a
# real systemd in a network of its own behind a lying home router, with folders
# of its own, so nothing of it stays on this machine.
# The caller sets `xray`, `user` and `uid`; gets `boot`, `halt`, `inside` (root
# there), `person` (the ordinary user), `say` and `fail`.
work=$(mktemp -d); chmod 711 "$work"
home=$(getent passwd "$user" | cut -d: -f6)
folders="etc usr/local var/lib var/log ${home#/}"
say() { printf '\n== %s\n' "$*"; }
fail() { echo "FAILED: $*" >&2; { tail -n 6 "$work"/*.log; inside tail -n 15 "$home/.local/share/bezvpn/runtime-jobs/bezvpn.log"; inside journalctl --boot -n 60 --output short-precise --no-pager; } >&2 || true; exit 1; }
. "$(dirname "${BASH_SOURCE[0]}")/lying-home-network.sh"
booted=
inside() { nsenter --target "$booted" --mount --pid --net "$@"; }
person() { inside setpriv --reuid="$user" --regid="$user" --init-groups env -i HOME="$home" USER="$user" LANG=C.UTF-8 PATH="$home/.local/bin:/usr/bin:/bin" XDG_RUNTIME_DIR="/run/user/$uid" "$@"; }
halt() { if [[ $booted ]]; then kill -9 "$booted" 2>/dev/null || true; while [[ -e /proc/$booted ]]; do sleep 0.1; done; booted=; fi; }
cleanup() { code=$?; halt; gone bvhome; gone bvworld; umount "$work/etc" 2>/dev/null || true; rm -rf "$work"; exit "$code"; }
trap cleanup EXIT

# A computer that starts: systemd with folders of its own instead of the real
# ones, so nothing of it stays on this machine.
boot() {
  cat > "$work/boot" <<BOOT
set -e
mount --make-rprivate /
for folder in $folders; do
  mount -t overlay overlay -o "lowerdir=/\$folder,upperdir=$work/disk/\$folder/up,workdir=$work/disk/\$folder/work" "/\$folder"
done
grep -qF -- "$(sed -n 2p "$work/world.pem")" /etc/ssl/certs/ca-certificates.crt || cat "$work/world.pem" >> /etc/ssl/certs/ca-certificates.crt
# These places are emptied by a system that starts.
mount -t tmpfs tmpfs /tmp; mount -t tmpfs tmpfs /var/tmp; mount -t tmpfs tmpfs /run
# Only the services of the system itself, not those of this machine.
[[ -e /etc/bezvpn-test ]] || {
  rm -rf /etc/systemd/system/*.wants /etc/sudoers.d; mkdir -m 750 /etc/sudoers.d
  printf 'root ALL=(ALL:ALL) ALL\n%%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n' > /etc/sudoers
  touch /etc/bezvpn-test
}
rm -f /etc/resolv.conf; echo 'nameserver 10.50.0.1' > /etc/resolv.conf; printf 'passwd: files\ngroup: files\nhosts: files dns\n' > /etc/nsswitch.conf
exec env -i container=lxc PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/lib/systemd/systemd --system --unit=multi-user.target
BOOT
  for folder in $folders; do mkdir -p "$work/disk/$folder/up" "$work/disk/$folder/work"; chown --reference="/$folder" "$work/disk/$folder/up"; chmod --reference="/$folder" "$work/disk/$folder/up"; done
  (
    for group in "" /systemd /unified; do
      group=/sys/fs/cgroup$group; [[ -e $group/cgroup.procs ]] || continue
      mkdir -p "$group/bezvpn-test"; echo "$BASHPID" > "$group/bezvpn-test/cgroup.procs"
    done
    exec nsenter --net=/run/netns/bvhome unshare --pid --mount --fork --kill-child --mount-proc bash "$work/boot"
  ) > "$work/boot.log" 2>&1 &
  starter=$!
  within 5 find_booted || fail "systemd does not start"
  within 10 inside systemctl start dbus.socket systemd-logind.service || fail "logind does not start"
  within 20 inside loginctl enable-linger "$user" || fail "the person cannot log in"
  within 20 person systemctl --user is-system-running --wait || fail "the services of the person do not start"
}
# The started shell became `unshare`, its child is the first process there.
find_booted() { booted=$(pgrep -P "$starter" -x systemd | head -1); [[ $booted ]]; }
