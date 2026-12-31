#!/bin/sh
# Candidate only; does not install a boot hook or change a real device.
set +x
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
export PATH LC_ALL
caller_uid=$(id -u 2>/dev/null) && root_uid=$(id -u root 2>/dev/null) &&
    [ "$caller_uid" = 0 ] && [ "$root_uid" = 0 ] || exit 1
package=/opt/bezvpn-package
lib=$package/firstboot-enroll-lib.sh
# BEGIN PINNED METADATA BOOTSTRAP
bootstrap_metadata() (
    set +x
    [ "$#" -eq 2 ] || exit 1
    package=$1 owner=$2
    case "$package" in /*) ;; *) exit 1;; esac
    case "$owner" in ''|*[!0-9]*|0[0-9]*) exit 1;; esac
    caller=$(id -u 2>/dev/null) || exit 1
    # Production owner is the known fixed root account; ordinary fixture
    # callers use their own verified nonnumeric login name.
    if [ "$owner" = 0 ]; then
        name=root
    else
        name=$(id -un 2>/dev/null) || exit 1
    fi
    case "$name" in [A-Za-z_]*) ;; *) exit 1;; esac
    case "$name" in *[!A-Za-z0-9_-]*) exit 1;; esac
    named=$(id -u "$name" 2>/dev/null) || exit 1
    [ "$caller" = "$owner" ] && [ "$named" = "$owner" ] || exit 1
    # Stock find cannot check hardlink counts. Only use its proven predicates
    # to trust root-owned non-writable package custody before hashing the
    # fixed binary. Never source any protected script before native checks.
    bootstrap_path() (
        path=$1; shift
        [ ! -L "$path" ] || exit 1
        matched=$(find "$path" -prune -user "$name" "$@" -print 2>/dev/null) || exit 1
        [ "$matched" = "$path" ]
    )
    for d in "${package%/*}" "$package"; do
        bootstrap_path "$d" -type d -perm 700 ||
            bootstrap_path "$d" -type d -perm 755 || exit 1
    done
    binary=$package/bez-gateway
    pin_file=$package/protected-metadata.sha256
    bootstrap_path "$binary" -type f -perm 755 && [ -x "$binary" ] || exit 1
    bootstrap_path "$pin_file" -type f -perm 644 || exit 1
    [ "$(wc -c < "$pin_file")" = 65 ] || exit 1
    IFS= read -r expected < "$pin_file" || exit 1
    [ "${#expected}" = 64 ] || exit 1
    case "$expected" in *[!0-9a-f]*) exit 1;; esac
    actual=$(sha256sum "$binary" 2>/dev/null) || exit 1
    [ "${actual%% *}" = "$expected" ] || exit 1
    # Pin verified first. The exact native binary now checks its own path
    # and single-link pin before any protected input/config/script is used.
    "$binary" verify-protected-metadata "$binary" "$owner" f 755 >/dev/null 2>&1 &&
        "$binary" verify-protected-metadata "$pin_file" "$owner" f 644 >/dev/null 2>&1
)
# END PINNED METADATA BOOTSTRAP
bootstrap_metadata /opt/bezvpn-package 0 || exit 1
metadata_tool=/opt/bezvpn-package/bez-gateway
meta=/opt/bezvpn-package/protected-metadata.sh
"$metadata_tool" verify-protected-metadata "$meta" 0 f 600 ||
    "$metadata_tool" verify-protected-metadata "$meta" 0 f 644 || exit 1
. "$meta"
protected_metadata "$lib" 0 f 600 || protected_metadata "$lib" 0 f 644 || exit 1
. "$lib"
[ "$#" -eq 1 ] || exit 1
# Explicit candidate checks only; these do not run vendor auth/password
# changes or bring up any service. A successful policy check is not proof
# of the currently running sshd's authentication behavior.
case "$1" in
    verify-stock-ssh|verify-stock-hostname)
        guard=$package/stock-firstboot-guard-lib.sh
        protected_metadata "$guard" 0 f 600 || protected_metadata "$guard" 0 f 644 || exit 1
        . "$guard"
        case "$1" in
            verify-stock-ssh) verify_stock_ssh_policy /etc/ssh/sshd_config /usr/sbin/sshd 0;;
            verify-stock-hostname)
                uid=0
                protected_dir /etc/bezvpn-enroll || exit 1
                verify_stock_hostname /etc/bezvpn-enroll/hostname /boot/hostname /etc/hostname /etc/hosts /bin/hostname 0;;
        esac
        exit 0
        ;;
esac
# The verified repack is compiled from the existing gateway; its daemon's
# raw curl/Xray error log contract has not been reviewed for secret redaction.
# Leave real enrollment disabled until the integrated runtime review closes
# this prerequisite; generating a nonsecret first-boot identifier is safe.
if [ "$1" = enroll ]; then
    refuse "runtime log review required before device activation"
fi
IFS= read -r gateway_sha < "$package/protected-metadata.sha256" || exit 1
enroll_main "$1" /etc/bezvpn-enroll /opt/bezvpn /etc/init.d/S99bezvpn \
    "$package" 0 /proc/sys/kernel/random/uuid \
    "$gateway_sha" \
    478465051ac3156b0d7106f459c6e136ba1c31f29af3353e2b490efb675fe6b1
