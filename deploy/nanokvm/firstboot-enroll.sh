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
# Bootstrap the shared checker without sourcing unchecked code. All arguments
# are fixed predicates; missing find support refuses without reading secrets.
root_path() (
    path=$1; shift
    [ ! -L "$path" ] || exit 1
    matched=$(find "$path" -prune -user root "$@" -print 2>/dev/null) || exit 1
    [ "$matched" = "$path" ]
)
for d in /opt "$package"; do
    root_path "$d" -type d -perm 700 || root_path "$d" -type d -perm 755 || exit 1
done
meta=$package/protected-metadata.sh
root_path "$meta" -type f -perm 600 -links 1 ||
    root_path "$meta" -type f -perm 644 -links 1 || exit 1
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
enroll_main "$1" /etc/bezvpn-enroll /opt/bezvpn /etc/init.d/S99bezvpn \
    "$package" 0 /proc/sys/kernel/random/uuid \
    be6d76562753472e7dae1942ff993785f508980c0d2bd2a8913c6fbbc861310d \
    478465051ac3156b0d7106f459c6e136ba1c31f29af3353e2b490efb675fe6b1
