#!/bin/sh
# Candidate only; does not install a boot hook or change a real device.
set +x
set -eu
umask 077
[ "$(id -u)" -eq 0 ] || exit 1
package=/opt/bezvpn-package
lib=$package/firstboot-enroll-lib.sh
# Fixed, protected deployment paths; do not source an untrusted library.
for d in /opt "$package"; do
    [ ! -L "$d" ] && [ -d "$d" ] || exit 1
    case "$(stat -c '%u:%a' "$d")" in 0:700|0:755) ;; *) exit 1;; esac
done
[ ! -L "$lib" ] && [ -f "$lib" ] || exit 1
case "$(stat -c '%u:%a:%h' "$lib")" in 0:600:1|0:644:1) ;; *) exit 1;; esac
. "$lib"
[ "$#" -eq 1 ] || exit 1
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
