# Exact protected path predicate, shared by firstboot and tunnel reference.
# No stat -c, no ls parsing, no recursion. Source only after its fixed
# bootstrap path and exact owner/mode have been checked.
protected_metadata() (
    set +x
    export LC_ALL=C
    [ "$#" -eq 4 ] || exit 1
    path=$1 owner=$2 kind=$3 mode=$4
    case "$path" in /*) ;; *) exit 1;; esac
    case "$kind" in f|d) ;; *) exit 1;; esac
    case "$owner" in ''|*[!0-9]*|0[0-9]*) exit 1;; esac
    case "$mode" in 600|644|700|755) ;; *) exit 1;; esac
    [ ! -L "$path" ] || exit 1
    # POSIX -user accepts names or numeric IDs. Avoid numeric-name
    # ambiguity by verifying the caller's exact nonnumeric account name.
    current=$(id -u 2>/dev/null) || exit 1
    [ "$current" = "$owner" ] || exit 1
    name=$(id -un 2>/dev/null) || exit 1
    case "$name" in [A-Za-z_]*) ;; *) exit 1;; esac
    case "$name" in *[!A-Za-z0-9_-]*) exit 1;; esac
    named=$(id -u "$name" 2>/dev/null) || exit 1
    [ "$named" = "$owner" ] || exit 1
    if [ "$kind" = f ]; then
        matched=$(find "$path" -prune -type f -user "$name" -perm "$mode" -links 1 -print 2>/dev/null) || exit 1
    else
        matched=$(find "$path" -prune -type d -user "$name" -perm "$mode" -print 2>/dev/null) || exit 1
    fi
    # find's normal "no match" still exits 0. Require the exact one path,
    # irrespective of whether the tool implements all needed predicates.
    [ "$matched" = "$path" ]
)
