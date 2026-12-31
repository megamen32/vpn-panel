# Read-only candidate. Fixed paths are supplied by firstboot-enroll.sh;
# functions accept isolated fixture paths for tests. Never print file content.
stock_regular() {
    [ ! -L "$1" ] && [ -f "$1" ] && [ "$(stat -c '%u:%h' "$1")" = "$2:1" ]
}

stock_protected_parent() {
    parent=$(dirname "$1") || return 1
    [ ! -L "$parent" ] && [ -d "$parent" ] || return 1
    case "$(stat -c '%u:%a' "$parent")" in "$2:700"|"$2:755") ;; *) return 1;; esac
}

stock_protected_config() {
    stock_protected_parent "$1" "$2" && stock_regular "$1" "$2" || return 1
    case "$(stat -c '%a' "$1")" in 600|644) ;; *) return 1;; esac
    [ "$(wc -c < "$1")" -le 65536 ]
}

verify_stock_ssh_policy() (
    set +x
    set -eu
    export LC_ALL=C
    [ "$#" -eq 3 ] || exit 1
    config=$1 sshd=$2 uid=$3
    stock_protected_config "$config" "$uid" || exit 1
    stock_protected_parent "$sshd" "$uid" &&
        stock_regular "$sshd" "$uid" && [ -x "$sshd" ] || exit 1
    case "$(stat -c '%a' "$sshd")" in 700|755) ;; *) exit 1;; esac
    # A single effective check is insufficient for arbitrary Match/Include
    # rules. This conservative candidate admits one closed global file only.
    awk '
      {
        sub(/#.*/, "")
        n=split($0, words, /[ =\t]+/)
        for (i=1; i<=n; i++) {
          if (words[i] != "") {
            key=tolower(words[i])
            if (key=="include" || key=="match") bad=1
            break
          }
        }
      }
      END { exit bad ? 1 : 0 }
    ' "$config" || exit 1
    "$sshd" -t -f "$config" >/dev/null 2>&1 || exit 1
    effective=$("$sshd" -T -f "$config" 2>/dev/null) || exit 1
    # No root password or keyboard-interactive even after vendor passwd.
    # Require explicit effective SSH public-key-only auth as well, never infer
    # from a missing line or accepted config syntax.
    printf '%s\n' "$effective" | awk '
      $1=="permitrootlogin" {
        if (++seen[$1]!=1 || NF!=2 || ($2!="prohibit-password" && $2!="without-password")) bad=1
      }
      $1=="passwordauthentication" || $1=="kbdinteractiveauthentication" ||
      $1=="hostbasedauthentication" || $1=="permitemptypasswords" {
        if (++seen[$1]!=1 || NF!=2 || $2!="no") bad=1
      }
      $1=="pubkeyauthentication" {
        if (++seen[$1]!=1 || NF!=2 || $2!="yes") bad=1
      }
      $1=="authenticationmethods" {
        if (++seen[$1]!=1 || NF!=2 || $2!="publickey") bad=1
      }
      $1=="gssapiauthentication" || $1=="kerberosauthentication" {
        if (++seen[$1]!=1 || NF!=2 || $2!="no") bad=1
      }
      END {
        if (!seen["permitrootlogin"] || !seen["passwordauthentication"] ||
            !seen["kbdinteractiveauthentication"] || !seen["hostbasedauthentication"] ||
            !seen["permitemptypasswords"] || !seen["pubkeyauthentication"] ||
            !seen["authenticationmethods"]) bad=1
        exit bad ? 1 : 0
      }
    '
)

verify_stock_hostname() (
    set +x
    set -eu
    export LC_ALL=C
    [ "$#" -eq 6 ] || exit 1
    expected_file=$1 boot=$2 etc=$3 hosts=$4 hostname_bin=$5 uid=$6
    stock_protected_parent "$expected_file" "$uid" &&
        stock_regular "$expected_file" "$uid" || exit 1
    [ "$(stat -c '%a' "$expected_file")" = 600 ] || exit 1
    [ "$(wc -c < "$expected_file")" -le 64 ] || exit 1
    [ "$(wc -l < "$expected_file")" -eq 1 ] || exit 1
    IFS= read -r expected < "$expected_file" || exit 1
    [ "$(wc -c < "$expected_file")" -eq "$((${#expected} + 1))" ] || exit 1
    printf '%s\n' "$expected" | grep -Eq '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$' || exit 1
    # Stock SetHostname writes the same no-newline value to both files.
    # FAT may report arbitrary configured modes; require a regular nonsymlink
    # path and exact bytes instead. The rootfs files must remain protected.
    [ ! -L "$boot" ] && [ -f "$boot" ] || exit 1
    stock_protected_config "$etc" "$uid" && stock_protected_config "$hosts" "$uid" || exit 1
    for target in "$boot" "$etc"; do
        [ "$(wc -c < "$target")" -eq "${#expected}" ] || exit 1
        [ "$(cat "$target")" = "$expected" ] || exit 1
    done
    # The vendor rewrites /etc/hosts before the two hostname files. Verify a
    # genuine alias token, not a comment or prefix of another hostname.
    awk -v expected="$expected" '
        { sub(/#.*/, ""); for(i=2;i<=NF;i++) if($i==expected) found=1 }
        END { exit found ? 0 : 1 }
    ' "$hosts" || exit 1
    # Stock API ignores runtime hostname(1) failure after response; check
    # separately, never trust 200 or the /etc hostname file as kernel proof.
    [ -x "$hostname_bin" ] || exit 1
    actual=$("$hostname_bin" 2>/dev/null) || exit 1
    [ "$actual" = "$expected" ]
)
