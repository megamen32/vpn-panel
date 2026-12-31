#!/bin/sh
# Read-only acceptance for the common BezVPN NanoKVM/Linux gateway.
# No settings, subscription, log, process command line, service action or
# network request unless explicit --probe and both designated hosts are given.
set -u
LC_ALL=C
export LC_ALL

usage() {
    printf '%s\n' 'Usage: acceptance.sh --gateway IPv4 [--min-available-kib N]' \
      '       [--probe --routed-host HOST --direct-host HOST]' \
      '       [--before-boot-id UUID] [--before-result PASS|FAIL]' \
      'Exit 0: all requested checks passed; 1: failure; 2: unverified; 64: invalid input.' >&2
    exit 64
}

ipv4() {
    printf '%s\n' "$1" | awk -F. '
      NR != 1 || NF != 4 { exit 1 }
      { for(i=1;i<=4;i++) if($i !~ /^[0-9]+$/ || length($i)>3 || $i+0>255 ||
          (length($i)>1 && substr($i,1,1)=="0")) exit 1 }
      { ok=1 } END { if(!ok) exit 1 }'
}

hostname_valid() {
    printf '%s\n' "$1" | awk -F. '
      NR != 1 || length($0)>253 || NF<2 { exit 1 }
      { for(i=1;i<=NF;i++) if(length($i)<1 || length($i)>63 ||
          $i !~ /^[a-zA-Z0-9-]+$/ || $i ~ /^-/ || $i ~ /-$/) exit 1 }
      { if($NF !~ /[a-zA-Z]/) exit 1; ok=1 } END { if(!ok) exit 1 }'
}

boot_valid() {
    printf '%s\n' "$1" | awk '
      NR != 1 { exit 1 }
      length($0)==36 && substr($0,9,1)=="-" && substr($0,14,1)=="-" &&
      substr($0,19,1)=="-" && substr($0,24,1)=="-" {
        gsub(/-/,""); if(length($0)==32 && $0 ~ /^[0-9a-fA-F]+$/) ok=1
      } END { if(!ok) exit 1 }'
}

gateway= min=1 probe=0 routed= direct= before_boot= before_result=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --gateway) [ "$#" -ge 2 ] || usage; gateway=$2; shift 2 ;;
        --min-available-kib) [ "$#" -ge 2 ] || usage; min=$2; shift 2 ;;
        --probe) probe=1; shift ;;
        --routed-host) [ "$#" -ge 2 ] || usage; routed=$2; shift 2 ;;
        --direct-host) [ "$#" -ge 2 ] || usage; direct=$2; shift 2 ;;
        --before-boot-id) [ "$#" -ge 2 ] || usage; before_boot=$2; shift 2 ;;
        --before-result) [ "$#" -ge 2 ] || usage; before_result=$2; shift 2 ;;
        *) usage ;;
    esac
done
ipv4 "$gateway" || usage
printf '%s\n' "$gateway" | awk -F. '{exit !($1+0>0 && $1+0<224 && $1+0!=127)}' || usage
case "$min" in ''|*[!0-9]*) usage ;; esac
[ "${#min}" -le 9 ] || usage
if [ "$probe" = 1 ]; then
    hostname_valid "$routed" && hostname_valid "$direct" || usage
    [ "$(printf '%s' "$routed" | tr '[:upper:]' '[:lower:]')" != "$(printf '%s' "$direct" | tr '[:upper:]' '[:lower:]')" ] || usage
else
    [ -z "$routed" ] && [ -z "$direct" ] || usage
fi
[ -z "$before_boot" ] || boot_valid "$before_boot" || usage
case "$before_result" in ''|PASS|FAIL) ;; *) usage ;; esac

# Explicit offline fixture mode is labeled, and won't run real probe
# commands even if fixture commands are missing from PATH.
proc=/proc
fixture_bin=
if [ -n "${BEZ_ACCEPTANCE_TEST_PROC_ROOT:-}" ]; then
    proc=$BEZ_ACCEPTANCE_TEST_PROC_ROOT
    fixture_bin=$(dirname "$proc")/bin
    printf '%s\n' evidence=fixture
else
    printf '%s\n' evidence=local_ipv4
fi
fail=0 unknown=0
emit() {
    printf '%s=%s\n' "$1" "$2"
    case "$2" in FAIL|UNCHANGED) fail=1 ;; UNVERIFIED) unknown=1 ;; esac
}
tool_ok() {
    # BusyBox ash may prefer its built-in applets over PATH. Fixtures must
    # name their synthetic binaries explicitly, not accidentally call them.
    if [ -n "$fixture_bin" ]; then [ -x "$fixture_bin/$1" ]
    else command -v "$1" >/dev/null 2>&1
    fi
}
run_tool() {
    if [ -n "$fixture_bin" ]; then
        fixture_tool=$fixture_bin/$1; shift
        "$fixture_tool" "$@"
    else
        command "$@"
    fi
}

mem=$(awk '$1=="MemAvailable:" && $2 ~ /^[0-9]+$/ && $3=="kB" {n++; v=$2}
           END {if(n==1) print v; else exit 1}' "$proc/meminfo" 2>/dev/null) || mem=
if [ -z "$mem" ]; then
    emit memory UNVERIFIED
else
    printf 'memory_available_kib=%s\n' "$mem"
    if awk -v value="$mem" -v minimum="$min" 'BEGIN {exit !(value+0>=minimum+0)}'; then
        emit memory PASS
    else
        emit memory FAIL
    fi
fi

boot=$(cat "$proc/sys/kernel/random/boot_id" 2>/dev/null) || boot=
if boot_valid "$boot"; then
    printf 'boot_id=%s\n' "$boot"
else
    boot=
    printf '%s\n' boot_id=UNVERIFIED
fi
if [ -n "$before_boot" ]; then
    if [ -z "$boot" ]; then emit reboot UNVERIFIED
    elif [ "$(printf '%s' "$boot" | tr '[:upper:]' '[:lower:]')" = "$(printf '%s' "$before_boot" | tr '[:upper:]' '[:lower:]')" ]; then emit reboot UNCHANGED
    else emit reboot CHANGED
    fi
fi

# pidof alone is not proof: confirm the expected comm and non-zombie state.
alive_ids() {
    ids=$(run_tool pidof "$1" 2>/dev/null) || return 1
    for pid in $ids; do
        case "$pid" in ''|*[!0-9]*) continue ;; esac
        if awk -v name="$1" '$2=="(" name ")" && $3 !~ /^[ZXx]$/ {ok=1}
                END {exit !ok}' "$proc/$pid/stat" 2>/dev/null; then
            printf '%s\n' "$pid"
        fi
    done
}

# The kernel's IPv4 address spelling is little endian on RISC-V/Linux.
hex_addr=$(printf '%s\n' "$gateway" | awk -F. '{printf "%02X%02X%02X%02X",$4,$3,$2,$1}')
listen_inodes() {
    awk -v address="$hex_addr:$2" -v state="$3" '
      toupper($2)==address && $4==state && $10 ~ /^[0-9]+$/ && $10!="0" {print $10}
    ' "$proc/net/$1" 2>/dev/null
}
owned_inodes() {
    # Metadata from symlink targets only, no file contents or command lines.
    for fd in "$proc/$1/fd/"*; do
        target=$(readlink "$fd" 2>/dev/null) || continue
        case "$target" in socket:\[*\])
            inode=${target#socket:[}; inode=${inode%]}
            case "$inode" in ''|*[!0-9]*) continue ;; esac
            printf '%s\n' "$inode" ;;
        esac
    done
}
owns_any() {
    for inode in $1; do
        case " $2 " in *" $inode "*) return 0 ;; esac
    done
    return 1
}

if ! tool_ok pidof; then
    emit keeper UNVERIFIED; emit xray UNVERIFIED
    emit xray_dns_tcp UNVERIFIED; emit xray_dns_udp UNVERIFIED; emit xray_443 UNVERIFIED
else
    keeper_ids=$(alive_ids bez-keeper) || keeper_ids=
    xray_ids=$(alive_ids xray) || xray_ids=
    if [ -n "$keeper_ids" ]; then emit keeper PASS; else emit keeper FAIL; fi
    if [ -n "$xray_ids" ]; then emit xray PASS; else emit xray FAIL; fi
    if [ ! -r "$proc/net/tcp" ] || [ ! -r "$proc/net/udp" ] || ! command -v readlink >/dev/null 2>&1; then
        emit xray_dns_tcp UNVERIFIED; emit xray_dns_udp UNVERIFIED; emit xray_443 UNVERIFIED
    else
        tcp53=$(listen_inodes tcp 0035 0A)
        udp53=$(listen_inodes udp 0035 07)
        tcp443=$(listen_inodes tcp 01BB 0A)
        seen_tcp=0 seen_udp=0 seen_443=0 one_owner=0 owner_unknown=0 verified_pid=
        for pid in $xray_ids; do
            if [ ! -r "$proc/$pid/fd" ] || [ ! -x "$proc/$pid/fd" ]; then owner_unknown=1; continue; fi
            owned=$(owned_inodes "$pid" | tr '\n' ' ')
            a=0 b=0 c=0
            if owns_any "$tcp53" "$owned"; then a=1; seen_tcp=1; fi
            if owns_any "$udp53" "$owned"; then b=1; seen_udp=1; fi
            if owns_any "$tcp443" "$owned"; then c=1; seen_443=1; fi
            if [ "$a$b$c" = 111 ]; then one_owner=1; verified_pid=$pid; fi
        done
        socket_status() {
            if [ "$2" = 1 ]; then emit "$1" PASS
            elif [ "$owner_unknown" = 1 ]; then emit "$1" UNVERIFIED
            else emit "$1" FAIL
            fi
        }
        socket_status xray_dns_tcp "$seen_tcp"
        socket_status xray_dns_udp "$seen_udp"
        socket_status xray_443 "$seen_443"
        if [ "$one_owner" = 1 ]; then emit xray_same_socket_owner PASS
        elif [ "$owner_unknown" = 1 ]; then emit xray_same_socket_owner UNVERIFIED
        else emit xray_same_socket_owner FAIL
        fi
    fi
fi

# BusyBox nslookup prints its DNS server before the answer. Count only the
# answer section after Name:, never the server address as a returned A record.
dns_answers() {
    resolver=nslookup
    [ -z "$fixture_bin" ] || resolver=$fixture_bin/nslookup
    output=$(run_tool timeout 8 "$resolver" "$1" "$gateway" 2>/dev/null) || return 1
    printf '%s\n' "$output" | awk -v expected="$1" -v routed="$routed" '
      /^[[:space:]]*Name[[:space:]]*:/ {
        sub(/^[[:space:]]*Name[[:space:]]*:[[:space:]]*/,"")
        sub(/\.$/,"",$1)
        answer=(expected!=routed || tolower($1)==tolower(expected)); next
      }
      answer && /^[[:space:]]*Address([[:space:]]+[0-9]+)?[[:space:]]*:/ {
        sub(/^[[:space:]]*Address([[:space:]]+[0-9]+)?[[:space:]]*:[[:space:]]*/,"")
        if(NF>0) print $1
      }'
}
routed_dns_ok() {
    answers=$(dns_answers "$routed") || return 1
    [ -n "$answers" ] || return 1
    # Mixed answers could route a client directly, including IPv6 answers.
    for ip in $answers; do [ "$ip" = "$gateway" ] || return 1; done
}
direct_dns_ip() {
    answers=$(dns_answers "$direct") || return 1
    chosen=
    for ip in $answers; do
        if ipv4 "$ip"; then
            [ "$ip" != "$gateway" ] || return 1
            [ -n "$chosen" ] || chosen=$ip
        fi
    done
    [ -n "$chosen" ] || return 1
    printf '%s\n' "$chosen"
}
http_probe() {
    # Disable curlrc, ambient proxies and redirects. A real HTTP response
    # with certificate-verified TLS (HTTPS) is required, not TCP success.
    code=$(run_tool curl -q -sS -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 15 \
        --noproxy '*' --proto "=$1" --max-redirs 0 --resolve "$2:$3:$4" "$1://$2/" 2>/dev/null) || return 1
    case "$code" in [23][0-9][0-9]) return 0 ;; *) return 1 ;; esac
}

if [ "$probe" = 0 ]; then
    emit network_probe UNVERIFIED
elif [ "$fail" != 0 ] || [ "$unknown" != 0 ]; then
    # Never probe if the requested local gateway wasn't established first.
    printf '%s\n' network_probe=SKIPPED_LOCAL_CHECKS
elif ! tool_ok timeout || ! tool_ok nslookup; then
    emit network_probe UNVERIFIED
else
    if routed_dns_ok; then
        emit dns_routed PASS
        if ! tool_ok curl; then emit https_routed UNVERIFIED
        elif http_probe https "$routed" 443 "$gateway"; then emit https_routed PASS
        else emit https_routed FAIL
        fi
    else
        emit dns_routed FAIL
        printf '%s\n' https_routed=SKIPPED_DNS
    fi
    if ip=$(direct_dns_ip); then
        emit dns_direct PASS
        if ! tool_ok curl; then emit http_direct UNVERIFIED
        elif http_probe http "$direct" 80 "$ip"; then emit http_direct PASS
        else emit http_direct FAIL
        fi
    else
        emit dns_direct FAIL
        printf '%s\n' http_direct=SKIPPED_DNS
    fi
fi

# A completed probe is not acceptance if the original socket owner
# disappeared while checking. No retry; a fresh run can observe recovery.
if [ "$probe" = 1 ] && [ "$fail" = 0 ] && [ "$unknown" = 0 ]; then
    after_ids=$(alive_ids xray | tr '\n' ' ')
    case " $after_ids " in
        *" $verified_pid "*)
            after_owned=$(owned_inodes "$verified_pid" | tr '\n' ' ')
            if owns_any "$(listen_inodes tcp 0035 0A)" "$after_owned" &&
               owns_any "$(listen_inodes udp 0035 07)" "$after_owned" &&
               owns_any "$(listen_inodes tcp 01BB 0A)" "$after_owned"; then
                emit xray_after_probe PASS
            else
                emit xray_after_probe FAIL
            fi ;;
        *) emit xray_after_probe FAIL ;;
    esac
fi

if [ "$before_result" = FAIL ]; then
    if [ "$fail" = 0 ] && [ "$unknown" = 0 ] && [ "$probe" = 1 ]; then
        emit reconnect RECOVERED_FROM_SUPPLIED_FAILURE
    elif [ "$fail" != 0 ]; then emit reconnect FAIL
    else emit reconnect UNVERIFIED
    fi
elif [ "$before_result" = PASS ]; then
    printf '%s\n' reconnect=NO_SUPPLIED_FAILURE
fi

if [ "$fail" != 0 ]; then emit result FAIL; exit 1; fi
if [ "$unknown" != 0 ]; then emit result UNVERIFIED; exit 2; fi
emit result PASS
exit 0
