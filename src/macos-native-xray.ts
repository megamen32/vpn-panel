/** Root-owned input for the native Rust utun broker. The Go Xray engine is unchanged. */
export function nativeXrayPolicy(directAddresses: readonly string[]): string {
  return JSON.stringify({
    schema: "bez.native-xray-policy.v1",
    ownerUid: "__BEZ_NATIVE_UID__",
    bypassCidrs: [...directAddresses],
  }).replace('"__BEZ_NATIVE_UID__"', "__BEZ_NATIVE_UID__");
}

/** Kept outside the interpreter guard: native TUN operations need no Python. */
export const nativeXrayHelperShell = String.raw`bez_native_xray_trusted() (
  local path metadata uid mode
  for path in /Library "/Library/Application Support" "$support" "$support/runtime"; do
    [[ -d "$path" && ! -L "$path" ]] || return 1
    metadata="$(stat -f '%u:%Lp' "$path")" || return 1
    IFS=: read -r uid mode <<< "$metadata"
    [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1
  done
  for path in "$support/runtime/bez-native-xray" "$support/native-xray-policy.json"; do
    [[ -f "$path" && ! -L "$path" ]] || return 1
    metadata="$(stat -f '%u:%Lp' "$path")" || return 1
    IFS=: read -r uid mode <<< "$metadata"
    [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1
  done
  [[ -x "$support/runtime/bez-native-xray" ]]
)
case "$1" in
  native-check|native-fd|renewal-check|renewal-back|renewal-done|renew)
    bez_native_xray_trusted || { echo "bez: untrusted native Xray broker" >&2; exit 1; }
    if [[ "$1" == native-check ]]; then
      exec "$support/runtime/bez-native-xray" check --owner-uid __BEZ_PROXY_UID__
    fi
    # The package replaces itself, this helper and the rights below, but only
    # with a version that BezVPN has signed.
    if [[ "$1" == renew* ]]; then
      exec "$support/runtime/bez-native-xray" "$1" --owner-uid __BEZ_PROXY_UID__
    fi
    exec "$support/runtime/bez-native-xray" lend --owner-uid __BEZ_PROXY_UID__
    ;;
esac
`;
