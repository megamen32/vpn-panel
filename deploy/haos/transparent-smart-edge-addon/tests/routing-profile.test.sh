#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo="$(cd "$root/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Supervisor must offer only modes that this packaged adapter can start.
# Keep the keys in the schema so stored unsupported values aren't dropped.
schema="$(sed -n '/^schema:$/,$p' "$root/config.yaml")"
for allowed in 'routing_profile: "list(gateway)"' 'routing_policy: "list(smart)"' 'dns_integration: "list(dns_only)"'; do
    if ! grep -Fxq "  $allowed" <<<"$schema"; then
        printf 'unsupported mode advertised by Supervisor schema (expected %s)\n' "$allowed" >&2
        exit 1
    fi
done

# Stage the actual image entrypoint with only the installed library paths mapped.
sed -e "s|source /usr/lib/transparent-smart-edge-options.sh|source \"$root/rootfs/usr/lib/transparent-smart-edge-options.sh\"|" \
    -e "s|source /usr/lib/bez/plan-adapter.sh|source \"$repo/deploy/shared/bez-plan-adapter.sh\"|" \
    "$root/rootfs/usr/bin/run.sh" >"$work/run.sh"

if [[ -z "${BEZ_TEST_REAL_PLAN:-}" ]]; then
    cat >"$work/fixture-plan" <<'PLAN'
#!/usr/bin/env bash
set -euo pipefail
[[ "$#" == 2 && "$1" == routing-profile-plan && "$2" == --json ]]
request="$(cat)"
printf '%s\n' "$request" >"$BEZ_TEST_PLAN_INPUT"
jq -e ' . == {family:"routing_profile",profile:"gateway",policy:"smart",dns_integration:"dns_only",capabilities:["serve_lan_dns"]}' <<<"$request" >/dev/null ||
    { printf 'fixture planner rejected request\n' >&2; exit 2; }
printf '{"schema_version":1,"family":"routing_profile","action":"%s","plan":{"profile":"gateway","policy":"smart","dns_integration":"dns_only","host":"unchanged","lan":"smart"}}\n' "${BEZ_TEST_PLAN_ACTION:-serve_lan_dns}"
PLAN
    chmod +x "$work/fixture-plan"
fi
export BEZ_PLAN_BIN="${BEZ_TEST_REAL_PLAN:-$work/fixture-plan}"
export BEZ_TEST_PLAN_INPUT="$work/input"
export OPTIONS_PATH="$work/options.json"

check() { bash "$work/run.sh" --check-routing-profile; }
accept() { [[ "$(check)" == serve_lan_dns ]]; }
reject() {
    if bash "$work/run.sh" >"$work/out" 2>"$work/err"; then
        printf 'unexpected success for %s\n' "$(cat "$OPTIONS_PATH")" >&2
        exit 1
    fi
    grep -q 'routing profile' "$work/err"
}

# Existing installs without explicit options retain the LAN-only Smart behavior.
accept
printf '{}' >"$OPTIONS_PATH"
accept

printf '{"routing_profile":"gateway","routing_policy":"smart","dns_integration":"dns_only","dns_port":2053}' >"$OPTIONS_PATH"
accept

for invalid in \
    '{"routing_profile":"standalone"}' \
    '{"routing_policy":"full"}' \
    '{"dns_integration":"dns_tun"}' \
    '{"routing_profile":null}' \
    '{"routing_profile":[]}' \
    '{"routing_policy":false}' \
    '[]' 'null' '{'; do
    printf '%s\n' "$invalid" >"$OPTIONS_PATH"
    reject
done

# A previously saved selection is rejected without editing the saved options.
# An operator can explicitly reset just the incompatible policy to recover.
printf '{"routing_policy":"full","dns_port":2053}' >"$OPTIONS_PATH"
cp "$OPTIONS_PATH" "$work/saved"
reject
cmp "$work/saved" "$OPTIONS_PATH"
jq '.routing_policy = "smart"' "$work/saved" >"$OPTIONS_PATH"
accept

printf '{}' >"$OPTIONS_PATH"
if [[ -z "${BEZ_TEST_REAL_PLAN:-}" ]]; then
    export BEZ_TEST_PLAN_ACTION=route_host_smart
    reject
    unset BEZ_TEST_PLAN_ACTION
fi
printf 'Gateway routing profile entrypoint: ok\n'
