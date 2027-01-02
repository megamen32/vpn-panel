#!/usr/bin/env bash
# Collect route-specific facts. Only bez-plan decides whether to move an exit.
set -uo pipefail

runtime="${HOME_SPEED_RUNTIME:-/data/singbox-runtime.json}"
state_dir="${HOME_SPEED_STATE_DIR:-/data/home-speed}"
clash="${ROUTE_HEALTH_CLASH_API:-http://127.0.0.1:9095}"
curl_bin="${CURL_BIN:-curl}"
source "${BEZ_PLAN_ADAPTER:-/usr/lib/bez/plan-adapter.sh}" || exit 1
readonly sample_bytes=1048576

get_clash() {
    "$curl_bin" -q --noproxy '*' -fsS -m 3 "$clash/proxies$1"
}

probe() {
    local leaf="$1" port="$2" mode="$3" facts rc=0 ok=null latency=null speed=null ceiling=null
    local code first total bytes
    local -a proxy=(-q --noproxy '' --proxy "http://127.0.0.1:$port" --silent
        --connect-timeout 3 --output /dev/null)
    facts="$("$curl_bin" "${proxy[@]}" --max-time 4 --max-filesize 1024 \
        --write-out '%{http_code} %{time_total}' https://www.gstatic.com/generate_204)" || rc=$?
    read -r code total <<<"$facts"
    if [[ "$rc" == 0 && "$code" == 204 && "$total" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
        ok=true
        latency="$(jq -cn --arg t "$total" '[1, ($t | tonumber * 1000 | round)] | max')" || return 1
    elif [[ "$code" == 000 && "$rc" =~ ^(5|6|7|28|35|52|55|56|60|97)$ ]]; then
        ok=false
    fi
    if [[ "$ok" == true && "$mode" == speed ]]; then
        rc=0
        facts="$("$curl_bin" "${proxy[@]}" --max-time 14 --max-filesize "$sample_bytes" \
            --write-out '%{http_code} %{time_starttransfer} %{time_total} %{size_download}' \
            "https://speed.cloudflare.com/__down?bytes=$sample_bytes")" || rc=$?
        read -r code first total bytes <<<"$facts"
        if [[ "$code" == 200 && "$bytes" =~ ^[0-9]+$ ]]; then
            local rate
            rate="$(jq -cn --arg first "$first" --arg total "$total" --argjson expected "$sample_bytes" '
                try (($first | tonumber) as $first | ($total | tonumber) as $total
                  | if $first > 0 and $total > $first then
                        ($expected * 8 / ($total * 1000000)) | if . <= 100000 then . else null end
                    else null end) catch null')" || return 1
            if [[ "$rc" == 0 && "$bytes" == "$sample_bytes" ]]; then
                speed="$rate"
            elif [[ "$rc" == 28 && "$rate" != null ]] &&
                (( bytes > 0 && bytes < sample_bytes )); then
                # Even if the remaining bytes arrived instantly, this download
                # cannot beat this rate. Only the active leaf may use this bound.
                ceiling="$rate"
            fi
        fi
    fi
    jq -cn --arg id "$leaf" --argjson at "$(( $(date +%s) * 1000 ))" \
        --argjson ok "$ok" --argjson latency "$latency" --argjson speed "$speed" --argjson ceiling "$ceiling" \
        '{id:$id,ok:$ok,checked_at_ms:$at,latency_ms:$latency,speed_mbps:$speed,speed_ceiling_mbps:$ceiling}'
}

apply_group() {
    local group="$1" members="$2" rows="$3" before="$4" live="$5"
    local current request target readback state="$state_dir/$1.json"
    current="$(jq -er --arg group "$group" --argjson members "$members" '
        .proxies[$group] | select(.type == "Selector" and (.all | sort) == ($members | sort))
        | .now | select(. as $current | $members | index($current) != null)' <<<"$live")" || return 1
    request="$(jq -cn --arg context "$before:$group" --arg current "$current" \
        --argjson now "$(( $(date +%s) * 1000 ))" --argjson members "$members" --argjson rows "$rows" \
        --argjson state "$(bez_plan_state "$state")" '
        {family:"regional",schema_version:1,context:$context,now_ms:$now,current:$current,state:$state,
         policy:{sticky:false,prefer_speed:true,max_observation_age_ms:595000},
         candidates:[$rows[] | select(.id as $id | $members | index($id) != null)]}')" || return 1
    bez_plan_call regional "$request" "$state" || return 1
    [[ "$BEZ_PLAN_ACTION" == select ]] || return 0
    target="$BEZ_PLAN_TARGET"
    jq -e --arg target "$target" 'index($target) != null' <<<"$members" >/dev/null || return 1
    local after
    after="$(sha256sum "$runtime")" || return 1
    [[ "${after%% *}" == "$before" ]] || return 1
    [[ "$(get_clash "/$group" | jq -er .now)" == "$current" ]] || return 1
    "$curl_bin" -q --noproxy '*' -fsS -m 3 -X PUT -H 'Content-Type: application/json' \
        -d "$(jq -cn --arg name "$target" '{name:$name}')" "$clash/proxies/$group" >/dev/null || return 1
    readback="$(get_clash "/$group" | jq -er .now)" || return 1
    [[ "$readback" == "$target" ]] || return 1
    printf 'home-speed: %s changed (%s), readback confirmed\n' "$group" "$BEZ_PLAN_REASON"
}

round() {
    local mode="$1" before live plan group members leaf port measurement rows='[]'
    before="$(sha256sum "$runtime")" || return 1
    before="${before%% *}"
    # Snapshot probes and pools together. A probe ingress must have one
    # unconditional first route to the exact leaf, not to an automatic group.
    plan="$(jq -ce '
        . as $config
        | [.outbounds[] | select(.type == "selector" and (.tag | startswith("home-speed-")))
            | {tag,members:.outbounds}] as $groups
        | if any($groups[]; .tag | test("^home-speed-[A-Za-z0-9_.-]+$") | not)
            then error("invalid home speed selector") else . end
        | ([$groups[].members[]] | unique) as $leaves
        | if ($leaves | length) > 32 then error("home speed pool exceeds probe budget") else . end
        | {groups:$groups,probes:[$leaves[] | . as $leaf
           | if test("^[A-Za-z0-9_.-]+$") | not then error("invalid home speed leaf") else . end
           | [$config.route.rules[] | select(.outbound == $leaf and (.inbound | type) == "array" and (.inbound | length) == 1
               and (.inbound[0] | type) == "string" and (.inbound[0] | startswith("openai-us-probe-"))
               and (keys - ["action","inbound","outbound"] | length) == 0)] as $routes
           | [$config.inbounds[] | select(.tag == $routes[0].inbound[0]
               and .type == "http" and .listen == "127.0.0.1" and ((.users // []) | length) == 0)
               | .listen_port | select(type == "number" and . > 0 and . < 65536 and floor == .)] as $ports
           | if ($routes | length) == 1 and ($ports | length) == 1
               then [$leaf,$ports[0]] else error("unverified home speed probe inlet") end]}' "$runtime")" || return 1
    live="$(get_clash '')" || return 1
    while IFS=$'\t' read -r leaf port; do
        measurement="$(probe "$leaf" "$port" "$mode")" || return 1
        rows="$(jq -c --argjson row "$measurement" '. + [$row]' <<<"$rows")" || return 1
    done < <(jq -r '.probes[] | @tsv' <<<"$plan")
    while IFS=$'\t' read -r group members; do
        # A failed effect on one group must not stop checks on the others.
        apply_group "$group" "$members" "$rows" "$before" "$live" ||
            printf 'home-speed: selector effect withheld or unconfirmed\n' >&2
    done < <(jq -r '.groups[] | [.tag,(.members | tojson)] | @tsv' <<<"$plan")
}

# One bounded pair of serial download rounds per six hours, including across
# add-on restarts. Health-only rounds have no download budget or speed votes.
reserve_download_pair() {
    local now previous staged stamp="$state_dir/download-at"
    now="$(date +%s)" || return 1
    previous="$(cat "$stamp" 2>/dev/null || printf '0')"
    [[ "$previous" =~ ^[0-9]{1,12}$ ]] && (( now - 10#$previous >= 21600 )) || return 1
    staged="$(mktemp "$stamp.XXXXXX")" || return 1
    if ! (printf '%s\n' "$now" >"$staged" && mv -f "$staged" "$stamp"); then
        rm -f "$staged"
        return 1
    fi
}

main() {
    umask 077
    mkdir -p "$state_dir" || return 1
    while true; do
        if get_clash '' >/dev/null; then
            if reserve_download_pair; then
                round speed || printf 'home-speed: download round withheld or unconfirmed\n' >&2
                sleep 15
                round speed || printf 'home-speed: download round withheld or unconfirmed\n' >&2
            else
                round health || printf 'home-speed: health round withheld or unconfirmed\n' >&2
            fi
        fi
        sleep 45
    done
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main; fi
