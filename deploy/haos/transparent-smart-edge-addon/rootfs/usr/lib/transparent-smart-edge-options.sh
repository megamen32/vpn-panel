#!/usr/bin/env bash

option() {
    local key="$1"
    local fallback="$2"
    local value=""
    if [[ -s "$OPTIONS_PATH" ]]; then
        value="$(jq -er --arg key "$key" 'if has($key) then .[$key] else empty end' "$OPTIONS_PATH" 2>/dev/null || true)"
    fi
    [[ -n "$value" ]] && printf '%s' "$value" || printf '%s' "$fallback"
}

# Read these options as JSON, not via option(): malformed configured values
# must fail, not disappear into compatibility defaults.
routing_profile_request() {
    jq -ces '
      if length != 1 or (.[0] | type) != "object" then
        error("expected one routing options object")
      else .[0] end
      | ({
          routing_profile: "gateway",
          routing_policy: "smart",
          dns_integration: "dns_only"
        } + with_entries(select(
          .key == "routing_profile" or .key == "routing_policy" or .key == "dns_integration"
        )))
      | {
          family: "routing_profile",
          profile: .routing_profile,
          policy: .routing_policy,
          dns_integration,
          capabilities: ["serve_lan_dns"]
        }
    '
}

validate_routing_profile() {
    local options_file="$1" request response
    if [[ -e "$options_file" || -L "$options_file" ]]; then
        request="$(routing_profile_request <"$options_file")" || return 1
    else
        request="$(printf '{}\n' | routing_profile_request)" || return 1
    fi

    response="$(printf '%s\n' "$request" |
        bez_plan_bounded "$BEZ_PLAN_BIN" routing-profile-plan --json)" || return 1

    # Only the existing LAN service may start; never dispatch arbitrary actions.
    jq -ers 'select(length == 1) | .[0] | select(
        .schema_version == 1 and
        .family == "routing_profile" and
        .action == "serve_lan_dns" and
        .plan.profile == "gateway" and
        .plan.policy == "smart" and
        .plan.dns_integration == "dns_only" and
        .plan.host == "unchanged" and
        .plan.lan == "smart"
    ) | .action' <<<"$response"
}
