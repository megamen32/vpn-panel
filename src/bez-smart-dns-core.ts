/** Platform-neutral Smart DNS compiler. The OS adapter owns privileges, resolver selection, lifecycle and rollback. */
export const BEZ_SMART_DNS_PORTS = { macos: 28153, windows: 53 } as const;
export const BEZ_DNS_UPSTREAM_IP = "1.1.1.1";
export const BEZ_DNS_UPSTREAM_HOST = "cloudflare-dns.com";

export const bezSmartDnsCorePython = String.raw`import json
import re

LOCAL = "127.0.0.1"
PROBE = "bez-smart-dns.invalid"
SITE_IP = "203.0.113.1"
VIRTUAL_NET = "198.18.0.0/15"


def bez_smart_dns_rules(base_config, runtime_config, seed_domains):
    rules = base_config["routing"]["rules"]
    if runtime_config is not None:
        local = runtime_config["routing"]["rules"]
        def local_rule(rule):
            return str(rule.get("ruleTag", "")).startswith(("bez-site-", "bez-user-"))
        rules = [rule for rule in local if local_rule(rule)] + [rule for rule in rules if not local_rule(rule)]
    result = []
    for rule in rules:
        if rule.get("inboundTag") or rule.get("ip") or not rule.get("domain"):
            continue
        outbound = rule.get("outboundTag")
        action = "direct" if outbound == "direct" else "block" if outbound in ("block", "bez-block") else "proxy"
        suffix = [name[7:] for name in rule["domain"] if name.startswith("domain:")]
        exact = [name[5:] for name in rule["domain"] if name.startswith("full:")]
        if suffix or exact:
            result.append([action, suffix, exact])
    result.append(["proxy", [], seed_domains])
    return result


def bez_smart_dns_config(policy, cache_path, resolver_port, socks_port=28108):
    if type(resolver_port) is not int or not 1 <= resolver_port <= 65535:
        raise ValueError("invalid Smart DNS listener")
    if type(socks_port) is not int or not 1024 <= socks_port <= 65535 or socks_port == resolver_port:
        raise ValueError("invalid Smart DNS SOCKS port")
    rules = [{"domain": [PROBE], "query_type": ["A"], "action": "predefined",
              "answer": [PROBE + ". 30 IN A " + LOCAL]}]
    if not isinstance(policy, list) or len(policy) > 4096:
        raise ValueError("invalid Smart DNS rules")
    for action, suffixes, names in policy:
        if not isinstance(suffixes, list) or not isinstance(names, list):
            raise ValueError("invalid Smart DNS domains")
        for name in suffixes + names:
            if not isinstance(name, str) or len(name) > 253 or not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*", name):
                raise ValueError("invalid Smart DNS domain")
        match = {}
        if suffixes:
            match["domain_suffix"] = suffixes
        if names:
            match["domain"] = names
        if not match:
            continue
        if action == "proxy":
            rules.append({"domain": sorted(set(names + suffixes)), "query_type": ["A"], "action": "predefined",
                          "answer": ["*. 5 IN A " + SITE_IP]})
            if suffixes:
                rules.append({"domain_suffix": suffixes, "query_type": ["A"], "action": "route",
                              "server": "virtual", "rewrite_ttl": 5})
            rules.append({**match, "query_type": ["AAAA", "HTTPS", "SVCB"], "action": "predefined"})
        elif action == "direct":
            rules.append({**match, "action": "route", "server": "upstream"})
        elif action == "block":
            rules.append({**match, "action": "predefined", "rcode": "NXDOMAIN"})
        else:
            raise ValueError("invalid Smart DNS rule action")
    exact, suffix = {}, {}
    for index, (action, suffixes, names) in enumerate(policy):
        for name in names:
            exact.setdefault(name, (index, action))
        for name in suffixes:
            suffix.setdefault(name, (index, action))
    sites = []
    for name in sorted(exact.keys() | suffix.keys()):
        labels = name.split(".")
        matches = [suffix[key] for i in range(len(labels)) if (key := ".".join(labels[i:])) in suffix]
        if name in exact:
            matches.append(exact[name])
        if min(matches)[1] == "proxy" and not re.fullmatch(r"[0-9.]+", name):
            sites.append({"inbound": ["sites"], "domain": [name], "action": "route-options", "override_address": name})
    # The virtual DNS answer identifies the original public hostname. No HTTP service listens on it.
    # Resolve that hostname once, reject non-public results, then send the vetted IP via Xray SOCKS.
    non_public = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                  "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
                  "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"]
    return {
        "log": {"level": "warn"},
        "experimental": {"cache_file": {"enabled": True, "path": str(cache_path), "store_fakeip": True}},
        "dns": {"servers": [{"type": "https", "tag": "upstream", "server": "${BEZ_DNS_UPSTREAM_IP}",
                             "tls": {"server_name": "${BEZ_DNS_UPSTREAM_HOST}"}},
                            {"type": "fakeip", "tag": "virtual", "inet4_range": VIRTUAL_NET}],
                "rules": rules, "final": "upstream", "independent_cache": True},
        "inbounds": [{"type": "direct", "tag": "dns", "listen": LOCAL, "listen_port": resolver_port},
                     {"type": "tun", "tag": "sites", "address": ["172.31.255.249/30"],
                      "auto_route": True, "route_address": [SITE_IP + "/32", VIRTUAL_NET], "stack": "system"}],
        "outbounds": [{"type": "direct", "tag": "direct"},
                      {"type": "socks", "tag": "xray", "server": LOCAL, "server_port": socks_port}],
        "route": {"final": "direct", "auto_detect_interface": True, "default_domain_resolver": "upstream",
                  "rules": [{"inbound": ["dns"], "action": "hijack-dns"},
                            {"inbound": ["sites"], "ip_cidr": [SITE_IP + "/32"], "action": "sniff", "sniffer": ["tls", "http"]},
                            *sites,
                            {"inbound": ["sites"], "action": "resolve", "server": "upstream", "strategy": "ipv4_only"},
                            {"inbound": ["sites"], "ip_cidr": non_public, "action": "reject"},
                            {"inbound": ["sites"], "network": "tcp", "port": [80, 443],
                             "ip_cidr": ["0.0.0.0/0"], "action": "route", "outbound": "xray"},
                            {"inbound": ["sites"], "action": "reject"}]},
    }

`;

/** Build-only CLI: consumes routing rules or precompiled policy locally; never modifies network settings. */
export const bezSmartDnsCompilerPython = bezSmartDnsCorePython + String.raw`
if __name__ == "__main__":
    import sys
    import argparse
    parser = argparse.ArgumentParser(description="Compile Bez Smart DNS configuration")
    parser.add_argument("--platform", choices=["macos", "windows"], required=True)
    parser.add_argument("--cache", required=True)
    parser.add_argument("--socks-port", type=int, default=28108)
    args = parser.parse_args()
    raw = sys.stdin.buffer.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("Smart DNS input too large")
    payload = json.loads(raw)
    rules = payload["rules"] if "rules" in payload else bez_smart_dns_rules(payload["base"], payload.get("runtime"), payload.get("seedDomains", []))
    result = bez_smart_dns_config(rules, args.cache, ${JSON.stringify(BEZ_SMART_DNS_PORTS)}[args.platform], args.socks_port)
    if args.platform == "windows":
        result["inbounds"].insert(1, {"type": "direct", "tag": "dns6", "listen": "::1", "listen_port": 53})
        result["inbounds"][-1]["interface_name"] = "Bez Smart DNS"
        result["route"]["rules"][0]["inbound"].append("dns6")
        # Windows assigns its TUN a DNS address inside the connected TUN subnet.
        result["route"]["rules"].insert(1, {"inbound": ["sites"], "port": [53], "action": "hijack-dns"})
    print(json.dumps(result))
`;
