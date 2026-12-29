//! Panel-side LAN convergence. Only the plan knows which fields we own.
use super::dns;
use bez_panel_server::operator::{self, Lan};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, env, io, path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command};

const READ: &str = include_str!("converge-read.sh");
const APPLY: &str = include_str!("converge-apply.sh");
const FILE: &str = "/etc/vpn-panel-dnsmasq.d/smart-dns.conf";

struct Plan {
    commands: Vec<String>,
    redirects: Vec<String>,
    settings: Vec<&'static str>,
    policy: bool,
    upstream: String,
}

fn inspect(raw: &str, rules: &str, lan: &Lan) -> io::Result<Plan> {
    let invalid = || io::Error::other("incomplete router snapshot");
    let (state, files) = raw.split_once("---POLICY---\n").ok_or_else(invalid)?;
    let (policy, list) = files.split_once("\n---RULES---\n").ok_or_else(invalid)?;
    let current = state
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k, v.trim_matches('\'')))
        .collect::<BTreeMap<_, _>>();
    let get = |key: &str| current.get(key).copied().unwrap_or("");
    let upstream = get("server").trim().to_owned();
    if upstream.is_empty() {
        return Err(io::Error::other("missing router DNS pool"));
    }
    let managed = get("managed") == "1";
    let edge = lan.edge.to_string();
    let router = lan.router.to_string();
    let network = format!("{}/{}", lan.network.0, lan.network.1);
    let mut commands = vec![];
    let mut redirects = vec![];
    for (id, label, port) in [
        (
            "public_smart_edge_https",
            "public Smart Edge HTTPS alias",
            "443",
        ),
        ("transparent_https", "transparent Smart Edge HTTPS", "443"),
        ("haos_us_proxy", "HAOS US proxy", "3127"),
        ("haos_de_proxy", "HAOS DE proxy", "3128"),
    ] {
        let alias = id == "public_smart_edge_https";
        for back in [false, true] {
            if alias && back {
                continue;
            }
            let section = format!("vpn_panel_{id}{}", if back { "_return" } else { "" });
            let key = format!("firewall.{section}");
            let create = get(&key) != "redirect";
            if create {
                redirects.push(format!("redirect {section}"));
                commands.push(format!("uci set {key}=redirect"));
            }
            let name = format!(
                "VPN Panel {label}{}",
                if back { " return path" } else { "" }
            );
            let mut fields = vec![
                ("name", name.as_str()),
                ("family", "ipv4"),
                ("proto", "tcp"),
                ("dest", "lan"),
                ("src_dip", if alias { "203.0.113.1" } else { &router }),
            ];
            if back {
                fields.extend([("src_ip", network.as_str()), ("target", "SNAT")]);
            } else {
                fields.extend([
                    ("src", "lan"),
                    ("src_dport", port),
                    ("target", "DNAT"),
                    ("reflection", "0"),
                ]);
            }
            if !managed {
                fields.extend([("dest_ip", edge.as_str()), ("dest_port", port)]);
            }
            for (field, value) in fields {
                let path = format!("{key}.{field}");
                if create || get(&path) != value {
                    if !create {
                        redirects.push(format!("redirect {section}.{field}"));
                    }
                    // Values are constants or parsed IPv4 addresses, never snapshot text.
                    commands.push(format!("uci set {path}='{value}'"));
                }
            }
        }
    }
    let mut settings = vec![];
    if get("noresolv") != "1" {
        settings.push("noresolv");
    }
    if get("confdir") != "/etc/vpn-panel-dnsmasq.d" {
        settings.push("confdir");
    }
    if !get("dhcp_option")
        .split_whitespace()
        .filter(|o| o.starts_with("6,"))
        .eq([format!("6,{router}")])
    {
        settings.push("dhcp_option");
    }
    let expected = rules
        .lines()
        .map(|s| format!("rebind-domain-ok=/{s}/"))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Plan {
        commands,
        redirects,
        settings,
        policy: list.trim() != rules.trim() || policy.trim() != expected,
        upstream,
    })
}

fn transaction(plan: &Plan, raw: &str, rules: &str, lan: &Lan) -> String {
    let hash = |s: &str| hex::encode(Sha256::digest(s.as_bytes()));
    let flag = |b| if b { "yes" } else { "no" };
    let expected = hash(raw);
    let digest = hash(rules);
    let firewall = flag(!plan.commands.is_empty());
    let dns = flag(plan.policy || !plan.settings.is_empty());
    let settings = flag(!plan.settings.is_empty());
    let commands = plan.commands.join("\n");
    let router = lan.router;
    format!(
        "{READ}
expected={expected}
digest={digest}
firewall={firewall}
dns={dns}
settings={settings}
router={router}
repair_redirects() {{
    :
{commands}
}}
{APPLY}"
    )
}

async fn ssh(host: &str, script: &str, input: Option<&str>) -> io::Result<String> {
    let seconds = if input.is_some() { 120 } else { 20 };
    tokio::time::timeout(Duration::from_secs(seconds), async {
        let mut child = Command::new("ssh")
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "--",
                host,
                script,
            ])
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let mut stdin = child.stdin.take().unwrap();
        let send = async move {
            stdin
                .write_all(input.unwrap_or_default().as_bytes())
                .await?;
            stdin.shutdown().await
        };
        let (sent, out) = tokio::join!(send, child.wait_with_output());
        let out = out?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "router SSH failed: {}",
                out.status
            )));
        }
        sent?;
        String::from_utf8(out.stdout).map_err(io::Error::other)
    })
    .await?
}

pub(crate) async fn run() -> io::Result<()> {
    let args = env::args().skip(2).collect::<Vec<_>>();
    if args
        .iter()
        .any(|a| !matches!(a.as_str(), "--check" | "--json"))
    {
        return Err(io::Error::other("expected [--check] [--json]"));
    }
    let check = args.iter().any(|a| a == "--check");
    let json = args.iter().any(|a| a == "--json");
    let config = |key: &str, default: &str| {
        env::var(key)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default.into())
    };
    let path = config(
        "VPN_PANEL_SMART_DNS_POLICY",
        "/etc/vpn-panel/smart-dns-policy.json",
    );
    let host = config("VPN_PANEL_ROUTER_HOST", "router");
    let infra = operator::load()
        .await?
        .ok_or_else(|| io::Error::other("infrastructure configuration is missing"))?;
    let edge = config("VPN_PANEL_LAN_EDGE_HOST", "");
    let lan = &operator::lan(&infra, Some(edge.as_str()).filter(|s| !s.is_empty()))?;
    let domains = dns::read_policy(Path::new(&path))
        .await
        .map_err(|_| io::Error::other("invalid SmartDNS policy"))?
        .router_domains();
    let count = domains.len();
    let rules = domains.into_iter().collect::<Vec<_>>().join("\n") + "\n";
    let read = format!("{READ}\nsnapshot");
    let raw = ssh(&host, &read, None).await?;
    let plan = inspect(&raw, &rules, lan)?;
    let upstream = &plan.upstream;
    let mut changed = plan.redirects.clone();
    if plan.policy {
        changed.push(if check {
            format!("policy {count} domains")
        } else {
            format!("policy {FILE}")
        });
    }
    if !plan.settings.is_empty() {
        changed.push(format!("dns {}", plan.settings.join(",")));
    }
    if check {
        if json {
            println!("{}", json!({"ok":true,"domains":count,"pending":changed}));
        } else {
            println!(
                "domains: {count}\nupstream: {upstream}\npending: {}",
                if changed.is_empty() {
                    "nothing — the router matches the panel".into()
                } else {
                    changed.join(", ")
                }
            );
        }
        return Ok(());
    }
    if !changed.is_empty() {
        ssh(
            &host,
            &transaction(&plan, &raw, &rules, lan),
            Some(if plan.policy || !plan.settings.is_empty() {
                &rules
            } else {
                ""
            }),
        )
        .await?;
        let after = inspect(&ssh(&host, &read, None).await?, &rules, lan)?;
        if after.policy
            || !after.commands.is_empty()
            || !after.settings.is_empty()
            || after.upstream != *upstream
        {
            return Err(io::Error::other("router readback mismatch"));
        }
    }
    let message = if changed.is_empty() {
        "router already matched the panel".into()
    } else {
        format!("repaired: {}", changed.join(", "))
    };
    let steps = [
        if plan.commands.is_empty() {
            "firewall: already in the wanted state"
        } else {
            "firewall: reloaded fw4"
        },
        if plan.policy || !plan.settings.is_empty() {
            "dns: restarted dnsmasq"
        } else {
            "dns: already current"
        },
    ];
    if json {
        println!(
            "{}",
            json!({"ok":true,"domains":count,"changed":changed,"steps":steps,"message":message,"policyFile":FILE,"upstream":upstream})
        );
    } else {
        println!("- {}\n- {}\ndomains: {count} | policy file: {FILE} | upstream: {upstream} | result: {message}",steps[0],steps[1]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_only_repairs_owned_fields() {
        let lan = &Lan {
            router: [10, 77, 0, 1].into(),
            network: ([10, 77, 0, 0].into(), 24),
            edge: [10, 77, 0, 12].into(),
        };
        let rules = "one.example\n";
        let snapshot = "managed=1\nserver=primary backup\nnoresolv=1\nconfdir=/etc/vpn-panel-dnsmasq.d\ndhcp_option=6,10.77.0.1 3,other\nfirewall.vpn_panel_transparent_https=redirect\nfirewall.vpn_panel_transparent_https.proto='tcp'\nfirewall.vpn_panel_transparent_https.dest_port='9443'\n---POLICY---\nrebind-domain-ok=/one.example/\n---RULES---\none.example";
        let plan = inspect(snapshot, rules, lan).unwrap();
        assert!(plan.settings.is_empty());
        assert!(!plan.policy);
        assert_eq!(
            plan.redirects.iter().filter(|s| !s.contains('.')).count(),
            6
        );
        let commands = plan.commands.join("\n");
        assert!(commands.contains("vpn_panel_transparent_https.src_dport='443'"));
        assert!(!commands.contains("vpn_panel_transparent_https.proto"));
        assert!(commands.contains("src_dip='10.77.0.1'"));
        assert!(commands.contains("src_ip='10.77.0.0/24'"));
        assert!(!commands.contains(".dest_ip="));
        assert!(!commands.contains(".dest_port="));
        assert!(inspect("server=primary", rules, lan).is_err());
    }
}
