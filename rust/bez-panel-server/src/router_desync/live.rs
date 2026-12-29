use super::*;
use std::process::Stdio;

pub(super) async fn exec(cmd: &str, input: &str, secs: u64) -> Result<String, String> {
    let host = std::env::var("VPN_PANEL_ROUTER_HOST")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "router".into());
    let task = async {
        let mut child = tokio::process::Command::new("ssh")
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", &host, cmd])
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(input.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
        }
        let out = child.wait_with_output().await.map_err(|e| e.to_string())?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() {
            Ok(stdout)
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            Err(if !stderr.trim().is_empty() {
                stderr.trim().into()
            } else if !stdout.trim().is_empty() {
                stdout.trim().into()
            } else {
                format!("exit {}", out.status.code().unwrap_or(1))
            })
        }
    };
    tokio::time::timeout(Duration::from_secs(secs), task)
        .await
        .map_err(|_| "router SSH timed out".to_string())?
}
async fn read(cmd: &str) -> String {
    exec(cmd, "", 20).await.unwrap_or_default()
}
pub(super) fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
pub(super) async fn cat(file: &str) -> String {
    read(&format!("cat {} 2>/dev/null || true", quote(file))).await
}
pub(super) fn entries(s: &str) -> Vec<String> {
    let mut v = unique(
        s.lines()
            .map(str::trim)
            .filter(|s| !s.starts_with('#'))
            .map(str::to_owned),
    );
    v.sort();
    v
}
fn config(raw: &str) -> Value {
    let words = |key: &str| {
        unique(
            raw.split_whitespace()
                .filter_map(|s| {
                    if key.starts_with("--") {
                        s.split_once(key).map(|(_, value)| value)
                    } else {
                        s.strip_prefix(key)
                    }
                })
                .map(|s| s.split(['\'', '"']).next().unwrap_or_default().into()),
        )
    };
    json!({"ipsetFiles":words("--ipset="),"hostlistFiles":words("--hostlist="),"modeFilter":words("MODE_FILTER=").first(),"ipsetHook":words("IPSET_HOOK=").first()})
}
fn name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
fn list_path(raw: &str, dir: &str) -> Option<String> {
    let path = [
        "${IPSET_DIR}",
        "$IPSET_DIR",
        "${DIR}",
        "$DIR",
        "$(dirname \"$0\")",
    ]
    .iter()
    .fold(raw.trim().to_owned(), |v, k| v.replace(k, dir));
    if path.contains('*')
        || !path.contains('/')
        || ![".lst", ".list", ".txt"]
            .iter()
            .any(|e| path.to_lowercase().ends_with(e))
    {
        return None;
    }
    let mut normalized = PathBuf::new();
    for part in Path::new(&path).components() {
        if part == std::path::Component::ParentDir {
            normalized.pop();
        } else {
            normalized.push(part)
        }
    }
    Some(normalized.display().to_string())
}
pub(super) fn dir(file: &str) -> &str {
    Path::new(file)
        .parent()
        .and_then(Path::to_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(".")
}
fn hook(raw: &str, folder: &str) -> (Vec<String>, String) {
    let files = unique(
        raw.match_indices("cat")
            .filter(|(i, _)| !raw[..*i].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
            .map(|(i, _)| &raw[i + 3..])
            .filter(|s| s.starts_with(char::is_whitespace))
            .filter_map(|s| {
                let s = s.trim_start().strip_prefix(['"', '\''])?;
                list_path(s.split(['"', '\'']).next()?, folder)
            }),
    );
    let set = raw
        .split("\"$1\"")
        .skip(1)
        .find_map(|s| {
            s.trim_start()
                .strip_prefix('=')?
                .trim_start()
                .strip_prefix('"')?
                .split('"')
                .next()
                .filter(|s| name(s))
        })
        .unwrap_or("zapret");
    (files, set.into())
}
async fn resolver(folder: &str, files: &[String]) -> (Option<String>, Vec<String>) {
    let d = quote(folder);
    let listing = read(&format!(
        "ls -1 {d} 2>/dev/null || ls {d} 2>/dev/null || true"
    ))
    .await;
    let mut candidates: Vec<_> = listing
        .lines()
        .map(str::trim)
        .filter(|s| s.starts_with("resolve") && s.ends_with(".sh"))
        .collect();
    candidates.sort();
    for candidate in &candidates {
        let script = format!("{folder}/{candidate}");
        let outputs = unique(cat(&script).await.lines().filter_map(|line| {
            let (k, v) = line.trim().split_once('=')?;
            if !name(k) {
                return None;
            }
            list_path(v.trim_matches(['"', '\'']), folder)
        }));
        if candidates.len() == 1 || outputs.iter().any(|v| files.contains(v)) {
            return (Some(script), outputs);
        }
    }
    (None, vec![])
}
pub(super) async fn plan() -> Result<Value, String> {
    let cfg = config(&exec("cat /opt/zapret/config 2>/dev/null || true", "", 20).await?);
    let script = text(&cfg["ipsetHook"]);
    let (files, set) = if script.is_empty() {
        (vec![], "zapret".into())
    } else {
        hook(&cat(script).await, dir(script))
    };
    let (resolver, outputs) = if script.is_empty() {
        (None, vec![])
    } else {
        resolver(dir(script), &files).await
    };
    let kernel=read("sh -c 'ZAPRET_BASE=/opt/zapret; . /opt/zapret/ipset/def.sh >/dev/null 2>&1; printf %s \"$ZIPLIST_USER\"' 2>/dev/null || true").await;
    let tables = read("nft list tables inet 2>/dev/null || true").await;
    let names: Vec<_> = tables
        .lines()
        .filter_map(|s| s.trim().strip_prefix("inet ").map(str::trim))
        .filter(|s| name(s))
        .collect();
    let table = if names.len() == 1 { names[0] } else { "zapret" };
    let (mode, kind, rebuild, panel, owned) = if !files.is_empty() {
        let (owned, panel): (Vec<_>, Vec<_>) =
            files.iter().cloned().partition(|s| outputs.contains(s));
        ("hook", "kernel-ipset", "delete-table-restart", panel, owned)
    } else if cfg["ipsetFiles"][0].is_string() {
        (
            "userspace-ipset",
            "ipset",
            "nfqws-reload",
            vec![text(&cfg["ipsetFiles"][0]).into()],
            vec![],
        )
    } else if cfg["hostlistFiles"][0].is_string() {
        (
            "userspace-hostlist",
            "hostlist",
            "nfqws-reload",
            vec![text(&cfg["hostlistFiles"][0]).into()],
            vec![],
        )
    } else if cfg["modeFilter"] == "ipset" && kernel.trim().starts_with('/') {
        (
            "userspace-ipset",
            "kernel-ipset",
            "create-ipset",
            vec![kernel.trim().into()],
            vec![],
        )
    } else {
        ("unknown", "unknown", "none", vec![], vec![])
    };
    Ok(
        json!({"mode":mode,"hookFile":if matches!(mode,"hook"|"unknown"){cfg.get("ipsetHook")}else{None},"hookFiles":files,"panelFiles":panel,"resolverFiles":owned,"resolverScript":resolver.filter(|_|mode=="hook"),"rebuild":rebuild,"setName":set,"tableName":table,"listFile":panel.first().or(owned.first()).map(String::as_str).unwrap_or_default(),"listKind":kind}),
    )
}
fn section<'a>(head: &'a str, key: &str) -> &'a str {
    head.split_once(&format!("=={key}=="))
        .and_then(|(_, s)| s.split_once("\n=="))
        .map(|(s, _)| s.trim())
        .unwrap_or_default()
}
fn rule(nft: &str) -> Option<String> {
    ["queue", "@zapret"]
        .iter()
        .find_map(|k| {
            nft.lines()
                .find(|line| line.contains("daddr") && line.contains(k))
        })
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
}
async fn details(plan: &Value) -> (Value, Value) {
    if plan.is_null() {
        return (json!([]), Value::Null);
    }
    let mut files = vec![];
    let hooks = strings(&plan["hookFiles"]);
    for file in if hooks.is_empty() {
        strings(&plan["panelFiles"])
    } else {
        hooks
    } {
        let count = entries(&cat(&file).await).len();
        let mtime = read(&format!("date -r {} +%s 2>/dev/null || true", quote(&file)))
            .await
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0 && *n < 253402300800)
            .map(|s| SystemTime::UNIX_EPOCH + Duration::from_secs(s));
        files.push(json!({"file":file,"role":if strings(&plan["resolverFiles"]).contains(&file){"resolver"}else{"panel"},"count":count,"updatedAt":mtime.map(timestamp),"ageSeconds":mtime.map(|t|t.elapsed().unwrap_or_default().as_secs_f64().round() as u64)}));
    }
    let dump = read(&format!(
        "nft list set inet {} {} 2>/dev/null || true",
        text(&plan["tableName"]),
        text(&plan["setName"])
    ))
    .await;
    let entries = unique(
        dump.split_once("elements")
            .and_then(|(_, s)| s.split_once('{'))
            .and_then(|(_, s)| s.split_once('}'))
            .map(|(s, _)| s)
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_owned()),
    );
    (
        json!(files),
        if dump.contains("set ") {
            json!({"entries":entries,"name":plan["setName"],"count":entries.len()})
        } else {
            Value::Null
        },
    )
}
pub(super) async fn status() -> Value {
    let checked = now();
    let command="echo '==SERVICE=='; /etc/init.d/zapret status 2>&1 || true; echo '==PID=='; pidof nfqws 2>/dev/null || true; echo '==NFT=='; nft list table inet zapret 2>&1 || true; echo '==CONFIG=='; cat /opt/zapret/config 2>&1 || true; echo '==END=='";
    let head = match exec(command, "", 20).await {
        Ok(s) => s,
        Err(e) => {
            return json!({"reachable":false,"error":e.lines().next(),"checkedAt":checked,"serviceRunning":null,"serviceState":"unknown","nfqwsPid":null,"nftDestinationRule":null,"config":null,"plan":null,"runningListFile":null,"files":[],"set":null,"telegramIpsetMembers":[],"scope":null,"change":null,"job":null,"scopeConfig":null})
        }
    };
    let state = section(&head, "SERVICE")
        .lines()
        .next()
        .unwrap_or("unknown")
        .trim();
    let running = match state.to_lowercase().as_str() {
        "running" => Some(true),
        "not running" | "inactive" | "stopped" => Some(false),
        _ => None,
    };
    let pid = section(&head, "PID")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let list = if let Some(id) = pid
        .split_whitespace()
        .next()
        .filter(|s| s.parse::<u32>().is_ok())
    {
        read(&format!(
            "tr '\\0' ' ' < /proc/{id}/cmdline 2>/dev/null || true"
        ))
        .await
        .split_whitespace()
        .find_map(|s| {
            s.strip_prefix("--ipset=")
                .or_else(|| s.strip_prefix("--hostlist="))
        })
        .map(str::to_owned)
    } else {
        None
    };
    let plan = plan().await.unwrap_or_default();
    let (files, set) = details(&plan).await;
    let telegram = unique(
        read("ipset list telegram_v4 2>/dev/null || true")
            .await
            .lines()
            .map(str::trim)
            .filter(|s| {
                s.split_once('/').map_or(true, |(_, n)| {
                    !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
                }) && s
                    .split('/')
                    .next()
                    .unwrap_or_default()
                    .parse::<std::net::Ipv4Addr>()
                    .is_ok()
            })
            .map(str::to_owned),
    );
    let scope_state = load(file("STATE")).await.unwrap_or_default();
    let change = if !scope_state.is_null() && !set.is_null() {
        let old: std::collections::HashSet<_> =
            strings(&scope_state["setEntries"]).into_iter().collect();
        let new: std::collections::HashSet<_> = strings(&set["entries"]).into_iter().collect();
        json!({"added":new.difference(&old).count(),"removed":old.difference(&new).count()})
    } else {
        Value::Null
    };
    let v = json!({"checkedAt":checked,"reachable":true,"error":null,"serviceState":state,"serviceRunning":running,"nfqwsPid":(!pid.is_empty()).then_some(pid),"nftDestinationRule":rule(section(&head,"NFT")),"config":config(section(&head,"CONFIG")),"plan":plan,"runningListFile":list,"files":files,"set":set,"telegramIpsetMembers":telegram,"scope":scope_state,"change":change,"job":load(file("JOB")).await.ok(),"scopeConfig":scope().await.ok()});
    let _ = save("STATUS_CACHE", &v).await;
    v
}
pub(super) async fn disabled() -> bool {
    #[cfg(not(test))]
    let marker = "/etc/vpn-panel/router-desync-disabled";
    #[cfg(test)]
    let marker = "disabled";
    !matches!(fs::read(marker).await,Err(e) if e.kind()==std::io::ErrorKind::NotFound)
}
fn snapshot(s: &Value) -> Value {
    let f = &s["files"][0];
    json!({"serviceRunning":s["serviceRunning"],"nfqwsPid":s["nfqwsPid"],"listFile":f.get("file").unwrap_or(&s["plan"]["listFile"]),"listCount":f.get("count").unwrap_or(&s["set"]["count"]),"listUpdatedAt":f["updatedAt"],"setCount":s["set"]["count"]})
}
pub(super) async fn audit(
    actor: &str,
    action: &str,
    ok: bool,
    before: &Value,
    after: &Value,
    message: &str,
) -> std::io::Result<()> {
    let entry = json!({"ts":now(),"actor":actor,"action":action,"ok":ok,"before":snapshot(before),"after":snapshot(after),"message":message});
    let p = file("AUDIT_LOG");
    fs::create_dir_all(p.parent().unwrap()).await?;
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(p)
        .await?
        .write_all(format!("{entry}\n").as_bytes())
        .await?;
    println!(
        "router-desync {action} by {actor}: {} — {message}",
        if ok { "ok" } else { "failed" }
    );
    Ok(())
}
pub(super) async fn action(action: &str, actor: &str) -> std::io::Result<String> {
    let before = status().await;
    if action != "stop" && disabled().await {
        return Ok(format!(
            "zapret {action} failed: desync is disabled by the owner"
        ));
    }
    let command = if action == "reload" {
        "restart"
    } else {
        action
    };
    let prefix = if action == "start" {
        format!(
            "nft delete table inet {} 2>/dev/null; ",
            before["plan"]["tableName"].as_str().unwrap_or("zapret")
        )
    } else {
        String::new()
    };
    if let Err(e) = exec(
        &format!("{prefix}/etc/init.d/zapret {command} 2>&1 || true"),
        "",
        60,
    )
    .await
    {
        let message = e.lines().next().unwrap_or("router SSH failed");
        audit(actor, action, false, &before, &before, message).await?;
        return Ok(format!("zapret {action} failed: {message}"));
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let after = status().await;
    let message = format!(
        "zapret {command}: {}",
        if after["serviceRunning"] == true {
            "running"
        } else {
            "stopped"
        }
    );
    audit(actor, action, true, &before, &after, &message).await?;
    Ok(message)
}
