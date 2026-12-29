use serde_json::{json, Value};
use sqlx::{Connection, PgConnection};
use std::{
    env, fs,
    io::Write,
    process::{Command, Stdio},
};

type SyncResult<T> = Result<T, &'static str>;

fn config(alias: &str, domain: &str, port: u16, users: &[Value]) -> Value {
    let cert = format!("/etc/letsencrypt/live/{domain}");
    let log = if alias == "vusa" {
        json!({"access":"none","error":"none","loglevel":"none","dnsLog":false})
    } else {
        json!({"loglevel":"warning"})
    };
    let mut direct = json!({"protocol":"freedom","tag":"direct"});
    if alias == "finland" {
        direct["settings"] = json!({"domainStrategy":"UseIPv4"});
    }
    json!({
    "log":log,
    "inbounds":[{
       "tag":"hy2","listen":"0.0.0.0","port":port,"protocol":"hysteria",
       "settings":{"version":2,"users":users},
       "streamSettings":{
          "network":"hysteria","security":"tls",
          "tlsSettings":{"alpn":["h3"],"certificates":[{
             "certificateFile":format!("{cert}/fullchain.pem"),
             "keyFile":format!("{cert}/privkey.pem")
          }]},
          "hysteriaSettings":{"version":2,"masquerade":{"type":"string","content":"OK","statusCode":200}}
       }
    }],
    "outbounds":[direct,{"protocol":"blackhole","tag":"block"}],
    "routing":{"rules":[{"type":"field","ip":["10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.168.0.0/16","::1/128","fc00::/7","fe80::/10"],"outboundTag":"block"}]}
    })
}

fn options(value: &Value) -> SyncResult<Vec<&str>> {
    match value {
        Value::Null => Ok(vec![]),
        Value::Array(items) => items
            .iter()
            .map(|v| v.as_str().ok_or("invalid sshOptions"))
            .collect(),
        _ => Err("invalid sshOptions"),
    }
}

// Only return fixed diagnostics. SSH and remote stderr can contain secrets.
fn failure(code: Option<i32>, stderr: &[u8]) -> &'static str {
    match code {
        Some(124) => "SSH timeout",
        Some(255)
            if String::from_utf8_lossy(stderr)
                .to_ascii_lowercase()
                .contains("timed out") =>
        {
            "SSH timeout"
        }
        Some(255) => "SSH failed",
        Some(65) => "candidate validation failed",
        _ => "deployment failed",
    }
}

fn deploy(ssh: &str, opts: &[&str], config: Value) -> SyncResult<&'static str> {
    let payload = json!({"config":config,"unit":include_str!("vpn-hysteria2.service")});
    let helper = include_str!("apply.py").replace('\'', "'\\''");
    let mut child = Command::new("timeout")
        .args([
            "30",
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
        ])
        .args(opts)
        // OpenSSH uses the first setting, so private per-host timeouts win.
        .args(["-o", "ConnectTimeout=5", "--", ssh])
        .env("LC_ALL", "C")
        .arg(format!("python3 -c '{helper}'"))
        .env_remove("DATABASE_URL")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "cannot launch SSH")?;
    let sent = child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes());
    let output = child.wait_with_output().map_err(|_| "SSH failed")?;
    if sent.is_err() || !output.status.success() {
        return Err(failure(output.status.code(), &output.stderr));
    }
    match output.stdout.as_slice() {
        b"updated\n" => Ok("updated"),
        b"unchanged\n" => Ok("unchanged"),
        _ => Err("missing deployment receipt"),
    }
}

fn sync(alias: &str, t: &Value, users: &[Value], apply: bool) -> SyncResult<()> {
    let Some(ssh) = t["ssh"].as_str().filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let port = match &t["transport"]["port"] {
        Value::Null => 24443,
        Value::String(s) => s.parse().map_err(|_| "invalid port")?,
        v => serde_json::from_value(v.clone()).map_err(|_| "invalid port")?,
    };
    if !apply {
        println!(
            "{alias}: candidate UDP{port}, {} enabled users; --apply to deploy",
            users.len()
        );
        return Ok(());
    }
    let domain = t["domain"].as_str().ok_or("missing domain")?;
    let receipt = deploy(
        ssh,
        &options(&t["sshOptions"])?,
        config(alias, domain, port, users),
    )?;
    println!("{alias}: {receipt}, users={}", users.len());
    Ok(())
}

async fn enabled_users() -> SyncResult<Vec<Value>> {
    let mut db =
        PgConnection::connect(&env::var("DATABASE_URL").map_err(|_| "missing DATABASE_URL")?)
            .await
            .map_err(|_| "database connection failed")?;
    let rows = sqlx::query_scalar::<_, String>(
        "select distinct c.xray_uuid::text as auth
 from vpn_clients c join accounts a on a.id=c.account_id
 where c.enabled and a.enabled order by auth",
    )
    .fetch_all(&mut db)
    .await
    .map_err(|_| "user query failed")?;
    if rows.is_empty() {
        return Err("refusing an empty user configuration");
    }
    Ok(rows.into_iter().map(|auth| json!({"auth":auth})).collect())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> SyncResult<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let apply = args.iter().any(|a| a == "--apply");
    let host = args.iter().find_map(|a| a.strip_prefix("--host="));
    if args
        .iter()
        .any(|a| a != "--apply" && !a.starts_with("--host="))
    {
        return Err("unknown option");
    }
    let fleet: serde_json::Map<String, Value> = serde_json::from_slice(
        &fs::read("deploy/vpn-fleet.json").map_err(|_| "cannot read fleet")?,
    )
    .map_err(|_| "invalid fleet")?;
    if host.is_some_and(|h| !fleet.contains_key(h)) {
        return Err("unknown host");
    }
    let users = enabled_users().await?;
    let failures = fleet
        .iter()
        .filter(|(alias, _)| host.map_or(true, |h| h == alias.as_str()))
        .filter_map(|(alias, target)| {
            sync(alias, target, &users, apply)
                .map_err(|e| eprintln!("{alias}: {e}"))
                .err()
        })
        .count();
    if failures > 0 {
        eprintln!("Hysteria sync failed on {failures} host(s)");
        return Err("incomplete sync");
    }
    Ok(())
}

#[test]
fn routes_come_only_from_private_options() {
    assert!(options(&Value::Null).unwrap().is_empty());
    assert!(options(&json!([])).unwrap().is_empty());
    assert!(options(&json!([1])).is_err());
    assert_eq!(
        options(&json!(["-J", "jump.invalid"])).unwrap(),
        ["-J", "jump.invalid"]
    );
}

#[test]
fn errors_are_classified_without_echoing_private_text() {
    assert_eq!(failure(Some(124), b""), "SSH timeout");
    assert_eq!(
        failure(Some(255), b"private: Connection timed out"),
        "SSH timeout"
    );
    assert_eq!(failure(Some(255), b"private"), "SSH failed");
    assert_eq!(failure(Some(65), b"private"), "candidate validation failed");
    assert_eq!(failure(Some(1), b"private"), "deployment failed");
}
