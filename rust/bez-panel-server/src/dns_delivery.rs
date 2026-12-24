use super::{admin::*, *};
use axum::{extract::Request, http::header};
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tokio::sync::Mutex;

static WRITER: Mutex<()> = Mutex::const_new(());
static DELIVERY: Mutex<()> = Mutex::const_new(());
const BAD: StatusCode = StatusCode::BAD_REQUEST;
fn now() -> String {
    chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
fn enabled() -> bool {
    std::env::var_os("VPN_PANEL_HAOS_POLICY_SCRIPT").is_some()
        && std::env::var("VPN_PANEL_HAOS_POLICY_SYNC").as_deref() != Ok("0")
}
fn atomic(path: &Path, doc: &Value) -> io::Result<()> {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}.tmp", rand::random::<u64>()));
    let temp = PathBuf::from(name);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        serde_json::to_writer(&mut file, doc)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
    }
    result
}
pub(in crate::sessions) async fn save(path: PathBuf, doc: Value) -> Result<(), StatusCode> {
    tokio::task::spawn_blocking(move || atomic(&path, &doc))
        .await
        .map_err(|_| UNAVAILABLE)?
        .map_err(|_| UNAVAILABLE)
}
pub(in crate::sessions) async fn lock(path: PathBuf) -> Result<File, StatusCode> {
    tokio::task::spawn_blocking(move || -> io::Result<File> {
        let mut name = path.into_os_string();
        name.push(".lock");
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(name)?;
        // The parent keeps the same open file description until the save completes.
        if !Command::new("flock")
            .args(["-x", "-w", "10", "0"])
            .stdin(file.try_clone()?)
            .status()?
            .success()
        {
            return Err(io::Error::other("policy lock unavailable"));
        }
        Ok(file)
    })
    .await
    .map_err(|_| UNAVAILABLE)?
    .map_err(|_| UNAVAILABLE)
}
fn receipt(output: &str, revision: &str) -> Option<Value> {
    let row = output
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("POLICY_RECEIPT "))?;
    let doc: Value = serde_json::from_str(row).ok()?;
    if doc["revision"] != revision
        || !["haos", "standby"]
            .iter()
            .all(|k| doc["targets"][*k]["appliedPolicyRevision"] == revision)
    {
        return None;
    }
    let ack = json!({"appliedPolicyRevision":revision});
    Some(json!({"haos":ack,"standby":ack}))
}
fn apply(script: PathBuf, revision: &str) -> Option<Value> {
    let result = Command::new("timeout")
        .args(["-k", "5s", "120s", "bash"])
        .arg(script)
        .arg("--apply-policy")
        .env("VPN_PANEL_EXPECTED_POLICY_REVISION", revision)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !result.status.success() || result.stdout.len() > 1024 * 1024 {
        return None;
    }
    receipt(std::str::from_utf8(&result.stdout).ok()?, revision)
}
async fn deliver(s: Store) -> Result<(), StatusCode> {
    let _worker = DELIVERY.lock().await;
    loop {
        let guard = WRITER.lock().await;
        let p = read_policy(&s.policy).await?;
        let path = status_path(&s);
        let mut job: Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.map_err(|_| UNAVAILABLE)?)
                .map_err(|_| UNAVAILABLE)?;
        if job["state"] != "pending" {
            return Ok(());
        }
        job["desiredRevision"] = json!(p.revision);
        job["state"] = json!("applying");
        job["updatedAt"] = json!(now());
        save(path.clone(), job.clone()).await?;
        drop(guard);
        let script = std::env::var_os("VPN_PANEL_HAOS_POLICY_SCRIPT").ok_or(UNAVAILABLE)?;
        let revision = p.revision.clone();
        let result = tokio::task::spawn_blocking(move || apply(script.into(), &revision))
            .await
            .map_err(|_| UNAVAILABLE)?;
        let _guard = WRITER.lock().await;
        let current = read_policy(&s.policy).await?;
        let latest: Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.map_err(|_| UNAVAILABLE)?)
                .map_err(|_| UNAVAILABLE)?;
        if latest["state"] == "pending" {
            continue;
        }
        if current.revision != p.revision {
            save(path, status(&current.revision, &now(), false, None)).await?;
            continue;
        }
        let time = now();
        job["updatedAt"] = json!(time);
        if let Some(targets) = result {
            job["state"] = json!("applied");
            job["appliedAt"] = json!(time);
            job["targets"] = targets;
        } else {
            job["state"] = json!("failed");
            job["error"] =
                json!("Policy deployment failed; inspect the deployment log on the control plane.");
        }
        return save(path, job).await;
    }
}
async fn enqueue(s: &Store, revision: &str) -> Result<(), StatusCode> {
    save(status_path(s), status(revision, &now(), false, None)).await?;
    let store = s.clone();
    tokio::spawn(async move {
        if deliver(store).await.is_err() {
            eprintln!("Smart DNS policy delivery unavailable")
        }
    });
    Ok(())
}
pub(in crate::sessions) async fn resume(s: &Store) -> io::Result<()> {
    if !enabled() {
        return Ok(());
    }
    let data = match tokio::fs::read(status_path(s)).await {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let p = read_policy(&s.policy)
        .await
        .map_err(|_| io::Error::other("invalid policy"))?;
    if status(
        &p.revision,
        &now(),
        false,
        serde_json::from_slice(&data).ok(),
    )["state"]
        != "applied"
    {
        enqueue(s, &p.revision)
            .await
            .map_err(|_| io::Error::other("cannot resume DNS delivery"))?
    }
    Ok(())
}
fn edit(p: &Policy, v: &Value, quick: bool) -> Result<(Policy, String), StatusCode> {
    if !quick {
        let rules: Vec<RoutingRule> =
            serde_json::from_str(v["rules"].as_str().ok_or(BAD)?).map_err(|_| BAD)?;
        return Ok((
            normalize(json!({"rules":rules})).map_err(|_| BAD)?,
            "/admin/smart-dns".into(),
        ));
    }
    let input = v["input"].as_str().ok_or(BAD)?;
    let name = host(input).ok_or(BAD)?;
    let (target, conditions) = match v["mode"].as_str() {
        Some("smart-dns") => ("vpn2", vec!["internalDns", "vpn"]),
        Some("vpn") => ("vpn2", vec!["externalDns", "internalDns", "vpn"]),
        Some("direct") => ("direct", vec!["externalDns", "internalDns", "vpn"]),
        _ => return Err(BAD),
    };
    let id = format!("quick:vpn:{name}");
    let mut rules = p
        .rules
        .iter()
        .filter(|r| r.id != id)
        .map(|r| json!(r))
        .collect::<Vec<_>>();
    rules.push(
        json!({"id":id,"text":name,"match":"exact","through":[target],"conditions":conditions}),
    );
    let updated = normalize(json!({"rules":rules})).map_err(|_| BAD)?;
    if !updated.rules.iter().any(|r| {
        r.id == id
            && json!(r.through) == json!([target])
            && json!(r.conditions) == json!(conditions)
    }) {
        return Err(StatusCode::CONFLICT);
    }
    Ok((
        updated,
        format!(
            "/admin/smart-dns?check={}#smart-dns-check",
            bez_panel_server::subscription_hysteria2::encoded(input, false)
        ),
    ))
}
pub(in crate::sessions) async fn write(
    State(s): State<Store>,
    req: Request,
) -> Result<Response, StatusCode> {
    let quick = req.uri().path().ends_with("/quick-vpn-route");
    let apply = req.uri().path().ends_with("/apply");
    let body = super::super::accounts::fields(req).await?;
    let revision = body["revision"]
        .as_str()
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .ok_or(BAD)?;
    if !enabled() && std::env::var("VPN_PANEL_HAOS_POLICY_SYNC").as_deref() != Ok("0") {
        return Err(UNAVAILABLE);
    }
    let _guard = WRITER.lock().await;
    let path = match tokio::fs::canonicalize(&*s.policy).await {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => (*s.policy).clone(),
        Err(_) => return Err(UNAVAILABLE),
    };
    let _lock = lock(path.clone()).await?;
    let p = read_policy(&path).await?;
    if p.revision != revision {
        return Ok((StatusCode::CONFLICT,Json(json!({"error":"The routing policy changed since this page was loaded. Reload it before saving."}))).into_response());
    }
    let (revision, location) = if apply {
        (p.revision, "/admin/smart-dns#policy-delivery".into())
    } else {
        let (mut updated, location) = edit(&p, &body, quick)?;
        updated.updated = Some(now());
        save(path, document(&updated)?).await?;
        (updated.revision, location)
    };
    if enabled() {
        enqueue(&s, &revision).await?
    }
    Ok((
        if apply || quick {
            StatusCode::SEE_OTHER
        } else {
            StatusCode::FOUND
        },
        [(header::LOCATION, location)],
    )
        .into_response())
}
