//! One reconciler for the scheduled fleet sync and the admin button.
mod plan;
mod worker;

use plan::{Membership, Result, Snapshot};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    io::{self, Read},
    net::SocketAddr,
    path::PathBuf,
    process::Stdio,
};
use tokio::{io::AsyncWriteExt, process::Command};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fleet {
    targets: BTreeMap<String, Box<serde_json::value::RawValue>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    remote: Option<Remote>,
    config: TargetConfig,
    inbounds: BTreeMap<String, plan::Inbound>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Remote {
    host: String,
    #[serde(default)]
    ssh_options: Vec<String>,
    worker: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TargetConfig {
    path: PathBuf,
    xray: PathBuf,
    api: Option<SocketAddr>,
    #[serde(default)]
    restart: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct Job {
    config: TargetConfig,
    want: Membership,
    owned: BTreeSet<String>,
}

pub async fn open_pool() -> Result<PgPool> {
    let url = env::var("BEZ_PANEL_DATABASE_URL")
        .or_else(|_| env::var("DATABASE_URL"))
        .map_err(|_| "missing panel database URL")?;
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .map_err(|_| "Xray sync database unavailable")
}

pub async fn worker_stdio() -> Result<()> {
    let mut bytes = vec![];
    io::stdin()
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read sync request")?;
    let job = serde_json::from_slice(&bytes).map_err(|_| "invalid sync request")?;
    println!(
        "{}",
        if apply_local(job).await? {
            "updated"
        } else {
            "unchanged"
        }
    );
    Ok(())
}

pub fn configured() -> bool {
    env::var_os("VPN_PANEL_XRAY_SYNC_CONFIG").is_some()
}

// Only deserialize and validate inventory entries that this operation can use.
fn selected_targets(bytes: &[u8], only: Option<&str>) -> Result<Vec<(usize, Target)>> {
    let fleet: Fleet = serde_json::from_slice(bytes).map_err(|_| "invalid Xray sync inventory")?;
    if fleet.targets.is_empty() || only.is_some_and(|id| !fleet.targets.contains_key(id)) {
        return Err("Xray sync target not configured");
    }
    fleet
        .targets
        .into_iter()
        .enumerate()
        .filter(|(_, (id, _))| only.is_none_or(|only| only == id))
        .map(|(index, (_, raw))| {
            let target: Target =
                serde_json::from_str(raw.get()).map_err(|_| "invalid Xray sync inventory")?;
            if target.inbounds.is_empty()
                || target.inbounds.iter().any(|(tag, rule)| {
                    tag.is_empty() || rule.endpoints.is_empty() || rule.endpoints.contains("")
                })
                || !target.config.path.is_absolute()
                || !target.config.xray.is_absolute()
                || target
                    .remote
                    .as_ref()
                    .is_some_and(|r| r.host.is_empty() || !r.worker.starts_with('/'))
            {
                return Err("invalid Xray sync target");
            }
            Ok((index + 1, target))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targeted_sync_validates_only_the_requested_entry() {
        let good = serde_json::json!({
            "config": {"path": "/xray/config.json", "xray": "/bin/xray"},
            "inbounds": {"test": {"endpoints": ["test"]}}
        });
        for bad in [
            serde_json::json!(false),
            serde_json::json!({
                "config": {"path": "relative.json", "xray": "/bin/xray"},
                "inbounds": {}
            }),
        ] {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "targets": {"bad": bad, "good": good}
            }))
            .unwrap();
            assert!(selected_targets(&bytes, None).is_err());
            assert!(selected_targets(&bytes, Some("bad")).is_err());
            assert_eq!(
                selected_targets(&bytes, Some("missing")).err(),
                Some("Xray sync target not configured")
            );
            let selected = selected_targets(&bytes, Some("good")).unwrap();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].0, 2);
        }
    }
}

pub async fn reconcile(db: &PgPool, only: Option<&str>, apply: bool) -> Result<()> {
    let path =
        env::var_os("VPN_PANEL_XRAY_SYNC_CONFIG").ok_or("Xray sync inventory not configured")?;
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|_| "cannot read Xray sync inventory")?;
    let targets = selected_targets(&bytes, only)?;

    // One writer per fleet, including HTTP syncs. Read after acquiring the
    // lock so a delayed invocation never overwrites a newer membership snapshot.
    let mut tx = db
        .begin()
        .await
        .map_err(|_| "Xray sync database unavailable")?;
    let locked: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock(hashtext('bez-xray-client-sync')::bigint)",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| "cannot lock Xray sync")?;
    if !locked {
        return Err("Xray sync already running");
    }
    let snapshot = snapshot(&mut tx).await?;

    let mut failed = false;
    for (index, target) in targets {
        let want = plan::desired(&target.inbounds, &snapshot)?;
        if !apply {
            println!(
                "Xray target {index}: {} mapped inbounds; --apply to reconcile",
                want.len()
            );
            continue;
        }
        let job = Job {
            config: target.config,
            want,
            owned: snapshot.owned.clone(),
        };
        match execute(target.remote, job).await {
            Ok(receipt) => println!("Xray target {index}: {receipt}"),
            Err(error) => {
                eprintln!("Xray target {index}: {error}");
                failed = true;
            }
        }
    }
    tx.commit().await.map_err(|_| "cannot finish Xray sync")?;
    if failed {
        Err("Xray membership sync incomplete; retry scheduled")
    } else {
        Ok(())
    }
}

async fn snapshot(conn: &mut PgConnection) -> Result<Snapshot> {
    let data: serde_json::Value = sqlx::query_scalar(include_str!("xray_sync/snapshot.sql"))
        .fetch_one(conn)
        .await
        .map_err(|_| "cannot read Xray membership")?;
    serde_json::from_value(data).map_err(|_| "invalid Xray membership snapshot")
}

async fn apply_local(job: Job) -> Result<bool> {
    if !job.config.path.is_absolute() {
        return Err("absolute config path required");
    }
    let mut name = job.config.path.as_os_str().to_os_string();
    name.push(".clients");
    let lock = crate::private_json::lock(name.into())
        .await
        .map_err(|_| "cannot lock target Xray config")?;
    tokio::task::spawn_blocking(move || {
        let _lock = lock;
        worker::run(job)
    })
    .await
    .map_err(|_| "local Xray worker failed")?
}

async fn execute(remote: Option<Remote>, job: Job) -> Result<&'static str> {
    let Some(remote) = remote else {
        let changed = apply_local(job).await?;
        return Ok(if changed { "updated" } else { "unchanged" });
    };
    let bytes = serde_json::to_vec(&job).map_err(|_| "cannot encode Xray sync request")?;
    let command = format!("'{}' --worker", remote.worker.replace('\'', "'\\''"));
    let mut child = Command::new("timeout")
        .args([
            "--kill-after=5s",
            "120s",
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
        ])
        .args(remote.ssh_options)
        .args(["-o", "ConnectTimeout=5", "--", &remote.host, &command])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| "cannot start remote Xray worker")?;
    let sent = child
        .stdin
        .take()
        .ok_or("missing worker stdin")?
        .write_all(&bytes)
        .await;
    let output = child
        .wait_with_output()
        .await
        .map_err(|_| "remote Xray worker failed")?;
    if sent.is_err() || !output.status.success() {
        return Err("remote Xray worker failed");
    }
    match output.stdout.as_slice() {
        b"updated\n" => Ok("updated"),
        b"unchanged\n" => Ok("unchanged"),
        _ => Err("missing remote Xray worker receipt"),
    }
}
