//! Target-local executor. Do not return process output: configs and Xray
//! diagnostics can contain credentials.
use super::{plan, Job, TargetConfig};
use plan::{Membership, Result};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs::{self, File, Metadata},
    io::{self, Write},
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
};
use tempfile::NamedTempFile;

fn execute(command: &OsStr, args: &[OsString], error: &'static str) -> Result<Vec<u8>> {
    let output = Command::new("timeout")
        .args(["--kill-after=2s", "15s"])
        .arg(command)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|_| error)?;
    if !output.status.success() {
        return Err(error);
    }
    Ok(output.stdout)
}

fn api(
    config: &TargetConfig,
    address: SocketAddr,
    verb: &str,
    extra: &[OsString],
) -> Result<Vec<u8>> {
    let mut args = vec![
        "api".into(),
        verb.into(),
        format!("--server={address}").into(),
    ];
    args.extend_from_slice(extra);
    execute(
        config.xray.as_os_str(),
        &args,
        "HandlerService request failed",
    )
}

fn read_users(config: &TargetConfig, address: SocketAddr, tag: &str) -> Result<Vec<Value>> {
    let bytes = api(
        config,
        address,
        "inbounduser",
        &[format!("-tag={tag}").into()],
    )?;
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid HandlerService response")?;
    let Some(map) = value.as_object() else {
        return Err("invalid HandlerService response");
    };
    match map.get("users") {
        None if map.is_empty() => Ok(vec![]),
        Some(Value::Array(users)) => users.iter().map(|user| {
            let account = &user["account"];
            if account["_TypedMessage_"] != "xray.proxy.vless.Account" || !account["id"].is_string() {
                return Err("invalid HandlerService user");
            }
            Ok(json!({"id":account["id"], "flow":account["flow"], "email":user["email"], "level":user["level"]}))
        }).collect(),
        _ => Err("invalid HandlerService response"),
    }
}

fn live_plan(
    config: &TargetConfig,
    address: SocketAddr,
    want: &Membership,
    owned: &BTreeSet<String>,
) -> Result<Vec<(String, plan::Delta)>> {
    want.iter()
        .map(|(tag, users)| {
            let changes = plan::delta(&read_users(config, address, tag)?, users, owned)?;
            Ok((tag.clone(), changes))
        })
        .collect()
}

fn apply_live(
    config: &TargetConfig,
    address: SocketAddr,
    plans: Vec<(String, plan::Delta)>,
) -> Result<()> {
    for (tag, changes) in plans {
        // Xray's CLI can return zero even when an RPC failed. The caller
        // reads back actual membership before claiming success.
        if !changes.remove.is_empty() {
            let args = [format!("-tag={tag}").into(), "--".into()]
                .into_iter()
                .chain(changes.remove.into_iter().map(OsString::from))
                .collect::<Vec<_>>();
            api(config, address, "rmu", &args)?;
        }
        if !changes.add.is_empty() {
            // adu builds the inbound but does not bind this placeholder port.
            let add = json!({"inbounds":[{"tag":tag,"protocol":"vless","port":1,
                "settings":{"decryption":"none","clients":changes.add}}]});
            let mut file = tempfile::Builder::new()
                .suffix(".json")
                .tempfile()
                .map_err(|_| "cannot stage HandlerService users")?;
            serde_json::to_writer(&mut file, &add)
                .map_err(|_| "cannot write HandlerService users")?;
            api(config, address, "adu", &[file.path().into()])?;
        }
    }
    Ok(())
}

fn sibling(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| "cannot sync config directory")
}

fn write_private(dir: &Path, bytes: &[u8]) -> Result<NamedTempFile> {
    let mut f = tempfile::Builder::new()
        .suffix(".json")
        .tempfile_in(dir)
        .map_err(|_| "cannot stage config")?;
    f.write_all(bytes)
        .and_then(|()| f.as_file().sync_all())
        .map_err(|_| "cannot write staged config")?;
    Ok(f)
}

fn promote(
    config: &TargetConfig,
    dir: &Path,
    old: &[u8],
    meta: &Metadata,
    new: &Value,
    restart: bool,
) -> Result<()> {
    let candidate = serde_json::to_vec_pretty(new).map_err(|_| "cannot encode candidate config")?;
    let pending = write_private(dir, &candidate)?;
    let owner = pending
        .as_file()
        .metadata()
        .map_err(|_| "cannot stat staged config")?;
    if (owner.uid(), owner.gid()) != (meta.uid(), meta.gid()) {
        std::os::unix::fs::chown(pending.path(), Some(meta.uid()), Some(meta.gid()))
            .map_err(|_| "cannot preserve config ownership")?;
    }
    pending
        .as_file()
        .set_permissions(fs::Permissions::from_mode(meta.mode() & 0o777))
        .map_err(|_| "cannot preserve config mode")?;
    pending
        .as_file()
        .sync_all()
        .map_err(|_| "cannot sync staged config")?;
    execute(
        config.xray.as_os_str(),
        &[
            "run".into(),
            "-test".into(),
            "-config".into(),
            pending.path().into(),
        ],
        "Xray rejected candidate config",
    )?;
    if fs::read(&config.path).map_err(|_| "cannot reread config")? != old {
        return Err("Xray config changed during reconciliation");
    }
    write_private(dir, old)?
        .persist(sibling(&config.path, ".clients.bak"))
        .map_err(|_| "cannot back up config")?;
    if restart {
        write_private(dir, b"restart required\n")?
            .persist(sibling(&config.path, ".clients.restart"))
            .map_err(|_| "cannot record pending restart")?;
    }
    sync_dir(dir)?;
    pending
        .persist(&config.path)
        .map_err(|_| "cannot promote config")?;
    sync_dir(dir)
}

pub(super) fn run(job: Job) -> Result<bool> {
    let config = &job.config;
    let dir = config
        .path
        .parent()
        .filter(|_| config.path.is_absolute())
        .ok_or("absolute config path required")?;
    let meta = fs::symlink_metadata(&config.path).map_err(|_| "cannot stat Xray config")?;
    if !meta.is_file() {
        return Err("Xray config must be a regular file");
    }
    let old = fs::read(&config.path).map_err(|_| "cannot read Xray config")?;
    let parsed: Value = serde_json::from_slice(&old).map_err(|_| "invalid Xray config")?;
    let has_api = parsed["api"]["services"]
        .as_array()
        .is_some_and(|s| s.iter().any(|n| n == "HandlerService"));
    let address = match (has_api, config.api) {
        (true, Some(addr)) if addr.ip().is_loopback() => Some(addr),
        (false, None) if !config.restart.is_empty() => None,
        _ => {
            return Err(
                "configure loopback HandlerService or explicit restart without HandlerService",
            )
        }
    };
    let next = plan::candidate(parsed.clone(), &job.want, &job.owned)?;
    let live = address
        .map(|addr| live_plan(config, addr, &job.want, &job.owned))
        .transpose()?;
    let file_changed = next != parsed;
    if file_changed {
        promote(config, dir, &old, &meta, &next, address.is_none())?;
    }

    if let Some((addr, changes)) = address.zip(live) {
        let changed = changes
            .iter()
            .any(|(_, d)| !d.add.is_empty() || !d.remove.is_empty());
        if changed {
            apply_live(config, addr, changes)?;
            if live_plan(config, addr, &job.want, &job.owned)?
                .iter()
                .any(|(_, d)| !d.add.is_empty() || !d.remove.is_empty())
            {
                return Err("HandlerService membership did not converge");
            }
        }
        return Ok(file_changed || changed);
    }

    let marker = sibling(&config.path, ".clients.restart");
    match fs::symlink_metadata(&marker) {
        Ok(_) => {
            execute(
                OsStr::new(&config.restart[0]),
                &config.restart[1..]
                    .iter()
                    .map(OsString::from)
                    .collect::<Vec<_>>(),
                "Xray restart failed",
            )?;
            fs::remove_file(&marker).map_err(|_| "cannot clear pending restart")?;
            sync_dir(dir)?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(file_changed),
        Err(_) => Err("cannot read pending restart"),
    }
}
