//! Looking for a new version and taking it, and what the page says about that.
use super::*;

pub(super) fn update_enabled() -> Result<bool> {
    let path = native_cli::state_dir()?.join("auto-update");
    Ok(
        match read_small(&path, 1024).map(|v| String::from_utf8_lossy(&v).into_owned()) {
            Ok(s) => s.lines().any(|l| l == "enabled=1"),
            Err(_) if !path.exists() => false,
            Err(e) => return Err(e),
        },
    )
}
pub fn update_status() -> Result<Value> {
    let root = native_cli::state_dir()?;
    let mut status = match read_small(&root.join("cli-update-status.json"), 16 * 1024) {
        Ok(bytes) if bytes.len() <= 16 * 1024 => {
            serde_json::from_slice::<Value>(&bytes).unwrap_or(json!({}))
        }
        _ => json!({}),
    };
    if !status.is_object() {
        status = json!({});
    }
    // A worker can still execute the previous immutable binary immediately
    // after a successful activation. Report the accepted store, not that image.
    let installed = runtime_update::current_manifest(&runtime_root()?)?;
    status["currentVersion"] = json!(installed
        .as_ref()
        .map_or(env!("BEZ_RELEASE_VERSION"), |m| m.version.as_str()));
    status["sourceCommit"] = json!(installed
        .as_ref()
        .map_or(env!("BEZ_SOURCE_COMMIT"), |m| m.source_commit.as_str()));
    refresh_update_available(&mut status);
    status["autoUpdateEnabled"] = json!(update_enabled()?);
    if status.get("state").is_none() {
        status["state"] = json!("idle");
    }
    #[cfg(target_os = "macos")]
    {
        let path = root.join("runtime-consumer-status.json");
        match read_small(&path, 16 * 1024) {
            Ok(bytes) => {
                merge_runtime_consumer_status(&mut status, &serde_json::from_slice(&bytes)?)?
            }
            Err(_) if !path.exists() => (),
            Err(error) => return Err(error),
        }
    }
    Ok(status)
}
#[cfg(any(target_os = "macos", test))]
pub(super) fn merge_runtime_consumer_status(status: &mut Value, consumers: &Value) -> Result<()> {
    if consumers["schema"] != "bez.runtime.consumers.v1" {
        return Err("invalid runtime consumer receipt".into());
    }
    if consumers["sourceCommit"] != status["sourceCommit"] {
        return Ok(());
    }
    status["consumerState"] = consumers["state"].clone();
    match consumers["state"].as_str() {
        Some("ready") => (),
        Some("pending") => {
            if status["state"] != "error" {
                status["state"] = json!("updating");
            }
        }
        Some("error" | "paused") => {
            status["state"] = json!("error");
            status["error"] = json!(consumers["error"]
                .as_str()
                .ok_or("consumer failure receipt has no reason")?);
        }
        _ => return Err("invalid runtime consumer receipt state".into()),
    }
    Ok(())
}
pub(super) fn release_update_available(
    current_version: &str,
    current_source: &str,
    latest_version: &str,
    latest_source: &str,
) -> bool {
    let (Ok(current), Ok(latest)) = (
        bez_platform::persistence::Version::parse(current_version),
        bez_platform::persistence::Version::parse(latest_version),
    ) else {
        return false;
    };
    !current_source.is_empty()
        && !latest_source.is_empty()
        && latest_source != current_source
        && latest >= current
}
pub(super) fn refresh_update_available(status: &mut Value) {
    let available = match (
        status["currentVersion"].as_str(),
        status["sourceCommit"].as_str(),
        status["latestVersion"].as_str(),
        status["latestSourceCommit"].as_str(),
    ) {
        (
            Some(current_version),
            Some(current_source),
            Some(latest_version),
            Some(latest_source),
        ) => release_update_available(
            current_version,
            current_source,
            latest_version,
            latest_source,
        ),
        _ => false,
    };
    status["updateAvailable"] = json!(available);
}
pub(super) fn utc_timestamp(seconds: u64) -> String {
    // Gregorian civil date from Unix days; keeps update receipts portable.
    let days = (seconds / 86_400) as i64 + 719468;
    let era = days / 146097;
    let doe = days - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let month_part = (5 * doy + 2) / 153;
    let day = doy - (153 * month_part + 2) / 5 + 1;
    let month = month_part + if month_part < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    let time = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}
pub(super) fn set_release_status(status: &mut Value, latest: Option<&Manifest>) {
    status["latestVersion"] = json!(latest.map(|m| m.version.as_str()));
    status["latestSourceCommit"] = json!(latest.map(|m| m.source_commit.as_str()));
    refresh_update_available(status);
}
pub(super) fn save_update(
    state: &str,
    latest: Option<&Manifest>,
    error: Option<String>,
) -> Result<()> {
    let mut status = update_status()?;
    status["state"] = json!(state);
    set_release_status(&mut status, latest);
    status["workerPid"] = if matches!(state, "checking" | "updating") {
        json!(std::process::id())
    } else {
        Value::Null
    };
    status["error"] = json!(error);
    status["checkedAt"] = json!(utc_timestamp(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
    ));
    write_private(
        &native_cli::state_dir()?.join("cli-update-status.json"),
        &serde_json::to_vec(&status)?,
    )
}
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn complete_consumer_adoption(manifest: &Manifest, observed: &Value) -> Result<()> {
    let path = native_cli::state_dir()?.join("cli-update-status.json");
    let current: Value = serde_json::from_slice(&read_small(&path, 16 * 1024)?)?;
    if consumer_completion_matches(&current, observed, &manifest.source_commit) {
        save_update("updated", Some(manifest), None)?;
    }
    Ok(())
}
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(super) fn consumer_completion_matches(current: &Value, observed: &Value, source: &str) -> bool {
    current == observed
        && current["latestSourceCommit"].as_str() == Some(source)
        && matches!(current["state"].as_str(), Some("checking" | "updating"))
}
/// What is installed, or this very program where nothing is.
pub(super) fn installed_version(current: Option<&Manifest>) -> signed_update::Here<'_> {
    signed_update::Here {
        versions: [env!("BEZ_RELEASE_VERSION")]
            .into_iter()
            .chain(current.map(|manifest| manifest.version.as_str()))
            .collect(),
        commit: current.map_or(env!("BEZ_SOURCE_COMMIT"), |manifest| {
            &manifest.source_commit
        }),
    }
}
/// The version to take, if this client does not have it yet.
pub(super) fn look_for_update(
    current: Option<&Manifest>,
) -> Result<(Option<signed_update::Found>, bool)> {
    let here = installed_version(current);
    let found = signed_update::find(&here)?;
    let bin = engine_folder()?;
    let have = found.as_ref().map_or(true, |found| {
        found.release.commit == here.commit && signed_update::engine_is(&found.release, &bin)
    });
    Ok((found, !have))
}
pub(super) fn check_update() -> Result<String> {
    recover_pending_runtime()?;
    let installed = runtime_update::current_manifest(&runtime_root()?)?;
    save_update("checking", None, None)?;
    match look_for_update(installed.as_ref()) {
        Ok((found, available)) => {
            let manifest = found.map(|found| found.manifest());
            let state = if available { "available" } else { "checked" };
            save_update(state, manifest.as_ref(), None)?;
            Ok(match manifest.filter(|_| available) {
                Some(manifest) => format!(
                    "BezVPN: доступна версия {} ({})\n",
                    manifest.version,
                    &manifest.source_commit[..8]
                ),
                None => format!(
                    "BezVPN: установлена актуальная версия {}\n",
                    installed_version(installed.as_ref())
                        .versions
                        .last()
                        .unwrap_or(&"")
                ),
            })
        }
        Err(error) => {
            save_update("error", None, Some(error.to_string()))?;
            Err(error)
        }
    }
}
pub(super) fn upgrade() -> Result<String> {
    stop_latch()?;
    recover_pending_runtime()?;
    let refusal = read_package_refusal();
    save_update("checking", None, None)?;
    let mut latest = None;
    let result = (|| -> Result<String> {
        let current = runtime_update::current_manifest(&runtime_root()?)?;
        let (found, needed) = look_for_update(current.as_ref())?;
        latest = found.as_ref().map(|found| found.manifest());
        let (Some(found), Some(manifest)) = (found, latest.as_ref()) else {
            save_update("checked", None, None)?;
            return Ok("BezVPN: установлена актуальная версия\n".into());
        };
        if !needed {
            // The client is this version already, only the system part may not be.
            found.settle(|| Ok(String::new()))?;
            save_update("checked", Some(manifest), None)?;
            return Ok("BezVPN: установлена актуальная версия\n".into());
        }
        // The signed list already identifies both privileged helpers. Reject a
        // known macOS package change before downloading any binaries; the final
        // install compares the root programs themselves.
        precheck_privileged_runtime(manifest, &refusal)?;
        let expected = current.as_ref().map(|m| m.source_commit.as_str());
        let root = runtime_root()?;
        fs::create_dir_all(&root)?;
        let stage = root.join(format!(
            ".download-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
        ));
        fs::create_dir(&stage)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&stage, fs::Permissions::from_mode(0o700))?;
        }
        let attempt = (|| -> Result<String> {
            save_update("updating", Some(manifest), None)?;
            let engine = signed_update::gather(&found, &stage)?;
            let out = found.settle(|| install(&stage, expected, &engine))?;
            signed_update::forget_downloads();
            save_update("updated", Some(manifest), None)?;
            Ok(out)
        })();
        let _ = fs::remove_dir_all(stage);
        attempt
    })();
    if let Err(error) = &result {
        if let (Some(release), Some(refusal)) =
            (latest.as_ref(), error.downcast_ref::<PackageRefusal>())
        {
            let _ = remember_package_refusal(release, refusal);
        }
        if error.is::<native_cli::RuntimeBusy>() {
            let _ = save_update("queued", latest.as_ref(), None);
        } else {
            let _ = save_update("error", latest.as_ref(), Some(error.to_string()));
        }
    }
    result
}
