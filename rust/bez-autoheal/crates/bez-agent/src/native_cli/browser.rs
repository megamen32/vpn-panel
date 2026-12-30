//! Effects for browser recovery; policy decisions remain pure and testable.
use super::*;
use crate::browser_recovery::{
    browser_proxy_descriptor, eligibility, expected_manifest, managed_manifest,
    verified_browser_ingress, Action, BrowserIngress, BrowserProxy, Readiness, Reply, Status,
    HOST_NAME,
};
use bez_platform::policy::site_rules::{SiteHost, SiteRoute};

mod offer;
pub(super) mod site;
#[cfg(unix)]
mod voice;

fn readiness(
    root: &Path,
    browser_ingress: Option<&BrowserIngress>,
) -> Result<(Readiness, Option<BrowserProxy>)> {
    let policy = healing::state(root)?;
    let live = snapshot_at(root)?;
    let mut state = Readiness {
        supported: true,
        enabled: policy["enabled"] == true,
        stopped: check_stop().is_err(),
        smart: live["profile"] == "smart",
        connected: false,
    };
    let running = live["running"] == true;
    let connection = live["connection"].as_str().unwrap_or("unknown");
    let proxy = if state.supported
        && state.enabled
        && state.smart
        && !state.stopped
        && running
        && matches!(connection, "local" | "global" | "smart-dns" | "vpn")
    {
        let desktop = DesktopSnapshot::read(root)?;
        let config_path = root.join("config.json");
        let config_bytes = read_file(&config_path, MAX_FILE, false)?;
        let config: Value = serde_json::from_slice(&config_bytes)?;
        browser_proxy_descriptor(&config, desktop.http_port).filter(|_| {
            // A connectable port alone is not evidence that it belongs to BezVPN.
            // This readback pins the native generation and exact listening child.
            traffic::verified_browser_proxy_listener(root, desktop.http_port)
                && read_file(&config_path, MAX_FILE, false)
                    .is_ok_and(|current| current == config_bytes)
                && DesktopSnapshot::read(root).is_ok_and(|current| {
                    current.http_port == desktop.http_port && current.socks_listening
                })
        })
    } else {
        None
    };
    state.stopped |= check_stop().is_err();
    state.connected =
        verified_browser_ingress(running, connection, browser_ingress, proxy.as_ref());
    Ok((state, proxy))
}

fn readiness_reply(state: Readiness, status: Status, proxy: Option<BrowserProxy>) -> Reply {
    Reply::new(status)
        .with_readiness(
            state.supported && state.enabled && state.smart && !state.stopped,
            state.connected,
        )
        .with_browser_proxy(proxy)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protection {
    Allowed,
    Protected,
    Unknown,
}

/// A matching hard Direct/Block domain is never weakened by browser recovery.
/// Unknown domain selector languages fail closed; IP-only/default rows are not
/// hostname overrides and remain in the existing materializer's original order.
fn protected_host(config: &Value, host: &str, manual_direct: bool) -> Protection {
    if manual_direct {
        return Protection::Protected;
    }
    let Some(rules) = config["routing"]["rules"].as_array() else {
        return Protection::Unknown;
    };
    let mut unknown = false;
    for rule in rules {
        if !matches!(
            rule["outboundTag"].as_str(),
            Some("direct" | "block" | "bez-block")
        ) {
            continue;
        }
        let Some(selectors) = rule["domain"].as_array() else {
            continue;
        };
        for selector in selectors {
            let Some(selector) = selector.as_str() else {
                return Protection::Unknown;
            };
            let lower = selector.to_ascii_lowercase();
            let matched = if let Some(name) = lower.strip_prefix("full:") {
                host == name.trim_end_matches('.')
            } else if let Some(name) = lower.strip_prefix("domain:") {
                let name = name.trim_end_matches('.');
                host == name
                    || host
                        .strip_suffix(name)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            } else if !lower.contains(':') {
                // Bare Xray domain selectors are substring matches.
                host.contains(&lower)
            } else {
                unknown = true;
                false
            };
            if matched {
                return Protection::Protected;
            }
        }
    }
    if unknown {
        Protection::Unknown
    } else {
        Protection::Allowed
    }
}

fn host_protection(root: &Path, host: &str) -> Result<Protection> {
    let parsed = SiteHost::parse(host)?;
    let policy = configuration::merged_site_policy(root)?;
    let config: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    Ok(protected_host(
        &config,
        host,
        policy.sites.get(&parsed) == Some(&SiteRoute::Direct),
    ))
}

/// Whether a site may be moved to the VPN without asking: the repair is on,
/// the traffic goes by its rules, and nobody has decided about this site.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn may_repair(root: &Path, host: &str) -> Result<bool> {
    let (state, _) = readiness(root, None)?;
    Ok(eligibility(state) == Status::Ready && host_protection(root, host)? == Protection::Allowed)
}

pub(super) fn repair(
    root: &Path,
    host: &str,
    browser_ingress: Option<&BrowserIngress>,
    proof: healing::Proof,
) -> Result<Reply> {
    if check_stop().is_err() && !configuration::heal_transaction_pending(root) {
        return Ok(Reply::new(Status::Disabled).with_readiness(false, false));
    }
    let Some(_lock) = RuntimeLock::try_acquire(root)? else {
        return Ok(Reply::new(Status::Busy));
    };
    configuration::recover_heal_transaction(root, true)?;
    let (state, proxy) = readiness(root, browser_ingress)?;
    if eligibility(state) != Status::Ready {
        return Ok(readiness_reply(state, eligibility(state), proxy));
    }
    match host_protection(root, host)? {
        Protection::Protected => return Ok(readiness_reply(state, Status::Disabled, proxy)),
        Protection::Unknown => return Ok(readiness_reply(state, Status::Unsupported, proxy)),
        Protection::Allowed => {}
    }
    // Recheck STOP/live ingress after probes and before finalizing a receipt.
    let mut guard = || -> Result<()> {
        check_stop()?;
        let (current, _) = readiness(root, browser_ingress)?;
        if eligibility(current) != Status::Ready {
            return Err("browser recovery is no longer enabled and connected".into());
        }
        if host_protection(root, host)? != Protection::Allowed {
            return Err("browser recovery route is protected".into());
        }
        Ok(())
    };
    let result = healing::browser_test(root, host, proof, &mut guard);
    let (current, proxy) = readiness(root, browser_ingress)?;
    if eligibility(current) != Status::Ready {
        return Ok(readiness_reply(current, eligibility(current), proxy));
    }
    let reply = match result? {
        healing::RepairOutcome::Repaired { host, expires_at } => {
            Reply::repaired(host, expires_at, healing::stamp())
        }
        healing::RepairOutcome::DirectAvailable { .. } => Reply::new(Status::DirectAvailable),
        healing::RepairOutcome::ProxyFailed { .. } => Reply::new(Status::ProxyFailed),
    };
    Ok(reply.with_readiness(true, true).with_browser_proxy(proxy))
}

pub(super) fn request(action: &Action) -> Reply {
    if let Action::Hello {
        version,
        site_access,
    } = action
    {
        let heard = state_dir().and_then(|root| {
            browser_extension::heard(&root, version, *site_access, healing::stamp() * 1000)
        });
        return heard.map_or_else(
            |_| Reply::new(Status::Error),
            |()| Reply::hello(browser_extension::carried_version()),
        );
    }
    let result = (|| -> Result<Reply> {
        let root = state_dir()?;
        match action {
            #[cfg(unix)]
            Action::Voice(input) if cfg!(target_os = "macos") => voice::apply(&root, input),
            Action::Voice(_) => Ok(Reply::new(Status::Unsupported)),
            Action::Site { host, choice } => site::apply(&root, host, *choice),
            Action::Sites { hosts, choice } => site::apply_all(&root, hosts, *choice),
            Action::Stalled(names) => offer::offers(&root, names),
            Action::Status { browser_ingress } => {
                if configuration::heal_transaction_pending(&root) {
                    let Some(_lock) = RuntimeLock::try_acquire(&root)? else {
                        return Ok(Reply::new(Status::Busy));
                    };
                    configuration::recover_heal_transaction(&root, true)?;
                }
                let (state, proxy) = readiness(&root, browser_ingress.as_ref())?;
                Ok(readiness_reply(state, eligibility(state), proxy))
            }
            Action::Repair {
                host,
                browser_ingress,
            } => repair(&root, host, browser_ingress.as_ref(), healing::Proof::Page),
            // Answered above on every system.
            Action::Hello { .. } => Ok(Reply::new(Status::InvalidRequest)),
        }
    })();
    // Never return raw errors, paths, configuration, tokens or probe responses.
    result.unwrap_or_else(|_| Reply::new(Status::Error))
}

fn manifest_path() -> Result<PathBuf> {
    if cfg!(target_os = "macos") {
        Ok(home()?
            .join("Library/Application Support/Google/Chrome/NativeMessagingHosts")
            .join(format!("{HOST_NAME}.json")))
    } else if cfg!(target_os = "linux") {
        let config = match std::env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
            Some(value) => PathBuf::from(value),
            None => home()?.join(".config"),
        };
        if !config.is_absolute() {
            return Err("XDG_CONFIG_HOME must be absolute".into());
        }
        Ok(config
            .join("google-chrome/NativeMessagingHosts")
            .join(format!("{HOST_NAME}.json")))
    } else {
        // Chrome on Windows learns the place of this file from the registry.
        Ok(state_dir()?.join("browser-host.json"))
    }
}
#[cfg(windows)]
mod told {
    use super::*;
    use bez_platform::adapters::windows_registry as registry;

    const PLACE: &str = r"Software\Google\Chrome\NativeMessagingHosts\com.bezrabotnyi.bez.recovery";

    /// The file that Chrome looks into, whoever has told it.
    pub(super) fn place() -> Result<Option<PathBuf>> {
        let Some(key) = registry::user(PLACE)? else {
            return Ok(None);
        };
        Ok(key
            .value("")?
            .and_then(|value| value.as_text())
            .map(PathBuf::from))
    }
    pub(super) fn tell(path: &Path) -> Result<()> {
        let path = path.to_str().ok_or("browser manifest path is not UTF-8")?;
        let value = registry::Value::text(path);
        Ok(registry::user_to_change(PLACE)?.set("", &value)?)
    }
    pub(super) fn forget() -> Result<()> {
        Ok(registry::forget_user(PLACE)?)
    }
}
/// Elsewhere Chrome finds the file by its name.
#[cfg(not(windows))]
mod told {
    use super::*;

    pub(super) fn place() -> Result<Option<PathBuf>> {
        manifest_path().map(Some)
    }
    pub(super) fn tell(_path: &Path) -> Result<()> {
        Ok(())
    }
    pub(super) fn forget() -> Result<()> {
        Ok(())
    }
}
/// What Chrome knows about a client of this name.
fn registered() -> Result<Option<Value>> {
    let Some(place) = told::place()? else {
        return Ok(None);
    };
    if place == manifest_path()? {
        return existing_manifest(&place);
    }
    // Another copy has told Chrome about itself: its file is nobody's here.
    Ok(Some(json!({"name": HOST_NAME, "manifest": place})))
}

fn existing_manifest(path: &Path) -> Result<Option<Value>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(meta) if !meta.is_file() || meta.file_type().is_symlink() => {
            Err("unsafe native messaging registration".into())
        }
        Ok(_) => Ok(Some(serde_json::from_slice(&read_file(
            path, 65_536, true,
        )?)?)),
    }
}

fn create_registration_parent(path: &Path) -> Result<()> {
    let parent = path.parent().ok_or("browser manifest parent is missing")?;
    let mut missing = Vec::new();
    let mut current = parent;
    loop {
        match fs::symlink_metadata(current) {
            Ok(meta) => {
                if !meta.is_dir() || meta.file_type().is_symlink() {
                    return Err("unsafe native messaging directory".into());
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.uid() != uid() || meta.mode() & 0o022 != 0 {
                        return Err("native messaging directory must be owned by this user".into());
                    }
                }
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing.push(current.to_path_buf());
                current = current.parent().ok_or("browser directory has no parent")?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    for directory in missing.into_iter().rev() {
        #[cfg_attr(windows, allow(unused_mut))]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(directory)?;
    }
    Ok(())
}

fn create_manifest(path: &Path, bytes: &[u8]) -> Result<()> {
    // Publish atomically without replacing a registration created concurrently.
    let parent = path.parent().ok_or("browser manifest parent is missing")?;
    let temporary = parent.join(format!(
        ".bez-browser-{}-{}",
        std::process::id(),
        secure_token()?
    ));
    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::hard_link(&temporary, path)?;
        bez_platform::runtime_update::sync_directory(parent)?;
        Ok(())
    })();
    let _ = fs::remove_file(&temporary);
    result
}

fn managed_installation(current: Option<&Value>, expected: Option<&Value>) -> bool {
    current
        .zip(expected)
        .is_some_and(|(current, expected)| managed_manifest(current) && current == expected)
}

/// REMOVE_AFTER(2027-12-31): Chrome was told the way to this very client while
/// its program was called `bez`.
fn earlier_name(current: Option<&Value>, expected: &Value) -> bool {
    let place = |value: &Value| Some(Path::new(value["path"].as_str()?).to_path_buf());
    current.is_some_and(|current| {
        let (now, then) = (place(expected), place(current));
        let earlier = now.and_then(|now| Some(now.parent()?.join("bez")));
        managed_manifest(current) && earlier.is_some() && earlier == then
    })
}
/// Tells Chrome the new name of the program, if Chrome knows it at all.
pub(super) fn keep_registration() -> Result<()> {
    let path = manifest_path()?;
    let Some(current) = registered()? else {
        return Ok(());
    };
    let expected = expected_manifest(&crate::runtime_cli::browser_host_binary()?)?;
    if earlier_name(Some(&current), &expected) {
        atomic_write(&path, &serde_json::to_vec_pretty(&expected)?)?;
    }
    Ok(())
}

pub(super) fn registration(args: &[String]) -> Result<String> {
    let operation = match args {
        [operation]
            if matches!(
                operation.as_str(),
                "install" | "remove" | "status" | "reveal"
            ) =>
        {
            operation.as_str()
        }
        _ => return Err("usage: bezvpn browser install|remove|status|reveal".into()),
    };
    if matches!(operation, "install" | "remove") {
        // Without an installed program there is nothing to compare with.
        let _ = keep_registration();
    }
    let path = manifest_path()?;
    let previous = registered()?;
    let root = state_dir()?;
    match operation {
        "reveal" => browser_extension::reveal(&root)?,
        "install" => {
            browser_extension::lay_out(&root)?;
            let binary = crate::runtime_cli::browser_host_binary()?;
            let expected = expected_manifest(&binary)?;
            if previous.as_ref().is_some_and(|value| value != &expected) {
                return Err("existing native messaging manifest differs; it was preserved".into());
            }
            if previous.is_none() {
                create_registration_parent(&path)?;
                if cfg!(windows) {
                    // Left behind by a removal that did not finish.
                    remove_if_exists(&path)?;
                }
                create_manifest(&path, &serde_json::to_vec_pretty(&expected)?)?;
                told::tell(&path)?;
            }
            if registered()?.as_ref() != Some(&expected) {
                return Err("browser registration readback failed".into());
            }
        }
        "remove" => {
            // The folder stays: Chrome may still have it open.
            browser_extension::forget(&root)?;
            if let Some(previous) = &previous {
                let binary = crate::runtime_cli::browser_host_binary()?;
                if !managed_manifest(previous) || *previous != expected_manifest(&binary)? {
                    return Err("existing native messaging manifest is not this installation; it was preserved".into());
                }
                told::forget()?;
                fs::remove_file(&path)?;
                if registered()?.is_some() {
                    return Err("browser registration removal readback failed".into());
                }
            }
        }
        _ => {}
    }
    let current = registered()?;
    let expected = crate::runtime_cli::browser_host_binary()
        .and_then(|binary| expected_manifest(&binary))
        .ok();
    let managed = managed_installation(current.as_ref(), expected.as_ref());
    Ok(format!(
        "{}\n",
        json!({
            "schema":"bez.browser.registration.v1",
            "registered":current.is_some(),
            "managed":managed,
            "host":HOST_NAME,
            "manifestPath":path,
            "folder":browser_extension::folder(&root),
            "extension":browser_extension::status(&root, managed, healing::stamp() * 1000),
            "platform":std::env::consts::OS
        })
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_recovery_protects_manual_direct_and_exact_suffix_block_rules() {
        let config = json!({"routing":{"rules":[
            {"outboundTag":"direct","ip":["10.0.0.0/8"]},
            {"outboundTag":"direct","domain":["domain:google.com","full:fixed.example.org"]},
            {"outboundTag":"block","domain":["domain:blocked.example.org"]},
            {"outboundTag":"direct","network":"tcp,udp"}
        ]}});
        for host in [
            "google.com",
            "a.google.com",
            "fixed.example.org",
            "x.blocked.example.org",
        ] {
            assert_eq!(protected_host(&config, host, false), Protection::Protected);
        }
        for host in ["notgoogle.com", "ok.example.org", "a.fixed.example.org"] {
            assert_eq!(protected_host(&config, host, false), Protection::Allowed);
        }
        assert_eq!(
            protected_host(&config, "ok.example.org", true),
            Protection::Protected
        );
    }

    #[test]
    fn browser_recovery_unknown_direct_selector_fails_closed() {
        let config =
            json!({"routing":{"rules":[{"outboundTag":"direct","domain":["geosite:private"]}]}});
        assert_eq!(
            protected_host(&config, "example.org", false),
            Protection::Unknown
        );
    }
}

#[cfg(test)]
mod registration_tests {
    use super::*;

    #[test]
    fn browser_recovery_registration_publish_preserves_foreign_files() {
        let directory = std::env::temp_dir().join(format!(
            "bez-browser-registration-{}-{}",
            std::process::id(),
            secure_token().unwrap()
        ));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("host.json");
        fs::write(&path, b"foreign registration").unwrap();
        assert!(create_manifest(&path, b"replacement").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"foreign registration");
        fs::remove_file(&path).unwrap();
        let expected = expected_manifest(Path::new("/tmp/bez-rust/current/bez")).unwrap();
        create_manifest(&path, &serde_json::to_vec(&expected).unwrap()).unwrap();
        assert_eq!(existing_manifest(&path).unwrap(), Some(expected));
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let link = directory.join("linked.json");
            symlink(&path, &link).unwrap();
            assert!(existing_manifest(&link).is_err());
            fs::remove_file(link).unwrap();
        }
        fs::remove_file(path).unwrap();
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
        fs::remove_dir(directory).unwrap();
    }
    #[test]
    fn browser_recovery_registration_status_requires_exact_installed_path() {
        let expected = expected_manifest(Path::new("/tmp/current/bez")).unwrap();
        let mut foreign = expected.clone();
        foreign["path"] = json!("/tmp/foreign/bez");
        assert!(managed_manifest(&foreign));
        assert!(!managed_installation(Some(&foreign), Some(&expected)));
        assert!(!managed_installation(Some(&expected), None));
        assert!(managed_installation(Some(&expected), Some(&expected)));
    }
    // Protects: the extension goes on working after the program got its new
    // name, and another copy of BezVPN is still left alone.
    #[test]
    fn only_this_client_under_its_earlier_name_is_told_anew() {
        let named = |path: &str| expected_manifest(Path::new(path)).unwrap();
        let now = named("/home/a/.local/lib/bez/current/bezvpn");
        for (path, ours) in [
            ("/home/a/.local/lib/bez/current/bez", true),
            ("/home/a/.local/lib/bez/current/bezvpn", false),
            ("/home/b/.local/lib/bez/current/bez", false),
            ("/home/a/.local/lib/bez/current/other", false),
        ] {
            assert_eq!(earlier_name(Some(&named(path)), &now), ours, "{path}");
        }
        let mut foreign = named("/home/a/.local/lib/bez/current/bez");
        foreign["description"] = json!("somebody else");
        assert!(!earlier_name(Some(&foreign), &now));
        assert!(!earlier_name(None, &now));
    }
}
