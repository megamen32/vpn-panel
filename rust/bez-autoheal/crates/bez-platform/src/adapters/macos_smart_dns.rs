//! macOS Smart DNS adapter.
//!
//! The policy/runtime layers prepare the sing-box configuration, launchd
//! plist, DNS scope, and effect order. This module only persists those files
//! and executes the already prepared macOS operations. In particular, it does
//! not build routing rules or choose a health policy.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::time::Duration;

#[cfg(target_os = "macos")]
use std::fs::{self, File};
#[cfg(target_os = "macos")]
use std::io::Write;
#[cfg(target_os = "macos")]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
#[cfg(target_os = "macos")]
use std::thread;
#[cfg(target_os = "macos")]
use std::time::Instant;

pub const BEZ_DNS_HTTP_PORT: u16 = 28_112;
pub const BEZ_DNS_TLS_PORT: u16 = 28_113;
pub const BEZ_DNS_RESOLVER_PORT: u16 = 28_153;
pub const BEZ_DNS_UPSTREAM_IP: &str = "1.1.1.1";
pub const BEZ_DNS_UPSTREAM_HOST: &str = "cloudflare-dns.com";
pub const BEZ_DNS_LABEL: &str = "com.bezrabotnyi.bez-smart-dns";
pub const BEZ_DNS_PROBE_HOST: &str = "bez-smart-dns.invalid";

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(250);
const DEFAULT_RESOLVER_TIMEOUT: Duration = Duration::from_secs(5);

/// Paths owned by the installed macOS Smart DNS helper.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacosSmartDnsPaths {
    pub support_dir: PathBuf,
    pub config: PathBuf,
    pub snapshot: PathBuf,
    pub daemon_plist: PathBuf,
    pub global_marker: PathBuf,
    pub health_start_marker: PathBuf,
    pub hosts_snapshot: PathBuf,
    pub preferences_helper: PathBuf,
    pub hosts_helper: PathBuf,
    pub launchctl: PathBuf,
    pub scutil: PathBuf,
    pub dig: PathBuf,
    pub dscacheutil: PathBuf,
    pub killall: PathBuf,
    pub sing_box: PathBuf,
    pub service_label: String,
}

impl Default for MacosSmartDnsPaths {
    fn default() -> Self {
        let support_dir = PathBuf::from("/Library/Application Support/BezVPN");
        Self {
            config: support_dir.join("smart-dns.json"),
            snapshot: support_dir.join("smart-dns-network.plist"),
            daemon_plist: PathBuf::from(format!("/Library/LaunchDaemons/{BEZ_DNS_LABEL}.plist")),
            global_marker: support_dir.join("smart-dns-global"),
            health_start_marker: support_dir.join("smart-dns-health-start"),
            hosts_snapshot: support_dir.join("smart-dns-hosts"),
            preferences_helper: support_dir.join("smart-dns-preferences"),
            hosts_helper: support_dir.join("hosts"),
            launchctl: PathBuf::from("/bin/launchctl"),
            scutil: PathBuf::from("/usr/sbin/scutil"),
            dig: PathBuf::from("/usr/bin/dig"),
            dscacheutil: PathBuf::from("/usr/bin/dscacheutil"),
            killall: PathBuf::from("/usr/bin/killall"),
            sing_box: support_dir.join("sing-box"),
            support_dir,
            service_label: BEZ_DNS_LABEL.to_owned(),
        }
    }
}

/// A validated macOS network-service UUID.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ServiceId(String);

impl ServiceId {
    pub fn parse(value: &str) -> Result<Self, MacosSmartDnsError> {
        let valid = value.len() == 36
            && value.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            });
        if valid {
            Ok(Self(value.to_owned()))
        } else {
            Err(MacosSmartDnsError::InvalidPlan(
                "network service id must be a UUID",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The DNS preference operation is selected before entering this adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreferencesAction {
    Apply { service: Option<ServiceId> },
    Restore { service: Option<ServiceId> },
}

/// The local resolver probe used after the prepared daemon is started.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolverProbe {
    pub host: String,
    pub address: String,
    pub port: u16,
    pub attempts: u8,
    pub retry_delay: Duration,
}

impl Default for ResolverProbe {
    fn default() -> Self {
        Self {
            host: BEZ_DNS_PROBE_HOST.to_owned(),
            address: "127.0.0.1".to_owned(),
            port: BEZ_DNS_RESOLVER_PORT,
            attempts: 6,
            retry_delay: DEFAULT_POLL_INTERVAL,
        }
    }
}

/// A bounded wait for the system resolver view to select the prepared DNS.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolverSelection {
    pub address: String,
    pub port: u16,
    pub timeout: Duration,
    pub poll_interval: Duration,
}

impl Default for ResolverSelection {
    fn default() -> Self {
        Self {
            address: "127.0.0.1".to_owned(),
            port: BEZ_DNS_RESOLVER_PORT,
            timeout: DEFAULT_RESOLVER_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HostsAction {
    None,
    Suspend,
    Resume,
    SyncPrimary {
        selected: Option<ServiceId>,
        resolver: ResolverSelection,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SmartDnsEffect {
    ProbeResolver(ResolverProbe),
    FlushDns,
    WaitForResolver(ResolverSelection),
    Hosts(HostsAction),
}

/// Files and effects prepared by the policy/runtime layer for activation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacosSmartDnsApplyPlan {
    pub paths: MacosSmartDnsPaths,
    pub prepared_config: Vec<u8>,
    pub prepared_daemon_plist: Vec<u8>,
    pub preferences: PreferencesAction,
    pub effects: Vec<SmartDnsEffect>,
    pub rollback: Option<MacosSmartDnsRestorePlan>,
}

/// Durable restore is explicit so the caller can choose whether this was a
/// global disable or a per-service disable without the adapter inferring it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacosSmartDnsRestorePlan {
    pub paths: MacosSmartDnsPaths,
    pub preferences: PreferencesAction,
    pub effects: Vec<SmartDnsEffect>,
    pub cleanup: SmartDnsCleanup,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmartDnsCleanup {
    pub stop_daemon: bool,
    pub remove_runtime_files: bool,
    pub remove_snapshot: bool,
}

impl SmartDnsCleanup {
    pub const fn keep_daemon() -> Self {
        Self {
            stop_daemon: false,
            remove_runtime_files: false,
            remove_snapshot: false,
        }
    }

    pub const fn remove_global_runtime() -> Self {
        Self {
            stop_daemon: true,
            remove_runtime_files: true,
            remove_snapshot: true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmartDnsApplyReceipt {
    pub reused_existing_daemon: bool,
    pub prepared_files_written: bool,
    pub effects_applied: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmartDnsRestoreReceipt {
    pub effects_applied: usize,
    pub runtime_removed: bool,
}

#[derive(Debug)]
pub enum MacosSmartDnsError {
    InvalidPlan(&'static str),
    UnsupportedPlatform,
    IncompleteState,
    Io {
        operation: &'static str,
        path: Option<PathBuf>,
        source: io::Error,
    },
    Command {
        operation: &'static str,
        program: PathBuf,
        status: Option<ExitStatus>,
        stderr: String,
    },
    Timeout(&'static str),
    Restore {
        primary: Box<MacosSmartDnsError>,
        rollback: Box<MacosSmartDnsError>,
    },
}

impl fmt::Display for MacosSmartDnsError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPlan(reason) => write!(output, "invalid macOS Smart DNS plan: {reason}"),
            Self::UnsupportedPlatform => {
                output.write_str("native Smart DNS adapter requires macOS")
            }
            Self::IncompleteState => output.write_str("Smart DNS has an incomplete durable state"),
            Self::Io {
                operation,
                path,
                source,
            } => match path {
                Some(path) => write!(output, "{operation} {}: {source}", path.display()),
                None => write!(output, "{operation}: {source}"),
            },
            Self::Command {
                operation,
                program,
                status,
                stderr,
            } => write!(
                output,
                "{operation} {} failed ({status:?}): {}",
                program.display(),
                stderr.trim()
            ),
            Self::Timeout(operation) => write!(output, "timed out while {operation}"),
            Self::Restore { primary, rollback } => {
                write!(output, "{primary}; durable restore failed: {rollback}")
            }
        }
    }
}

impl std::error::Error for MacosSmartDnsError {}

/// Purely validates paths and the already prepared activation payload.
pub fn validate_apply_plan(plan: &MacosSmartDnsApplyPlan) -> Result<(), MacosSmartDnsError> {
    validate_paths(&plan.paths)?;
    if !matches!(&plan.preferences, PreferencesAction::Apply { .. }) {
        return Err(MacosSmartDnsError::InvalidPlan(
            "apply plan must apply macOS DNS preferences",
        ));
    }
    if plan.prepared_config.is_empty() {
        return Err(MacosSmartDnsError::InvalidPlan(
            "prepared Smart DNS config is empty",
        ));
    }
    if plan.prepared_daemon_plist.is_empty() {
        return Err(MacosSmartDnsError::InvalidPlan(
            "prepared launchd plist is empty",
        ));
    }
    if plan.effects.is_empty() {
        return Err(MacosSmartDnsError::InvalidPlan(
            "Smart DNS activation has no effects",
        ));
    }
    if let Some(rollback) = &plan.rollback {
        validate_restore_plan(rollback)?;
    }
    Ok(())
}

pub fn validate_restore_plan(plan: &MacosSmartDnsRestorePlan) -> Result<(), MacosSmartDnsError> {
    validate_paths(&plan.paths)?;
    if !matches!(&plan.preferences, PreferencesAction::Restore { .. }) {
        return Err(MacosSmartDnsError::InvalidPlan(
            "restore plan must restore macOS DNS preferences",
        ));
    }
    Ok(())
}

fn validate_paths(paths: &MacosSmartDnsPaths) -> Result<(), MacosSmartDnsError> {
    let required = [
        &paths.config,
        &paths.snapshot,
        &paths.daemon_plist,
        &paths.global_marker,
        &paths.health_start_marker,
        &paths.hosts_snapshot,
        &paths.preferences_helper,
        &paths.hosts_helper,
        &paths.launchctl,
        &paths.scutil,
        &paths.dig,
        &paths.dscacheutil,
        &paths.killall,
        &paths.sing_box,
    ];
    if required
        .iter()
        .any(|path| path.as_os_str().is_empty() || !path.is_absolute())
    {
        return Err(MacosSmartDnsError::InvalidPlan(
            "all macOS helper paths must be absolute",
        ));
    }
    if paths.service_label.is_empty() || paths.service_label.contains('/') {
        return Err(MacosSmartDnsError::InvalidPlan(
            "invalid launchd service label",
        ));
    }
    Ok(())
}

/// Pure parser for the primary resolver section emitted by `scutil --dns`.
pub fn system_dns_applied(output: &str, address: &str, port: u16) -> bool {
    let primary = output.split("resolver #2").next().unwrap_or(output);
    let addresses = primary
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver["))
        .filter_map(|line| {
            line.split_once(':')
                .map(|(_, value)| value.trim().to_owned())
        })
        .collect::<Vec<_>>();
    let ports = primary
        .lines()
        .filter_map(|line| line.trim().strip_prefix("port"))
        .filter_map(|line| {
            line.split_once(':')
                .map(|(_, value)| value.trim().to_owned())
        })
        .collect::<Vec<_>>();
    addresses == [address.to_owned()] && ports == [port.to_string()]
}

/// Pure parser for the primary-service values returned by `scutil`.
pub fn primary_service_ids(output: &str) -> Vec<ServiceId> {
    output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("PrimaryService"))
        .filter_map(|line| line.split_once(':').map(|(_, value)| value.trim()))
        .filter_map(|value| ServiceId::parse(value).ok())
        .collect()
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MacosSmartDnsAdapter;

impl MacosSmartDnsAdapter {
    pub fn apply(
        &self,
        plan: &MacosSmartDnsApplyPlan,
    ) -> Result<SmartDnsApplyReceipt, MacosSmartDnsError> {
        validate_apply_plan(plan)?;
        #[cfg(target_os = "macos")]
        {
            return apply_macos(plan);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = plan;
            Err(MacosSmartDnsError::UnsupportedPlatform)
        }
    }

    pub fn restore(
        &self,
        plan: &MacosSmartDnsRestorePlan,
    ) -> Result<SmartDnsRestoreReceipt, MacosSmartDnsError> {
        validate_restore_plan(plan)?;
        #[cfg(target_os = "macos")]
        {
            return restore_macos(plan);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = plan;
            Err(MacosSmartDnsError::UnsupportedPlatform)
        }
    }
}

#[cfg(target_os = "macos")]
fn apply_macos(plan: &MacosSmartDnsApplyPlan) -> Result<SmartDnsApplyReceipt, MacosSmartDnsError> {
    let snapshot_exists = plan.paths.snapshot.exists();
    let daemon_exists = plan.paths.daemon_plist.exists();
    if snapshot_exists != daemon_exists {
        return Err(MacosSmartDnsError::IncompleteState);
    }
    let reused_existing_daemon = snapshot_exists;
    if !reused_existing_daemon {
        let prepared = (|| {
            write_atomic(
                &plan.paths.config,
                &plan.prepared_config,
                "write Smart DNS config",
            )?;
            run_checked(
                &plan.paths.sing_box,
                &["check", "-c", plan.paths.config.to_string_lossy().as_ref()],
                "validate Smart DNS config",
            )?;
            write_atomic(
                &plan.paths.daemon_plist,
                &plan.prepared_daemon_plist,
                "write Smart DNS launchd plist",
            )?;
            run_checked(
                &plan.paths.launchctl,
                &["enable", &format!("system/{}", plan.paths.service_label)],
                "enable Smart DNS launchd service",
            )?;
            run_checked(
                &plan.paths.launchctl,
                &[
                    "bootstrap",
                    "system",
                    plan.paths.daemon_plist.to_string_lossy().as_ref(),
                ],
                "bootstrap Smart DNS launchd service",
            )
        })();
        if let Err(primary) = prepared {
            let cleanup = cleanup(
                &plan.paths,
                &SmartDnsCleanup {
                    stop_daemon: true,
                    remove_runtime_files: true,
                    remove_snapshot: false,
                },
            );
            return match cleanup {
                Ok(_) => Err(primary),
                Err(rollback) => Err(MacosSmartDnsError::Restore {
                    primary: Box::new(primary),
                    rollback: Box::new(rollback),
                }),
            };
        }
    }

    let result = (|| {
        execute_preferences(&plan.paths, &plan.preferences)?;
        let effects_applied = execute_effects(&plan.paths, &plan.effects)?;
        Ok(SmartDnsApplyReceipt {
            reused_existing_daemon,
            prepared_files_written: !reused_existing_daemon,
            effects_applied,
        })
    })();
    match result {
        Ok(receipt) => Ok(receipt),
        Err(primary) => match &plan.rollback {
            Some(rollback) => match restore_macos(rollback) {
                Ok(_) => Err(primary),
                Err(rollback_error) => Err(MacosSmartDnsError::Restore {
                    primary: Box::new(primary),
                    rollback: Box::new(rollback_error),
                }),
            },
            None => Err(primary),
        },
    }
}

#[cfg(target_os = "macos")]
fn restore_macos(
    plan: &MacosSmartDnsRestorePlan,
) -> Result<SmartDnsRestoreReceipt, MacosSmartDnsError> {
    execute_preferences(&plan.paths, &plan.preferences)?;
    let effects_applied = execute_effects(&plan.paths, &plan.effects)?;
    let runtime_removed = cleanup(&plan.paths, &plan.cleanup)?;
    Ok(SmartDnsRestoreReceipt {
        effects_applied,
        runtime_removed,
    })
}

#[cfg(target_os = "macos")]
fn execute_preferences(
    paths: &MacosSmartDnsPaths,
    action: &PreferencesAction,
) -> Result<(), MacosSmartDnsError> {
    let (verb, service) = match action {
        PreferencesAction::Apply { service } => ("apply", service.as_ref()),
        PreferencesAction::Restore { service } => ("restore", service.as_ref()),
    };
    let snapshot = paths.snapshot.to_string_lossy();
    let mut arguments = vec![verb.to_owned(), snapshot.into_owned()];
    if let Some(service) = service {
        arguments.push(service.as_str().to_owned());
    }
    run_checked_owned(
        &paths.preferences_helper,
        &arguments,
        "update macOS DNS preferences",
    )
}

#[cfg(target_os = "macos")]
fn execute_effects(
    paths: &MacosSmartDnsPaths,
    effects: &[SmartDnsEffect],
) -> Result<usize, MacosSmartDnsError> {
    for effect in effects {
        match effect {
            SmartDnsEffect::ProbeResolver(probe) => probe_resolver(paths, probe)?,
            SmartDnsEffect::FlushDns => flush_dns(paths)?,
            SmartDnsEffect::WaitForResolver(selection) => wait_for_resolver(paths, selection)?,
            SmartDnsEffect::Hosts(action) => execute_hosts(paths, action)?,
        }
    }
    Ok(effects.len())
}

#[cfg(target_os = "macos")]
fn probe_resolver(
    paths: &MacosSmartDnsPaths,
    probe: &ResolverProbe,
) -> Result<(), MacosSmartDnsError> {
    if probe.attempts == 0 || probe.port == 0 || probe.host.is_empty() || probe.address.is_empty() {
        return Err(MacosSmartDnsError::InvalidPlan(
            "invalid local resolver probe",
        ));
    }
    for attempt in 0..probe.attempts {
        let arguments = [
            format!("@{}", probe.address),
            "-p".to_owned(),
            probe.port.to_string(),
            probe.host.clone(),
            "A".to_owned(),
            "+short".to_owned(),
            "+time=1".to_owned(),
            "+tries=1".to_owned(),
        ];
        let output = run_capture_owned(&paths.dig, &arguments, "probe local Smart DNS")?;
        let udp_ok = output
            .stdout
            .lines()
            .any(|line| line.trim() == probe.address);
        let tcp_output = run_capture_owned(
            &paths.dig,
            &arguments
                .iter()
                .cloned()
                .chain(std::iter::once("+tcp".to_owned()))
                .collect::<Vec<_>>(),
            "probe local Smart DNS over TCP",
        )?;
        let tcp_ok = tcp_output
            .stdout
            .lines()
            .any(|line| line.trim() == probe.address);
        if udp_ok && tcp_ok {
            return Ok(());
        }
        if attempt + 1 < probe.attempts {
            thread::sleep(probe.retry_delay);
        }
    }
    Err(MacosSmartDnsError::Timeout(
        "waiting for local Smart DNS UDP and TCP listeners",
    ))
}

#[cfg(target_os = "macos")]
fn flush_dns(paths: &MacosSmartDnsPaths) -> Result<(), MacosSmartDnsError> {
    run_allow_failure(
        &paths.dscacheutil,
        &["-flushcache"],
        "flush macOS DNS cache",
    )?;
    run_allow_failure(
        &paths.killall,
        &["-HUP", "mDNSResponder"],
        "refresh macOS DNS resolver",
    )
}

#[cfg(target_os = "macos")]
fn execute_hosts(
    paths: &MacosSmartDnsPaths,
    action: &HostsAction,
) -> Result<(), MacosSmartDnsError> {
    match action {
        HostsAction::None => Ok(()),
        HostsAction::Suspend => run_hosts_helper(paths, "suspend"),
        HostsAction::Resume => run_hosts_helper(paths, "resume"),
        HostsAction::SyncPrimary { selected, resolver } => {
            let active = wait_for_selected_resolver(paths, selected.as_ref(), resolver)?;
            let hosts_active = paths.hosts_snapshot.exists();
            if hosts_active != active {
                run_hosts_helper(paths, if active { "suspend" } else { "resume" })?;
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "macos")]
fn run_hosts_helper(paths: &MacosSmartDnsPaths, action: &str) -> Result<(), MacosSmartDnsError> {
    run_checked_owned(
        Path::new("/bin/bash"),
        &[
            paths.hosts_helper.to_string_lossy().into_owned(),
            action.to_owned(),
        ],
        "update macOS hosts state",
    )
}

#[cfg(target_os = "macos")]
fn wait_for_selected_resolver(
    paths: &MacosSmartDnsPaths,
    selected: Option<&ServiceId>,
    resolver: &ResolverSelection,
) -> Result<bool, MacosSmartDnsError> {
    let deadline = Instant::now() + resolver.timeout;
    loop {
        let dns = read_command(paths, &["--dns"], "read macOS DNS state")?;
        if system_dns_applied(&dns.stdout, &resolver.address, resolver.port) {
            return Ok(true);
        }
        if selected.is_none() {
            return Ok(false);
        }
        let primary = read_command(paths, &[], "read macOS primary network services")?;
        if !primary_service_ids(&primary.stdout)
            .iter()
            .any(|service| Some(service) == selected)
        {
            return Ok(false);
        }
        if Instant::now() >= deadline {
            return Err(MacosSmartDnsError::Timeout(
                "waiting for macOS to select Smart DNS for the primary service",
            ));
        }
        thread::sleep(resolver.poll_interval);
    }
}

#[cfg(target_os = "macos")]
fn wait_for_resolver(
    paths: &MacosSmartDnsPaths,
    resolver: &ResolverSelection,
) -> Result<(), MacosSmartDnsError> {
    let deadline = Instant::now() + resolver.timeout;
    loop {
        let output = read_command(paths, &["--dns"], "read macOS DNS state")?;
        if system_dns_applied(&output.stdout, &resolver.address, resolver.port) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(MacosSmartDnsError::Timeout(
                "waiting for macOS to select the local Smart DNS resolver",
            ));
        }
        thread::sleep(resolver.poll_interval);
    }
}

#[cfg(target_os = "macos")]
fn cleanup(
    paths: &MacosSmartDnsPaths,
    cleanup: &SmartDnsCleanup,
) -> Result<bool, MacosSmartDnsError> {
    if cleanup.stop_daemon {
        let service = format!("system/{}", paths.service_label);
        let loaded = run_capture(
            &paths.launchctl,
            &["print", &service],
            "read Smart DNS launchd state",
        )?
        .status
        .success();
        if loaded {
            run_checked(
                &paths.launchctl,
                &["bootout", &service],
                "stop Smart DNS launchd service",
            )?;
        }
    }
    if cleanup.remove_runtime_files {
        remove_if_exists(&paths.config, "remove Smart DNS config")?;
        remove_if_exists(&paths.daemon_plist, "remove Smart DNS launchd plist")?;
        remove_if_exists(&paths.global_marker, "remove Smart DNS global marker")?;
        remove_if_exists(&paths.health_start_marker, "remove Smart DNS health marker")?;
    }
    if cleanup.remove_snapshot {
        remove_if_exists(&paths.snapshot, "remove Smart DNS preference snapshot")?;
    }
    Ok(cleanup.remove_runtime_files || cleanup.remove_snapshot)
}

#[cfg(target_os = "macos")]
fn write_atomic(
    path: &Path,
    bytes: &[u8],
    operation: &'static str,
) -> Result<(), MacosSmartDnsError> {
    let temporary = path.with_extension(format!("pending-{}", std::process::id()));
    let result = (|| {
        let mut file = File::create(&temporary).map_err(|source| MacosSmartDnsError::Io {
            operation,
            path: Some(temporary.clone()),
            source,
        })?;
        file.write_all(bytes)
            .map_err(|source| MacosSmartDnsError::Io {
                operation,
                path: Some(temporary.clone()),
                source,
            })?;
        file.sync_all().map_err(|source| MacosSmartDnsError::Io {
            operation,
            path: Some(temporary.clone()),
            source,
        })?;
        fs::rename(&temporary, path).map_err(|source| MacosSmartDnsError::Io {
            operation,
            path: Some(path.to_owned()),
            source,
        })
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(target_os = "macos")]
fn remove_if_exists(path: &Path, operation: &'static str) -> Result<(), MacosSmartDnsError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(MacosSmartDnsError::Io {
            operation,
            path: Some(path.to_owned()),
            source,
        }),
    }
}

#[cfg(target_os = "macos")]
struct CommandOutput {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

#[cfg(target_os = "macos")]
fn read_command(
    paths: &MacosSmartDnsPaths,
    arguments: &[&str],
    operation: &'static str,
) -> Result<CommandOutput, MacosSmartDnsError> {
    run_capture(&paths.scutil, arguments, operation)
}

#[cfg(target_os = "macos")]
fn run_checked(
    program: &Path,
    arguments: &[&str],
    operation: &'static str,
) -> Result<(), MacosSmartDnsError> {
    let output = run_capture(program, arguments, operation)?;
    let status = output.status;
    if status.success() {
        Ok(())
    } else {
        Err(MacosSmartDnsError::Command {
            operation,
            program: program.to_owned(),
            status: Some(status),
            stderr: output.stderr,
        })
    }
}

#[cfg(target_os = "macos")]
fn run_checked_owned(
    program: &Path,
    arguments: &[String],
    operation: &'static str,
) -> Result<(), MacosSmartDnsError> {
    let references = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    run_checked(program, &references, operation)
}

#[cfg(target_os = "macos")]
fn run_allow_failure(
    program: &Path,
    arguments: &[&str],
    operation: &'static str,
) -> Result<(), MacosSmartDnsError> {
    let _ = run_capture(program, arguments, operation)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_capture_owned(
    program: &Path,
    arguments: &[String],
    operation: &'static str,
) -> Result<CommandOutput, MacosSmartDnsError> {
    let references = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    run_capture(program, &references, operation)
}

#[cfg(target_os = "macos")]
fn run_capture(
    program: &Path,
    arguments: &[&str],
    operation: &'static str,
) -> Result<CommandOutput, MacosSmartDnsError> {
    let output = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .map_err(|source| MacosSmartDnsError::Io {
            operation,
            path: Some(program.to_owned()),
            source,
        })?;
    Ok(CommandOutput {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}
