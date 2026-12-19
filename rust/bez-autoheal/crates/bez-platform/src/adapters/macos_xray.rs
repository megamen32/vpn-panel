//! macOS Xray process adapter.
//!
//! The selector/runtime owns the Xray configuration, the protected route
//! list, and the physical interface choice.  This module only applies that
//! prepared plan.  In particular, it never derives routes from the local
//! machine or edits the Xray JSON before launching it.

use serde_json::{Map, Value};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::time::Duration;

#[cfg(target_os = "macos")]
use std::io::Read;
#[cfg(target_os = "macos")]
use std::io::Write;
#[cfg(target_os = "macos")]
use std::net::{SocketAddr, TcpStream};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
#[cfg(any(target_os = "macos", test))]
use std::time::Instant;

/// A complete protected IPv4 route set is installed sequentially. The live
/// 179-route plan takes about 18 seconds on the supported Mac; this phase
/// starts only after Xray acknowledges its listener, not while it boots.
pub const NATIVE_XRAY_ROUTE_SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const NATIVE_XRAY_RECEIPT_MARGIN: Duration = Duration::from_secs(5);
/// The broker, adapter and CLI share one route/receipt readiness contract.
pub const NATIVE_XRAY_READY_TIMEOUT: Duration = Duration::from_secs(
    NATIVE_XRAY_ROUTE_SETUP_TIMEOUT.as_secs() + NATIVE_XRAY_RECEIPT_MARGIN.as_secs(),
);
const DEFAULT_PREPARE_TIMEOUT: Duration = NATIVE_XRAY_READY_TIMEOUT;
const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(100);
#[cfg(target_os = "macos")]
const PORT_PROBE_TIMEOUT: Duration = Duration::from_millis(220);

/// All data required to apply one already prepared native-Xray plan.
///
/// `prepared_config` must already contain the TUN inbound and its routing
/// policy.  `physical_interface` and the helper route set are likewise
/// selected before this adapter is called.
#[derive(Clone, Eq, PartialEq)]
struct NativeGuardedBinding([u8; 65]);
impl std::fmt::Debug for NativeGuardedBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NativeGuardedBinding([redacted])")
    }
}
impl NativeGuardedBinding {
    fn parse(value: &str) -> Result<Self, MacosXrayError> {
        if value.len() != 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(MacosXrayError::Protocol("invalid native guarded binding"));
        }
        let mut frame = [b'\n'; 65];
        frame[..64].copy_from_slice(value.as_bytes());
        Ok(Self(frame))
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacosXrayPlan {
    pub binary: PathBuf,
    pub config_path: PathBuf,
    pub prepared_config: Vec<u8>,
    pub state_path: PathBuf,
    pub helper: PathBuf,
    pub service_label: String,
    pub owner_uid: u32,
    pub physical_interface: String,
    pub socks_port: u16,
    /// Hash of the source configuration the engine is started from. It is
    /// published in the state record so readers can tell which configuration
    /// the running engine loaded.
    pub config_revision: Option<String>,
    guarded_binding: Option<NativeGuardedBinding>,
    pub prepare_timeout: Duration,
    pub startup_timeout: Duration,
    pub poll_interval: Duration,
}

impl MacosXrayPlan {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        binary: impl Into<PathBuf>,
        config_path: impl Into<PathBuf>,
        prepared_config: Vec<u8>,
        state_path: impl Into<PathBuf>,
        helper: impl Into<PathBuf>,
        service_label: impl Into<String>,
        owner_uid: u32,
        physical_interface: impl Into<String>,
        socks_port: u16,
    ) -> Self {
        Self {
            binary: binary.into(),
            config_path: config_path.into(),
            prepared_config,
            state_path: state_path.into(),
            helper: helper.into(),
            service_label: service_label.into(),
            owner_uid,
            physical_interface: physical_interface.into(),
            socks_port,
            config_revision: None,
            guarded_binding: None,
            prepare_timeout: DEFAULT_PREPARE_TIMEOUT,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
    }

    /// Staged opt-in: the root helper independently proves route ownership and
    /// the enrollment behind this opaque value; no route input comes from here.
    pub fn with_guarded_binding(mut self, binding: &str) -> Result<Self, MacosXrayError> {
        self.guarded_binding = Some(NativeGuardedBinding::parse(binding)?);
        Ok(self)
    }
    /// The same plan, recording which source configuration it starts.
    pub fn with_config_revision(self, revision: impl Into<String>) -> Self {
        Self {
            config_revision: Some(revision.into()),
            ..self
        }
    }
}

/// The durable state written by the old `native-xray.py` runner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XrayState {
    pub backend: String,
    pub pid: u32,
    pub child_pid: u32,
    pub interface: String,
    pub physical_interface: String,
    /// Absent in records written before the engine published its revision.
    pub config_revision: Option<String>,
    pub started_at_unix_ms: Option<u64>,
}

/// Result of a status read.  `NotRunning` corresponds to the old status
/// command's exit code 1 and keeps absence of a valid state non-fatal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum XrayStatus {
    Running(XrayState),
    NotRunning,
}

/// A local line selector change must be applied only after the caller has a
/// confirmed readback for the requested endpoint. This contract keeps the
/// side-effect boundary explicit for CLI dry-runs and the native adapter.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineSelectorChange {
    pub line_id: String,
    pub previous_endpoint: Option<String>,
    pub next_endpoint: Option<String>,
    pub generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LineSelectorError {
    EmptyLineId,
    EmptyGeneration,
    ReadbackMismatch {
        expected: Option<String>,
        actual: Option<String>,
    },
}

impl fmt::Display for LineSelectorError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyLineId => output.write_str("line selector id is empty"),
            Self::EmptyGeneration => output.write_str("line selector generation must be non-zero"),
            Self::ReadbackMismatch { expected, actual } => {
                write!(
                    output,
                    "selector readback mismatch: expected {expected:?}, got {actual:?}"
                )
            }
        }
    }
}

impl std::error::Error for LineSelectorError {}

pub fn prepare_line_selector(
    change: LineSelectorChange,
) -> Result<LineSelectorChange, LineSelectorError> {
    if change.line_id.trim().is_empty() {
        return Err(LineSelectorError::EmptyLineId);
    }
    if change.generation == 0 {
        return Err(LineSelectorError::EmptyGeneration);
    }
    Ok(change)
}

pub fn verify_line_selector(
    change: &LineSelectorChange,
    readback: Option<&str>,
) -> Result<(), LineSelectorError> {
    if change.next_endpoint.as_deref() == readback {
        Ok(())
    } else {
        Err(LineSelectorError::ReadbackMismatch {
            expected: change.next_endpoint.clone(),
            actual: readback.map(str::to_owned),
        })
    }
}

#[derive(Debug)]
pub enum MacosXrayError {
    InvalidPlan(&'static str),
    UnsupportedPlatform,
    Io {
        operation: &'static str,
        path: Option<PathBuf>,
        source: io::Error,
    },
    Json {
        operation: &'static str,
        source: String,
    },
    Command {
        operation: &'static str,
        program: PathBuf,
        status: Option<ExitStatus>,
        stderr: String,
    },
    Timeout(&'static str),
    Protocol(&'static str),
}

impl fmt::Display for MacosXrayError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPlan(reason) => write!(output, "invalid macOS Xray plan: {reason}"),
            Self::UnsupportedPlatform => output.write_str("native Xray adapter requires macOS"),
            Self::Io {
                operation,
                path,
                source,
            } => match path {
                Some(path) => write!(output, "{operation} {}: {source}", path.display()),
                None => write!(output, "{operation}: {source}"),
            },
            Self::Json { operation, source } => write!(output, "{operation}: {source}"),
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
            Self::Protocol(reason) => write!(output, "native Xray helper protocol error: {reason}"),
        }
    }
}

impl std::error::Error for MacosXrayError {}

/// Pure validation for a prepared plan.
pub fn validate_plan(plan: &MacosXrayPlan) -> Result<(), MacosXrayError> {
    if plan.binary.as_os_str().is_empty() || !plan.binary.is_absolute() {
        return Err(MacosXrayError::InvalidPlan(
            "binary must be an absolute path",
        ));
    }
    if plan.config_path.as_os_str().is_empty() || !plan.config_path.is_absolute() {
        return Err(MacosXrayError::InvalidPlan(
            "config path must be an absolute path",
        ));
    }
    if plan.state_path.as_os_str().is_empty() || !plan.state_path.is_absolute() {
        return Err(MacosXrayError::InvalidPlan(
            "state path must be an absolute path",
        ));
    }
    if plan.helper.as_os_str().is_empty() || !plan.helper.is_absolute() {
        return Err(MacosXrayError::InvalidPlan(
            "helper must be an absolute path",
        ));
    }
    if plan.prepared_config.is_empty() {
        return Err(MacosXrayError::InvalidPlan("prepared config is empty"));
    }
    if plan.service_label.is_empty() || plan.service_label.contains('/') {
        return Err(MacosXrayError::InvalidPlan(
            "invalid launchctl service label",
        ));
    }
    if plan.owner_uid == 0 {
        return Err(MacosXrayError::InvalidPlan("owner uid must be non-root"));
    }
    if plan.physical_interface.is_empty()
        || plan.physical_interface.starts_with("utun")
        || plan.physical_interface == "lo"
    {
        return Err(MacosXrayError::InvalidPlan(
            "physical interface must be a non-loopback interface",
        ));
    }
    if plan.socks_port == 0 {
        return Err(MacosXrayError::InvalidPlan("SOCKS port must be non-zero"));
    }
    if plan.prepare_timeout.is_zero()
        || plan.startup_timeout.is_zero()
        || plan.poll_interval.is_zero()
    {
        return Err(MacosXrayError::InvalidPlan("timeouts must be non-zero"));
    }
    Ok(())
}

/// Add the native TUN inbound to a private copy. The kernel name is bound only
/// after the authenticated helper transfers its descriptor.
pub fn prepare_native_tun_config(
    source: &[u8],
    physical_interface: &str,
) -> Result<(Vec<u8>, u16), MacosXrayError> {
    if physical_interface.is_empty()
        || physical_interface.len() > 63
        || physical_interface.starts_with("utun")
        || physical_interface.starts_with("lo")
        || !physical_interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(MacosXrayError::InvalidPlan("invalid physical interface"));
    }
    let mut value: Value =
        serde_json::from_slice(source).map_err(|error| MacosXrayError::Json {
            operation: "prepare native Xray config",
            source: error.to_string(),
        })?;
    crate::policy::system_route::suppress_for_native_tun(&mut value).map_err(|error| {
        MacosXrayError::Json {
            operation: "suppress system route for native TUN",
            source: error,
        }
    })?;
    let inbounds = value
        .get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .ok_or(MacosXrayError::InvalidPlan("Xray config has no inbounds"))?;
    if inbounds.iter().any(|inbound| {
        inbound.get("protocol").and_then(Value::as_str) == Some("tun")
            || inbound.get("tag").and_then(Value::as_str) == Some("bez-native-tun")
    }) {
        return Err(MacosXrayError::InvalidPlan(
            "Xray config already contains a TUN",
        ));
    }
    let socks = inbounds
        .iter()
        .filter(|inbound| {
            inbound.get("protocol").and_then(Value::as_str) == Some("socks")
                && inbound.get("tag").and_then(Value::as_str) == Some("socks-in")
        })
        .collect::<Vec<_>>();
    if socks.len() != 1 || socks[0].get("listen").and_then(Value::as_str) != Some("127.0.0.1") {
        return Err(MacosXrayError::InvalidPlan(
            "one loopback socks-in listener is required",
        ));
    }
    let port = socks[0]
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port >= 1024)
        .ok_or(MacosXrayError::InvalidPlan("invalid SOCKS port"))?;
    inbounds.push(serde_json::json!({
        "tag":"bez-native-tun","protocol":"tun",
        "settings":{"name":"__BEZ_KERNEL_UTUN__","mtu":1500,"autoOutboundsInterface":physical_interface},
        "sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}
    }));
    let bytes = serde_json::to_vec(&value).map_err(|error| MacosXrayError::Json {
        operation: "prepare native Xray config",
        source: error.to_string(),
    })?;
    Ok((bytes, port))
}

pub fn bind_native_tun_name(source: &[u8], name: &str) -> Result<Vec<u8>, MacosXrayError> {
    if !is_utun_name(name) {
        return Err(MacosXrayError::InvalidPlan("invalid kernel TUN name"));
    }
    let mut value: Value =
        serde_json::from_slice(source).map_err(|error| MacosXrayError::Json {
            operation: "bind native TUN",
            source: error.to_string(),
        })?;
    let inbounds = value
        .get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .ok_or(MacosXrayError::InvalidPlan("Xray config has no inbounds"))?;
    let mut found = false;
    for inbound in inbounds {
        if inbound.get("tag").and_then(Value::as_str) == Some("bez-native-tun") {
            if found
                || inbound.get("protocol").and_then(Value::as_str) != Some("tun")
                || inbound.pointer("/settings/name").and_then(Value::as_str)
                    != Some("__BEZ_KERNEL_UTUN__")
            {
                return Err(MacosXrayError::InvalidPlan("invalid prepared TUN inbound"));
            }
            inbound["settings"]["name"] = Value::String(name.into());
            found = true;
        }
    }
    if !found {
        return Err(MacosXrayError::InvalidPlan("prepared TUN inbound missing"));
    }
    serde_json::to_vec(&value).map_err(|error| MacosXrayError::Json {
        operation: "bind native TUN",
        source: error.to_string(),
    })
}
/// Purely preserves the runner's interface-name contract.
pub fn is_utun_name(name: &str) -> bool {
    let suffix = name.strip_prefix("utun").unwrap_or_default();
    !suffix.is_empty() && suffix.chars().all(|character| character.is_ascii_digit())
}

/// Pure command arguments used by the native Xray runner.
pub fn xray_run_arguments(config_path: &Path) -> Vec<OsString> {
    vec![
        OsString::from("run"),
        OsString::from("-config"),
        config_path.as_os_str().to_owned(),
    ]
}

fn state_value(state: &XrayState) -> Value {
    let mut object = Map::new();
    object.insert("backend".to_owned(), Value::String(state.backend.clone()));
    object.insert("pid".to_owned(), Value::from(state.pid));
    object.insert("childPid".to_owned(), Value::from(state.child_pid));
    object.insert(
        "interface".to_owned(),
        Value::String(state.interface.clone()),
    );
    object.insert(
        "physical".to_owned(),
        Value::String(state.physical_interface.clone()),
    );
    let optional = [
        (
            "configRevision",
            state.config_revision.clone().map(Value::String),
        ),
        ("startedAtUnixMs", state.started_at_unix_ms.map(Value::from)),
    ];
    object.extend(
        optional
            .into_iter()
            .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value))),
    );
    Value::Object(object)
}

/// Pure serialization of the durable state format used by the old owner.
pub fn render_state(state: &XrayState) -> Result<Vec<u8>, MacosXrayError> {
    serde_json::to_vec(&state_value(state)).map_err(|error| MacosXrayError::Json {
        operation: "serialize Xray state",
        source: error.to_string(),
    })
}

/// Pure parsing of the durable state format used by the old owner.
pub fn parse_state(bytes: &[u8]) -> Result<XrayState, MacosXrayError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|error| MacosXrayError::Json {
        operation: "parse Xray state",
        source: error.to_string(),
    })?;
    let object = value.as_object().ok_or(MacosXrayError::Json {
        operation: "parse Xray state",
        source: "state is not an object".to_owned(),
    })?;
    Ok(XrayState {
        backend: string_field(object, "backend")?.to_owned(),
        pid: number_field(object, "pid")?,
        child_pid: number_field(object, "childPid")?,
        interface: string_field(object, "interface")?.to_owned(),
        physical_interface: string_field(object, "physical")?.to_owned(),
        config_revision: object
            .get("configRevision")
            .and_then(Value::as_str)
            .map(str::to_owned),
        started_at_unix_ms: object.get("startedAtUnixMs").and_then(Value::as_u64),
    })
}

fn string_field<'a>(
    object: &'a Map<String, Value>,
    field: &'static str,
) -> Result<&'a str, MacosXrayError> {
    object
        .get(field)
        .and_then(Value::as_str)
        .ok_or(MacosXrayError::Json {
            operation: "parse Xray state",
            source: format!("missing string field {field}"),
        })
}

fn number_field(object: &Map<String, Value>, field: &'static str) -> Result<u32, MacosXrayError> {
    object
        .get(field)
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or(MacosXrayError::Json {
            operation: "parse Xray state",
            source: format!("missing integer field {field}"),
        })
}

/// A launched native Xray child.  The runtime owns this handle until it stops
/// the process and removes the matching durable state.
pub struct RunningXray {
    child: Child,
    state: XrayState,
    state_path: PathBuf,
}

impl RunningXray {
    pub fn state(&self) -> &XrayState {
        &self.state
    }
    pub fn child_pid(&self) -> u32 {
        self.child.id()
    }

    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, MacosXrayError> {
        let status = self.child.try_wait().map_err(|source| MacosXrayError::Io {
            operation: "poll Xray",
            path: None,
            source,
        })?;
        if status.is_some() {
            remove_matching_state(&self.state_path, self.state.pid)?;
        }
        Ok(status)
    }

    pub fn stop(mut self) -> Result<ExitStatus, MacosXrayError> {
        let status = stop_xray_child(&mut self.child)?;
        remove_matching_state(&self.state_path, self.state.pid)?;
        Ok(status)
    }
}

impl Drop for RunningXray {
    fn drop(&mut self) {
        let _ = stop_xray_child(&mut self.child);
        let _ = remove_matching_state(&self.state_path, self.state.pid);
    }
}

fn stop_xray_child(child: &mut Child) -> Result<ExitStatus, MacosXrayError> {
    if let Some(status) = child.try_wait().map_err(|source| MacosXrayError::Io {
        operation: "poll Xray before stop",
        path: None,
        source,
    })? {
        return Ok(status);
    }
    #[cfg(unix)]
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
    let graceful = std::time::Instant::now() + Duration::from_secs(3);
    let deadline = graceful + Duration::from_secs(2);
    let mut killed = false;
    loop {
        if let Some(status) = child.try_wait().map_err(|source| MacosXrayError::Io {
            operation: "wait for Xray stop",
            path: None,
            source,
        })? {
            return Ok(status);
        }
        if std::time::Instant::now() >= deadline {
            return Err(MacosXrayError::Timeout("stopping Xray"));
        }
        if !killed && std::time::Instant::now() >= graceful {
            let _ = child.kill();
            killed = true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Side-effect boundary for native Xray operations.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacosXrayAdapter;

impl MacosXrayAdapter {
    pub fn apply(&self, plan: &MacosXrayPlan) -> Result<RunningXray, MacosXrayError> {
        validate_plan(plan)?;

        #[cfg(target_os = "macos")]
        {
            apply_macos(plan)
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = plan;
            Err(MacosXrayError::UnsupportedPlatform)
        }
    }

    pub fn status(
        &self,
        state_path: &Path,
        service_label: &str,
    ) -> Result<XrayStatus, MacosXrayError> {
        #[cfg(target_os = "macos")]
        {
            status_macos(state_path, service_label)
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (state_path, service_label);
            Err(MacosXrayError::UnsupportedPlatform)
        }
    }
}

#[cfg(target_os = "macos")]
fn write_atomic(path: &Path, bytes: &[u8], operation: &'static str) -> Result<(), MacosXrayError> {
    use std::os::unix::fs::OpenOptionsExt;
    let temporary = path.with_extension(format!(
        "pending-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|source| MacosXrayError::Io {
                operation,
                path: Some(temporary.clone()),
                source,
            })?;
        file.write_all(bytes).map_err(|source| MacosXrayError::Io {
            operation,
            path: Some(temporary.clone()),
            source,
        })?;
        file.sync_all().map_err(|source| MacosXrayError::Io {
            operation,
            path: Some(temporary.clone()),
            source,
        })?;
        fs::rename(&temporary, path).map_err(|source| MacosXrayError::Io {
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

fn remove_matching_state(path: &Path, expected_pid: u32) -> Result<(), MacosXrayError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(MacosXrayError::Io {
                operation: "read Xray state for removal",
                path: Some(path.to_owned()),
                source,
            })
        }
    };
    let state = match parse_state(&bytes) {
        Ok(state) => state,
        Err(_) => return Ok(()),
    };
    if state.pid == expected_pid {
        fs::remove_file(path).map_err(|source| MacosXrayError::Io {
            operation: "remove Xray state",
            path: Some(path.to_owned()),
            source,
        })?;
    }
    Ok(())
}

/// Account for route acknowledgement and helper exit under one deadline.
/// A successful but late response cannot publish a running-state receipt.
#[cfg(any(target_os = "macos", test))]
fn finish_native_startup(
    timeout: Duration,
    mut now: impl FnMut() -> Instant,
    acknowledge_routes: impl FnOnce(Duration) -> Result<(), MacosXrayError>,
    helper_exit: impl FnOnce(Duration) -> Result<(), MacosXrayError>,
) -> Result<(), MacosXrayError> {
    let deadline = now() + timeout;
    let remaining = |instant| {
        deadline
            .checked_duration_since(instant)
            .filter(|value| !value.is_zero())
            .ok_or(MacosXrayError::Timeout(
                "waiting for native Xray route readiness",
            ))
    };
    acknowledge_routes(remaining(now())?)?;
    helper_exit(remaining(now())?.min(NATIVE_XRAY_RECEIPT_MARGIN))?;
    remaining(now())?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn apply_macos(plan: &MacosXrayPlan) -> Result<RunningXray, MacosXrayError> {
    if current_uid() != plan.owner_uid {
        return Err(MacosXrayError::InvalidPlan(
            "current user does not match the prepared owner uid",
        ));
    }
    if port_is_bound(plan.socks_port) {
        return Err(MacosXrayError::InvalidPlan(
            "Bez SOCKS port is already in use",
        ));
    }

    let (mut channel, mut helper, tun) = receive_tun(plan)?;
    let tun_name = tun.name.clone();
    let prepared = bind_native_tun_name(&plan.prepared_config, &tun_name)?;
    write_atomic(&plan.config_path, &prepared, "write Xray config")?;
    let tun_fd = tun.fd;
    let mut command = Command::new(&plan.binary);
    command
        .args(xray_run_arguments(&plan.config_path))
        .env("XRAY_TUN_FD", "0")
        .stdin(Stdio::from(tun_fd))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let mut child = command.spawn().map_err(|source| MacosXrayError::Io {
        operation: "start Xray",
        path: Some(plan.binary.clone()),
        source,
    })?;

    let startup = Instant::now();
    loop {
        match child.try_wait().map_err(|source| MacosXrayError::Io {
            operation: "poll Xray startup",
            path: Some(plan.binary.clone()),
            source,
        }) {
            Ok(Some(_)) => {
                cleanup_processes(&mut child, &mut helper);
                return Err(MacosXrayError::Protocol("Xray exited during startup"));
            }
            Ok(None) => {}
            Err(error) => {
                cleanup_processes(&mut child, &mut helper);
                return Err(error);
            }
        }
        if port_is_bound(plan.socks_port) {
            break;
        }
        if startup.elapsed() >= plan.startup_timeout {
            cleanup_processes(&mut child, &mut helper);
            return Err(MacosXrayError::Timeout(
                "waiting for the Xray SOCKS listener",
            ));
        }
        std::thread::sleep(plan.poll_interval);
    }

    if let Err(source) = channel.write_all(b"A") {
        cleanup_processes(&mut child, &mut helper);
        return Err(MacosXrayError::Io {
            operation: "acknowledge Xray TUN readiness",
            path: None,
            source,
        });
    }
    let readiness = finish_native_startup(
        plan.prepare_timeout,
        Instant::now,
        |remaining| {
            channel
                .set_read_timeout(Some(remaining))
                .map_err(|source| MacosXrayError::Io {
                    operation: "configure Xray route acknowledgement deadline",
                    path: None,
                    source,
                })?;
            let mut reply = [0_u8; 1];
            channel
                .read_exact(&mut reply)
                .map_err(|source| MacosXrayError::Io {
                    operation: "read Xray route acknowledgement",
                    path: None,
                    source,
                })?;
            if reply != [b'R'] {
                return Err(MacosXrayError::Protocol("route setup was not acknowledged"));
            }
            Ok(())
        },
        |remaining| wait_for_helper(&mut helper, remaining),
    );
    if let Err(error) = readiness {
        cleanup_processes(&mut child, &mut helper);
        return Err(error);
    }
    let state = XrayState {
        backend: "xray".to_owned(),
        pid: process_id(),
        child_pid: child.id(),
        interface: tun_name,
        physical_interface: plan.physical_interface.clone(),
        config_revision: plan.config_revision.clone(),
        started_at_unix_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok()),
    };
    let state_bytes = render_state(&state)?;
    if let Err(error) = write_atomic(&plan.state_path, &state_bytes, "write Xray state") {
        cleanup_processes(&mut child, &mut helper);
        return Err(error);
    }
    Ok(RunningXray {
        child,
        state,
        state_path: plan.state_path.clone(),
    })
}

#[cfg(target_os = "macos")]
fn cleanup_processes(child: &mut Child, helper: &mut Child) {
    let _ = stop_xray_child(child);
    // Dropping the authenticated socket aborts the broker. Its own deadline
    // bounds privileged cleanup when a non-root sender cannot signal it.
    if helper.try_wait().ok().flatten().is_none() {
        let _ = helper.kill();
        let _ = wait_for_helper(helper, Duration::from_secs(2));
    }
}

#[cfg(target_os = "macos")]
fn status_macos(state_path: &Path, service_label: &str) -> Result<XrayStatus, MacosXrayError> {
    let bytes = match fs::read(state_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(XrayStatus::NotRunning),
        Err(source) => {
            return Err(MacosXrayError::Io {
                operation: "read Xray state",
                path: Some(state_path.to_owned()),
                source,
            })
        }
    };
    let state = match parse_state(&bytes) {
        Ok(state) => state,
        Err(_) => return Ok(XrayStatus::NotRunning),
    };
    if !is_utun_name(&state.interface) || !interface_exists(&state.interface) {
        return Ok(XrayStatus::NotRunning);
    }
    let launchctl = Command::new("/bin/launchctl")
        .arg("print")
        .arg(format!("gui/{}/{}", current_uid(), service_label))
        .output()
        .map_err(|source| MacosXrayError::Io {
            operation: "query launchctl",
            path: Some(PathBuf::from("/bin/launchctl")),
            source,
        })?;
    if !launchctl.status.success()
        || parse_launchctl_pid(&launchctl.stdout) != Some(state.pid)
        || state.child_pid < 2
        || !process_exists(state.child_pid)
    {
        return Ok(XrayStatus::NotRunning);
    }
    Ok(XrayStatus::Running(state))
}

#[cfg(target_os = "macos")]
fn parse_launchctl_pid(output: &[u8]) -> Option<u32> {
    String::from_utf8_lossy(output)
        .lines()
        .find_map(|line| line.trim().strip_prefix("pid = "))
        .and_then(|value| value.parse().ok())
}

#[cfg(target_os = "macos")]
fn port_is_bound(port: u16) -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        PORT_PROBE_TIMEOUT,
    )
    .is_ok()
}

#[cfg(target_os = "macos")]
fn wait_for_helper(helper: &mut Child, timeout: Duration) -> Result<(), MacosXrayError> {
    let deadline = Instant::now() + timeout;
    loop {
        match helper.try_wait().map_err(|source| MacosXrayError::Io {
            operation: "poll Xray helper",
            path: None,
            source,
        })? {
            Some(status) if status.success() => return Ok(()),
            Some(status) => {
                return Err(MacosXrayError::Command {
                    operation: "run Xray helper",
                    program: PathBuf::from("native-fd"),
                    status: Some(status),
                    stderr: String::new(),
                })
            }
            None if Instant::now() >= deadline => {
                return Err(MacosXrayError::Timeout("waiting for the Xray helper"))
            }
            None => std::thread::sleep(DEFAULT_POLL_INTERVAL),
        }
    }
}

#[cfg(unix)]
pub struct TunLease {
    pub name: String,
    pub fd: std::os::fd::OwnedFd,
}

#[cfg(target_os = "macos")]
fn receive_tun(
    plan: &MacosXrayPlan,
) -> Result<(std::os::unix::net::UnixStream, Child, TunLease), MacosXrayError> {
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    let (mut channel, sender) = UnixStream::pair().map_err(|source| MacosXrayError::Io {
        operation: "create Xray helper channel",
        path: None,
        source,
    })?;
    channel
        .set_read_timeout(Some(plan.prepare_timeout))
        .map_err(|source| MacosXrayError::Io {
            operation: "configure Xray helper channel",
            path: None,
            source,
        })?;
    channel
        .set_write_timeout(Some(plan.prepare_timeout))
        .map_err(|source| MacosXrayError::Io {
            operation: "configure Xray helper channel",
            path: None,
            source,
        })?;
    let sender: std::os::fd::OwnedFd = sender.into();
    let mut helper = Command::new("/usr/bin/sudo")
        .args(["-k", "-n"])
        .arg(&plan.helper)
        .arg(if plan.guarded_binding.is_some() {
            "native-watchdog-fd"
        } else {
            "native-fd"
        })
        .stdin(Stdio::null())
        .stdout(Stdio::from(sender))
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|source| MacosXrayError::Io {
            operation: "start Xray helper",
            path: Some(plan.helper.clone()),
            source,
        })?;
    if let Some(binding) = &plan.guarded_binding {
        if let Err(source) = channel.write_all(&binding.0) {
            drop(channel);
            let _ = wait_for_helper(&mut helper, Duration::from_secs(2));
            return Err(MacosXrayError::Io {
                operation: "send exact guarded FD binding",
                path: None,
                source,
            });
        }
    }
    match receive_tun_fd(&channel) {
        Ok(tun) => Ok((channel, helper, tun)),
        Err(error) => {
            drop(channel);
            let _ = wait_for_helper(&mut helper, Duration::from_secs(2));
            Err(error)
        }
    }
}

/// Receive exactly one descriptor. libc supplies each target's msghdr layout
/// and CMSG alignment; Darwin's control length is not Linux's size_t.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)] // C ABI field widths differ on Darwin and Linux.
pub fn receive_tun_fd(
    channel: &std::os::unix::net::UnixStream,
) -> Result<TunLease, MacosXrayError> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let mut name = [0u8; 64];
    let mut control = [0usize; 32];
    let mut iovec = libc::iovec {
        iov_base: name.as_mut_ptr().cast(),
        iov_len: name.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iovec;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = std::mem::size_of_val(&control) as _;
    let count = unsafe { libc::recvmsg(channel.as_raw_fd(), &mut message, 0) };
    if count < 0 {
        return Err(MacosXrayError::Io {
            operation: "receive Xray TUN",
            path: None,
            source: io::Error::last_os_error(),
        });
    }
    let mut descriptors = Vec::<OwnedFd>::new();
    let mut invalid = false;
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&message) };
    while !header.is_null() {
        let offset = header as usize - message.msg_control as usize;
        let length = unsafe { (*header).cmsg_len as usize };
        let prefix = unsafe { libc::CMSG_LEN(0) } as usize;
        if length < prefix
            || offset
                .checked_add(length)
                .is_none_or(|end| end > message.msg_controllen as usize)
        {
            invalid = true;
            break;
        }
        if unsafe {
            (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS
        } {
            let bytes = length - prefix;
            if bytes % std::mem::size_of::<i32>() != 0 {
                invalid = true;
            }
            for index in 0..bytes / std::mem::size_of::<i32>() {
                let fd = unsafe {
                    std::ptr::read_unaligned(
                        libc::CMSG_DATA(header)
                            .add(index * std::mem::size_of::<i32>())
                            .cast::<i32>(),
                    )
                };
                if fd < 0 {
                    invalid = true;
                    continue;
                }
                let descriptor = unsafe { OwnedFd::from_raw_fd(fd) };
                if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                    invalid = true;
                }
                descriptors.push(descriptor);
            }
        }
        header = unsafe { libc::CMSG_NXTHDR(&message, header) };
    }
    if invalid || message.msg_flags & libc::MSG_CTRUNC != 0 || descriptors.len() != 1 {
        return Err(MacosXrayError::Protocol(
            "helper must supply exactly one complete TUN descriptor",
        ));
    }
    let count = usize::try_from(count).unwrap_or(0);
    let name = std::str::from_utf8(&name[..count.min(name.len())])
        .map_err(|_| MacosXrayError::Protocol("invalid kernel TUN name"))?
        .to_owned();
    if count > 64 || !is_utun_name(&name) {
        return Err(MacosXrayError::Protocol("invalid kernel TUN name"));
    }
    Ok(TunLease {
        name,
        fd: descriptors.remove(0),
    })
}

#[cfg(unix)]
pub fn send_tun_fd(
    channel: &std::os::unix::net::UnixStream,
    name: &str,
    fd: std::os::fd::RawFd,
) -> Result<(), MacosXrayError> {
    use std::os::fd::AsRawFd;
    if !is_utun_name(name) {
        return Err(MacosXrayError::Protocol("invalid kernel TUN name"));
    }
    let mut control = [0usize; 8];
    let mut iovec = libc::iovec {
        iov_base: name.as_ptr().cast_mut().cast(),
        iov_len: name.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iovec;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as _) } as _;
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as _) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<i32>(), fd);
    }
    let sent = unsafe { libc::sendmsg(channel.as_raw_fd(), &message, 0) };
    if sent != name.len() as isize {
        return Err(MacosXrayError::Io {
            operation: "send Xray TUN",
            path: None,
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn process_id() -> u32 {
    std::process::id()
}
#[cfg(target_os = "macos")]
fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}
#[cfg(target_os = "macos")]
fn interface_exists(name: &str) -> bool {
    std::ffi::CString::new(name)
        .ok()
        .is_some_and(|name| unsafe { libc::if_nametoindex(name.as_ptr()) != 0 })
}
#[cfg(target_os = "macos")]
fn process_exists(pid: u32) -> bool {
    (unsafe { libc::kill(pid as i32, 0) == 0 })
        || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(test)]
mod line_selector_tests {
    use super::*;

    #[test]
    fn selector_readback_accepts_only_the_requested_endpoint() {
        let change = prepare_line_selector(LineSelectorChange {
            line_id: "main".into(),
            previous_endpoint: Some("de-a".into()),
            next_endpoint: Some("de-b".into()),
            generation: 3,
        })
        .expect("valid selector change");
        assert!(verify_line_selector(&change, Some("de-b")).is_ok());
        assert!(matches!(
            verify_line_selector(&change, Some("de-a")),
            Err(LineSelectorError::ReadbackMismatch { .. })
        ));
    }
}

#[cfg(test)]
mod native_runner_tests {
    use super::*;

    fn tun_state(config_revision: Option<&str>) -> XrayState {
        XrayState {
            backend: "xray".into(),
            pid: 10,
            child_pid: 11,
            interface: "utun7".into(),
            physical_interface: "en0".into(),
            config_revision: config_revision.map(str::to_owned),
            started_at_unix_ms: config_revision.map(|_| 1_700_000_000_000),
        }
    }

    #[test]
    fn tun_state_publishes_the_loaded_configuration_revision() {
        let state = tun_state(Some("revision-a"));
        let bytes = render_state(&state).unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["configRevision"], "revision-a");
        assert_eq!(value["startedAtUnixMs"], 1_700_000_000_000_u64);
        assert_eq!(parse_state(&bytes).unwrap(), state);
    }

    #[test]
    fn tun_state_from_an_older_engine_still_parses_without_a_revision() {
        let bytes = render_state(&tun_state(None)).unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(value.get("configRevision").is_none());
        assert_eq!(parse_state(&bytes).unwrap(), tun_state(None));
    }

    #[test]
    fn a_plan_carries_the_revision_it_was_given() {
        let plan = MacosXrayPlan::new("/x", "/c", Vec::new(), "/s", "/h", "l", 501, "en0", 1080);
        assert_eq!(plan.config_revision, None);
        assert_eq!(
            plan.with_config_revision("revision-a")
                .config_revision
                .as_deref(),
            Some("revision-a")
        );
    }

    #[test]
    fn native_readiness_shares_route_ack_and_helper_exit_deadline() {
        let start = Instant::now();
        let elapsed = std::cell::Cell::new(Duration::ZERO);
        finish_native_startup(
            NATIVE_XRAY_READY_TIMEOUT,
            || start + elapsed.get(),
            |budget| {
                assert_eq!(budget, NATIVE_XRAY_READY_TIMEOUT);
                elapsed.set(Duration::from_secs(18));
                Ok(())
            },
            |budget| {
                assert_eq!(budget, Duration::from_secs(5));
                elapsed.set(elapsed.get() + Duration::from_secs(1));
                Ok(())
            },
        )
        .expect("complete route ACK plus helper exit may publish state");
        assert_eq!(elapsed.get(), Duration::from_secs(19));
    }

    #[test]
    fn native_readiness_rejects_late_ack_or_helper_exit_without_a_fresh_tail() {
        for late_ack in [false, true] {
            let start = Instant::now();
            let elapsed = std::cell::Cell::new(Duration::ZERO);
            let waited = std::cell::Cell::new(false);
            let result = finish_native_startup(
                NATIVE_XRAY_READY_TIMEOUT,
                || start + elapsed.get(),
                |_| {
                    elapsed.set(if late_ack {
                        NATIVE_XRAY_READY_TIMEOUT
                    } else {
                        NATIVE_XRAY_READY_TIMEOUT - Duration::from_secs(2)
                    });
                    Ok(())
                },
                |budget| {
                    waited.set(true);
                    assert_eq!(budget, Duration::from_secs(2));
                    elapsed.set(elapsed.get() + budget);
                    Ok(())
                },
            );
            assert!(matches!(result, Err(MacosXrayError::Timeout(_))));
            assert_eq!(waited.get(), !late_ack);
        }
    }

    #[test]
    fn native_config_is_prepared_without_changing_original_or_other_inbounds() {
        let original = serde_json::json!({"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":28108}],"outbounds":[{"tag":"direct","protocol":"freedom"}]});
        let (prepared, port) =
            prepare_native_tun_config(&serde_json::to_vec(&original).unwrap(), "en0").unwrap();
        assert_eq!(port, 28108);
        let prepared = bind_native_tun_name(&prepared, "utun123").unwrap();
        let value: Value = serde_json::from_slice(&prepared).unwrap();
        assert_eq!(value["inbounds"][1]["settings"]["name"], "utun123");
        assert_eq!(
            value["inbounds"][1]["settings"]["autoOutboundsInterface"],
            "en0"
        );
        assert_eq!(value["outbounds"], original["outbounds"]);
        assert_eq!(original["inbounds"].as_array().unwrap().len(), 1);
    }
    #[test]
    fn native_config_rejects_external_listener_duplicate_tun_and_bad_interface() {
        let source = serde_json::json!({"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"0.0.0.0","port":28108}]});
        assert!(prepare_native_tun_config(&serde_json::to_vec(&source).unwrap(), "en0").is_err());
        let source = serde_json::json!({"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":28108},{"protocol":"tun","tag":"old"}]});
        assert!(prepare_native_tun_config(&serde_json::to_vec(&source).unwrap(), "en0").is_err());
        assert!(prepare_native_tun_config(b"{}", "utun0").is_err());
        assert!(prepare_native_tun_config(b"{}", "en0; x").is_err());
    }
}

#[cfg(all(test, unix))]
mod native_fd_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixDatagram, UnixStream};
    #[test]
    fn scm_rights_roundtrip_keeps_one_owned_cloexec_descriptor() {
        let (receiver, sender) = UnixStream::pair().unwrap();
        let (tun, wire) = UnixDatagram::pair().unwrap();
        send_tun_fd(&sender, "utun123", tun.as_raw_fd()).unwrap();
        let received = receive_tun_fd(&receiver).unwrap();
        assert_eq!(received.name, "utun123");
        assert_ne!(
            unsafe { libc::fcntl(received.fd.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let mut file = std::fs::File::from(received.fd);
        file.write_all(b"packet").unwrap();
        let mut buffer = [0u8; 6];
        assert_eq!(wire.recv(&mut buffer).unwrap(), 6);
        assert_eq!(&buffer, b"packet");
    }
    #[test]
    fn scm_rights_rejects_missing_descriptor_and_invalid_interface() {
        let (receiver, mut sender) = UnixStream::pair().unwrap();
        sender.write_all(b"utun123").unwrap();
        assert!(receive_tun_fd(&receiver).is_err());
        let (tun, _) = UnixDatagram::pair().unwrap();
        assert!(send_tun_fd(&sender, "en0", tun.as_raw_fd()).is_err());
    }
    #[test]
    fn received_descriptor_lifetime_ends_when_the_lease_drops() {
        let (receiver, sender) = UnixStream::pair().unwrap();
        let (tun, mut wire) = UnixStream::pair().unwrap();
        send_tun_fd(&sender, "utun1", tun.as_raw_fd()).unwrap();
        let lease = receive_tun_fd(&receiver).unwrap();
        drop(tun);
        drop(lease);
        wire.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        assert_eq!(wire.read(&mut [0u8; 1]).unwrap(), 0);
    }
}

#[cfg(test)]
mod system_route_tests {
    use super::*;
    #[test]
    fn native_tun_suppresses_system_route_before_binding_physical_interface() {
        let source = serde_json::json!({
            "inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":28108},
                {"tag":"bez-canary-node-bez-system","listen":"127.0.0.1","port":49191,"protocol":"socks","settings":{"auth":"noauth"}}],
            "outbounds":[{"tag":"de-route","protocol":"vless"},{"tag":"bez-system","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}}],
            "routing":{"balancers":[{"tag":"docs","selector":["de-route","bez-system"],"fallbackTag":"bez-system"}],"rules":[
                {"type":"field","ruleTag":"bez-canary-node-bez-system","inboundTag":["bez-canary-node-bez-system"],"outboundTag":"bez-system"},
                {"type":"field","domain":["domain:claude.ai"],"balancerTag":"docs"}]}
        });
        let (bytes, _) =
            prepare_native_tun_config(&serde_json::to_vec(&source).unwrap(), "en0").unwrap();
        let config: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(!config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["tag"] == "bez-system"));
        assert!(!config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["tag"] == "bez-canary-node-bez-system"));
        assert!(!config["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["outboundTag"] == "bez-system"));
        assert_eq!(
            config["routing"]["balancers"][0]["selector"],
            serde_json::json!(["de-route"])
        );
        assert_ne!(
            config["routing"]["balancers"][0]["fallbackTag"],
            "bez-system"
        );
    }
}

#[cfg(test)]
mod guarded_binding_tests {
    use super::*;
    #[test]
    fn exact_binding_encodes_only_lowercase_digest_and_final_delimiter() {
        let value = "a".repeat(64);
        let frame = NativeGuardedBinding::parse(&value).unwrap();
        assert_eq!(&frame.0[..64], value.as_bytes());
        assert_eq!(frame.0[64], b'\n');
        assert!(!format!("{frame:?}").contains(&value));
        for invalid in [value.to_uppercase(), format!("{value}\n"), "0/0".into()] {
            assert!(NativeGuardedBinding::parse(&invalid).is_err());
        }
    }
}
