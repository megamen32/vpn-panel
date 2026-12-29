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

/// What root has installed: the helper that answers without a password, and the
/// services that it keeps for the whole computer.
pub const HELPER: &str = "/Library/PrivilegedHelperTools/com.bezrabotnyi.bezvpn";
pub const DNS_SERVICE: &str = "com.bezrabotnyi.bezvpn-smart-dns";
pub const DNS_WATCH_SERVICE: &str = "com.bezrabotnyi.bezvpn-smart-dns.health";
pub const TUNNEL_SERVICE: &str = "com.bezrabotnyi.bezvpn-tunnel";
/// The launchd service of the engine, now and as 1.4 has started it.
// REMOVE_AFTER(2027-12-31): the second one.
pub const ENGINE_SERVICES: [&str; 2] = ["com.bezrabotnyi.bezvpn", "com.bezrabotnyi.bez"];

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
            prepare_timeout: DEFAULT_PREPARE_TIMEOUT,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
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
    // The engine ties every connection to the network card, also one to sing-box
    // on this very computer, unless the outbound names another card.
    for outbound in value["outbounds"].as_array_mut().into_iter().flatten() {
        if bez_domain::second_engine::address(outbound).is_some() {
            outbound["streamSettings"]["sockopt"]["interface"] = Value::String("lo0".into());
        }
    }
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
    // The tunnel sends the name of the site, not the address the network's DNS
    // gave: a home router with Smart DNS answers blocked sites with an address
    // that only works inside that home, and the remote server must resolve
    // the name itself (routeOnly false).
    inbounds.push(serde_json::json!({
        "tag":"bez-native-tun","protocol":"tun",
        "settings":{"name":"__BEZ_KERNEL_UTUN__","mtu":1500,"autoOutboundsInterface":physical_interface},
        "sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":false}
    }));
    let bytes = serde_json::to_vec(&value).map_err(|error| MacosXrayError::Json {
        operation: "prepare native Xray config",
        source: error.to_string(),
    })?;
    Ok((bytes, port))
}

use bez_core::policy::smart_dns::native::{Action, Resolver};

pub struct SmartSlots {
    policy: Value,
    snapshot: String,
    resolver: Resolver,
}

impl SmartSlots {
    pub fn udp_once(
        &mut self,
        socket: &std::net::UdpSocket,
        commit: impl FnOnce(&str, &str) -> Result<(), String>,
        forward: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
    ) -> Result<(), String> {
        let mut packet = vec![0; 65535];
        let (n, peer) = socket.recv_from(&mut packet).map_err(|e| e.to_string())?;
        if !peer.ip().is_loopback() {
            return Err("non-local DNS request".into());
        }
        let (next, reply) = self.answer(&packet[..n], false, commit, forward)?;
        if let Some(state) = next {
            *self = state;
        }
        socket.send_to(&reply, peer).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn tcp_once(
        &mut self,
        stream: &mut std::net::TcpStream,
        commit: impl FnOnce(&str, &str) -> Result<(), String>,
        forward: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
    ) -> Result<(), String> {
        use std::io::{Read, Write};
        if !stream
            .peer_addr()
            .map_err(|e| e.to_string())?
            .ip()
            .is_loopback()
        {
            return Err("non-local DNS request".into());
        }
        let mut length = [0; 2];
        stream.read_exact(&mut length).map_err(|e| e.to_string())?;
        let mut packet = vec![0; 2 + u16::from_be_bytes(length) as usize];
        packet[..2].copy_from_slice(&length);
        stream
            .read_exact(&mut packet[2..])
            .map_err(|e| e.to_string())?;
        let (next, reply) = self.answer(&packet, true, commit, forward)?;
        if let Some(state) = next {
            *self = state;
        }
        stream.write_all(&reply).map_err(|e| e.to_string())
    }

    pub fn new(policy: &Value, snapshot: &str) -> Result<Self, String> {
        Ok(Self {
            resolver: Resolver::new(policy, snapshot)?,
            policy: policy.clone(),
            snapshot: snapshot.to_owned(),
        })
    }

    pub fn refresh(&self, policy: &Value) -> Result<Self, String> {
        Self::new(policy, &self.snapshot)
    }

    pub fn destination(&self, ip: std::net::Ipv4Addr) -> Result<&str, String> {
        self.resolver
            .reverse(ip)
            .ok_or_else(|| "unmapped Smart DNS address".into())
    }

    pub fn routes(&self) -> Vec<String> {
        self.resolver
            .active_addresses()
            .map(|ip| format!("{ip}/32"))
            .collect()
    }

    pub fn site(
        &self,
        ip: std::net::Ipv4Addr,
        host: Option<&str>,
        port: u16,
    ) -> Result<String, String> {
        if !matches!(port, 80 | 443) {
            return Err("unsupported Sites port".into());
        }
        let name = host.map(str::to_ascii_lowercase);
        if ip.octets() == [203, 0, 113, 1] {
            return name
                .filter(|n| self.resolver.shared_site(n))
                .ok_or_else(|| "missing or unselected Sites host".into());
        }
        let mapped = self.destination(ip)?;
        if name.as_deref().is_some_and(|n| n != mapped) {
            return Err("Sites host differs from DNS allocation".into());
        }
        Ok(mapped.to_owned())
    }

    /// Serialize allocation through publication of the returned state, before sending the reply.
    pub fn answer(
        &self,
        query: &[u8],
        tcp: bool,
        commit: impl FnOnce(&str, &str) -> Result<(), String>,
        forward: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
    ) -> Result<(Option<Self>, Vec<u8>), String> {
        let (snapshot, reply) = match self.resolver.query(query, tcp)? {
            Action::Reply(reply) => return Ok((None, reply)),
            Action::Forward(raw) => {
                let response = forward(&raw)?;
                let reply =
                    bez_core::policy::smart_dns::native::upstream_reply(&raw, &response, tcp)?;
                return Ok((None, reply));
            }
            Action::Persist { snapshot, reply } => (snapshot, reply),
        };
        let next = Self::new(&self.policy, &snapshot)?;
        let ip = next
            .resolver
            .active_addresses()
            .last()
            .ok_or("no active allocation")?;
        commit(&snapshot, &format!("{ip}/32"))?;
        Ok((Some(next), reply))
    }
}

#[path = "macos_forward.rs"]
pub mod forward;

/// Compile from the unmodified Smart engine on every candidate replacement.
/// The helper must install only these host routes, never the full VPN split default.
pub fn prepare_smart_tun(
    source: &[u8],
    physical: &str,
    candidates: &Value,
    protected: &[std::net::Ipv4Addr],
) -> Result<(Vec<u8>, u16, Vec<String>), String> {
    use crate::smart_dns::{install_voice, validated_voice_hosts};
    use serde_json::json;
    let hosts = validated_voice_hosts(candidates).map_err(|e| e.to_string())?;
    let (bytes, port) = prepare_native_tun_config(source, physical).map_err(|e| e.to_string())?;
    let mut engine: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if let Some(outbound) = engine["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|outbound| outbound.get("bezBeyond").is_some())
    {
        return Err(format!(
            "unsupported Xray Smart transport: {} ({})",
            outbound["bezBeyond"]["type"].as_str().unwrap_or("unknown"),
            outbound["tag"].as_str().unwrap_or("unnamed")
        ));
    }
    let mut routes = vec!["203.0.113.1/32".to_owned()];
    for host in hosts {
        let route = format!("{host}/32");
        if protected.contains(&host) || routes.contains(&route) {
            return Err("protected or duplicate Smart host".into());
        }
        routes.push(route);
    }
    let rules = engine["routing"]["rules"]
        .as_array_mut()
        .ok_or("missing Smart rules")?;
    rules.retain(|r| {
        !matches!(
            r["ruleTag"].as_str(),
            Some("bez-voice-udp" | "bez-voice-tcp")
        )
    });
    if routes.len() > 1 {
        let guard = rules
            .iter()
            .find(|r| {
                r["domain"]
                    .as_array()
                    .is_some_and(|ds| ds.iter().any(|d| d == "domain:claude.ai"))
                    && r["balancerTag"] == "bez-egress-guard-claude"
            })
            .and_then(|r| r["balancerTag"].as_str())
            .ok_or("missing Claude guard")?
            .to_owned();
        if !engine["routing"]["balancers"]
            .as_array()
            .is_some_and(|bs| bs.iter().any(|b| b["tag"] == guard))
        {
            return Err("unknown Claude guard".into());
        }
        install_voice(&mut engine, candidates, &guard).map_err(|e| e.to_string())?;
        // Preserve literal destinations even when a media connection has TLS SNI.
        let tun = engine["inbounds"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap();
        tun["sniffing"]["ipsExcluded"] = json!(candidates);
    }
    Ok((
        serde_json::to_vec(&engine).map_err(|e| e.to_string())?,
        port,
        routes,
    ))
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
            "BezVPN SOCKS port is already in use",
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

#[cfg(unix)]
mod handover;
#[cfg(unix)]
pub use handover::*;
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
mod native_runner_tests;

#[cfg(all(test, unix))]
mod native_fd_tests;

#[cfg(test)]
mod system_route_tests;
