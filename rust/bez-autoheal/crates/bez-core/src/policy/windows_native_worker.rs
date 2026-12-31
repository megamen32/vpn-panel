//! Offline policy boundary for a prospective protected Windows Rust/Xray worker.
//! The caller supplies independent OS observations, not claims from request JSON.
//! Nothing here provisions a task, opens a socket, or changes Windows settings.

use super::smart_dns::{native::Resolver, SMART_DNS_SITE_IP, SMART_DNS_VIRTUAL_NET};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

pub const MAX_INPUT: usize = 1024 * 1024;
pub const SMART_INTERFACE: &str = "BezVPN Smart DNS";
const FULL_INTERFACE: &str = "BezVPN Full TUN";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub enum Architecture {
    #[serde(rename = "windows-x64")]
    X64,
    #[serde(rename = "windows-arm64")]
    Arm64,
}

/// Expected identity comes from an admitted release, never from the receipt.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Identity {
    pub platform: Architecture,
    pub source_commit: String,
    pub runtime_manifest_sha256: String,
    pub worker_sha256: String,
    pub xray_sha256: String,
}

#[derive(Deserialize)]
enum InstallSchema {
    #[serde(rename = "bez.windows.native-worker.install.v1")]
    V1,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallReceipt {
    #[serde(rename = "schema")]
    _schema: InstallSchema,
    identity: Identity,
}

#[derive(Clone, Copy)]
pub struct InstallReadback<'a> {
    /// Actual OS architecture, not installer or process architecture.
    pub platform: Architecture,
    pub installed_owner_sid: &'a str,
    /// Includes regular files, non-reparse ancestors and the effective ACLs.
    pub protected_paths: bool,
    /// Principal, executable, fixed arguments, permissions, and recovery trigger.
    pub fixed_start_and_recovery: bool,
    /// Compare the protected files with the admitted release, not with the receipt.
    pub binary_digests_match: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Rejected(pub &'static str);
impl std::fmt::Display for Rejected {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.0)
    }
}
impl std::error::Error for Rejected {}

#[derive(Debug)]
pub struct VerifiedWorker {
    owner_sid: String,
    identity: Identity,
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Rejected> {
    if bytes.len() > MAX_INPUT {
        return Err(Rejected("native worker input is too large"));
    }
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Rejected("native worker input must be a JSON object"));
    }
    serde_json::from_slice(bytes).map_err(|_| Rejected("invalid native worker input"))
}

pub fn verify_worker(
    expected: &Identity,
    receipt: &[u8],
    owner_sid: &str,
    readback: InstallReadback<'_>,
) -> Result<VerifiedWorker, Rejected> {
    let receipt: InstallReceipt = decode(receipt)?;
    if expected != &receipt.identity
        || expected.platform != readback.platform
        || !hex(&expected.source_commit, 40)
        || ![
            &expected.runtime_manifest_sha256,
            &expected.worker_sha256,
            &expected.xray_sha256,
        ]
        .iter()
        .all(|digest| hex(digest, 64))
    {
        return Err(Rejected("native worker release identity mismatch"));
    }
    if owner_sid.is_empty()
        || owner_sid != readback.installed_owner_sid
        || !readback.protected_paths
        || !readback.fixed_start_and_recovery
        || !readback.binary_digests_match
    {
        return Err(Rejected("native worker OS ownership is not verified"));
    }
    Ok(VerifiedWorker {
        owner_sid: owner_sid.into(),
        identity: expected.clone(),
    })
}

#[derive(Clone, Copy)]
pub struct Caller<'a> {
    /// OS-authenticated identity of the caller, not a string from the payload.
    pub sid: &'a str,
    /// The fixed request channel refused untrusted writers and file redirection.
    pub protected_channel: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Proxy,
    Direct,
    Block,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Rule(RuleAction, Vec<String>, Vec<String>);

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthMode {
    Off,
    Warn,
    Strict,
}

#[derive(Deserialize)]
enum RequestSchema {
    #[serde(rename = "bez.windows.native-worker.request.v1")]
    V1,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
enum Command {
    SmartDns {
        health: HealthMode,
        rules: Vec<Rule>,
    },
    FullTun,
    Stop,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    #[serde(rename = "schema")]
    _schema: RequestSchema,
    id: String,
    command: Command,
}

/// PID plus creation time, as observed from the actual Windows process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessStamp {
    pub pid: u32,
    pub creation_time: u64,
}

#[derive(Clone, Copy)]
pub struct OwnedSocks<'a> {
    pub port: u16,
    pub owner_sid: &'a str,
    pub engine: ProcessStamp,
    /// Loopback listener PID and binary identity read back from Windows.
    pub listener: ProcessStamp,
    pub xray_sha256: &'a str,
}

#[derive(Clone, Copy)]
pub struct TransportReadback {
    pub engine: ProcessStamp,
    pub socks_port: u16,
    pub age: Duration,
    pub ipv4_tcp: bool,
    pub ipv4_udp: bool,
    pub ipv6_tcp: bool,
    pub ipv6_udp: bool,
}

pub struct FullTunReadback<'a> {
    /// Current independently observed endpoints before changing route ownership.
    pub upstream: IpAddr,
    pub control_plane: &'a [IpAddr],
    pub transport: TransportReadback,
}

pub struct SmartDnsPlan {
    pub adapter: &'static str,
    pub socks_port: u16,
    pub health: HealthMode,
    pub listeners: [&'static str; 2],
    pub synthetic_routes: [String; 2],
    rules: Value,
}

impl SmartDnsPlan {
    pub fn resolver(&self, snapshot: &str) -> Result<Resolver, String> {
        Resolver::from_rules(&self.rules, snapshot)
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FullTunPlan {
    pub adapter: &'static str,
    pub addresses: [&'static str; 2],
    pub default_routes: [&'static str; 2],
    /// Install and verify these through the original gateways before defaults.
    pub bypass_host_routes: Vec<String>,
    /// The Rust adapter intercepts TCP and UDP port 53 on the owned TUN.
    /// Use DoH through the owned SOCKS path; never use the Windows DNS fallback.
    pub resolver_url: &'static str,
    pub xray: Value,
}

pub enum Action {
    SmartDns(SmartDnsPlan),
    FullTun(FullTunPlan),
    Stop,
}

pub struct Candidate {
    pub id: String,
    pub action: Action,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn smart_dns(port: u16, health: HealthMode, rules: Vec<Rule>) -> Result<SmartDnsPlan, Rejected> {
    if rules.len() > 4096
        || !rules.iter().any(|Rule(action, suffixes, names)| {
            *action == RuleAction::Proxy && !(suffixes.is_empty() && names.is_empty())
        })
        || rules.iter().any(|Rule(_, suffixes, names)| {
            (suffixes.is_empty() && names.is_empty())
                || suffixes.iter().chain(names).any(|name| !valid_name(name))
        })
    {
        return Err(Rejected("invalid native worker domain policy"));
    }
    Ok(SmartDnsPlan {
        adapter: SMART_INTERFACE,
        socks_port: port,
        health,
        listeners: ["127.0.0.1:53", "[::1]:53"],
        synthetic_routes: [
            format!("{SMART_DNS_SITE_IP}/32"),
            SMART_DNS_VIRTUAL_NET.into(),
        ],
        rules: json!(rules),
    })
}

fn exclusion(ip: IpAddr) -> Result<String, Rejected> {
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(ip) => ip.is_broadcast() || ip.is_link_local() || ip.octets()[0] == 0,
            IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some() || ip.segments()[0] & 0xffc0 == 0xfe80,
        }
    {
        return Err(Rejected("invalid Full TUN bypass address"));
    }
    Ok(format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }))
}

fn full_tun(socks: OwnedSocks<'_>, observed: FullTunReadback<'_>) -> Result<FullTunPlan, Rejected> {
    let proof = observed.transport;
    if proof.engine != socks.engine
        || proof.socks_port != socks.port
        || proof.age >= Duration::from_secs(25)
        || ![
            proof.ipv4_tcp,
            proof.ipv4_udp,
            proof.ipv6_tcp,
            proof.ipv6_udp,
        ]
        .into_iter()
        .all(|verified| verified)
    {
        return Err(Rejected(
            "Full TUN requires fresh IPv4/IPv6 TCP and UDP on owned Xray",
        ));
    }
    if observed.control_plane.is_empty() || observed.control_plane.len() > 128 {
        return Err(Rejected(
            "Full TUN requires bounded control-plane bypass addresses",
        ));
    }
    let bypass_host_routes = std::iter::once(observed.upstream)
        .chain(observed.control_plane.iter().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(exclusion)
        .collect::<Result<_, _>>()?;
    Ok(FullTunPlan {
        adapter: FULL_INTERFACE,
        addresses: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        default_routes: ["0.0.0.0/0", "::/0"],
        bypass_host_routes,
        resolver_url: "https://1.1.1.1/dns-query",
        // An adapter with an owned, dual-stack Windows TUN is still required.
        // There is no direct Xray outbound, including for unintercepted DNS.
        xray: json!({
            "log": {"loglevel":"warning"},
            "inbounds":[{"tag":"bez-tun","protocol":"tun","settings":{"name":FULL_INTERFACE,"mtu":1500}}],
            "outbounds":[
                {"tag":"deny","protocol":"blackhole"},
                {"tag":"owned-xray","protocol":"socks","settings":{"servers":[{"address":Ipv4Addr::LOCALHOST,"port":socks.port}]}}
            ],
            "routing":{"rules":[
                {"type":"field","inboundTag":["bez-tun"],"port":"53","outboundTag":"deny"},
                {"type":"field","inboundTag":["bez-tun"],"network":"tcp,udp","outboundTag":"owned-xray"}
            ]}
        }),
    })
}

pub fn compile(
    worker: &VerifiedWorker,
    caller: Caller<'_>,
    bytes: &[u8],
    socks: Option<OwnedSocks<'_>>,
    full_readback: Option<FullTunReadback<'_>>,
) -> Result<Candidate, Rejected> {
    if !caller.protected_channel || caller.sid != worker.owner_sid {
        return Err(Rejected("native worker caller is not authenticated"));
    }
    let WireRequest { id, command, .. } = decode(bytes)?;
    if !hex(&id, 32) {
        return Err(Rejected("invalid native worker request ID"));
    }
    let action = if matches!(command, Command::Stop) {
        Action::Stop
    } else {
        let socks = socks
            .filter(|socks| {
                socks.port >= 1024
                    && socks.owner_sid == worker.owner_sid
                    && socks.engine.pid != 0
                    && socks.engine.creation_time != 0
                    && socks.engine == socks.listener
                    && socks.xray_sha256 == worker.identity.xray_sha256
            })
            .ok_or(Rejected(
                "native worker requires an owned Xray SOCKS listener",
            ))?;
        match command {
            Command::SmartDns { health, rules } => {
                Action::SmartDns(smart_dns(socks.port, health, rules)?)
            }
            Command::FullTun => Action::FullTun(full_tun(
                socks,
                full_readback.ok_or(Rejected("missing Full TUN network readback"))?,
            )?),
            Command::Stop => unreachable!(),
        }
    };
    Ok(Candidate { id, action })
}

#[derive(Deserialize)]
enum StatusSchema {
    #[serde(rename = "bez.windows.native-worker.status.v1")]
    V1,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum WorkerState {
    Active,
    Warning,
    Off,
    Error,
    RecoveryPending,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Status {
    #[serde(rename = "schema")]
    _schema: StatusSchema,
    id: String,
    state: WorkerState,
}

impl Status {
    /// Read only from the verified worker status channel.
    pub fn parse(bytes: &[u8]) -> Result<Self, Rejected> {
        decode(bytes)
    }
}

#[derive(Clone, Copy)]
pub struct ActivationReadback<'a> {
    pub status: Option<&'a Status>,
    /// None for invalid, unavailable or future timestamps.
    pub age: Option<Duration>,
    pub task_running: bool,
    /// Actual resolver/route readback; not the worker's self-reported state.
    pub effective_network: bool,
    pub deadline_elapsed: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Await,
    Active,
    ActiveWithWarning,
    RollbackRequired,
    RecoveryPending,
    Restored,
}

pub fn activation(id: &str, health: HealthMode, readback: ActivationReadback<'_>) -> Decision {
    if readback
        .status
        .is_some_and(|s| s.state == WorkerState::RecoveryPending)
    {
        return Decision::RecoveryPending;
    }
    if readback.deadline_elapsed {
        return Decision::RollbackRequired;
    }
    match readback
        .status
        .filter(|s| {
            hex(id, 32)
                && s.id == id
                && readback.task_running
                && readback.effective_network
                && readback
                    .age
                    .is_some_and(|age| age < Duration::from_secs(25))
        })
        .map(|s| s.state)
    {
        Some(WorkerState::Active) => Decision::Active,
        Some(WorkerState::Warning) if health == HealthMode::Warn => Decision::ActiveWithWarning,
        Some(WorkerState::Warning | WorkerState::Error) => Decision::RollbackRequired,
        _ => Decision::Await,
    }
}

pub struct StopReadback<'a> {
    pub status: Option<&'a Status>,
    pub tasks_stopped: bool,
    pub unresolved_journal_entries: Option<usize>,
    /// DNS and proxy restored, routes absent, or settings no longer owned.
    pub network_restored_or_not_owned: bool,
}

pub fn stopped(id: &str, readback: StopReadback<'_>) -> Decision {
    if hex(id, 32)
        && readback
            .status
            .is_some_and(|s| s.id == id && s.state == WorkerState::Off)
        && readback.tasks_stopped
        && readback.unresolved_journal_entries == Some(0)
        && readback.network_restored_or_not_owned
    {
        Decision::Restored
    } else {
        Decision::RecoveryPending
    }
}
