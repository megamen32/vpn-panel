//! Native desktop commands. Product state stays in the installed files;
//! system changes use the existing narrow, durable OS helper.
mod readback;
pub(crate) mod reference;
pub(crate) use readback::*;
mod state_files;
use state_files::*;
mod runtime_lock;
pub(crate) use runtime_lock::*;
mod process;
use bez_core::policy::group_exit;
use bez_platform::adapters::macos_live::DesktopSnapshot;
use bez_platform::adapters::macos_user_cli::{self, TelemetryAction};
use bez_platform::policy::release::{file_name, TUNNEL_PROGRAM};
use bez_platform::ui::transition::Stage as ProgressStage;
pub(crate) use process::*;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod autoheal;
mod browser;
mod browser_extension;
pub(crate) use browser_extension::refresh as refresh_browser_extension;
mod configuration;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod direct_watch;
#[cfg(target_os = "macos")]
pub(crate) use direct_watch::run as watch_direct_sites;
mod egress;
mod first_choice;
#[cfg(not(any(target_os = "macos", target_os = "android")))]
pub(crate) mod full_tunnel;
// Android opens the tunnel itself: no administrator takes part.
#[cfg(target_os = "android")]
#[path = "native_cli/android_tunnel.rs"]
pub(crate) mod full_tunnel;
pub(crate) mod group_exits;
mod healing;
mod invitation;
#[cfg_attr(target_os = "macos", allow(unused_imports))]
pub(crate) use invitation::{site, HOME_SITE, INVITATION_PROBLEM};
#[cfg(any(target_os = "macos", all(test, unix)))]
mod launchctl_state;
mod log_limits;
pub(crate) use log_limits::{own_logs, shorten_logs};
mod site;
mod smart_dns_probe;
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) use launchctl_state::disabled as desktop_service_disabled;
#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
pub(crate) use android::{keep_engine, program as android_program};
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_proxy;
#[cfg(target_os = "linux")]
pub(crate) mod linux_services;
#[cfg(any(target_os = "macos", all(test, unix)))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code, unused_imports))]
mod macos;
#[cfg(any(target_os = "macos", all(test, unix)))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod macos_runtime;
#[cfg(not(target_os = "macos"))]
mod plain;
#[cfg(windows)]
mod process_capture;
pub(crate) mod progress;
mod route_catalog;
mod site_diagnosis;
mod sources;
mod tailscale;
mod traffic;
mod verification;
#[cfg(windows)]
mod windows;
// One set of system actions: every system answers to the same names, so the
// shared code never asks which one it runs on.
#[cfg(target_os = "android")]
use android as system;
#[cfg(target_os = "linux")]
use linux as system;
#[cfg(target_os = "macos")]
use macos as system;
#[cfg(target_os = "macos")]
pub(crate) use system::ask_package;
#[cfg(target_os = "macos")]
pub(crate) use system::change_network;
use system::{
    apply_proxy, change_network_service, dns_off, ensure_daemon, guarded, health_settings,
    hosts_apply, loaded, network_status, restore_proxy, smart_dns_on, stop_daemon, vpn_off_mode,
    vpn_on,
};
pub(crate) use system::{vpn_installed, vpn_status};
#[cfg(windows)]
use windows as system;
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;
const MAX_FILE: u64 = 8 * 1024 * 1024;

pub(super) fn engine_binary(root: &Path) -> PathBuf {
    root.join("bin")
        .join(if cfg!(windows) { "xray.exe" } else { "xray" })
}

/// The physical network, where the shared page cannot read it by itself.
pub(crate) fn network_context() -> Option<Value> {
    system::network_context()
}

/// Linux also runs the bare programs, on servers and in checks: there the
/// client exists only where it was set up.
pub fn available() -> bool {
    cfg!(any(target_os = "macos", windows))
        || std::env::var_os("BEZ_DESKTOP_STATE_DIR").is_some()
        || system::base_dir().is_ok_and(|root| root.join("state").is_file())
}
pub const NOT_SET_UP: &str =
    "BezVPN на этом компьютере ещё не настроен. Откройте программу BezVPN или выполните: bezvpn setup";
pub fn set_up() -> bool {
    state_dir().is_ok_and(|root| root.join("state").is_file())
}
pub fn state_dir() -> Result<PathBuf> {
    match std::env::var_os("BEZ_DESKTOP_STATE_DIR") {
        Some(path) if !cfg!(windows) => Ok(path.into()),
        _ => system::base_dir(),
    }
}
fn home() -> Result<PathBuf> {
    cfg!(windows)
        .then(|| std::env::var_os("USERPROFILE"))
        .flatten()
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .ok_or_else(|| "the home folder is unknown".into())
}
pub fn release_version() -> String {
    std::env::var("BEZ_CLI_VERSION").unwrap_or_else(|_| {
        option_env!("BEZ_RELEASE_VERSION")
            .unwrap_or(env!("CARGO_PKG_VERSION"))
            .into()
    })
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientConfiguration {
    pub schema: String,
    pub base_url: String,
    pub config_token: String,
    /// Which version of the program wrote the file: for people, not for us.
    #[serde(default, rename = "version")]
    pub _version: Option<String>,
}
/// The client also works with subscriptions of other VPNs, without an account:
/// only a damaged one stops an installation.
pub(crate) fn check_account() -> Result<()> {
    if sources::has_account(&state_dir()?) {
        client_configuration()?;
    }
    Ok(())
}
/// The page has nothing to ask about the subscription.
pub(crate) fn signed_in() -> bool {
    state_dir().is_ok_and(|root| {
        !root.join(INVITATION_PROBLEM).exists()
            && (sources::has_account(&root) || sources::without_panel(&root).unwrap_or(false))
    })
}
pub fn client_configuration() -> Result<ClientConfiguration> {
    client_configuration_at(&state_dir()?)
}
fn client_configuration_at(root: &Path) -> Result<ClientConfiguration> {
    let path = root.join("native-client.json");
    let bytes = read_file(&path, 16_384, true)?;
    let value: ClientConfiguration = serde_json::from_slice(&bytes)?;
    let host = value
        .base_url
        .strip_prefix("https://")
        .ok_or("client origin must use HTTPS")?
        .split('/')
        .next()
        .unwrap_or("");
    if value.schema != "bez.native.client.v1"
        || host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
        || value
            .base_url
            .contains(['\r', '\n', '\0', '?', '#', '@', '\\'])
        || value.config_token.is_empty()
        || value.config_token.len() > 4096
        || value
            .config_token
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("invalid native client configuration".into());
    }
    Ok(value)
}
mod codex;
pub use codex::*;
pub(crate) fn egress_status() -> Result<Value> {
    egress::status(&state_dir()?)
}
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
pub(crate) use autoheal::home_gateway::RouterDoor;
/// One look at the router above: does it carry the VPN for this computer?
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn home_gateway_tick(door: Option<&RouterDoor>, verified: bool) -> Result<Value> {
    autoheal::home_gateway::tick(door, verified)
}
/// Returns the picked servers to an engine that has started anew.
pub(crate) fn keep_group_exits() -> Result<()> {
    group_exits::keep(&state_dir()?)
}
pub(crate) fn egress_guard_tick() -> Result<Value> {
    let root = state_dir()?;
    if !root.join("config.json").is_file() {
        return Ok(json!({"enabled":false}));
    }
    let config: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    if !egress::enabled(&config) {
        return Ok(json!({"enabled":false}));
    }
    check_stop()?;
    egress::reconcile_committing_under_runtime_lock(&root)
}
pub(crate) fn tailscale_smart_status() -> Result<Value> {
    tailscale::status(&state_dir()?)
}
pub(crate) fn tailscale_smart_command(payload: &Value) -> Result<Value> {
    let root = state_dir()?;
    let _lock = RuntimeLock::acquire(&root)?;
    tailscale::command(&root, payload)
}
pub(crate) fn route_catalog_status() -> Result<Value> {
    route_catalog::status(&state_dir()?)
}
/// Countries that a server of this client leaves from, in a fixed order.
pub(crate) fn exit_countries(
    catalog: &Value,
) -> Vec<bez_platform::policy::exit_country::ExitCountry> {
    use bez_platform::policy::exit_country::{known_exit_country, ExitCountry};
    let known: Vec<ExitCountry> = if catalog["available"] == true {
        catalog["routes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| row["declared"]["exitCountry"].as_str())
            .filter_map(|code| ExitCountry::parse(&code.to_ascii_lowercase()).ok())
            .collect()
    } else if catalog["legacyFallback"] == true {
        state_dir()
            .and_then(|root| optional_json(&root.join("config.json"), json!({})))
            .map(|config| {
                config["outbounds"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|row| known_exit_country(row["tag"].as_str()?))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    ExitCountry::REAL
        .into_iter()
        .filter(|country| known.contains(country))
        .collect()
}
pub(crate) use autoheal::failover::{tick as failover_tick, State as FailoverState};

/// A spontaneous engine restart must recover without waiting for a full round.
/// False means another runtime operation owns the lock; no selection was made.
pub(crate) fn restore_after_engine_restart(root: &Path) -> Result<bool> {
    let Some(_lock) = RuntimeLock::try_acquire(root)? else {
        return Ok(false);
    };
    autoheal::restore_first_pick(root)?;
    Ok(true)
}

pub fn autoheal_step(round: &Value) -> Result<Value> {
    autoheal::step(round, false, &|| true)
}
pub fn autoheal_step_manual(round: &Value) -> Result<Value> {
    autoheal::step(round, true, &|| true)
}
pub fn autoheal_step_manual_guarded(round: &Value, guard: impl Fn() -> bool) -> Result<Value> {
    autoheal::step(round, true, &guard)
}
pub fn diagnostic_speed(endpoint: &str) -> Result<Value> {
    autoheal::diagnostic_speed(endpoint)
}
pub fn quick_group_probe_plan() -> Result<Value> {
    autoheal::quick_group_probe_plan()
}
/// Whether this system can do it: the page offers only this.
pub fn supports(args: &[String]) -> bool {
    knows(args) && refusal(args).is_none()
}
fn refusal(args: &[String]) -> Option<&'static str> {
    system::refusal(&args.iter().map(String::as_str).collect::<Vec<_>>())
}
/// The modes this computer cannot use now, each with the reason: a mode that
/// silently disappears looks like a broken page.
pub(crate) fn refused_modes() -> BTreeMap<&'static str, &'static str> {
    ["local", "global", "vpn", "smart-dns"]
        .into_iter()
        .filter_map(|mode| Some((mode, system::refusal(&["connection", mode])?)))
        .collect()
}
/// Whether the client is here and this is its command.
pub fn knows(args: &[String]) -> bool {
    available() && is_command(args)
}
/// Whether this is a command of the client at all.
pub fn is_command(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        Some(
            "proxy"
            | "unproxy"
            | "proxy-mode"
            | "telemetry"
            | "smart-dns-health"
            | "guarded-start"
            | "network"
            | "network-services"
            | "logs"
            | "check"
            | "cline"
            | "connection"
            | "on"
            | "tray-connection"
            | "off"
            | "service-prepare"
            | "service-smart-dns"
            | "service-dns-restore"
            | "hosts"
            | "profile"
            | "smart"
            | "all"
            | "full"
            | "ru"
            | "custom"
            | "mode"
            | "tailscale-smart"
            | "routes"
            | "egress"
            | "routes-refresh"
            | "site-rules-refresh"
            | "exit-country"
            | "vpn"
            | "route-check"
            | "site"
            | "why"
            | "site-policy"
            | "custom-policy"
            | "update"
            | "policy-sync"
            | "policy-share"
            | "follow"
            | "source"
            | "decisions"
            | "heal"
            | "browser",
        ) => true,
        Some("status" | "endpoint") => !args.iter().any(|v| v == "--json"),
        _ => false,
    }
}
pub fn execute(args: &[String]) -> Result<String> {
    execute_guarded(args, || true)
}
pub fn execute_guarded(args: &[String], guard: impl FnOnce() -> bool) -> Result<String> {
    if !knows(args) {
        return Err("native command is unavailable".into());
    }
    if let Some(reason) = refusal(args) {
        return Err(reason.into());
    }
    let root = state_dir()?;
    let mut parts: Vec<&str> = args.iter().map(String::as_str).collect();
    parts.truncate(without_json(&parts));
    let mutating = !only_reads(&parts);
    let cleanup = matches!(
        parts.as_slice(),
        ["off"]
            | ["off", "--verify"]
            | ["guarded-start", "recover", _]
            | ["connection" | "tray-connection", "off" | "local"]
            | ["mode", "proxy"]
            | ["vpn", "off"]
            | ["hosts", "off"]
            | ["service-dns-restore", _]
            | ["telemetry", "off"]
            | ["browser", "remove"]
    );
    if mutating && !cleanup {
        check_stop()?;
    }
    let _lock = if mutating {
        // Switching off waits for a slow request to the site to end, because
        // nobody may be looking at the answer, as with a phone's notification.
        let patience = Duration::from_secs(if cleanup { 45 } else { 5 });
        Some(RuntimeLock::acquire_with_timeout(&root, patience)?)
    } else {
        None
    };
    if !guard() {
        return Err("support_consent_expired".into());
    }
    if mutating {
        if cleanup {
            let _ = configuration::recover_heal_transaction(&root, false);
        } else {
            configuration::recover_heal_transaction(&root, true)?;
        }
    }
    progress::tracked(&root, &parts, || dispatch(&root, &parts))
}
/// Such a command changes nothing and waits for nobody.
fn only_reads(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["status"]
            | ["tailscale-smart"]
            | ["tailscale-smart", "status" | "plan"]
            | ["routes"]
            | ["egress"]
            | ["egress", "status"]
            | ["endpoint"]
            | ["endpoint", "status" | "list"]
            | ["proxy"]
            | ["unproxy"]
            | ["proxy-mode"]
            | ["telemetry", "status"]
            | ["network"]
            | ["network", "--brief"]
            | ["network-services"]
            | ["logs"]
            | ["check"]
            | ["check", "--json"]
            | ["cline"]
            | ["hosts"]
            | ["hosts", "status"]
            | ["smart-dns-health", "get" | "verify"]
            | ["vpn"]
            | ["vpn", "status" | "kill-switch"]
            | ["route-check", _]
            | ["exit-country"]
            | ["exit-country", "--json"]
            | ["site"]
            | ["site", _]
            | ["site", _, "--json"]
            | ["site-policy"]
            | ["why", _]
            | ["why", _, "--json"]
            | ["policy-share"]
            | ["follow"]
            | ["custom", "show" | "path"]
            | ["heal"]
            | ["heal", "status" | "list"]
            | ["decisions", "check"]
            | ["decisions", "check", _]
            | ["source"]
            | ["source", "list"]
            | ["source", "list", "--json"]
            | ["browser", "status" | "reveal"]
    )
}
/// Agents ask every command for JSON; these never answer otherwise.
fn without_json(parts: &[&str]) -> usize {
    let always = matches!(
        parts,
        [
            "network" | "routes" | "egress" | "heal" | "site-policy",
            "--json"
        ] | [
            "egress" | "tailscale-smart",
            "status" | "check" | "plan",
            "--json"
        ] | ["heal", "status" | "list", "--json"]
            | ["custom", "show", "--json"]
            | ["smart-dns-health", "get" | "verify", "--json"]
            | ["route-check", _, "--json"]
    );
    parts.len() - usize::from(always)
}
/// When an installation failed, commands needing the downloaded configuration
/// should explain how to finish setup rather than trying to open a missing file.
fn check_invitation_before_config(root: &Path, parts: &[&str]) -> Result<()> {
    if matches!(
        parts.first(),
        Some(&("on" | "site" | "exit-country" | "route-check" | "update"))
    ) && !root.join("config.json").exists()
    {
        if let Ok(problem) = text(&root.join(INVITATION_PROBLEM)) {
            return Err(format!(
                "BezVPN не подключён. {} Откройте ссылку приглашения снова или подключите подписку в BezVPN.",
                problem.trim()
            ).into());
        }
    }
    Ok(())
}

fn refresh_profile_and_author(
    refresh_profile: impl FnOnce() -> Result<String>,
    refresh_author: impl FnOnce() -> Result<()>,
) -> Result<String> {
    let mut result = refresh_profile()?;
    if let Err(error) = refresh_author() {
        result.push_str(&format!("\nНе удалось обновить правила автора: {error}\n"));
    }
    Ok(result)
}

fn dispatch(root_path: &Path, parts: &[&str]) -> Result<String> {
    check_invitation_before_config(root_path, parts)?;
    let root = root_path.to_path_buf();
    match parts {
        ["heal", rest @ ..] => healing::execute(&root, rest),
        ["source", rest @ ..] => sources::execute(&root, rest),
        ["decisions", "check"] => autoheal::check_decisions(&root, None),
        ["decisions", "check", file] => autoheal::check_decisions(&root, Some(Path::new(file))),
        ["browser", rest @ ..] => {
            browser::registration(&rest.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
        }
        ["status"] => human_status(&root),
        ["endpoint"] | ["endpoint", "status"] => {
            let picked = group_exits::main_pick(&root);
            let mode = text(&root.join("endpoint"))?;
            Ok(format!("{}\n", picked.as_deref().unwrap_or(mode.trim())))
        }
        ["endpoint", "list"] => {
            let config = base_config(&root)?;
            Ok(format!("{}\n", candidates(&config).join("\n")))
        }
        ["endpoint", "auto"] | ["endpoint", "auto", "maxspeed"] => {
            automatic_main(&root, "auto-maxspeed")
        }
        ["endpoint", "auto", "leastping"] => automatic_main(&root, "auto"),
        ["endpoint", "auto", "balanced"] => automatic_main(&root, "auto-balanced"),
        ["endpoint", "group", id, choice] => group_exits::change(&root, id, choice),
        ["endpoint", name] => group_exits::change(&root, group_exit::MAIN, name),
        ["telemetry", mode] => {
            let action = match *mode {
                "on" => TelemetryAction::On,
                "off" => TelemetryAction::Off,
                "status" => TelemetryAction::Status,
                _ => return Err("telemetry expects on|off|status".into()),
            };
            Ok(format!("{}\n", macos_user_cli::telemetry(&root, action)?))
        }
        ["proxy"] => Ok(format!(
            "{}\n",
            macos_user_cli::proxy_exports(&DesktopSnapshot::read(&root)?)
        )),
        ["unproxy"] => Ok(format!("{}\n", macos_user_cli::unproxy_exports())),
        ["proxy-mode"] => Ok(format!(
            "proxy mode: {}\n",
            DesktopSnapshot::read(&root)?.proxy_mode
        )),
        ["proxy-mode", mode @ ("http" | "socks")] => change_proxy_mode(&root, mode),
        ["smart-dns-health", "verify"] => smart_dns_probe::verify(),
        ["smart-dns-health", "get"] => Ok(format!("{}\n", health_settings()?)),
        ["smart-dns-health", "set", value] => {
            let settings = normalize_health(&serde_json::from_str(value)?)?;
            Ok(format!("{}\n", system::apply_health_settings(&settings)?))
        }
        ["network-services"] => Ok(format!("{}\n", system::network_payload(&root)?)),
        ["network-services", request] => {
            let request: Value = serde_json::from_str(request)?;
            let done = change_network_service(&root, &request)?;
            if request["action"] == "dns" && request["mode"] != "smart" {
                verification::dismiss(&root, "local");
            }
            Ok(done)
        }
        ["network"] => network_status(false),
        ["network", "--brief"] => network_status(true),
        ["logs"] => {
            let path = system::log_file(&root)?;
            let contents = match read_file(&path, MAX_FILE, false) {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(_) if !path.exists() => return Ok("BezVPN: no log yet\n".into()),
                Err(e) => return Err(e),
            };
            Ok(format!(
                "{}\n",
                contents
                    .lines()
                    .rev()
                    .take(100)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n")
            ))
        }
        ["cline"] => {
            let d = DesktopSnapshot::read(&root)?;
            Ok(format!("Cline / VS Code через BezVPN\nHTTP proxy: http://127.0.0.1:{}\nSOCKS5: 127.0.0.1:{}\nVS Code settings: {{\"http.proxy\":\"http://127.0.0.1:{}\",\"http.proxySupport\":\"override\"}}\nДля CLI: eval \"$(bezvpn proxy)\"\nПроверка: bezvpn check\n",d.http_port,d.socks_port,d.http_port))
        }
        ["check"] => check_traffic(&root),
        ["check", "--json"] => Ok(format!("{}\n", check_json(&root)?)),
        ["service-prepare"] => {
            ensure_daemon(&root)?;
            Ok("BezVPN: local proxy ready\n".into())
        }
        #[cfg(target_os = "macos")]
        ["guarded-start", "recover", episode] => system::guarded_recovery(&root, episode),
        ["off", "--verify"] => {
            system::shutdown_verified(&root)?;
            Ok("{\"schema\":\"bez.guarded-off.v1\",\"verified\":true}\n".into())
        }
        // Everything at once where the system can do it, else the local port.
        ["on"] => connection(&root, everyday_mode()),
        ["off"] | ["connection" | "tray-connection", "off"] => {
            shutdown(&root)?;
            verification::dismiss(&root, "off");
            Ok("BezVPN выключен, прежние настройки сети возвращены\n".into())
        }
        ["connection" | "tray-connection", mode] => connection(&root, mode),
        // Quick setup measures and rolls back by itself.
        ["connection", mode, "--unverified"] => {
            let answer = apply_connection(&root, mode)?;
            verification::taken(&root, mode);
            Ok(answer)
        }
        ["service-smart-dns", service] => {
            smart_dns_on(&root, Some(service))?;
            Ok("BezVPN: Smart DNS applied to network service\n".into())
        }
        ["service-dns-restore", service] => {
            system::restore_service_dns(&root, service)?;
            verification::dismiss(&root, "local");
            Ok("BezVPN: previous DNS restored\n".into())
        }
        ["hosts"] | ["hosts", "status"] => hosts_status(&root),
        ["hosts", action] => hosts_apply(&root, action, false),
        ["hosts", action, "--accept-unverified"] => hosts_apply(&root, action, true),
        ["vpn"] | ["vpn", "status"] => Ok(format!("VPN tunnel: {}\n", vpn_status()?)),
        ["vpn", "off"] => {
            vpn_off(&root)?;
            verification::dismiss(&root, "local");
            Ok("BezVPN: VPN tunnel disabled\n".into())
        }
        ["vpn", "setup"] => {
            system::vpn_setup(&root)?;
            Ok("Полный VPN разрешён, теперь можно включить режим VPN.\n".into())
        }
        ["vpn", "kill-switch"] => Ok(format!(
            "Kill switch: {}\n",
            if system::kill_switch(&root) {
                "включён"
            } else {
                "выключен"
            }
        )),
        ["vpn", "kill-switch", value @ ("on" | "off")] => {
            system::set_kill_switch(&root, *value == "on")?;
            Ok(if *value == "on" {
                "Kill switch включён: если полный VPN пропадёт, интернет закроется.\n"
            } else {
                "Kill switch выключен: если полный VPN пропадёт, вернётся обычный интернет.\n"
            }
            .into())
        }
        ["vpn", "on"] => {
            verified(&root, "vpn", || vpn_on(&root, "auto"))?;
            Ok(format!("VPN tunnel: {}\n", vpn_status()?))
        }
        ["vpn", "on", backend @ ("auto" | "sing-box" | "xray")] => {
            verified(&root, "vpn", || vpn_on(&root, backend))?;
            Ok(format!("VPN tunnel: {}\n", vpn_status()?))
        }
        ["profile", profile] => change_profile(&root, profile, false),
        ["profile", profile, "--offline" | "--use-cached"] => change_profile(&root, profile, true),
        [profile @ ("smart" | "all" | "full" | "ru"), "--offline" | "--use-cached"] => {
            change_profile(&root, profile, true)?;
            connection(&root, "global")
        }
        [profile @ ("smart" | "all" | "full" | "ru")]
        | [profile @ ("smart" | "all" | "full" | "ru"), "--global"] => {
            change_profile(&root, profile, false)?;
            connection(&root, "global")
        }
        [profile @ ("smart" | "all" | "full" | "ru"), "--local" | "--no-system-proxy"] => {
            change_profile(&root, profile, false)?;
            connection(&root, "local")
        }
        ["mode", name] => switching::change_mode(&root, name),
        ["custom", "show"] => Ok(format!(
            "{}\n",
            optional_json(
                &root.join("custom-policy.json"),
                json!({"block":[],"direct":[],"proxy":[]})
            )?
        )),
        ["custom", "path"] => Ok(format!("{}\n", root.join("custom-policy.json").display())),
        ["custom", "--offline" | "--use-cached"] => {
            change_profile(&root, "custom", true)?;
            connection(&root, "local")
        }
        ["custom"] | ["custom", "local"] => {
            change_profile(&root, "custom", false)?;
            connection(&root, "local")
        }
        ["custom", "global"] => {
            change_profile(&root, "custom", false)?;
            connection(&root, "global")
        }
        ["tailscale-smart"] | ["tailscale-smart", "status"] => {
            Ok(format!("{}\n", tailscale::status(&root)?))
        }
        ["tailscale-smart", action @ ("plan" | "apply" | "restore")] => Ok(format!(
            "{}\n",
            tailscale::command(&root, &json!({"action":action}))?
        )),
        ["tailscale-smart", action @ ("plan" | "apply"), config] => Ok(format!(
            "{}\n",
            tailscale::command(
                &root,
                &json!({"action":action,"config":serde_json::from_str::<Value>(config)?})
            )?
        )),
        ["routes"] => Ok(format!("{}\n", route_catalog::status(&root)?)),
        ["egress"] | ["egress", "status"] => Ok(format!("{}\n", egress::status(&root)?)),
        ["egress", "check"] => Ok(format!("{}\n", egress::reconcile(&root)?)),
        ["routes-refresh" | "site-rules-refresh"] => refresh_routes(&root),
        ["update"] => refresh_profile_and_author(
            || {
                change_profile(
                    &root,
                    &DesktopSnapshot::read(&root)?.profile,
                    root.join("bundle-offline").exists(),
                )
            },
            || {
                if root.join("bundle-offline").exists() {
                    return Ok(());
                }
                configuration::sync_following(&root)
            },
        ),
        ["policy-sync"] => configuration::policy_sync(&root),
        ["policy-share"] => Ok(format!("{}\n", configuration::sharing_status(&root)?)),
        ["policy-share", "set", choice] => Ok(format!(
            "{}\n",
            configuration::set_sharing(&root, &serde_json::from_str(choice)?)?
        )),
        ["follow"] => Ok(format!("{}\n", configuration::following_status(&root)?)),
        ["follow", "off"] => Ok(format!("{}\n", configuration::stop_following(&root)?)),
        ["follow", author] => Ok(format!(
            "{}\n",
            configuration::start_following(&root, author)?
        )),
        ["exit-country", profile, country, ai] => set_country(&root, profile, country, ai),
        ["exit-country"] => configuration::country_choice(&root, false),
        ["exit-country", "--json"] => configuration::country_choice(&root, true),
        ["exit-country", country] => {
            let profile = DesktopSnapshot::read(&root)?.profile;
            set_country(&root, &profile, country, "null")
        }
        ["site", rest @ ..] => site::execute(&root, rest),
        ["site-policy"] => Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&configuration::merged_site_policy(&root)?)?
        )),
        ["site-policy", "--file", file] => {
            let wanted = read_file(Path::new(file), MAX_FILE, false)?;
            configuration::write_site_policy(&root, &serde_json::from_slice(&wanted)?)
        }
        ["site-policy", value] => {
            configuration::write_site_policy(&root, &serde_json::from_str(value)?)
        }
        ["site-policy", value, expected] => {
            if serde_json::to_value(configuration::merged_site_policy(&root)?)?
                != serde_json::from_str::<Value>(expected)?
            {
                return Err("policy_conflict".into());
            }
            configuration::write_site_policy(&root, &serde_json::from_str(value)?)
        }
        ["custom-policy", value] => {
            configuration::write_custom_policy(&root, &serde_json::from_str(value)?, true)
        }
        ["custom-policy", value, expected] => {
            if optional_json(
                &root.join("custom-policy.json"),
                json!({"block":[],"direct":[],"proxy":[]}),
            )? != serde_json::from_str::<Value>(expected)?
            {
                return Err("policy_conflict".into());
            }
            configuration::write_custom_policy(&root, &serde_json::from_str(value)?, true)
        }
        ["custom-policy", value, expected, "save"] => {
            if optional_json(
                &root.join("custom-policy.json"),
                json!({"block":[],"direct":[],"proxy":[]}),
            )? != serde_json::from_str::<Value>(expected)?
            {
                return Err("policy_conflict".into());
            }
            configuration::write_custom_policy(&root, &serde_json::from_str(value)?, false)
        }
        ["why", site] => site_diagnosis::text_for(&root, site),
        ["why", site, "--json"] => site_diagnosis::json_for(&root, site),
        ["route-check", host] => Ok(format!("{}\n", configuration::route_check(&root, host)?)),
        _ => Err(reference::WRONG_WORDS.into()),
    }
}
pub fn secure_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    #[cfg(not(windows))]
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    #[cfg(windows)]
    bez_platform::adapters::windows_native::random_bytes(&mut bytes)?;
    let mut result = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as FormatWrite;
        write!(&mut result, "{byte:02x}")?;
    }
    Ok(result)
}
/// A person or a watchdog put the client on hold.
pub(crate) fn check_stop() -> Result<()> {
    if system::stop_mark()?.symlink_metadata().is_ok() {
        return Err("подключение остановлено защитой проверки; сначала восстановите управление через watchdog".into());
    }
    Ok(())
}
fn uid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { getuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}
#[cfg(unix)]
extern "C" {
    fn getuid() -> u32;
    fn flock(fd: i32, operation: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
}
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) use macos_runtime::ProcessInTransition;
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn desktop_service_process(output: &str) -> Result<Option<Value>> {
    macos_runtime::desktop_service_process(output)
}
/// Where the running client takes connections of other programs.
pub(crate) fn listening_http_port() -> Option<u16> {
    let snapshot = DesktopSnapshot::read(&state_dir().ok()?).ok()?;
    snapshot.socks_listening.then_some(snapshot.http_port)
}
fn change_proxy_mode(root: &Path, mode: &str) -> Result<String> {
    let previous = text(&root.join("proxy-mode"))?;
    if root.join("proxy-state").exists() {
        apply_proxy(root, mode)?;
    }
    if let Err(e) = atomic_write(
        &root.join("proxy-mode"),
        format!("mode={mode}\n").as_bytes(),
    ) {
        if root.join("proxy-state").exists() {
            if let Some(old) = previous.trim().strip_prefix("mode=") {
                let _ = apply_proxy(root, old);
            }
        }
        return Err(e);
    }
    if text(&root.join("proxy-mode"))? != format!("mode={mode}\n") {
        return Err("proxy mode readback failed".into());
    }
    Ok(format!("BezVPN: system proxy mode set to {mode}\n"))
}

fn restart_daemon(root: &Path) -> Result<()> {
    check_stop()?;
    let before = autoheal::choices(root).unwrap_or_default();
    stop_daemon(root)?;
    // Android picks a server at every start of its engine by itself.
    #[cfg(target_os = "android")]
    android::ensure_remembering(root, &before)?;
    #[cfg(not(target_os = "android"))]
    ensure_daemon(root)?;
    // The picks come first; a failure is repaired by the next tick.
    let _ = group_exits::after_start(root);
    // Without it a person waits for the next round, up to several minutes. A
    // server picked by hand needs no choice, and a round comes anyway.
    #[cfg(not(target_os = "android"))]
    let _ = autoheal::first_pick(root, &before);
    Ok(())
}
pub(crate) fn native_runner() -> Result<PathBuf> {
    #[cfg(target_os = "android")]
    return android::program(bez_platform::policy::release::disk_name(TUNNEL_PROGRAM));
    #[cfg(not(target_os = "android"))]
    native_runner_for(
        &std::env::current_exe()?,
        &crate::runtime_cli::runtime_root()?,
    )
}
#[cfg_attr(target_os = "android", allow(dead_code))]
fn native_runner_for(executable: &Path, store: &Path) -> Result<PathBuf> {
    // An updater can still be the previous immutable executable after the
    // pointer switched. Resolve the accepted store again on rollback as well.
    if let Some(directory) = bez_platform::runtime_update::current_directory(store)? {
        return Ok(bez_platform::runtime_update::artifact_path(
            &directory,
            TUNNEL_PROGRAM,
        ));
    }
    native_runner_at(executable)
}
/// Holds the same operation lock used by connection changes while the updater
/// switches all immutable components. Dropping it releases that exclusion.
pub struct RuntimeConsumers {
    _lock: RuntimeLock,
    running: system::Consumers,
}
impl RuntimeConsumers {
    /// The executable a native consumer still runs from, where the platform
    /// records one. A slot it lives in is in use even when no pointer names it.
    pub fn native_program(&self) -> Option<PathBuf> {
        self.running.program()
    }
}
pub fn capture_runtime_consumers() -> Result<RuntimeConsumers> {
    let root = state_dir()?;
    let lock = RuntimeLock::acquire(&root)?;
    Ok(RuntimeConsumers {
        _lock: lock,
        running: system::Consumers::capture(&root)?,
    })
}
/// Starts verifying the connection the system came up with.
pub(crate) fn begin_connection_watch() -> Result<()> {
    if let Err(error) = first_choice::settle(&state_dir()?) {
        eprintln!("the automatic mode was not renewed: {error}");
    }
    verification::started(&state_dir()?)
}
#[cfg(any(test, target_os = "macos"))]
fn competing_vpn(line: &str) -> bool {
    line.contains("(Connected)")
        && line.contains("VPN")
        && !line.trim_end().ends_with("[VPN:io.tailscale.ipn.macsys]")
}

#[cfg(any(test, target_os = "macos"))]
fn blocks_smart_dns(list: &str) -> bool {
    list.lines().any(competing_vpn)
}

/// The names of connected VPN programs, as `scutil --nc list` prints them.
#[cfg(any(test, target_os = "macos"))]
fn connected_vpns(list: &str) -> Vec<String> {
    list.lines()
        .filter(|line| competing_vpn(line))
        .filter_map(|line| line.split('"').nth(1))
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| name.chars().filter(|c| !c.is_control()).take(40).collect())
        .collect()
}
/// Empty when another tunnel is there and its program is not known.
pub(crate) fn other_vpn_name() -> String {
    #[cfg(target_os = "macos")]
    if let Ok(list) = checked(Path::new("/usr/sbin/scutil"), &["--nc", "list"], None, 4) {
        return connected_vpns(&list).join(", ");
    }
    String::new()
}
/// What the page offers for the full VPN.
#[derive(serde::Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VpnOffer {
    /// Its state, once the VPN is allowed here and has one.
    kill_switch: Option<bool>,
    /// The command that allows the VPN, before that.
    setup: Option<&'static str>,
    /// The page itself can ask for the confirmation.
    pub(crate) setup_here: bool,
}
pub(crate) fn vpn_offer() -> VpnOffer {
    state_dir()
        .map(|root| system::tunnel_offer(&root))
        .unwrap_or_default()
}
/// One answer for the page and the tray about a state read a moment ago.
pub(crate) fn main_status(state: &Value) -> Value {
    use bez_platform::policy::main_status::{main_status, Facts};
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    let connection = text(&state["connection"]);
    let selected = text(&state["endpoint"]["selected"]);
    let automatic = selected.starts_with("auto");
    let carrying = state["endpoint"]["active"]
        .as_str()
        .or((!automatic).then_some(selected.as_str()));
    let server = carrying.map(|id| {
        let label = state["endpoint"]["candidates"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|row| row["id"] == id)
            .and_then(|row| row["label"].as_str())
            .unwrap_or(id);
        (id, label)
    });
    let evidence = state_dir()
        .ok()
        .and_then(|root| verification::evidence(&root, &connection, &selected, &state["network"]));
    json!(main_status(&Facts {
        connection: &connection,
        running: state["running"] == true,
        profile: state["profile"].as_str().unwrap_or("smart"),
        automatic,
        server,
        evidence,
        message: state["connectionCheck"]["message"].as_str(),
        other_vpn: state["network"]["otherVpn"].as_str(),
        guarded: state_dir().is_ok_and(|root| guarded(&root)),
    }))
}
pub(crate) use verification::Watcher as ConnectionWatcher;
pub(crate) fn watch_connection(watcher: &mut ConnectionWatcher) -> Result<()> {
    verification::watch(&state_dir()?, watcher)
}
pub(crate) fn round_urgent(root: &Path, last_round: Option<u64>) -> bool {
    verification::round_urgent(root, last_round)
}
pub fn quit() -> Result<()> {
    switching::quit(&state_dir()?)
}
pub fn resume_after_quit() -> Result<()> {
    switching::resume(&state_dir()?)
}
/// Resume only a previously requested local runtime. Existing external system
/// proxy changes are respected and no proxy setting is changed during login.
/// On the other systems the supervisor of services does it.
#[cfg(windows)]
pub fn resume_requested_connection() -> Result<bool> {
    system::resume_requested(&state_dir()?)
}
pub fn reload_runtime_consumers(previous: &mut RuntimeConsumers) -> Result<()> {
    previous.running.reload(&state_dir()?)
}
pub fn restore_runtime_consumers(previous: &mut RuntimeConsumers) -> Result<()> {
    previous.running.restore(&state_dir()?)
}
#[cfg(target_os = "macos")]
pub use macos_runtime::Reconciler as MacRuntimeReconciler;
#[cfg_attr(target_os = "android", allow(dead_code))]
fn native_runner_at(executable: &Path) -> Result<PathBuf> {
    let executable = executable.canonicalize()?;
    Ok(executable
        .parent()
        .ok_or("runtime directory is missing")?
        .join(file_name(
            bez_platform::runtime_update::host_platform()?,
            TUNNEL_PROGRAM,
        )))
}
#[derive(Clone, Debug, Eq, PartialEq)]
// Each system reports only some of these.
#[allow(dead_code)]
pub(crate) enum VpnStatus {
    NativeXray { interface: String },
    SingBox,
    Configured,
    Disabled,
    Unavailable,
}
impl VpnStatus {
    pub(crate) fn running(&self) -> Option<bool> {
        match self {
            Self::NativeXray { .. } | Self::SingBox => Some(true),
            Self::Configured | Self::Disabled => Some(false),
            Self::Unavailable => None,
        }
    }
}
impl std::fmt::Display for VpnStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NativeXray { interface } => {
                write!(formatter, "enabled (native Xray, {interface})")
            }
            Self::SingBox => formatter.write_str("enabled (sing-box)"),
            Self::Configured => formatter.write_str("configured but not running"),
            Self::Disabled => formatter.write_str("disabled"),
            Self::Unavailable => formatter.write_str("unavailable"),
        }
    }
}
mod switching;
use switching::*;
/// The panel's configuration with the other subscriptions, for the page.
pub fn base_configuration() -> Result<Value> {
    base_config(&state_dir()?)
}
fn base_config(root: &Path) -> Result<Value> {
    let p = if root.join("config-base.json").exists() {
        root.join("config-base.json")
    } else {
        root.join("config.json")
    };
    sources::mixed(
        root,
        &serde_json::from_slice(&read_file(&p, MAX_FILE, false)?)?,
    )
}
fn candidates(config: &Value) -> Vec<String> {
    config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|o| bez_domain::is_server_protocol(o["protocol"].as_str()))
        .filter_map(|o| o["tag"].as_str().map(str::to_owned))
        .collect()
}
pub fn recommended_site_policy() -> Result<Value> {
    Ok(serde_json::to_value(
        configuration::recommended_site_policy(&state_dir()?)?,
    )?)
}
pub fn historical_site_groups() -> Result<Value> {
    configuration::historical_site_groups(&state_dir()?)
}
pub fn effective_site_policy() -> Result<Value> {
    Ok(serde_json::to_value(configuration::merged_site_policy(
        &state_dir()?,
    )?)?)
}
/// The way of choosing servers is common; only the main group stops being
/// picked. A pick of an earlier version was for everything and ends as a whole.
fn automatic_main(root: &Path, mode: &str) -> Result<String> {
    if group_exits::read(root)?.of(group_exit::MAIN).is_some() {
        group_exits::change(root, group_exit::MAIN, "auto")?;
    }
    configuration::change_endpoint(root, mode)
}
fn change_profile(root: &Path, profile: &str, offline: bool) -> Result<String> {
    configuration::change_profile(root, profile, offline)
}
fn refresh_routes(root: &Path) -> Result<String> {
    configuration::refresh_routes(root)
}
fn set_country(root: &Path, profile: &str, country: &str, ai: &str) -> Result<String> {
    configuration::set_country(root, profile, country, ai)
}

pub(crate) fn traffic_snapshot() -> Value {
    traffic::snapshot()
}

#[cfg(target_os = "macos")]
pub(crate) fn schedule_traffic_sample() {
    traffic::tick();
}

pub(crate) fn browser_registration(args: &[String]) -> Result<String> {
    if available() {
        let mut command = vec!["browser".to_owned()];
        command.extend_from_slice(args);
        execute_guarded(&command, || true)
    } else {
        browser::registration(args)
    }
}

/// Existing desktop maintenance calls this before starting/reconciling consumers.
#[cfg(target_os = "macos")]
pub(crate) fn recover_browser_transaction() -> Result<bool> {
    let root = state_dir()?;
    if !configuration::heal_transaction_pending(&root) {
        return Ok(false);
    }
    let Some(_lock) = RuntimeLock::try_acquire(&root)? else {
        return Ok(false);
    };
    configuration::recover_heal_transaction(&root, true)?;
    Ok(true)
}
pub(crate) fn browser_recovery_request(
    action: &crate::browser_recovery::Action,
) -> crate::browser_recovery::Reply {
    browser::request(action)
}

#[cfg(test)]
mod tests;
