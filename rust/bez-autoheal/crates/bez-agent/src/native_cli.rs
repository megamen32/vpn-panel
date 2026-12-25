//! Native desktop commands. Product state stays in the installed files;
//! system changes use the existing narrow, durable OS helper.
use bez_platform::adapters::macos_live::DesktopSnapshot;
use bez_platform::adapters::macos_user_cli::{self, TelemetryAction};
use bez_platform::ui::transition::Stage as ProgressStage;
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
mod egress;
mod first_choice;
#[cfg(not(target_os = "macos"))]
pub(crate) mod full_tunnel;
mod healing;
mod invitation;
#[cfg_attr(target_os = "macos", allow(unused_imports))]
pub(crate) use invitation::{HOME_SITE, INVITATION_PROBLEM};
#[cfg(any(target_os = "macos", all(test, unix)))]
mod launchctl_state;
mod log_limits;
pub(crate) use log_limits::{own_logs, shorten_logs};
mod smart_dns_probe;
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) use launchctl_state::disabled as desktop_service_disabled;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_proxy;
#[cfg(target_os = "linux")]
pub(crate) mod linux_services;
#[cfg(any(target_os = "macos", all(test, unix)))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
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
mod sources;
mod tailscale;
mod traffic;
mod verification;
#[cfg(windows)]
mod windows;
// One set of system actions: every system answers to the same names, so the
// shared code never asks which one it runs on.
#[cfg(target_os = "linux")]
use linux as system;
#[cfg(target_os = "macos")]
use macos as system;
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
pub fn state_dir() -> Result<PathBuf> {
    match std::env::var_os("BEZ_DESKTOP_STATE_DIR") {
        Some(path) if !cfg!(windows) => Ok(path.into()),
        _ => system::base_dir(),
    }
}
fn home() -> Result<PathBuf> {
    #[cfg(windows)]
    return std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .ok_or_else(|| "USERPROFILE is missing".into());
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is missing".into())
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
    #[serde(default)]
    pub version: Option<String>,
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
    let path = state_dir()?.join("native-client.json");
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
pub fn launch_codex(arguments: &[String]) -> Result<()> {
    check_stop()?;
    let root = state_dir()?;
    let codex = locate_codex()?;
    let desktop = {
        let _lock = RuntimeLock::acquire(&root)?;
        ensure_daemon(&root)?;
        DesktopSnapshot::read(&root)?
    };
    let http = format!("http://127.0.0.1:{}", desktop.http_port);
    let socks = format!("socks5h://127.0.0.1:{}", desktop.socks_port);
    let mut command = Command::new(codex);
    command
        .args(arguments)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for name in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"] {
        command.env(name, &http);
    }
    for name in ["all_proxy", "ALL_PROXY"] {
        command.env(name, &socks);
    }
    // This is the explicitly requested foreground application. Replacing the
    // process preserves terminal signals and does not leave a lock-holding
    // background wrapper or a subprocess with an artificial session timeout.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(command.exec().into())
    }
    #[cfg(not(unix))]
    {
        let status = command.status()?;
        if status.success() {
            Ok(())
        } else {
            Err("Codex exited unsuccessfully".into())
        }
    }
}
fn locate_codex() -> Result<PathBuf> {
    let own = std::env::current_exe()?.canonicalize()?;
    let mut paths = vec![home()?.join(".local/bin/codex")];
    if let Some(path) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&path).map(|path| path.join("codex")));
    }
    for path in paths {
        let Ok(resolved) = path.canonicalize() else {
            continue;
        };
        let Ok(meta) = fs::metadata(&resolved) else {
            continue;
        };
        if resolved == own || !meta.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        return Ok(resolved);
    }
    Err("Codex не установлен. Установите официальный Codex или восстановите приватный пакет; затем повторите bez codex.".into())
}

pub(crate) fn egress_status() -> Result<Value> {
    egress::status(&state_dir()?)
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
/// Whether this is a command of the client at all.
pub fn knows(args: &[String]) -> bool {
    if !available() {
        return false;
    }
    match args.first().map(String::as_str) {
        Some(
            "help"
            | "--help"
            | "-h"
            | "proxy"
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
            | "tailscale-smart"
            | "routes"
            | "egress"
            | "routes-refresh"
            | "site-rules-refresh"
            | "exit-country"
            | "vpn"
            | "route-check"
            | "site-policy"
            | "custom-policy"
            | "update"
            | "policy-sync"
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
    let parts: Vec<&str> = args.iter().map(String::as_str).collect();
    let mutating = !matches!(
        parts.as_slice(),
        ["help" | "--help" | "-h"]
            | ["status"]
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
            | ["custom", "show" | "path"]
            | ["heal"]
            | ["heal", "status" | "list"]
            | ["decisions", "check"]
            | ["decisions", "check", _]
            | ["source"]
            | ["source", "list"]
            | ["source", "list", "--json"]
            | ["browser", "status" | "reveal"]
    );
    let cleanup = matches!(
        parts.as_slice(),
        ["off"]
            | ["off", "--verify"]
            | ["guarded-start", "recover", _]
            | ["connection" | "tray-connection", "off" | "local"]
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
        Some(RuntimeLock::acquire(&root)?)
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
fn dispatch(root_path: &Path, parts: &[&str]) -> Result<String> {
    let root = root_path.to_path_buf();
    match parts {
        ["help" | "--help" | "-h"] => Ok(help().into()),
        ["heal", rest @ ..] => healing::execute(&root, rest),
        ["source", rest @ ..] => sources::execute(&root, rest),
        ["decisions", "check"] => autoheal::check_decisions(&root, None),
        ["decisions", "check", file] => autoheal::check_decisions(&root, Some(Path::new(file))),
        ["browser", rest @ ..] => {
            browser::registration(&rest.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
        }
        ["status"] => human_status(&root),
        ["endpoint"] | ["endpoint", "status"] => {
            Ok(format!("{}\n", text(&root.join("endpoint"))?.trim()))
        }
        ["endpoint", "list"] => {
            let config = base_config(&root)?;
            Ok(format!("{}\n", candidates(&config).join("\n")))
        }
        ["endpoint", "auto"] | ["endpoint", "auto", "maxspeed"] => {
            change_endpoint(&root, "auto-maxspeed")
        }
        ["endpoint", "auto", "leastping"] => change_endpoint(&root, "auto"),
        ["endpoint", "auto", "balanced"] => change_endpoint(&root, "auto-balanced"),
        ["endpoint", name] => change_endpoint(&root, name),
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
            change_network_service(&root, &serde_json::from_str(request)?)
        }
        ["network"] => network_status(false),
        ["network", "--brief"] => network_status(true),
        ["logs"] => {
            let path = system::log_file(&root)?;
            let contents = match read_file(&path, MAX_FILE, false) {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(_) if !path.exists() => return Ok("bez: no log yet\n".into()),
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
            Ok(format!("Cline / VS Code через Bez\nHTTP proxy: http://127.0.0.1:{}\nSOCKS5: 127.0.0.1:{}\nVS Code settings: {{\"http.proxy\":\"http://127.0.0.1:{}\",\"http.proxySupport\":\"override\"}}\nДля CLI: eval \"$(bez proxy)\"\nПроверка: bez check\n",d.http_port,d.socks_port,d.http_port))
        }
        ["check"] => check_traffic(&root),
        ["check", "--json"] => Ok(format!("{}\n", check_json(&root)?)),
        ["service-prepare"] => {
            ensure_daemon(&root)?;
            Ok("bez: local proxy ready\n".into())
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
            verification::dismiss(&root);
            Ok("BezVPN выключен, прежние настройки сети возвращены\n".into())
        }
        ["connection" | "tray-connection", mode] => connection(&root, mode),
        // Quick setup measures and rolls back by itself.
        ["connection", mode, "--unverified"] => apply_connection(&root, mode),
        ["service-smart-dns", service] => {
            smart_dns_on(&root, Some(service))?;
            Ok("bez: Smart DNS applied to network service\n".into())
        }
        ["service-dns-restore", service] => {
            system::restore_service_dns(&root, service)?;
            Ok("bez: previous DNS restored\n".into())
        }
        ["hosts"] | ["hosts", "status"] => hosts_status(&root),
        ["hosts", action] => hosts_apply(&root, action, false),
        ["hosts", action, "--accept-unverified"] => hosts_apply(&root, action, true),
        ["vpn"] | ["vpn", "status"] => Ok(format!("VPN tunnel: {}\n", vpn_status()?)),
        ["vpn", "off"] => {
            vpn_off(&root)?;
            verification::dismiss(&root);
            Ok("bez: VPN tunnel disabled\n".into())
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
        ["update"] => change_profile(
            &root,
            &DesktopSnapshot::read(&root)?.profile,
            root.join("bundle-offline").exists(),
        ),
        ["policy-sync"] => configuration::policy_sync(&root),
        ["exit-country", profile, country, ai] => set_country(&root, profile, country, ai),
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
        ["route-check", host] => Ok(format!("{}\n", configuration::route_check(&root, host)?)),
        _ => Err("invalid native command arguments; see bez help".into()),
    }
}
fn help() -> &'static str {
    "Bez — native Rust desktop client\nUsage: bez <command>\n\n  status [--json]          Текущий статус\n  on                      Подключить так, как эта система умеет лучше всего\n  connection off|local|global|http|socks|vpn|smart-dns\n  profile smart|full|ru|custom\n  smart|full|ru [--local|--global]\n  endpoint list|status|auto [leastping|maxspeed|balanced]|<route>\n  source list|add <ссылка> [название]|refresh|remove <id>|use all|own|<id>\n  proxy-mode [http|socks]   Вид системного прокси\n  proxy | unproxy          Переменные окружения для терминала\n  tailscale-smart status|plan|apply|restore [JSON]\n  routes                  Каталог: вход, выход, VPS, реле\n  egress status|check     Измеренный IP и допуск групп\n  network [--brief]        Физическая сеть\n  network-services        Сетевые службы\n  hosts status|sync|vpn2|vusa|fin|off\n  vpn on [sing-box]|off|status\n  vpn setup                Один раз разрешить полный VPN\n  vpn kill-switch on|off   Без VPN интернет остаётся закрыт\n  smart-dns-health get|verify|set <JSON>\n  decisions check [файл]  Повторить решения автовыбора из журнала\n  telemetry on|off|status\n  heal on|off|status|test URL|replay HAR|drop HOST\n  codex [args]             Запустить установленный Codex через Bez\n  web | check | logs | cline\n  update | upgrade | auto-update on|off|status|check|now\n  off                     Остановить Bez и восстановить сеть\n  remove [--settings]      Удалить программу, с ключом и настройки (Linux, Windows)\n"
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
fn read_file(path: &Path, limit: u64, private: bool) -> Result<Vec<u8>> {
    #[cfg(windows)]
    {
        bez_platform::adapters::windows_native::reject_reparse(path)?;
        let _ = private;
    }
    let info = fs::symlink_metadata(path)?;
    if !info.is_file() || info.file_type().is_symlink() || info.len() > limit {
        return Err("unsafe or oversized state file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if private && (info.uid() != uid() || info.mode() & 0o077 != 0) {
            return Err("private state must be owned by this user with mode 0600".into());
        }
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        options.custom_flags(0x100);
        #[cfg(not(target_os = "macos"))]
        options.custom_flags(0x20000);
    }
    let file = options.open(path)?;
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err("state file exceeds read limit".into());
    }
    Ok(data)
}
fn text(path: &Path) -> Result<String> {
    Ok(String::from_utf8(read_file(path, MAX_FILE, false)?)?)
}
fn optional_json(path: &Path, fallback: Value) -> Result<Value> {
    revisioned_json(path, fallback).map(|(value, _)| value)
}
/// A JSON file and the revision of the very bytes it was parsed from, so a
/// later comparison speaks about the same file contents as the parsed value.
fn revisioned_json(path: &Path, fallback: Value) -> Result<(Value, Option<String>)> {
    match read_file(path, MAX_FILE, false) {
        Ok(bytes) => Ok((
            serde_json::from_slice(&bytes)?,
            Some(bez_platform::runtime_update::hash_bytes(&bytes)),
        )),
        Err(_) if !path.exists() => Ok((fallback, None)),
        Err(e) => Err(e),
    }
}
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(windows)]
    return bez_platform::adapters::windows_native::atomic_write(path, bytes).map_err(Into::into);
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err("refusing to replace non-regular state".into());
        }
    }
    let parent = path.parent().ok_or("state parent missing")?;
    let temp = parent.join(format!(
        ".native-{}-{}",
        std::process::id(),
        secure_token()?
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let result = (|| -> Result<()> {
        let mut f = opts.open(&temp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&temp, path)?;
        bez_platform::runtime_update::sync_directory(parent)?;
        Ok(())
    })();
    let _ = fs::remove_file(&temp);
    result
}
fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}
pub(crate) struct RuntimeLock {
    _file: File,
}
impl RuntimeLock {
    fn acquire(root: &Path) -> Result<Self> {
        Self::acquire_with_timeout(root, Duration::from_secs(5))
    }
    fn try_acquire(root: &Path) -> Result<Option<Self>> {
        match Self::acquire_with_timeout(root, Duration::ZERO) {
            Ok(lock) => Ok(Some(lock)),
            Err(error) if error.to_string() == "another Bez operation owns the runtime lock" => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
    #[cfg(unix)]
    fn inherited_file() -> Option<File> {
        use std::os::fd::FromRawFd;
        let fd = std::env::var("BEZ_RUNTIME_LOCK_FD")
            .ok()?
            .parse::<i32>()
            .ok()?;
        if fd < 3 {
            return None;
        }
        // The syscall rejects invalid descriptors without constructing an invalid
        // BorrowedFd. Only the successful, close-on-exec duplicate becomes ours.
        let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if duplicate < 0 {
            None
        } else {
            Some(unsafe { File::from_raw_fd(duplicate) })
        }
    }
    fn acquire_with_timeout(root: &Path, timeout: Duration) -> Result<Self> {
        // Capture before opening anything: a stale descriptor number must not be
        // recycled by our own open and mistaken for an inherited lock.
        #[cfg(unix)]
        let inherited = Self::inherited_file();
        let path = root.join("runtime.lock");
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err("unsafe runtime lock".into());
            }
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            #[cfg(target_os = "macos")]
            opts.custom_flags(0x100);
            #[cfg(not(target_os = "macos"))]
            opts.custom_flags(0x20000);
        }
        #[cfg(windows)]
        let file = {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0).custom_flags(0x0020_0000);
            let deadline = Instant::now() + timeout;
            loop {
                match opts.open(&path) {
                    Ok(file) => break file,
                    Err(error)
                        if matches!(error.raw_os_error(), Some(32 | 33))
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(30))
                    }
                    Err(error) => return Err(format!("Bez runtime lock: {error}").into()),
                }
            }
        };
        #[cfg(not(windows))]
        let file = opts.open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::{fs::MetadataExt, io::AsRawFd};
            let meta = file.metadata()?;
            if meta.uid() != uid() || meta.mode() & 0o022 != 0 {
                return Err("unsafe runtime lock owner".into());
            }
            // macOS /dev/fd path metadata can report a different device from
            // fstat. Check the actual owned descriptor, including flock ownership;
            // matching an inode alone does not exclude another open description.
            if let Some(inherited) = inherited {
                if inherited
                    .metadata()
                    .is_ok_and(|m| m.dev() == meta.dev() && m.ino() == meta.ino())
                    && unsafe { flock(inherited.as_raw_fd(), 2 | 4) } == 0
                {
                    return Ok(Self { _file: inherited });
                }
            }
            let deadline = Instant::now() + timeout;
            loop {
                if unsafe { flock(file.as_raw_fd(), 2 | 4) } == 0 {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err("another Bez operation owns the runtime lock".into());
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        }
        Ok(Self { _file: file })
    }
}
#[cfg(all(test, unix))]
mod runtime_lock_tests {
    use super::*;
    use std::os::unix::{fs::DirBuilderExt, io::AsRawFd, process::CommandExt};

    fn fixture() -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "bez-runtime-lock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::write(root.join("probe"), b"owned descriptor fixture").unwrap();
        root
    }

    fn child(root: &Path, case: &str, inherited: Option<i32>) {
        let output = root.join(format!("{case}.out"));
        let errors = root.join(format!("{case}.err"));
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "native_cli::runtime_lock_tests::runtime_lock_child_fixture",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("BEZ_TEST_RUNTIME_LOCK_ROOT", root)
            .env("BEZ_TEST_RUNTIME_LOCK_CASE", case)
            .env_remove("BEZ_RUNTIME_LOCK_FD")
            .stdin(Stdio::null())
            .stdout(File::create(&output).unwrap())
            .stderr(File::create(&errors).unwrap());
        if let Some(fd) = inherited {
            command.env("BEZ_RUNTIME_LOCK_FD", fd.to_string());
            // Change inheritance only in this owned child, never in the test
            // process where another parallel test may launch a subprocess.
            unsafe {
                command.pre_exec(move || {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let mut process = command.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = process.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = process.kill();
                let cleanup = Instant::now() + Duration::from_secs(1);
                while process.try_wait().unwrap().is_none() && Instant::now() < cleanup {
                    std::thread::sleep(Duration::from_millis(10));
                }
                panic!("owned runtime-lock fixture exceeded its deadline");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(fs::metadata(&output).unwrap().len() < 65_536);
        assert!(fs::metadata(&errors).unwrap().len() < 65_536);
        let output = fs::read_to_string(output).unwrap();
        let errors = fs::read_to_string(errors).unwrap();
        assert!(status.success(), "{case}: {status}; {output}; {errors}");
        assert!(output.contains(&format!("runtime-lock-fixture-complete:{case}")));
    }

    #[test]
    #[ignore = "owned subprocess entrypoint, executed by the runtime-lock regressions"]
    fn runtime_lock_child_fixture() {
        let root = PathBuf::from(std::env::var_os("BEZ_TEST_RUNTIME_LOCK_ROOT").unwrap());
        let case = std::env::var("BEZ_TEST_RUNTIME_LOCK_CASE").unwrap();
        // Environment mutation is confined to this exact single-test child.
        match case.as_str() {
            "invalid" => std::env::set_var("BEZ_RUNTIME_LOCK_FD", i32::MAX.to_string()),
            "malformed" => std::env::set_var("BEZ_RUNTIME_LOCK_FD", "not-a-descriptor"),
            "closed" => {
                let file = File::open(root.join("probe")).unwrap();
                std::env::set_var("BEZ_RUNTIME_LOCK_FD", file.as_raw_fd().to_string());
                drop(file);
            }
            _ => {}
        }
        let result = RuntimeLock::acquire_with_timeout(&root, Duration::ZERO);
        if case == "inherited" {
            let original = std::env::var("BEZ_RUNTIME_LOCK_FD")
                .unwrap()
                .parse::<i32>()
                .unwrap();
            let guard = result.expect("the actual inherited locked description must be accepted");
            assert_ne!(guard._file.as_raw_fd(), original);
            assert_ne!(
                unsafe { libc::fcntl(guard._file.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                0
            );
            drop(guard);
            assert!(
                unsafe { libc::fcntl(original, libc::F_GETFD) } >= 0,
                "original descriptor was closed"
            );
            let contender = OpenOptions::new()
                .read(true)
                .write(true)
                .open(root.join("runtime.lock"))
                .unwrap();
            assert_ne!(
                unsafe { flock(contender.as_raw_fd(), 2 | 4) },
                0,
                "dropping a duplicate released the inherited lock"
            );
        } else {
            let error = result
                .err()
                .expect("an unrelated or invalid descriptor cannot bypass the held lock");
            assert_eq!(
                error.to_string(),
                "another Bez operation owns the runtime lock"
            );
        }
        println!("runtime-lock-fixture-complete:{case}");
    }

    #[test]
    fn runtime_lock_accepts_actual_inherited_description_without_closing_original() {
        let root = fixture();
        let owner = RuntimeLock::acquire_with_timeout(&root, Duration::ZERO).unwrap();
        child(&root, "inherited", Some(owner._file.as_raw_fd()));
        drop(owner);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runtime_lock_refuses_same_inode_unlocked_and_mismatched_descriptions() {
        let root = fixture();
        let owner = RuntimeLock::acquire_with_timeout(&root, Duration::ZERO).unwrap();
        let same = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join("runtime.lock"))
            .unwrap();
        let other = File::open(root.join("probe")).unwrap();
        child(&root, "same-inode-unlocked", Some(same.as_raw_fd()));
        child(&root, "mismatched", Some(other.as_raw_fd()));
        drop((owner, same, other));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runtime_lock_refuses_invalid_malformed_and_recycled_descriptors() {
        let root = fixture();
        let owner = RuntimeLock::acquire_with_timeout(&root, Duration::ZERO).unwrap();
        for case in ["invalid", "malformed", "closed"] {
            child(&root, case, None);
        }
        drop(owner);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(not(windows))]
pub(crate) fn desktop_operation_lock() -> Result<RuntimeLock> {
    RuntimeLock::acquire(&state_dir()?)
}
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn desktop_service_process(output: &str) -> Result<Option<Value>> {
    macos_runtime::desktop_service_process(output)
}
pub struct ProcessResult {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}
/// Where the running client takes connections of other programs.
pub(crate) fn listening_http_port() -> Option<u16> {
    let snapshot = DesktopSnapshot::read(&state_dir().ok()?).ok()?;
    snapshot.socks_listening.then_some(snapshot.http_port)
}
pub fn run(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    seconds: u64,
) -> Result<ProcessResult> {
    run_with_timeout(program, args, input, Duration::from_secs(seconds))
}
#[cfg(windows)]
fn run_with_timeout(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<ProcessResult> {
    process_capture::run(
        &windows::command_path(program)?,
        windows::command_arguments(program, args),
        input,
        timeout,
    )
}
#[cfg(not(windows))]
fn run_with_timeout(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<ProcessResult> {
    run_with_timeout_guarded(program, args, input, timeout, || true)
}
#[cfg(not(windows))]
fn run_with_timeout_guarded(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
    admitted: impl Fn() -> bool,
) -> Result<ProcessResult> {
    if !admitted() {
        return Err("native readback cancelled".into());
    }
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn()?;
    let capture = |mut stream: Box<dyn Read + Send>| {
        std::thread::spawn(move || -> io::Result<(Vec<u8>, bool)> {
            let mut bytes = Vec::new();
            let mut buf = [0u8; 8192];
            let mut overflow = false;
            loop {
                let n = stream.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let take = n.min((MAX_FILE as usize).saturating_sub(bytes.len()));
                bytes.extend_from_slice(&buf[..take]);
                overflow |= take < n;
            }
            Ok((bytes, overflow))
        })
    };
    let stdout = capture(Box::new(child.stdout.take().ok_or("missing stdout")?));
    let stderr = capture(Box::new(child.stderr.take().ok_or("missing stderr")?));
    let input_thread = if let Some(bytes) = input {
        let data = bytes.to_vec();
        let mut stdin = child.stdin.take().ok_or("missing stdin")?;
        Some(std::thread::spawn(move || stdin.write_all(&data)))
    } else {
        None
    };
    let deadline = Instant::now() + timeout;
    let mut cancelled = false;
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break Some(s);
        }
        cancelled = !admitted();
        if cancelled || Instant::now() >= deadline {
            #[cfg(unix)]
            unsafe {
                kill(-(child.id() as i32), 9);
            }
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // A child must not outlive its direct command and retain stdout pipes.
    #[cfg(unix)]
    unsafe {
        kill(-(child.id() as i32), 9);
    }
    if let Some(t) = input_thread {
        let _ = t.join();
    }
    let (out, out_large) = stdout.join().map_err(|_| "stdout reader failed")??;
    let (err, err_large) = stderr.join().map_err(|_| "stderr reader failed")??;
    let status = status.ok_or(if cancelled {
        "native readback cancelled"
    } else {
        "native operation timed out; inspect helper rollback receipt"
    })?;
    if out_large || err_large {
        return Err("native component exceeded output limit".into());
    }
    Ok(ProcessResult {
        status: status.code().unwrap_or(1),
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
    })
}
fn checked(program: &Path, args: &[&str], input: Option<&[u8]>, seconds: u64) -> Result<String> {
    let r = run(program, args, input, seconds)?;
    if r.status != 0 {
        return Err(format!(
            "native operation failed ({}): {}",
            r.status,
            r.stderr.chars().take(500).collect::<String>()
        )
        .into());
    }
    Ok(r.stdout)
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
    Ok(format!("bez: system proxy mode set to {mode}\n"))
}

fn restart_daemon(root: &Path) -> Result<()> {
    check_stop()?;
    stop_daemon(root)?;
    ensure_daemon(root)
}
pub(crate) fn native_runner() -> Result<PathBuf> {
    native_runner_for(
        &std::env::current_exe()?,
        &crate::runtime_cli::runtime_root()?,
    )
}
fn native_runner_for(executable: &Path, store: &Path) -> Result<PathBuf> {
    // An updater can still be the previous immutable executable after the
    // pointer switched. Resolve the accepted store again on rollback as well.
    if let Some(directory) = bez_platform::runtime_update::current_directory(store)? {
        return Ok(bez_platform::runtime_update::artifact_path(
            &directory,
            "bez-native-xray",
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
/// The names of connected VPN programs, as `scutil --nc list` prints them.
#[cfg(any(test, target_os = "macos"))]
fn connected_vpns(list: &str) -> Vec<String> {
    list.lines()
        .filter(|line| line.contains("(Connected)"))
        .filter_map(|line| line.split('"').nth(1))
        .map(str::trim)
        // Tailscale is a private network, not a way to the internet.
        .filter(|name| !name.is_empty() && !name.contains("Tailscale"))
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
/// Resume only a previously requested local runtime. Existing external system
/// proxy changes are respected and no proxy setting is changed during login.
pub fn resume_requested_connection() -> Result<bool> {
    system::resume_requested(&state_dir()?)
}
pub fn reload_runtime_consumers(previous: &mut RuntimeConsumers) -> Result<()> {
    previous.running.reload(&state_dir()?)
}
pub fn restore_runtime_consumers(previous: &mut RuntimeConsumers) -> Result<()> {
    previous.running.restore(&state_dir()?)
}
#[cfg(any(target_os = "macos", all(test, unix)))]
pub use macos_runtime::Reconciler as MacRuntimeReconciler;
fn native_runner_at(executable: &Path) -> Result<PathBuf> {
    let executable = executable.canonicalize()?;
    Ok(executable
        .parent()
        .ok_or("runtime directory is missing")?
        .join(if cfg!(windows) {
            "bez-native-xray.exe"
        } else {
            "bez-native-xray"
        }))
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
type CleanupStep<'a> = (&'a str, Box<dyn FnOnce() -> Result<()> + 'a>);
fn cleanup_steps(steps: Vec<CleanupStep<'_>>) -> Result<()> {
    let mut failures = Vec::new();
    for (name, operation) in steps {
        if let Err(error) = operation() {
            failures.push(format!("{name}: {error}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!("cleanup incomplete; {}", failures.join("; ")).into())
    }
}
fn shutdown(root: &Path) -> Result<()> {
    #[cfg(windows)]
    atomic_write(&root.join("connection-requested"), b"off\n")?;
    cleanup_steps(vec![
        (
            "Tailscale Smart restoration",
            Box::new(|| tailscale::restore_if_configured(root)),
        ),
        ("DNS restoration", Box::new(|| dns_off(root))),
        ("VPN shutdown", Box::new(|| vpn_off_mode(root, false))),
        ("system proxy restoration", Box::new(|| restore_proxy(root))),
        ("Xray shutdown", Box::new(|| stop_daemon(root))),
    ])
}

fn vpn_off(root: &Path) -> Result<()> {
    vpn_off_mode(root, true)
}

fn everyday_mode() -> &'static str {
    if system::refusal(&["connection", "global"]).is_none() {
        "global"
    } else if system::refusal(&["connection", "vpn"]).is_none() {
        "vpn"
    } else {
        "local"
    }
}
fn connection(root: &Path, mode: &str) -> Result<String> {
    verified(root, mode, || apply_connection(root, mode))
}
/// Applies a mode and gives the network back when it carries no traffic.
fn verified<T>(root: &Path, mode: &str, apply: impl FnOnce() -> Result<T>) -> Result<T> {
    let target = verification::canonical(mode);
    let previous = verification::observed(root);
    let output = apply().inspect_err(|_| verification::switch_failed(root, target, &previous))?;
    progress::step(root, ProgressStage::Verifying);
    verification::settle(root, target, &previous)?;
    Ok(output)
}
fn apply_connection(root: &Path, mode: &str) -> Result<String> {
    if !matches!(
        mode,
        "smart-dns" | "local" | "global" | "http" | "socks" | "vpn"
    ) {
        return Err("unsupported connection mode".into());
    }
    tailscale::restore_if_configured(root)?;
    match mode {
        "smart-dns" => {
            progress::step(root, ProgressStage::Connecting);
            smart_dns_on(root, None)?;
        }
        "local" => {
            dns_off(root)?;
            vpn_off(root)?;
            restore_proxy(root)?;
            ensure_daemon(root)?;
        }
        "global" | "http" | "socks" => {
            let target = if mode == "global" {
                DesktopSnapshot::read(root)?.proxy_mode
            } else {
                mode.into()
            };
            dns_off(root)?;
            vpn_off(root)?;
            ensure_daemon(root)?;
            apply_proxy(root, &target)?;
            if let Err(e) = atomic_write(
                &root.join("proxy-mode"),
                format!("mode={target}\n").as_bytes(),
            ) {
                let _ = restore_proxy(root);
                return Err(e);
            }
        }
        "vpn" => {
            progress::step(root, ProgressStage::Connecting);
            vpn_on(root, "auto")?;
            restore_proxy(root)?;
        }
        _ => return Err("connection expects off|local|global|http|socks|vpn|smart-dns".into()),
    }
    #[cfg(windows)]
    atomic_write(
        &root.join("connection-requested"),
        format!("{mode}\n").as_bytes(),
    )?;
    Ok(format!("bez: connection {mode}\n"))
}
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
fn hosts_status(root: &Path) -> Result<String> {
    let content = text(Path::new("/etc/hosts"))?;
    let begin = bez_platform::policy::hosts::HOSTS_BLOCK_BEGIN;
    let end = bez_platform::policy::hosts::HOSTS_BLOCK_END;
    let block = content
        .split_once(begin)
        .and_then(|(_, tail)| tail.split_once(end).map(|(b, _)| b))
        .unwrap_or("");
    let count = block
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .count();
    let edge = block
        .lines()
        .find_map(|l| {
            l.strip_prefix("# OpenAI/Claude via ")
                .and_then(|v| v.split_whitespace().next())
        })
        .unwrap_or("");
    Ok(format!("BEZ hosts: {count} active address entries; selected edge: {edge}\nBEZ hosts: wildcard artifact frames use SmartDNS (not /etc/hosts)\n{}",
        if root.join("hosts-disabled").exists(){"BEZ hosts: automatic updates disabled\n"}else{""}))
}
pub fn normalize_health(v: &Value) -> Result<Value> {
    let object = v
        .as_object()
        .ok_or("Smart DNS settings must be an object")?;
    let mut defaults =
        json!({"mode":"warn","timeout":12,"attempts":2,"retryDelay":1,"interval":60,"grace":2});
    for (key, value) in object {
        if defaults.get(key).is_none() {
            return Err("unknown Smart DNS health field".into());
        }
        defaults[key] = value.clone();
    }
    let mode = defaults["mode"].as_str().ok_or("invalid health mode")?;
    if !matches!(mode, "off" | "warn" | "strict") {
        return Err("invalid health mode".into());
    }
    for (key, low, high) in [
        ("timeout", 2, 25),
        ("attempts", 1, 3),
        ("retryDelay", 0, 5),
        ("interval", 15, 600),
        ("grace", 0, 10),
    ] {
        let value = defaults[key]
            .as_i64()
            .ok_or("health setting must be an integer")?;
        if !(low..=high).contains(&value) {
            return Err("health setting is out of range".into());
        }
    }
    if mode == "strict"
        && 2 * defaults["timeout"].as_i64().unwrap_or(0)
            * defaults["attempts"].as_i64().unwrap_or(0)
            + defaults["retryDelay"].as_i64().unwrap_or(0)
                * (defaults["attempts"].as_i64().unwrap_or(0) - 1)
            + defaults["grace"].as_i64().unwrap_or(0)
            > 85
    {
        return Err("strict health budget exceeds 85 seconds".into());
    }
    Ok(defaults)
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
fn check_json(root: &Path) -> Result<Value> {
    let d = DesktopSnapshot::read(root)?;
    let start = Instant::now();
    let proxy = format!("http://127.0.0.1:{}", d.http_port);
    let response = if d.socks_listening {
        run(
            Path::new("/usr/bin/curl"),
            &[
                "-q",
                "--silent",
                "--show-error",
                "--max-time",
                "8",
                "--proxy",
                &proxy,
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}",
                "https://t.me/",
            ],
            None,
            10,
        )
        .ok()
    } else {
        None
    };
    let code = response
        .as_ref()
        .and_then(|r| r.stdout.trim().parse::<u16>().ok());
    let good = response.as_ref().is_some_and(|r| r.status == 0)
        && code.is_some_and(|n| (200..400).contains(&n));
    Ok(
        json!({"ok":good,"checkedAtUnix":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs(),
        "checks":[{"id":"telegram","path":"http-proxy","reachable":good,"httpCode":code,
            "classification":if good{"reachable"}else if d.socks_listening{"failed"}else{"proxy-off"},"latencyMs":start.elapsed().as_millis()}]}),
    )
}
fn check_traffic(root: &Path) -> Result<String> {
    let d = DesktopSnapshot::read(root)?;
    if !d.socks_listening {
        return Err("local Xray is not running".into());
    }
    let proxy = format!("http://127.0.0.1:{}", d.http_port);
    let r = checked(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "--silent",
            "--show-error",
            "--max-time",
            "8",
            "--proxy",
            &proxy,
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "https://t.me/",
        ],
        None,
        10,
    )?;
    if !r.starts_with(['2', '3']) {
        return Err(format!("Telegram traffic check failed: HTTP {r}").into());
    }
    Ok(format!(
        "✓ Telegram: HTTP {r}\nПроверка завершена успешно\n"
    ))
}
fn balancer_fallback(config: &Value, group: &str) -> Option<String> {
    config["routing"]["balancers"]
        .as_array()?
        .iter()
        .find(|balancer| balancer["tag"] == group)?["fallbackTag"]
        .as_str()
        .map(str::to_owned)
}
/// Bez disables Xray's observer, so a balancer with no override and no pick
/// sends its traffic to the configured fallback. Only a strictly decoded
/// reply with both observations empty proves that the fallback is in use.
fn effective_route(readback: &str, fallback: Option<String>) -> Option<(String, &'static str)> {
    autoheal::parse_observation(readback)
        .ok()?
        .effective_tag(None)
        .map(|endpoint| (endpoint, "selected"))
        .or_else(|| fallback.map(|endpoint| (endpoint, "fallback")))
}
/// Identifies the running engine so a restart, which drops every override,
/// can be noticed without waiting for the next scheduled round.
/// The engine's own state record: which file it came from and what it says.
/// A supervisor that died without cleaning up leaves its record behind, so
/// only a record whose engine process still exists describes the engine.
fn engine_state(root: &Path) -> Option<(&'static str, Value)> {
    live_engine_state(root, process_alive)
}
fn live_engine_state(root: &Path, alive: impl Fn(u32) -> bool) -> Option<(&'static str, Value)> {
    ["native-xray-proxy-state.json", "native-xray-state.json"]
        .into_iter()
        .find_map(|name| {
            serde_json::from_slice(&read_file(&root.join(name), 262_144, false).ok()?)
                .ok()
                .filter(|value: &Value| {
                    value["childPid"]
                        .as_u64()
                        .and_then(|pid| u32::try_from(pid).ok())
                        .is_some_and(&alive)
                })
                .map(|value| (name, value))
        })
}
fn process_alive(pid: u32) -> bool {
    #[cfg(windows)]
    return bez_platform::adapters::windows_native::process_running(pid);
    #[cfg(unix)]
    return pid > 1
        && i32::try_from(pid).is_ok_and(|pid| {
            (unsafe { libc::kill(pid, 0) }) == 0
                || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        });
    #[cfg(not(any(unix, windows)))]
    return pid > 1;
}
fn generation_from_state((name, value): &(&str, Value)) -> String {
    format!(
        "{name}:{}:{}:{}",
        value["childPid"], value["startedAtUnixMs"], value["configRevision"]
    )
}
pub fn engine_generation(root: &Path) -> Option<String> {
    engine_state(root).as_ref().map(generation_from_state)
}
/// A fallback read from a configuration describes the running engine only
/// when that engine was started from the same bytes the configuration was
/// parsed from; during a reload the old engine may still answer with the
/// previous configuration's fallback. An engine that records no revision is
/// never trusted with a fallback.
fn engine_runs_config(record: Option<&Value>, revision: Option<&str>) -> bool {
    record
        .and_then(|value| value["configRevision"].as_str())
        .is_some_and(|running| revision == Some(running))
}
fn active_routes(root: &Path, config: &Value, revision: Option<&str>, running: bool) -> Vec<Value> {
    if !running {
        return Vec::new();
    }
    let configured = autoheal::configured_groups(config);
    let policy = configuration::merged_site_policy(root).ok();
    let allowed = candidates(config);
    let engine = engine_state(root);
    let generation = engine.as_ref().map(generation_from_state);
    let loaded = engine_runs_config(engine.as_ref().map(|(_, record)| record), revision);
    let groups = configured
        .keys()
        .filter(|tag| {
            !policy.as_ref().is_some_and(|policy| {
                policy.groups.iter().any(|group| {
                    !group.enabled
                        && bez_platform::policy::site_rules::site_group_tag(group) == tag.as_str()
                })
            })
        })
        .take(27)
        .map(|tag| {
            let role = policy
                .as_ref()
                .and_then(|policy| {
                    bez_platform::policy::site_rules::site_group_preferences(policy, tag)
                })
                .map(|group| group.name.clone())
                .unwrap_or_else(|| "Main".into());
            (tag.clone(), role)
        })
        .collect::<Vec<_>>();
    // Each observed group retains the existing RPC/process deadline. Parallel
    // readback prevents a configurable group count multiplying API latency.
    std::thread::scope(|scope| {
        let jobs = groups
            .into_iter()
            .map(|(tag, role)| {
                let allowed = &allowed;
                let fallback = loaded.then(|| balancer_fallback(config, &tag)).flatten();
                scope.spawn(move || {
                    let endpoint = run(
                        &engine_binary(root),
                        &["api", "bi", "--server=127.0.0.1:28111", "--timeout=1", &tag],
                        None,
                        2,
                    )
                    .ok()
                    .filter(|result| result.status == 0)
                    .and_then(|result| {
                        effective_route(&result.stdout, fallback)
                    })
                    .filter(|(endpoint, _)| allowed.contains(endpoint));
                    let source = endpoint.as_ref().map(|(_, source)| *source);
                    let endpoint = endpoint.map(|(endpoint, _)| endpoint);
                    Some(json!({"role":role,"group":tag,"tag":endpoint,"verified":source==Some("selected"),"source":source}))
                })
            })
            .collect::<Vec<_>>();
        let routes = jobs
            .into_iter()
            .filter_map(|job| job.join().ok().flatten())
            .collect::<Vec<_>>();
        // A fallback speaks for the engine checked before the readback; if
        // another engine answered meanwhile, it may not be that engine's.
        same_engine_routes(routes, generation == engine_generation(root))
    })
}
fn same_engine_routes(routes: Vec<Value>, same_engine: bool) -> Vec<Value> {
    routes
        .into_iter()
        .map(|mut route| {
            if !same_engine && route["source"] == "fallback" {
                route["tag"] = Value::Null;
                route["source"] = Value::Null;
                route["verified"] = json!(false);
            }
            route
        })
        .collect()
}
pub fn snapshot() -> Result<Value> {
    snapshot_at(&state_dir()?)
}
fn snapshot_at(root: &Path) -> Result<Value> {
    snapshot_base(root).map(|mut value| {
        value["connectionCheck"] = json!(verification::view(root));
        with_transition(value, progress::view(root))
    })
}
/// Adds the running change, so a momentary unknown readback shows its stage.
fn with_transition(mut value: Value, transition: Option<Value>) -> Value {
    if let Some(view) = transition {
        if view["active"] == true || view["stage"] == "failed" {
            value["connectionStatus"] = view["statusLabel"].clone();
        }
        value["transition"] = view;
    }
    value
}
/// What only the running system can tell; the rest of the status is shared.
struct SystemReading {
    running: bool,
    connection: &'static str,
    proxy_managed: bool,
    proxy_error: Option<String>,
    network: Value,
    smart_dns: Value,
}
fn snapshot_base(root: &Path) -> Result<Value> {
    let d = match DesktopSnapshot::read(root) {
        Ok(value) => value,
        Err(error) => {
            return Ok(json!({
                "platform":std::env::consts::OS,
                "running":null,"connection":"unknown","transport":"unknown","connectionStatus":"Требуется установка или восстановление",
                "configuration":{"available":false,"error":error.to_string()},
                "routing":{"mode":"unknown"},"profile":"unknown",
                "endpoint":{"selected":"unknown","active":null,"activeVerified":false,"routes":[],"strategy":"unknown","candidates":[]},
                "proxy":{"http":null,"socks":null},"proxyManaged":null,
                "network":{"available":false,"state":"unknown","services":[],"error":"installed desktop state is unavailable"},
                "smartDns":{"configured":null,"active":null,"running":null,"state":"unknown","scoped":null},
                "telemetry":{"enabled":null},"clientVersion":release_version(),"nativeRuntime":true
            }));
        }
    };
    let reading = system::reading(root, &d)?;
    let (base, config_error) = match base_config(root) {
        Ok(value) => (value, None),
        Err(error) => (json!({}), Some(error.to_string())),
    };
    let (runtime, revision, runtime_error) =
        match revisioned_json(&root.join("config.json"), base.clone()) {
            Ok((value, revision)) => (value, revision, None),
            Err(error) => (json!({}), None, Some(error.to_string())),
        };
    let routes = active_routes(root, &runtime, revision.as_deref(), reading.running);
    let active = routes
        .iter()
        .find(|r| r["role"] == "Main")
        .and_then(|r| r["tag"].as_str())
        .map(str::to_owned);
    let nodes = route_catalog::candidate_rows(root, &base, candidates(&base));
    let status = match reading.connection {
        "off" => "Выключено",
        "local" => "Локальный прокси",
        "global" => "Системный прокси",
        "smart-dns" => "Smart DNS",
        "vpn" => "VPN",
        _ => "Требуется проверка",
    };
    let telemetry = match macos_user_cli::telemetry(root, TelemetryAction::Status) {
        Ok(value) => json!({"enabled":value=="on"}),
        Err(error) => json!({"enabled":null,"error":error.to_string()}),
    };
    Ok(json!({
        "platform":std::env::consts::OS,
        "running":reading.running,"connection":reading.connection,"transport":d.proxy_mode,"connectionStatus":status,
        "configuration":{"available":config_error.is_none()&&runtime_error.is_none(),"error":config_error.or(runtime_error)},
        "routing":{"mode":match d.profile.as_str(){"all"=>"full","ru"=>"except-ru",v=>v}},"profile":d.profile,
        "endpoint":{"selected":d.selected_endpoint,"active":active,"activeVerified":active.is_some(),"routes":routes,
          "strategy":bez_domain::auto_route::endpoint_strategy_name(&d.selected_endpoint),"candidates":nodes},
        "proxy":{"http":format!("http://127.0.0.1:{}",d.http_port),"socks":format!("socks5h://127.0.0.1:{}",d.socks_port),
            "readbackAvailable":reading.proxy_error.is_none(),"error":reading.proxy_error},
        "proxyManaged":reading.proxy_managed,"network":reading.network,"smartDns":reading.smart_dns,
        "telemetry":telemetry,"clientVersion":release_version(),"nativeRuntime":true
    }))
}
fn human_status(root: &Path) -> Result<String> {
    let s = snapshot()?;
    let d = DesktopSnapshot::read(root)?;
    Ok(format!("Bez — текущий статус\nСостояние: {}\nПрофиль: {}\nПодключение: {}\nHTTP/HTTPS: 127.0.0.1:{}\nSOCKS: 127.0.0.1:{}\nРежим системного proxy (Global): {}\nEndpoint: {}\nWeb: http://127.0.0.1:28110\n",if d.socks_listening{"запущен"}else{"выключен"},d.profile,s["connectionStatus"].as_str().unwrap_or("не определено"),d.http_port,d.socks_port,d.proxy_mode,d.selected_endpoint))
}
fn change_endpoint(root: &Path, endpoint: &str) -> Result<String> {
    configuration::change_endpoint(root, endpoint)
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
mod tests {
    #[test]
    fn connected_vpn_programs_are_named_without_the_private_network() {
        let list = "Available network connection services in the current set (*=enabled):\n\
            * (Connected)      0F VPN (hossin.asaadi.V2Box) \"V2Box\"      [VPN:hossin.asaadi.V2Box]\n\
            * (Connected)      1F VPN (io.tailscale.ipn.macsys) \"Tailscale\"  [VPN:io.tailscale.ipn.macsys]\n\
            * (Disconnected)   2F VPN (org.amnezia) \"Amnezia\"  [VPN:org.amnezia]\n";
        assert_eq!(super::connected_vpns(list), ["V2Box"]);
        assert!(super::connected_vpns("").is_empty());
    }

    #[test]
    fn old_worker_resolves_accepted_native_consumer_and_restored_pointer() {
        use bez_platform::runtime_update as store;
        let root = fixture();
        let runtime = root.join("runtime");
        let bundle = |id: char| {
            let directory = root.join(format!("candidate-{id}"));
            fs::create_dir(&directory).unwrap();
            let artifacts = store::REQUIRED_FILES
                .into_iter()
                .map(|name| {
                    let bytes = format!("fixture-{id}-{name}").into_bytes();
                    fs::write(store::artifact_path(&directory, name), &bytes).unwrap();
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(
                            store::artifact_path(&directory, name),
                            fs::Permissions::from_mode(0o755),
                        )
                        .unwrap();
                    }
                    (
                        name.to_owned(),
                        store::Artifact {
                            sha256: store::hash_bytes(&bytes),
                            bytes: bytes.len() as u64,
                        },
                    )
                })
                .collect();
            let manifest = store::Manifest {
                schema: store::SCHEMA.into(),
                version: "1.4.1".into(),
                source_commit: id.to_string().repeat(40),
                platform: store::host_platform().unwrap().into(),
                artifacts,
            };
            fs::write(
                directory.join(store::MANIFEST),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(
                    directory.join(store::MANIFEST),
                    fs::Permissions::from_mode(0o600),
                )
                .unwrap();
            }
            directory
        };
        let a = bundle('a');
        let b = bundle('b');
        store::install_bundle(&runtime, &a, None, |_| Ok(())).unwrap();
        let previous = store::current_directory(&runtime).unwrap().unwrap();
        let old_worker = store::artifact_path(&previous, "bez");
        let old_runner = store::artifact_path(&previous, "bez-native-xray");
        assert_eq!(
            native_runner_for(&old_worker, &runtime).unwrap(),
            old_runner
        );
        let rejected = store::install_bundle(&runtime, &b, Some(&"a".repeat(40)), |accepted| {
            let current = native_runner_for(&old_worker, &runtime).unwrap();
            assert_eq!(current, store::artifact_path(accepted, "bez-native-xray"));
            assert_ne!(current, old_runner);
            Err("tray rejected after core adoption".into())
        });
        assert!(rejected.is_err());
        assert_eq!(
            native_runner_for(&old_worker, &runtime).unwrap(),
            old_runner
        );
        store::install_bundle(&runtime, &b, Some(&"a".repeat(40)), |_| Ok(())).unwrap();
        assert_ne!(
            native_runner_for(&old_worker, &runtime).unwrap(),
            old_runner
        );
        fs::remove_dir_all(root).unwrap();
    }

    use super::*;
    #[test]
    fn typed_vpn_status_keeps_the_human_cli_contract_without_boolean_parsing() {
        for (status, label, running) in [
            (
                VpnStatus::NativeXray {
                    interface: "utun12".into(),
                },
                "enabled (native Xray, utun12)",
                Some(true),
            ),
            (VpnStatus::SingBox, "enabled (sing-box)", Some(true)),
            (
                VpnStatus::Configured,
                "configured but not running",
                Some(false),
            ),
            (VpnStatus::Disabled, "disabled", Some(false)),
            (VpnStatus::Unavailable, "unavailable", None),
        ] {
            assert_eq!(
                format!("VPN tunnel: {status}\n"),
                format!("VPN tunnel: {label}\n")
            );
            assert_eq!(status.running(), running);
        }
    }
    #[cfg(unix)]
    #[test]
    fn native_runner_uses_the_canonical_runtime_sibling() {
        // The temporary folder of macOS is itself behind a link.
        let root = fixture().canonicalize().unwrap();
        let release = root.join("release");
        fs::create_dir(&release).unwrap();
        fs::write(release.join("bez"), b"fixture cli").unwrap();
        fs::write(release.join("bez-native-xray"), b"fixture runner").unwrap();
        let public = root.join("public-bez");
        std::os::unix::fs::symlink(release.join("bez"), &public).unwrap();
        let runner = native_runner_at(&public).unwrap();
        assert_eq!(runner, release.join("bez-native-xray"));
        assert!(runner.is_file());
        fs::remove_file(&runner).unwrap();
        assert!(!native_runner_at(&public).unwrap().is_file());
        fs::remove_dir_all(root).unwrap();
    }

    fn fixture() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "bez-native-control-{}-{}",
            std::process::id(),
            secure_token().unwrap()
        ));
        fs::create_dir(&path).unwrap();
        path
    }
    #[test]
    fn empty_desktop_state_remains_readable_without_inventing_a_connection() {
        let root = fixture();
        let state = snapshot_at(&root).unwrap();
        assert_eq!(state["connection"], "unknown");
        assert!(state["running"].is_null());
        assert_eq!(state["configuration"]["available"], false);
        assert!(state["endpoint"]["candidates"]
            .as_array()
            .unwrap()
            .is_empty());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn damaged_config_keeps_read_only_status_available() {
        let root = fixture();
        fs::write(root.join("state"), "mode=smart\n").unwrap();
        fs::write(root.join("endpoint"), "auto\n").unwrap();
        fs::write(root.join("ports"), "socks=28108\nhttp=28109\n").unwrap();
        fs::write(root.join("proxy-mode"), "mode=http\n").unwrap();
        fs::write(root.join("config-base.json"), "bad-json").unwrap();
        let state = snapshot_at(&root).unwrap();
        assert_eq!(state["configuration"]["available"], false);
        assert!(state["configuration"]["error"].is_string());
        assert!(state["endpoint"]["candidates"]
            .as_array()
            .unwrap()
            .is_empty());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn shutdown_attempts_all_independent_cleanup_after_multiple_failures() {
        let called = std::cell::RefCell::new(Vec::new());
        let error = cleanup_steps(vec![
            (
                "DNS",
                Box::new(|| {
                    called.borrow_mut().push("dns");
                    Err("DNS restore denied".into())
                }),
            ),
            (
                "VPN",
                Box::new(|| {
                    called.borrow_mut().push("vpn");
                    Ok(())
                }),
            ),
            (
                "proxy",
                Box::new(|| {
                    called.borrow_mut().push("proxy");
                    Err("proxy restore failed".into())
                }),
            ),
            (
                "daemon",
                Box::new(|| {
                    called.borrow_mut().push("daemon");
                    Ok(())
                }),
            ),
        ])
        .unwrap_err()
        .to_string();
        assert_eq!(*called.borrow(), vec!["dns", "vpn", "proxy", "daemon"]);
        assert!(error.contains("DNS restore denied") && error.contains("proxy restore failed"));
    }
    #[test]
    fn selector_readback_prefers_observed_override_without_fallback_invention() {
        assert_eq!(
            effective_route(
                "- Selects:\n  1 de-cdn\n- Selecting Override:\n  1 us-cdn\n",
                Some("fallback".into())
            ),
            Some(("us-cdn".into(), "selected"))
        );
        assert_eq!(
            effective_route("- Selects:\n", Some("fallback".into())),
            None
        );
    }
    #[test]
    fn a_balancer_without_override_or_pick_reports_its_fallback() {
        let config = json!({"routing":{"balancers":[
            {"tag":"bez-de","fallbackTag":"de-hysteria2"},{"tag":"bez-ai-us"}]}});
        let empty = "- Selecting Override:\n  1 \n- Selects:\n  1 \n";
        assert_eq!(
            effective_route(empty, balancer_fallback(&config, "bez-de")),
            Some(("de-hysteria2".into(), "fallback"))
        );
        assert_eq!(
            effective_route(
                "- Selecting Override:\n  1 fi-relay\n- Selects:\n  1 \n",
                balancer_fallback(&config, "bez-de")
            ),
            Some(("fi-relay".into(), "selected"))
        );
        assert_eq!(
            effective_route(empty, balancer_fallback(&config, "bez-ai-us")),
            None
        );
        assert_eq!(
            effective_route(empty, balancer_fallback(&config, "missing")),
            None
        );
    }
    #[test]
    fn malformed_successful_readback_is_not_an_empty_selection() {
        for malformed in [
            "",
            "command succeeded",
            "- Selecting Override:\n  1 \n",
            "- Selects:\n  1 \n",
            "- Selecting Override:\n- Selects:\n",
            "- Selecting Override:\n  1 \n- Selects:\n  2 \n",
            "- Selecting Override:\n  1 \n- Selects:\n  1 \n  1 \n",
        ] {
            assert_eq!(
                effective_route(malformed, Some("de-hysteria2".into())),
                None,
                "malformed response was treated as confirmed empty: {malformed:?}"
            );
        }
    }
    #[test]
    fn a_fallback_is_dropped_when_the_engine_changed_during_readback() {
        let routes = vec![
            json!({"group":"a","tag":"de","source":"selected"}),
            json!({"group":"b","tag":"nl","source":"fallback"}),
        ];
        assert_eq!(same_engine_routes(routes.clone(), true).len(), 2);
        let kept = same_engine_routes(routes, false);
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0]["source"], "selected");
        assert_eq!(kept[1]["group"], "b");
        assert!(kept[1]["tag"].is_null());
        assert!(kept[1]["source"].is_null());
        assert_eq!(kept[1]["verified"], false);
    }
    #[test]
    fn engine_generation_changes_with_the_engine_process() {
        let root = fixture();
        assert_eq!(engine_generation(&root), None);
        let write = |started: u64| {
            fs::write(
                root.join("native-xray-proxy-state.json"),
                json!({"backend":"native-proxy","childPid":std::process::id(),"startedAtUnixMs":started,"configRevision":"a"})
                    .to_string(),
            )
            .unwrap()
        };
        write(1);
        let first = engine_generation(&root);
        write(2);
        assert!(first.is_some() && first != engine_generation(&root));
    }
    #[test]
    fn a_record_left_by_a_dead_supervisor_does_not_hide_the_live_engine() {
        let root = fixture();
        let record = |name: &str, child: u32, backend: &str| {
            fs::write(
                root.join(name),
                json!({"backend":backend,"childPid":child,"startedAtUnixMs":1}).to_string(),
            )
            .unwrap()
        };
        record("native-xray-proxy-state.json", 41, "native-proxy");
        record("native-xray-state.json", 42, "xray");
        let alive = |pid: u32| pid == 42;
        let (name, value) = live_engine_state(&root, alive).unwrap();
        assert_eq!(
            (name, value["backend"].as_str()),
            ("native-xray-state.json", Some("xray"))
        );
        assert!(live_engine_state(&root, |_| false).is_none());
    }
    #[test]
    fn a_fallback_is_trusted_only_from_an_engine_started_on_the_current_config() {
        let root = fixture();
        fs::write(root.join("config.json"), b"{\"routing\":{}}").unwrap();
        let state = |revision: &str| {
            fs::write(
                root.join("native-xray-proxy-state.json"),
                json!({"backend":"native-proxy","childPid":std::process::id(),"startedAtUnixMs":1,"configRevision":revision})
                    .to_string(),
            )
            .unwrap()
        };
        let (_, parsed) = revisioned_json(&root.join("config.json"), json!({})).unwrap();
        let parsed = parsed.as_deref();
        assert!(!engine_runs_config(
            engine_state(&root).as_ref().map(|(_, record)| record),
            parsed
        ));
        state("older-config");
        assert!(!engine_runs_config(
            engine_state(&root).as_ref().map(|(_, record)| record),
            parsed
        ));
        state(&bez_platform::runtime_update::hash_bytes(
            b"{\"routing\":{}}",
        ));
        assert!(engine_runs_config(
            engine_state(&root).as_ref().map(|(_, record)| record),
            parsed
        ));
        // A newer config.json written after the snapshot parsed its copy does
        // not make the engine's fallback valid for the parsed copy.
        assert!(!engine_runs_config(
            engine_state(&root).as_ref().map(|(_, record)| record),
            Some("another-parse")
        ));
        assert!(!engine_runs_config(
            engine_state(&root).as_ref().map(|(_, record)| record),
            None
        ));
    }
    #[test]
    fn health_validation_keeps_the_total_strict_budget() {
        assert!(normalize_health(&json!({"mode":"strict","timeout":25,"attempts":3})).is_err());
        assert!(normalize_health(&json!({"timeout":1})).is_err());
        assert!(normalize_health(&json!({"unexpected":true})).is_err());
        assert_eq!(
            normalize_health(&json!({"mode":"strict","timeout":10,"attempts":2})).unwrap()["mode"],
            "strict"
        );
    }
    #[cfg(unix)]
    #[test]
    fn private_state_refuses_symlink_and_public_permissions() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = fixture();
        let file = root.join("secret");
        fs::write(&file, b"private").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_file(&file, 20, true).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_file(&file, 20, true).unwrap(), b"private");
        symlink(&file, root.join("link")).unwrap();
        assert!(read_file(&root.join("link"), 20, true).is_err());
        atomic_write(&file, b"new").unwrap();
        assert_eq!(read_file(&file, 20, true).unwrap(), b"new");
        fs::remove_dir_all(root).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn process_deadline_closes_descendant_pipes() {
        let start = Instant::now();
        let result = run(Path::new("/bin/sh"), &["-c", "sleep 20 & wait"], None, 1);
        assert!(result.is_err());
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "a descendant retained the command pipes"
        );
    }
    #[cfg(unix)]
    #[test]
    fn traffic_readback_cancellation_kills_and_reaps_the_reader() {
        let calls = std::cell::Cell::new(0);
        let started = Instant::now();
        let result = run_with_timeout_guarded(
            Path::new("/bin/sleep"),
            &["10"],
            None,
            Duration::from_secs(5),
            || {
                let count = calls.get();
                calls.set(count + 1);
                count < 2
            },
        );
        assert!(result
            .err()
            .is_some_and(|error| error.to_string() == "native readback cancelled"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }
    #[cfg(unix)]
    #[test]
    fn process_output_bound_is_preserved_through_the_default_guard() {
        let count = (MAX_FILE + 1).to_string();
        let result = run(
            Path::new("/usr/bin/head"),
            &["-c", &count, "/dev/zero"],
            None,
            5,
        );
        assert!(result
            .err()
            .is_some_and(|error| error.to_string() == "native component exceeded output limit"));
    }
}
