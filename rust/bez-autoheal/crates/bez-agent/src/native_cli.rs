//! Native desktop commands. Product state stays in the installed files;
//! system changes use the existing narrow, durable OS helper.
use bez_platform::adapters::macos_live::DesktopSnapshot;
use bez_platform::adapters::macos_user_cli::{self, TelemetryAction};
use bez_platform::adapters::macos_xray::NATIVE_XRAY_READY_TIMEOUT;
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
mod configuration;
mod configured;
mod desktop_policy_provision;
mod egress;
mod healing;
#[cfg(not(windows))]
mod launchctl_state;
mod smart_dns_probe;
#[cfg(not(windows))]
pub(crate) use launchctl_state::disabled as desktop_service_disabled;
#[cfg(any(target_os = "macos", all(test, unix)))]
mod macos_runtime;
#[cfg(windows)]
mod process_capture;
pub(crate) mod progress;
mod route_catalog;
mod tailscale;
mod traffic;
#[cfg(windows)]
mod windows;
mod windows_dispatch;
pub(crate) use windows_dispatch::smart_dns_unavailable;
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;
const HELPER: &str = "/Library/PrivilegedHelperTools/com.bezrabotnyi.bez";
const SUPPORT: &str = "/Library/Application Support/BezVPN";
const LABEL: &str = "com.bezrabotnyi.bez";
const MAX_FILE: u64 = 8 * 1024 * 1024;

pub(super) fn engine_binary(root: &Path) -> PathBuf {
    root.join("bin")
        .join(if cfg!(windows) { "xray.exe" } else { "xray" })
}

#[cfg(windows)]
pub(crate) fn windows_network_context() -> Value {
    windows::network_context()
}

pub fn available() -> bool {
    cfg!(any(target_os = "macos", windows)) || std::env::var_os("BEZ_DESKTOP_STATE_DIR").is_some()
}
pub fn state_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    return bez_platform::adapters::windows_native::default_state_dir().map_err(Into::into);
    if let Some(path) = std::env::var_os("BEZ_DESKTOP_STATE_DIR") {
        return Ok(path.into());
    }
    Ok(home()?.join("Library/Application Support/BezVPN"))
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
    platform_required()?;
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
    let _lock = RuntimeLock::acquire(&root)?;
    egress::reconcile(&root)
}
pub(crate) fn tailscale_smart_status() -> Result<Value> {
    tailscale::status(&state_dir()?)
}
pub(crate) fn tailscale_smart_command(payload: &Value) -> Result<Value> {
    platform_required()?;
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
pub fn supports(args: &[String]) -> bool {
    if cfg!(windows) && !windows_command_supported(args) {
        return false;
    }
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
            | "heal"
            | "browser",
        ) => true,
        Some("status" | "endpoint") => !args.iter().any(|v| v == "--json"),
        _ => false,
    }
}
fn windows_command_supported(args: &[String]) -> bool {
    let parts = args.iter().map(String::as_str).collect::<Vec<_>>();
    !matches!(
        parts.as_slice(),
        ["connection" | "tray-connection", "vpn" | "smart-dns", ..]
            | ["vpn", "on", ..]
            | [
                "hosts"
                    | "network-services"
                    | "service-prepare"
                    | "service-smart-dns"
                    | "service-dns-restore"
                    | "smart-dns-health",
                ..
            ]
    )
}

pub fn execute(args: &[String]) -> Result<String> {
    execute_guarded(args, || true)
}
pub fn execute_guarded(args: &[String], guard: impl FnOnce() -> bool) -> Result<String> {
    if let Some(message) = smart_dns_unavailable(cfg!(windows), args) {
        return Err(message.into());
    }
    if !supports(args) {
        return Err("native command is unavailable".into());
    }
    let root = state_dir()?;
    let parts: Vec<&str> = args.iter().map(String::as_str).collect();
    let configured_activation = matches!(
        parts.as_slice(),
        ["connection" | "tray-connection", "configured"]
    );
    let parts = match parts.as_slice() {
        ["connection", "configured", "--plan"] => {
            if !guard() {
                return Err("support_consent_expired".into());
            }
            return Ok(format!(
                "{}\n",
                serde_json::to_string(&configured::load(&root)?)?
            ));
        }
        [command @ ("connection" | "tray-connection"), "configured"] => {
            vec![
                *command,
                configured::activation_mode(&configured::load(&root)?)?,
            ]
        }
        _ => parts,
    };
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
            | ["vpn", "status"]
            | ["route-check", _]
            | ["custom", "show" | "path"]
            | ["heal"]
            | ["heal", "status" | "list"]
            | ["browser", "status"]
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
    if configured_activation {
        configured::verify_installed_policy(&root)?;
    }
    if mutating {
        if cleanup {
            let _ = configuration::recover_heal_transaction(&root, false);
        } else {
            configuration::recover_heal_transaction(&root, true)?;
        }
    }
    if configured_activation {
        configured::verify_installed_policy(&root)?;
    }
    progress::tracked(&root, &parts, || dispatch(&root, &parts))
}
fn dispatch(root_path: &Path, parts: &[&str]) -> Result<String> {
    let root = root_path.to_path_buf();
    match parts {
        ["help" | "--help" | "-h"] => Ok(help().into()),
        ["heal", rest @ ..] => healing::execute(&root, rest),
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
            let reply = privileged(
                "dns-health-config",
                Some(&serde_json::to_vec(&settings)?),
                30,
            )?;
            let observed = health_settings()?;
            for (key, value) in settings.as_object().ok_or("invalid health settings")? {
                if observed.get(key) != Some(value) {
                    return Err("Smart DNS health settings readback mismatch".into());
                }
            }
            if reply.status != 0 {
                return Err("Smart DNS helper rejected settings".into());
            }
            Ok(format!("{observed}\n"))
        }
        ["network-services"] => Ok(format!("{}\n", network_payload(&root)?)),
        ["network-services", request] => {
            change_network_service(&root, &serde_json::from_str(request)?)
        }
        ["network"] => network_status(false),
        ["network", "--brief"] => network_status(true),
        ["logs"] => {
            let path = home()?.join("Library/Logs/BezVPN.log");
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
        ["guarded-start", "recover", episode] => guarded_recovery(&root, episode),
        ["off", "--verify"] => {
            if !cfg!(target_os = "macos") {
                return Err(
                    "verified guarded shutdown requires native macOS ownership readback".into(),
                );
            }
            shutdown_verified(&root)?;
            Ok("{\"schema\":\"bez.guarded-off.v1\",\"verified\":true}\n".into())
        }
        ["off"] | ["connection" | "tray-connection", "off"] => {
            shutdown(&root)?;
            Ok("bez: off; previous macOS proxy settings restored\n".into())
        }
        ["connection" | "tray-connection", mode] => connection(&root, mode),
        ["service-smart-dns", service] => {
            smart_dns_on(&root, Some(service))?;
            Ok("bez: Smart DNS applied to network service\n".into())
        }
        ["service-dns-restore", service] => {
            valid_service_id(service)?;
            privileged(
                "dns-service-off",
                Some(&serde_json::to_vec(&json!({"service":service}))?),
                30,
            )?;
            if !Path::new(SUPPORT).join("smart-dns-network.plist").exists() {
                remove_if_exists(&root.join("service-smart-dns"))?;
            }
            Ok("bez: previous DNS restored\n".into())
        }
        ["hosts"] | ["hosts", "status"] => hosts_status(&root),
        ["hosts", action] => hosts_apply(&root, action, false),
        ["hosts", action, "--accept-unverified"] => hosts_apply(&root, action, true),
        ["vpn"] | ["vpn", "status"] => Ok(format!("VPN tunnel: {}\n", vpn_status()?)),
        ["vpn", "off"] => {
            vpn_off(&root)?;
            Ok("bez: VPN tunnel disabled\n".into())
        }
        ["vpn", "on"] => {
            vpn_on(&root, "auto")?;
            Ok(format!("VPN tunnel: {}\n", vpn_status()?))
        }
        ["vpn", "on", backend @ ("auto" | "sing-box" | "xray")] => {
            vpn_on(&root, backend)?;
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
        ["policy-sync", "--desktop-smart-dns"] => desktop_policy_provision::check(&root),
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
    "Bez — native Rust desktop client\nUsage: bez <command>\n\n  status [--json]          Текущий статус\n  connection off|local|global|http|socks|vpn|smart-dns\n  profile smart|full|ru|custom\n  smart|full|ru [--local|--global]\n  endpoint list|status|auto [leastping|maxspeed]|<route>\n  proxy-mode [http|socks]   Вид системного прокси\n  proxy | unproxy          Переменные окружения для терминала\n  tailscale-smart status|plan|apply|restore [JSON]\n  routes                  Каталог: вход, выход, VPS, реле\n  egress status|check     Измеренный IP и допуск групп\n  network [--brief]        Физическая сеть\n  network-services        Сетевые службы\n  hosts status|sync|vpn2|vusa|fin|off\n  vpn on [sing-box]|off|status\n  smart-dns-health get|verify|set <JSON>\n  telemetry on|off|status\n  heal on|off|status|test URL|replay HAR|drop HOST\n  codex [args]             Запустить установленный Codex через Bez\n  web | check | logs | cline\n  update | upgrade | auto-update on|off|status|check|now\n  off                     Остановить Bez и восстановить сеть\n"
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
fn request_id() -> Result<String> {
    let s = secure_token()?;
    Ok(format!(
        "{}-{}-4{}-a{}-{}",
        &s[..8],
        &s[8..12],
        &s[13..16],
        &s[17..20],
        &s[20..32]
    ))
}
#[cfg(target_os = "macos")]
pub(crate) fn require_desktop_start_without_stop() -> Result<()> { check_stop() }

#[cfg(target_os = "macos")]
pub(crate) struct PassiveExpiryWitness {
    stop: PathBuf,
    hash: String,
}
#[cfg(target_os = "macos")]
impl PassiveExpiryWitness {
    pub(crate) fn still_matches(&self)->bool {
        read_file(&self.stop,4096,true).is_ok_and(|bytes| bez_platform::runtime_update::hash_bytes(&bytes)==self.hash)
    }
}
#[cfg(target_os = "macos")]
pub(crate) fn authorize_passive_expiry(lease:&str,stop_sha:&str) -> Result<PassiveExpiryWitness> {
    let guard=home()?.join("Library/Application Support/BezCanary");
    let stop=guard.join("STOP.json");
    let bytes=read_file(&stop,4096,true)?;
    let hash=bez_platform::runtime_update::hash_bytes(&bytes);
    if hash!=stop_sha { return Err("passive startup STOP identity mismatch".into()); }
    let value:Value=serde_json::from_slice(&bytes)?;
    if value["schema"]!="bez.canary.stop.v1" || value["leaseId"].as_str()!=Some(lease) || value["reason"]!="control-contact-lost" {
        return Err("passive startup requires that exact natural-expiry STOP".into());
    }
    let directory=PathBuf::from(value["directory"].as_str().ok_or("missing expiry lease directory")?);
    if directory==guard || !directory.starts_with(&guard) || directory.canonicalize()?!=directory {
        return Err("invalid protected expiry directory".into());
    }
    let binding=read_file(&directory.join("setup-binding.json"),65536,true)?;
    let record:Value=serde_json::from_slice(&binding)?;
    if record["schema"]!="bez.canary.setup-binding.v1" || record["leaseId"].as_str()!=Some(lease)
        || record["networkWitnessRequested"]!=true {
        return Err("passive startup requires an exact guarded network witness".into());
    }
    let response=privileged("native-watchdog-readback",Some(format!("{}\n",bez_platform::runtime_update::hash_bytes(&binding)).as_bytes()),12)?;
    let proof:Value=serde_json::from_str(&response.stdout)?;
    let witness=PassiveExpiryWitness{stop,hash};
    if proof["schema"]!="bez.native-watchdog-network-readback.v1" || proof["activationPermitted"]!=false ||
       proof["routePreimageMatches"]!=true || proof["dnsPreimageMatches"]!=true || !witness.still_matches() {
        return Err("passive startup requires both independently verified preimages".into());
    }
    Ok(witness)
}

fn check_stop() -> Result<()> {
    #[cfg(windows)]
    {
        let root = state_dir()?;
        if root.join("STOP.json").symlink_metadata().is_ok() {
            return Err("Bez is paused by its STOP guard".into());
        }
        return Ok(());
    }
    let p = home()?.join("Library/Application Support/BezCanary/STOP.json");
    if fs::symlink_metadata(p).is_ok() {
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
fn platform_required() -> Result<()> {
    if cfg!(any(target_os = "macos", windows)) {
        Ok(())
    } else {
        Err("native platform effects require macOS or Windows".into())
    }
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
        File::open(parent)?.sync_all()?;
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
#[cfg(not(windows))]
pub(crate) fn desktop_service_process(output: &str) -> Result<Option<Value>> {
    #[cfg(any(target_os = "macos", all(test, unix)))]
    {
        macos_runtime::desktop_service_process(output)
    }
    #[cfg(not(any(target_os = "macos", all(test, unix))))]
    {
        let _ = output;
        Err("native GUI process observation requires macOS".into())
    }
}
pub struct ProcessResult {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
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
fn trusted_root_executable(path: &Path) -> Result<()> {
    platform_required()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for (i, p) in path.ancestors().enumerate() {
            let m = fs::symlink_metadata(p)?;
            if m.file_type().is_symlink()
                || m.uid() != 0
                || m.mode() & 0o022 != 0
                || (i == 0 && (!m.is_file() || m.mode() & 0o111 == 0))
                || (i > 0 && !m.is_dir())
            {
                return Err("untrusted privileged component".into());
            }
        }
    }
    Ok(())
}
fn privileged(action: &str, input: Option<&[u8]>, seconds: u64) -> Result<ProcessResult> {
    let seconds = if matches!(action, "dns-on" | "dns-service-on" | "dns-sync-hosts") {
        seconds.max(125)
    } else if matches!(action, "vpn-on" | "vpn-off") || action.starts_with("hosts-") {
        seconds.max(45)
    } else {
        seconds
    };
    trusted_root_executable(Path::new(HELPER))?;
    let result = run(
        Path::new("/usr/bin/sudo"),
        &["-k", "-n", HELPER, action],
        input,
        seconds,
    )?;
    if result.status == 75 && action.starts_with("hosts-") {
        return Err("confirmation_required:hosts-unverified".into());
    }
    if result.status != 0 {
        return Err(format!(
            "privileged {action} failed: {}",
            result.stderr.chars().take(600).collect::<String>()
        )
        .into());
    }
    Ok(result)
}
fn root_proxy(action: &str, request: Option<&Value>) -> Result<Value> {
    trusted_root_executable(&Path::new(SUPPORT).join("bez-network-control"))?;
    let input = request.map(serde_json::to_vec).transpose()?;
    let output = privileged(action, input.as_deref(), 30)?;
    let v: Value = serde_json::from_str(&output.stdout)?;
    if v["schema"] != "bez.proxy-control.v1"
        || v["action"] != action
        || v["uid"] != uid()
        || v["ok"] != true
        || v["verified"] != true
        || v["writerStopped"] != true
        || request.is_some_and(|r| r["requestId"] != v["requestId"])
    {
        return Err("root proxy identity or verification failed; no success assumed".into());
    }
    Ok(v)
}
fn apply_proxy(root: &Path, mode: &str) -> Result<()> {
    #[cfg(windows)]
    return windows::apply_proxy(root, mode);
    check_stop()?;
    let d = DesktopSnapshot::read(root)?;
    let port = if mode == "http" {
        d.http_port
    } else {
        d.socks_port
    };
    let caps = root_proxy("proxy-capabilities", None)?;
    if caps["durableRestore"] != true {
        return Err("durable system proxy recovery is unavailable".into());
    }
    if root.join("proxy-global-transition.plist").exists()
        || (root.join("service-proxies.plist").exists() && caps["remainingOwnedGroups"] == 0)
    {
        return Err("existing proxy ownership requires restoration before activation".into());
    }
    atomic_write(&root.join("proxy-backend"), b"root\n")?;
    let request =
        json!({"schema":"bez.proxy-control.v1","requestId":request_id()?,"mode":mode,"port":port});
    let result = root_proxy("proxy-on", Some(&request));
    let observed = root_proxy("proxy-capabilities", None);
    let good = |v: &Value| {
        v["state"] == "active"
            && v["mode"] == mode
            && v["port"] == port
            && v["remainingOwnedGroups"].as_u64().unwrap_or(0) > 0
    };
    match (result, observed) {
        (Ok(v), Ok(readback)) if good(&v) && good(&readback) => {
            atomic_write(&root.join("proxy-state"), b"# bez-proxy-managed-v3\n")?;
            Ok(())
        }
        _ => {
            let restore = restore_proxy(root);
            Err(if restore.is_ok() {
                "system proxy activation was not verified; previous settings restored"
            } else {
                "system proxy activation was not verified; rollback requires attention"
            }
            .into())
        }
    }
}
fn restore_proxy(root: &Path) -> Result<()> {
    #[cfg(windows)]
    return windows::restore_proxy(root);
    platform_required()?;
    cleanup_steps(vec![
        (
            "root system proxy",
            Box::new(|| {
                let caps = root_proxy("proxy-capabilities", None)?;
                if caps["remainingOwnedGroups"].as_u64().unwrap_or(0) > 0
                    || root.join("proxy-backend").exists()
                {
                    let restored = root_proxy(
                        "proxy-off",
                        Some(&json!({"schema":"bez.proxy-control.v1","requestId":request_id()?})),
                    )?;
                    let verify = root_proxy("proxy-capabilities", None)?;
                    if restored["remainingOwnedGroups"] != 0 || verify["remainingOwnedGroups"] != 0
                    {
                        return Err("system proxy restoration not verified".into());
                    }
                    remove_if_exists(&root.join("proxy-backend"))?;
                }
                Ok(())
            }),
        ),
        (
            "legacy proxy transaction",
            Box::new(|| {
                if root.join("proxy-global-transition.plist").exists() {
                    return Err("legacy proxy transaction requires recovery".into());
                }
                Ok(())
            }),
        ),
        (
            "service proxies",
            Box::new(|| {
                if root.join("service-proxies.plist").exists() {
                    checked(
                        &root.join("network-services"),
                        &["restore-proxies"],
                        None,
                        15,
                    )?;
                    if root.join("service-proxies.plist").exists() {
                        return Err("service proxy restoration not verified".into());
                    }
                }
                Ok(())
            }),
        ),
        (
            "legacy proxy snapshot",
            Box::new(|| {
                if root.join("proxy-state").exists() {
                    let state = text(&root.join("proxy-state"))?;
                    if state
                        .lines()
                        .any(|line| !line.trim().is_empty() && !line.starts_with('#'))
                    {
                        return Err(
                            "legacy proxy snapshot needs migration; preserved for recovery".into(),
                        );
                    }
                    remove_if_exists(&root.join("proxy-state"))?;
                }
                Ok(())
            }),
        ),
    ])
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
fn launch_target() -> String {
    format!("gui/{}/{LABEL}", uid())
}
fn loaded() -> Result<bool> {
    #[cfg(windows)]
    return windows::loaded(&state_dir()?);
    platform_required()?;
    Ok(run(
        Path::new("/bin/launchctl"),
        &["print", &launch_target()],
        None,
        4,
    )?
    .status
        == 0)
}
fn stop_daemon() -> Result<()> {
    #[cfg(windows)]
    return windows::stop_daemon(&state_dir()?);
    if loaded()? {
        let r = run(
            Path::new("/bin/launchctl"),
            &["bootout", &launch_target()],
            None,
            6,
        )?;
        if r.status != 0 && loaded()? {
            return Err("Xray launch job could not be stopped".into());
        }
    }
    let stop = Instant::now() + Duration::from_secs(5);
    while loaded()? {
        if Instant::now() >= stop {
            return Err("Xray launch job did not stop".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
fn ensure_guard_supervisor(root: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = root;
        return Ok(());
    }
    let config: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    let guarded = egress::enabled(&config);
    let path = xray_job()?;
    let raw = checked(
        Path::new("/usr/bin/plutil"),
        &[
            "-convert",
            "json",
            "-o",
            "-",
            path.to_str().ok_or("invalid launchd path")?,
        ],
        None,
        4,
    )?;
    let value: Value = serde_json::from_str(&raw)?;
    if value["Label"] != LABEL {
        return Err("unexpected Xray launchd label".into());
    }
    let args: Vec<String> = serde_json::from_value(value["ProgramArguments"].clone())?;
    // Off updates leave inactive launchd jobs alone. The next explicit On must
    // still refresh a native TUN/proxy supervisor, even with the egress guard off.
    if !guarded
        && !args
            .first()
            .is_some_and(|value| value.ends_with("/bez-native-xray"))
    {
        return Ok(());
    }
    let runner = native_runner()?;
    if args.first().map(String::as_str) == runner.to_str()
        && args
            .get(1)
            .is_some_and(|mode| matches!(mode.as_str(), "run" | "proxy"))
        && value["AbandonProcessGroup"] != true
    {
        return Ok(());
    }
    write_xray_job(root, native_tun_arguments(&args))?;
    if loaded()? {
        stop_daemon()?;
    }
    Ok(())
}
#[derive(Debug, PartialEq, Eq)]
enum DaemonStart {
    Wait,
    Bootstrap,
    Kickstart,
}

fn daemon_start_action(status: i32, stdout: &str, stderr: &str) -> Result<DaemonStart> {
    if status == 0 {
        // launchctl can list a registered job whose process never started.
        // Look only at the shallowest state, not the nested Mach endpoint state.
        let states = || {
            stdout.lines().filter_map(|line| {
                let content = line.trim_start();
                let state = content.strip_prefix("state = ")?.trim();
                Some((line.len() - content.len(), state))
            })
        };
        let idle = states()
            .min_by_key(|(indent, _)| *indent)
            .is_some_and(|(indent, state)| {
                state == "not running"
                    && states().filter(|(other, _)| *other == indent).count() == 1
            });
        return Ok(if idle {
            DaemonStart::Kickstart
        } else {
            DaemonStart::Wait
        });
    }
    if launch_job_absence(status, stdout, stderr, LABEL) {
        return Ok(DaemonStart::Bootstrap);
    }
    Err(format!("cannot inspect the Bez Xray service (launchctl exit {status})").into())
}

#[cfg(test)]
mod daemon_start_tests {
    use super::*;

    #[test]
    fn loaded_idle_xray_requires_start_even_with_nested_active_state() {
        let out = "gui/501/com.bezrabotnyi.bez = {\n\tstate = not running\n\truns = 0\n\tproxy = {\n\t\tstate = active\n\t}\n}\n";
        assert_eq!(
            daemon_start_action(0, out, "").unwrap(),
            DaemonStart::Kickstart
        );
    }

    #[test]
    fn running_or_transitioning_xray_is_not_restarted() {
        for state in ["running", "spawn scheduled", "starting", "stopping"] {
            let out = format!("gui/501/com.bezrabotnyi.bez = {{\n\tstate = {state}\n}}\n");
            assert_eq!(daemon_start_action(0, &out, "").unwrap(), DaemonStart::Wait);
        }
    }

    #[test]
    fn nested_or_ambiguous_stopped_state_does_not_kickstart() {
        for out in [
            "job = {\n\tstate = running\n\tproxy = {\n\t\tstate = not running\n\t}\n}",
            "job = {\n\tstate = not running\n\tstate = running\n}",
        ] {
            assert_eq!(daemon_start_action(0, out, "").unwrap(), DaemonStart::Wait);
        }
    }

    #[test]
    fn only_a_proven_missing_job_is_bootstrapped() {
        let absent = format!(
            "Bad request.\nCould not find service \"{LABEL}\" in domain for user gui: 501\n"
        );
        assert_eq!(
            daemon_start_action(113, "", &absent).unwrap(),
            DaemonStart::Bootstrap
        );
        assert!(daemon_start_action(1, "", "Permission denied").is_err());
        assert!(daemon_start_action(
            113,
            "",
            "Could not find service \"other\" in domain for user gui: 501"
        )
        .is_err());
    }
}

fn ensure_daemon(root: &Path) -> Result<()> {
    progress::step(root, ProgressStage::Connecting);
    #[cfg(windows)]
    return windows::ensure_daemon(root);
    check_stop()?;
    ensure_guard_supervisor(root)?;
    let launchctl = Path::new("/bin/launchctl");
    let target = launch_target();
    let observation = run(launchctl, &["print", &target], None, 4)?;
    let action = daemon_start_action(observation.status, &observation.stdout, &observation.stderr)?;
    check_stop()?;
    match action {
        DaemonStart::Bootstrap => {
            let plist = home()?
                .join("Library/LaunchAgents")
                .join(format!("{LABEL}.plist"));
            checked(
                launchctl,
                &[
                    "bootstrap",
                    &format!("gui/{}", uid()),
                    plist.to_str().ok_or("invalid plist path")?,
                ],
                None,
                8,
            )?;
        }
        DaemonStart::Kickstart => {
            // No -k: a concurrent launch must not force-restart an active proxy.
            let started = run(launchctl, &["kickstart", &target], None, 6)?;
            if started.status != 0 {
                let current = run(launchctl, &["print", &target], None, 4)?;
                if daemon_start_action(current.status, &current.stdout, &current.stderr)?
                    != DaemonStart::Wait
                {
                    return Err(format!(
                        "could not start the stopped Bez Xray service (launchctl exit {})",
                        started.status
                    )
                    .into());
                }
            }
        }
        DaemonStart::Wait => {}
    }
    wait_ports(root)
}
fn restart_daemon(root: &Path) -> Result<()> {
    check_stop()?;
    stop_daemon()?;
    ensure_daemon(root)
}
fn wait_ports(root: &Path) -> Result<()> {
    progress::step(root, ProgressStage::Verifying);
    let d = DesktopSnapshot::read(root)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if [d.socks_port, d.http_port].iter().all(|port| {
            TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], *port)),
                Duration::from_millis(120),
            )
            .is_ok()
        }) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("Xray did not open local proxy ports".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
fn dns_state_present() -> bool {
    #[cfg(windows)]
    return false;
    [
        "/Library/LaunchDaemons/com.bezrabotnyi.bez-smart-dns.plist",
        "/Library/Application Support/BezVPN/smart-dns-network.plist",
        "/Library/Application Support/BezVPN/smart-dns-pending.json",
        "/Library/Application Support/BezVPN/smart-dns-hosts",
        "/Library/Application Support/BezVPN/smart-dns.json",
        "/Library/Application Support/BezVPN/smart-dns-global",
        "/Library/Application Support/BezVPN/smart-dns-health-start",
        "/Library/Application Support/BezVPN/smart-dns-health-next",
    ]
    .iter()
    .any(|path| Path::new(path).symlink_metadata().is_ok())
}
fn dns_off(root: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = root;
        return Ok(());
    }
    if dns_state_present() {
        privileged("dns-off", None, 35)?;
        if dns_state_present() {
            return Err("Smart DNS restoration not confirmed".into());
        }
    }
    remove_if_exists(&root.join("service-smart-dns"))?;
    Ok(())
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
    #[cfg(any(target_os = "macos", windows))]
    _lock: RuntimeLock,
    #[cfg(windows)]
    xray_running: bool,
    #[cfg(target_os = "macos")]
    mac: macos_runtime::Snapshot,
}
impl RuntimeConsumers {
    /// The executable a native consumer still runs from, where the platform
    /// records one. A slot it lives in is in use even when no pointer names it.
    pub fn native_program(&self) -> Option<PathBuf> {
        #[cfg(target_os = "macos")]
        return self.mac.program();
        #[cfg(not(target_os = "macos"))]
        None
    }
}
pub fn capture_runtime_consumers() -> Result<RuntimeConsumers> {
    #[cfg(windows)]
    {
        let root = state_dir()?;
        let lock = RuntimeLock::acquire(&root)?;
        return Ok(RuntimeConsumers {
            _lock: lock,
            xray_running: windows::loaded(&root)?,
        });
    }
    #[cfg(target_os = "macos")]
    {
        let root = state_dir()?;
        let lock = RuntimeLock::acquire(&root)?;
        return Ok(RuntimeConsumers {
            _lock: lock,
            mac: macos_runtime::capture()?,
        });
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    Ok(RuntimeConsumers {})
}
/// Resume only a previously requested local runtime. Existing external system
/// proxy changes are respected and no proxy setting is changed during login.
pub fn resume_requested_connection() -> Result<bool> {
    #[cfg(windows)]
    {
        let root = state_dir()?;
        let _lock = RuntimeLock::acquire(&root)?;
        return windows::resume_requested(&root);
    }
    #[cfg(not(windows))]
    Ok(false)
}
pub fn reload_runtime_consumers(previous: &mut RuntimeConsumers) -> Result<()> {
    #[cfg(windows)]
    if previous.xray_running {
        restart_daemon(&state_dir()?)?;
    }
    #[cfg(target_os = "macos")]
    macos_runtime::reload(&mut previous.mac)?;
    #[cfg(not(any(target_os = "macos", windows)))]
    let _ = previous;
    Ok(())
}
pub fn restore_runtime_consumers(previous: &mut RuntimeConsumers) -> Result<()> {
    #[cfg(target_os = "macos")]
    return macos_runtime::restore(&mut previous.mac);
    #[cfg(not(target_os = "macos"))]
    reload_runtime_consumers(previous)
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
fn xray_job() -> Result<PathBuf> {
    Ok(home()?
        .join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist")))
}
fn native_tun_arguments(args: &[String]) -> bool {
    args.iter().any(|a| a.ends_with("/native-xray.py"))
        || (args
            .first()
            .is_some_and(|a| a.ends_with("/bez-native-xray"))
            && args.get(1).is_some_and(|mode| mode == "run"))
}
fn xray_job_is_native() -> Result<bool> {
    let path = xray_job()?;
    if !path.exists() {
        return Ok(false);
    }
    let raw = checked(
        Path::new("/usr/bin/plutil"),
        &[
            "-extract",
            "ProgramArguments",
            "json",
            "-o",
            "-",
            path.to_str().ok_or("invalid launchd path")?,
        ],
        None,
        4,
    )?;
    let args: Vec<String> = serde_json::from_str(&raw)?;
    Ok(native_tun_arguments(&args))
}
fn write_xray_job(root: &Path, native: bool) -> Result<()> {
    let path = xray_job()?;
    let raw = checked(
        Path::new("/usr/bin/plutil"),
        &[
            "-convert",
            "json",
            "-o",
            "-",
            path.to_str().ok_or("invalid launchd path")?,
        ],
        None,
        4,
    )?;
    let mut value: Value = serde_json::from_str(&raw)?;
    if value["Label"] != LABEL {
        return Err("unexpected Xray launchd label".into());
    }
    // launchd must reap the entire owned process group if the supervisor dies.
    value["AbandonProcessGroup"] = json!(false);
    value["ProgramArguments"] = if native {
        json!([
            native_runner()?,
            "run",
            root.join("bin/xray"),
            root.join("config.json")
        ])
    } else if egress::enabled(&serde_json::from_slice::<Value>(&read_file(
        &root.join("config.json"),
        MAX_FILE,
        false,
    )?)?) {
        json!([
            native_runner()?,
            "proxy",
            root.join("bin/xray"),
            root.join("config.json")
        ])
    } else {
        json!([
            root.join("bin/xray"),
            "run",
            "-config",
            root.join("config.json")
        ])
    };
    let temp = root.join(format!(".native-launch-{}.json", secure_token()?));
    atomic_write(&temp, &serde_json::to_vec(&value)?)?;
    let convert = checked(
        Path::new("/usr/bin/plutil"),
        &[
            "-convert",
            "xml1",
            "-o",
            "-",
            temp.to_str().ok_or("invalid launchd path")?,
        ],
        None,
        4,
    );
    remove_if_exists(&temp)?;
    atomic_write(&path, convert?.as_bytes())
}
fn native_interface(root: &Path) -> Result<Option<String>> {
    native_interface_with_timeout(root, Duration::from_secs(3))
}
fn native_interface_with_timeout(root: &Path, timeout: Duration) -> Result<Option<String>> {
    let runner = native_runner()?;
    if !runner.is_file() {
        return Ok(None);
    }
    let result = run_with_timeout(
        &runner,
        &[
            "status",
            root.join("config.json")
                .to_str()
                .ok_or("invalid config path")?,
        ],
        None,
        timeout,
    )?;
    let name = result.stdout.trim();
    if result.status == 0 && bez_platform::adapters::macos_xray::is_utun_name(name) {
        Ok(Some(name.into()))
    } else {
        Ok(None)
    }
}
fn legacy_vpn_state_present() -> bool {
    [
        "/Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist",
        "/Library/Application Support/BezVPN/vpn-tun.json",
        "/Library/Application Support/BezVPN/native-fallback-owner.json",
        "/Library/Application Support/BezVPN/native-fallback-pending.json",
    ]
    .iter()
    .any(|path| Path::new(path).symlink_metadata().is_ok())
}
fn legacy_vpn_loaded() -> Result<bool> {
    Ok(run(
        Path::new("/bin/launchctl"),
        &["print", "system/com.bezrabotnyi.bez-vpn"],
        None,
        4,
    )?
    .status
        == 0)
}
#[derive(Clone, Debug, Eq, PartialEq)]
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
pub(crate) fn vpn_status() -> Result<VpnStatus> {
    if !cfg!(target_os = "macos") {
        return Ok(VpnStatus::Unavailable);
    }
    if let Some(interface) = native_interface(&state_dir()?)? {
        return Ok(VpnStatus::NativeXray { interface });
    }
    let r = run(
        Path::new("/bin/launchctl"),
        &["print", "system/com.bezrabotnyi.bez-vpn"],
        None,
        4,
    )?;
    if r.status == 0 && r.stdout.contains("state = running") {
        Ok(VpnStatus::SingBox)
    } else if xray_job_is_native()?
        || Path::new("/Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist").exists()
    {
        Ok(VpnStatus::Configured)
    } else {
        Ok(VpnStatus::Disabled)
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
        ("Xray shutdown", Box::new(stop_daemon)),
    ])
}
#[cfg(target_os = "macos")]
fn guarded_recovery(root: &Path, episode: &str) -> Result<String> {
    use bez_domain::guarded_start::{Candidate, Decision, Network, Observation};
    use bez_runtime::{
        guarded_start_driver::{step, NativeTrial},
        guarded_start_journal::TrialJournal,
    };
    use std::{
        io,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct OffOnly<'a>(&'a Path);
    fn no_activation() -> io::Error {
        io::Error::other("recovery cannot arm, activate, or confirm a route")
    }
    impl NativeTrial for OffOnly<'_> {
        fn now_ms(&self) -> u64 {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX)
        }
        fn shutdown_and_verify(&mut self) -> io::Result<()> {
            shutdown_verified(self.0).map_err(|error| io::Error::other(error.to_string()))
        }
        fn arm(&mut self, _: &Candidate, _: &Network, _: u64) -> io::Result<()> {
            Err(no_activation())
        }
        fn activate(&mut self, _: &Candidate, _: u64) -> io::Result<()> {
            Err(no_activation())
        }
        fn confirm_guard(&mut self, _: &Candidate, _: &Network) -> io::Result<()> {
            Err(no_activation())
        }
    }

    if episode.len() != 32
        || !episode
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("invalid guarded startup episode identifier".into());
    }
    let mut journal = TrialJournal::open(&root.join("guarded-start").join(episode))?;
    let decision = step(
        &mut journal,
        &mut OffOnly(root),
        &[],
        None,
        Observation::Restarted,
    )?;
    Ok(format!(
        "{}\n",
        json!({
            "schema":"bez.guarded-recovery.v1",
            "offReadback": matches!(decision, Decision::ShutDown { .. })
        })
    ))
}

fn proxy_ownership_cleared(caps: &Value) -> bool {
    caps["state"] == "off"
        && caps["durableRestore"] == true
        && caps["writerStopped"] == true
        && caps["verified"] == true
        && caps["remainingOwnedGroups"].as_u64() == Some(0)
        && caps["uncertainGenerations"].as_u64() == Some(0)
}

fn launch_job_absence(status: i32, stdout: &str, stderr: &str, label: &str) -> bool {
    if status != 113 || !stdout.trim().is_empty() {
        return false;
    }
    let missing = format!("Could not find service \"{label}\" in domain ");
    let mut lines = stderr
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let first = lines.next().unwrap_or("");
    let message = if first == "Bad request." {
        lines.next().unwrap_or("")
    } else {
        first
    };
    message.starts_with(&missing) && lines.next().is_none()
}

fn shutdown_verified(root: &Path) -> Result<()> {
    // Use the ordinary product Off path; never substitute stopping the GUI.
    shutdown(root)?;
    let proxy = root_proxy("proxy-capabilities", None)?;
    if !proxy_ownership_cleared(&proxy) || dns_state_present() || legacy_vpn_state_present() {
        return Err("Bez ownership still present or uncertain after shutdown".into());
    }
    // A nonzero launchctl status is not by itself evidence that a job is absent.
    for (target, label) in [
        (launch_target(), LABEL),
        (
            "system/com.bezrabotnyi.bez-vpn".into(),
            "com.bezrabotnyi.bez-vpn",
        ),
        (
            "system/com.bezrabotnyi.bez-smart-dns".into(),
            "com.bezrabotnyi.bez-smart-dns",
        ),
    ] {
        let reply = run(Path::new("/bin/launchctl"), &["print", &target], None, 4)?;
        if !launch_job_absence(reply.status, &reply.stdout, &reply.stderr, label) {
            return Err(format!("Bez shutdown could not verify absence of {label}").into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod guarded_off_tests {
    use super::*;
    #[test]
    fn only_a_verified_zero_ownership_record_clears_the_proxy() {
        let safe = json!({"state":"off","verified":true,"durableRestore":true,"writerStopped":true,
                          "remainingOwnedGroups":0,"uncertainGenerations":0});
        assert!(proxy_ownership_cleared(&safe));
        for (field, value) in [
            ("remainingOwnedGroups", json!(1)),
            ("uncertainGenerations", json!(1)),
            ("state", json!("active")),
            ("writerStopped", json!(false)),
        ] {
            let mut changed = safe.clone();
            changed[field] = value;
            assert!(!proxy_ownership_cleared(&changed));
        }
        let mut incomplete = safe;
        incomplete
            .as_object_mut()
            .unwrap()
            .remove("uncertainGenerations");
        assert!(!proxy_ownership_cleared(&incomplete));
    }

    #[test]
    fn launchctl_must_identify_the_exact_absent_job() {
        let name = "com.bezrabotnyi.bez-vpn";
        let missing =
            format!("Bad request.\nCould not find service \"{name}\" in domain for system\n");
        assert!(launch_job_absence(113, "", &missing, name));
        assert!(!launch_job_absence(1, "", &missing, name));
        assert!(!launch_job_absence(
            113,
            "",
            &missing,
            "com.bezrabotnyi.bez"
        ));
        assert!(!launch_job_absence(113, "", "Permission denied", name));
        assert!(!launch_job_absence(
            113,
            "unexpected stdout",
            &missing,
            name
        ));
    }
}

fn vpn_off(root: &Path) -> Result<()> {
    vpn_off_mode(root, true)
}
fn vpn_off_mode(root: &Path, resume_local: bool) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = (root, resume_local);
        return Ok(());
    }
    platform_required()?;
    cleanup_steps(vec![
        (
            "native Xray TUN",
            Box::new(|| {
                if xray_job_is_native()? {
                    let previous = read_file(&xray_job()?, MAX_FILE, false)?;
                    write_xray_job(root, false)?;
                    stop_daemon()?;
                    if resume_local && check_stop().is_ok() {
                        if let Err(error) = ensure_daemon(root) {
                            atomic_write(&xray_job()?, &previous)?;
                            let _ = ensure_daemon(root);
                            return Err(error);
                        }
                    }
                    if native_interface(root)?.is_some() {
                        return Err("native Xray TUN stop readback failed".into());
                    }
                }
                Ok(())
            }),
        ),
        (
            "sing-box VPN",
            Box::new(|| {
                if legacy_vpn_state_present() || legacy_vpn_loaded()? {
                    privileged("vpn-off", None, 45)?;
                    if legacy_vpn_state_present() || legacy_vpn_loaded()? {
                        return Err("VPN stop readback failed".into());
                    }
                }
                Ok(())
            }),
        ),
    ])
}
fn wait_native_interface(
    timeout: Duration,
    mut observe: impl FnMut(Duration) -> Result<Option<String>>,
    mut stop: impl FnMut() -> Result<()>,
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> Result<String> {
    let deadline = now() + timeout;
    loop {
        stop()?;
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return Err("native Xray TUN did not become ready".into());
        }
        let observed = observe(remaining.min(Duration::from_secs(3)))?;
        stop()?;
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return Err("native Xray TUN did not become ready".into());
        }
        if let Some(interface) = observed {
            return Ok(interface);
        }
        sleep(remaining.min(Duration::from_millis(100)));
    }
}

fn native_vpn_probe(root: &Path) -> Result<()> {
    let interface = wait_native_interface(
        NATIVE_XRAY_READY_TIMEOUT,
        |remaining| native_interface_with_timeout(root, remaining),
        check_stop,
        Instant::now,
        std::thread::sleep,
    )?;
    check_stop()?;
    let output = checked(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "-4",
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "4",
            "--max-time",
            "8",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{remote_ip}",
            "https://t.me/",
        ],
        None,
        10,
    )?;
    check_stop()?;
    let mut fields = output.split_whitespace();
    let code = fields.next().ok_or("native VPN probe has no HTTP status")?;
    let peer = fields
        .next()
        .ok_or("native VPN probe has no peer")?
        .parse::<IpAddr>()?
        .to_string();
    if !code.starts_with(['2', '3']) {
        return Err("native VPN HTTPS check failed".into());
    }
    let route = checked(
        Path::new("/sbin/route"),
        &["-n", "get", "-inet", &peer],
        None,
        4,
    )?;
    if !route.lines().any(|l| {
        l.trim()
            .strip_prefix("interface:")
            .is_some_and(|v| v.trim() == interface)
    }) {
        return Err("native VPN probe did not use the owned tunnel".into());
    }
    check_stop()?;
    Ok(())
}
fn vpn_on(root: &Path, requested: &str) -> Result<()> {
    check_stop()?;
    ensure_daemon(root)?;
    let native = match requested {
        "xray" => true,
        "sing-box" => false,
        "auto" => native_runner()?.is_file() && privileged("native-check", None, 4).is_ok(),
        _ => return Err("VPN backend must be auto|xray|sing-box".into()),
    };
    if native && native_interface(root)?.is_some() {
        return Ok(());
    }
    if native && !native_runner()?.is_file() {
        return Err("native Xray runner is not installed".into());
    }
    dns_off(root)?;
    let previous_job = read_file(&xray_job()?, MAX_FILE, false)?;
    let previous_native = xray_job_is_native()?;
    let previous_legacy = legacy_vpn_loaded()?;
    let action = (|| -> Result<()> {
        if native {
            privileged("native-check", None, 4)?;
            if previous_legacy {
                privileged("vpn-off", None, 30)?;
            }
            write_xray_job(root, true)?;
            restart_daemon(root)?;
            native_vpn_probe(root)?;
        } else {
            if previous_native {
                write_xray_job(root, false)?;
                restart_daemon(root)?;
            }
            let d = DesktopSnapshot::read(root)?;
            privileged("vpn-on", Some(format!("{}\n", d.socks_port).as_bytes()), 35)?;
            if !legacy_vpn_loaded()? {
                return Err("VPN activation was not verified".into());
            }
            let r = run(
                Path::new("/usr/bin/curl"),
                &[
                    "-q",
                    "--noproxy",
                    "*",
                    "-4",
                    "-fsS",
                    "--max-time",
                    "8",
                    "--output",
                    "/dev/null",
                    "https://www.google.com/generate_204",
                ],
                None,
                10,
            )?;
            if r.status != 0 {
                return Err("VPN traffic check failed".into());
            }
        }
        Ok(())
    })();
    if let Err(error) = action {
        let rollback = (|| -> Result<()> {
            if legacy_vpn_loaded()? {
                privileged("vpn-off", None, 30)?;
            }
            atomic_write(&xray_job()?, &previous_job)?;
            restart_daemon(root)?;
            if previous_native {
                native_vpn_probe(root)?;
            }
            if previous_legacy {
                let d = DesktopSnapshot::read(root)?;
                privileged("vpn-on", Some(format!("{}\n", d.socks_port).as_bytes()), 35)?;
                if !legacy_vpn_loaded()? {
                    return Err("previous VPN did not return".into());
                }
            }
            Ok(())
        })();
        return match rollback {
            Ok(()) => Err(format!("{error}; previous VPN restored").into()),
            Err(e) => Err(format!("{error}; rollback failed: {e}").into()),
        };
    }
    Ok(())
}
fn connection(root: &Path, mode: &str) -> Result<String> {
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
fn base_config(root: &Path) -> Result<Value> {
    let p = if root.join("config-base.json").exists() {
        root.join("config-base.json")
    } else {
        root.join("config.json")
    };
    Ok(serde_json::from_slice(&read_file(&p, MAX_FILE, false)?)?)
}
fn candidates(config: &Value) -> Vec<String> {
    config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|o| {
            matches!(
                o["protocol"].as_str(),
                Some("vless" | "hysteria" | "hysteria2")
            )
        })
        .filter_map(|o| o["tag"].as_str().map(str::to_owned))
        .collect()
}
fn valid_service_id(id: &str) -> Result<()> {
    if id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return Err("invalid network service identifier".into());
    }
    Ok(())
}
fn network_payload(root: &Path) -> Result<Value> {
    platform_required()?;
    let rows: Value = serde_json::from_str(&checked(
        &root.join("network-services"),
        &["list"],
        None,
        8,
    )?)?;
    if !rows.is_array() {
        return Err("network service snapshot is not an array".into());
    }
    let d = DesktopSnapshot::read(root)?;
    Ok(
        json!({"services":rows,"scopedDns":Path::new(HELPER).exists(),"ports":{"http":d.http_port,"socks":d.socks_port}}),
    )
}
fn change_network_service(root: &Path, p: &Value) -> Result<String> {
    let id = p["id"].as_str().ok_or("missing service id")?;
    valid_service_id(id)?;
    let snapshot = network_payload(root)?;
    let row = snapshot["services"]
        .as_array()
        .and_then(|v| v.iter().find(|r| r["id"] == id))
        .ok_or("network service disappeared")?;
    let action = p["action"].as_str().ok_or("missing service action")?;
    let mode = p["mode"].as_str().ok_or("missing service mode")?;
    if action == "proxy" && row["canProxy"] == true && matches!(mode, "http" | "socks" | "off") {
        if mode != "off" {
            ensure_daemon(root)?;
        }
        let port = if mode == "http" {
            snapshot["ports"]["http"].as_u64()
        } else {
            snapshot["ports"]["socks"].as_u64()
        }
        .ok_or("invalid proxy port")?
        .to_string();
        checked(
            &root.join("network-services"),
            &["proxy", id, mode, &port],
            None,
            20,
        )?;
    } else if action == "dns"
        && row["canDns"] == true
        && matches!(mode, "smart" | "auto" | "custom" | "restore")
    {
        if mode == "smart" {
            smart_dns_on(root, Some(id))?;
        } else {
            if row["dns"] == json!(["127.0.0.1"]) && row["dnsPort"] == 28153 {
                privileged(
                    "dns-service-off",
                    Some(&serde_json::to_vec(&json!({"service":id}))?),
                    30,
                )?;
            }
            if mode != "restore" {
                let mut args = vec!["dns".to_string(), id.into(), mode.into()];
                if mode == "custom" {
                    let values = p["addresses"]
                        .as_array()
                        .filter(|v| !v.is_empty() && v.len() <= 16)
                        .ok_or("DNS requires 1 to 16 IP addresses")?;
                    for value in values {
                        args.push(
                            value
                                .as_str()
                                .ok_or("invalid DNS address")?
                                .parse::<IpAddr>()?
                                .to_string(),
                        );
                    }
                }
                checked(
                    &root.join("network-services"),
                    &args.iter().map(String::as_str).collect::<Vec<_>>(),
                    None,
                    20,
                )?;
            }
        }
    } else {
        return Err("network action is unavailable".into());
    }
    let observed = network_payload(root)?;
    let current = observed["services"]
        .as_array()
        .and_then(|v| v.iter().find(|r| r["id"] == id))
        .ok_or("network service disappeared after change")?;
    if action == "dns" && mode == "custom" && current["dns"] != p["addresses"] {
        return Err("DNS readback mismatch".into());
    }
    Ok(format!("{observed}\n"))
}
fn network_status(brief: bool) -> Result<String> {
    #[cfg(windows)]
    return windows::network_status(brief);
    if !cfg!(target_os = "macos") {
        return Ok(if brief {
            "unknown\n"
        } else {
            "Сеть: не определена\n"
        }
        .into());
    }
    let infrastructure = bez_platform::adapters::infrastructure::load_infrastructure()?;
    let home = infrastructure.routing.home_network.as_ref();
    let target = home
        .map(|network| network.probe_address.as_str())
        .unwrap_or("default");
    let route = checked(Path::new("/sbin/route"), &["-n", "get", target], None, 3)?;
    let field = |s: &str, k: &str| {
        s.lines()
            .find_map(|l| l.trim().strip_prefix(k).map(str::trim).map(str::to_owned))
    };
    let interface = field(&route, "interface:").unwrap_or_default();
    let home_net = if interface.starts_with("en") {
        let ip = run(
            Path::new("/usr/sbin/ipconfig"),
            &["getifaddr", &interface],
            None,
            3,
        )?
        .stdout
        .trim()
        .to_owned();
        let router = run(
            Path::new("/usr/sbin/ipconfig"),
            &["getoption", &interface, "router"],
            None,
            3,
        )?
        .stdout
        .trim()
        .to_owned();
        home.is_some_and(|network| network.matches(&ip, &router))
    } else {
        false
    };
    if brief {
        return Ok(format!("{}\n", if home_net { "home" } else { "external" }));
    }
    Ok(format!(
        "Сеть: {} ({interface})\n",
        if home_net {
            format!("Домашняя, шлюз {}", home.unwrap().gateway)
        } else {
            "Внешняя".to_owned()
        }
    ))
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
fn hosts_apply(root: &Path, action: &str, confirmed: bool) -> Result<String> {
    if Path::new(SUPPORT).join("smart-dns-network.plist").exists() {
        return Err("switch off Smart DNS before changing hosts".into());
    }
    let target = if action == "sync" {
        let status = hosts_status(root)?;
        ["vpn2", "vusa", "fin"]
            .into_iter()
            .find(|edge| status.contains(&format!("selected edge: {edge}")))
            .unwrap_or("vusa")
    } else {
        action
    };
    if !matches!(target, "vpn2" | "vusa" | "fin" | "off") {
        return Err("hosts expects status|sync|vpn2|vusa|fin|off".into());
    }
    let op = format!(
        "hosts-{}{target}",
        if confirmed && target != "off" {
            "confirm-"
        } else {
            ""
        }
    );
    privileged(&op, None, 35)?;
    let observed = hosts_status(root)?;
    if target == "off" && !observed.contains("BEZ hosts: 0 active") {
        return Err("hosts removal readback failed".into());
    }
    if target != "off" && !observed.contains(&format!("selected edge: {target}")) {
        return Err("hosts edge readback failed".into());
    }
    if target == "off" {
        atomic_write(&root.join("hosts-disabled"), b"")?;
    } else {
        remove_if_exists(&root.join("hosts-disabled"))?;
    }
    hosts_status(root)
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
fn health_settings() -> Result<Value> {
    let mut v = normalize_health(&optional_json(
        &Path::new(SUPPORT).join("smart-dns-health.json"),
        json!({}),
    )?)?;
    v["needsPrivileges"] = json!(!Path::new(HELPER).exists());
    Ok(v)
}
fn smart_dns_on(root: &Path, service: Option<&str>) -> Result<()> {
    check_stop()?;
    if let Some(id) = service {
        valid_service_id(id)?;
    }
    privileged("dns-guard-check", None, 8)?;
    let vpns = checked(Path::new("/usr/sbin/scutil"), &["--nc", "list"], None, 4)?;
    if vpns
        .lines()
        .any(|s| s.contains("(Connected)") && s.contains("VPN"))
    {
        return Err("disable the other connected VPN before Smart DNS".into());
    }
    ensure_daemon(root)?;
    let runtime: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    let profile = DesktopSnapshot::read(root)?.profile;
    let base = if matches!(profile.as_str(), "all" | "ru") {
        configuration::download_profile(root, "smart")?
    } else {
        runtime.clone()
    };
    let rules = configuration::dns_rules(&base, &runtime);
    let request = json!({"service":service.unwrap_or(""),"socksPort":DesktopSnapshot::read(root)?.socks_port,"rules":rules});
    // Compile once natively before giving any effect authority to the helper.
    bez_platform::policy::smart_dns::compile_smart_dns_config(
        &request,
        "macos",
        &Path::new(SUPPORT).join("smart-dns-cache.db"),
        DesktopSnapshot::read(root)?.socks_port,
    )?;
    if service.is_none() {
        vpn_off(root)?;
    }
    privileged(
        if service.is_some() {
            "dns-service-on"
        } else {
            "dns-on"
        },
        Some(&serde_json::to_vec(&request)?),
        45,
    )?;
    if !Path::new(SUPPORT).join("smart-dns-network.plist").exists() {
        return Err("Smart DNS readback missing; helper returned without durable state".into());
    }
    if let Some(id) = service {
        let data = network_payload(root)?;
        let observed = data["services"]
            .as_array()
            .and_then(|s| s.iter().find(|r| r["id"] == id))
            .ok_or("Smart DNS service disappeared")?;
        if observed["dns"] != json!(["127.0.0.1"]) || observed["dnsPort"] != 28153 {
            return Err("Smart DNS service readback mismatch".into());
        }
        atomic_write(&root.join("service-smart-dns"), b"")?;
    } else {
        let dns = checked(Path::new("/usr/sbin/scutil"), &["--dns"], None, 4)?;
        if !bez_platform::adapters::macos_smart_dns::system_dns_applied(&dns, "127.0.0.1", 28153) {
            let _ = privileged("dns-off", None, 35);
            return Err("Smart DNS resolver readback mismatch; restored".into());
        }
        restore_proxy(root)?;
        remove_if_exists(&root.join("service-smart-dns"))?;
    }
    Ok(())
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
    if !running || !cfg!(any(target_os = "macos", windows)) {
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
    snapshot_base(root).map(|value| with_transition(value, progress::view(root)))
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
fn snapshot_base(root: &Path) -> Result<Value> {
    #[cfg(windows)]
    return windows::snapshot(root);
    let d = match DesktopSnapshot::read(root) {
        Ok(value) => value,
        Err(error) => {
            return Ok(json!({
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
    let services = if cfg!(target_os = "macos") {
        match network_payload(root) {
            Ok(mut value) => {
                value["available"] = json!(true);
                value
            }
            Err(error) => {
                json!({"available":false,"state":"unknown","services":[],"ports":{"http":d.http_port,"socks":d.socks_port},
                "scopedDns":null,"error":error.to_string()})
            }
        }
    } else {
        json!({"available":false,"state":"unavailable","services":[],"ports":{"http":d.http_port,"socks":d.socks_port},"scopedDns":null})
    };
    let proxy_result = if cfg!(target_os = "macos") {
        checked(Path::new("/usr/sbin/scutil"), &["--proxy"], None, 4)
    } else {
        Ok(String::new())
    };
    let proxy = proxy_result.as_ref().map(String::as_str).unwrap_or("");
    let proxy_value = |key: &str| {
        proxy.lines().find_map(|line| {
            line.split_once(':')
                .filter(|(k, _)| k.trim() == key)
                .map(|(_, v)| v.trim().to_owned())
        })
    };
    let owned = |kind: &str, port: u16| {
        proxy_value(&format!("{kind}Enable")).as_deref() == Some("1")
            && proxy_value(&format!("{kind}Proxy")).as_deref() == Some("127.0.0.1")
            && proxy_value(&format!("{kind}Port")).as_deref() == Some(port.to_string().as_str())
    };
    let proxy_owned =
        owned("HTTP", d.http_port) || owned("HTTPS", d.http_port) || owned("SOCKS", d.socks_port);
    let global = d.socks_listening
        && ((d.proxy_mode == "http" && owned("HTTP", d.http_port) && owned("HTTPS", d.http_port))
            || (d.proxy_mode == "socks" && owned("SOCKS", d.socks_port)));
    let dns_configured = Path::new(SUPPORT).join("smart-dns-network.plist").exists();
    let dns_result = if dns_configured && cfg!(target_os = "macos") {
        checked(Path::new("/usr/sbin/scutil"), &["--dns"], None, 4).map(|dns| {
            bez_platform::adapters::macos_smart_dns::system_dns_applied(&dns, "127.0.0.1", 28153)
        })
    } else {
        Ok(false)
    };
    let dns_running = dns_configured
        && TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], 28153)),
            Duration::from_millis(100),
        )
        .is_ok();
    let dns_applied = dns_result.as_ref().is_ok_and(|value| *value);
    let vpn_result = vpn_status();
    let vpn = vpn_result
        .as_ref()
        .is_ok_and(|value| value.running() == Some(true));
    let uncertain = proxy_result.is_err()
        || dns_result.is_err()
        || (vpn_result.is_err() && d.vpn_configured)
        || (!d.socks_listening
            && (proxy_owned || dns_configured || d.vpn_configured || d.global_proxy_requested));
    let connection = if uncertain {
        "unknown"
    } else if !d.socks_listening {
        "off"
    } else if dns_applied && dns_running {
        "smart-dns"
    } else if vpn {
        "vpn"
    } else if global {
        "global"
    } else if d.global_proxy_requested || dns_configured {
        "unknown"
    } else {
        "local"
    };
    let (base, config_error) = match base_config(root) {
        Ok(value) => (value, None),
        Err(error) => (json!({}), Some(error.to_string())),
    };
    let (runtime, revision, runtime_error) =
        match revisioned_json(&root.join("config.json"), base.clone()) {
            Ok((value, revision)) => (value, revision, None),
            Err(error) => (json!({}), None, Some(error.to_string())),
        };
    let routes = active_routes(root, &runtime, revision.as_deref(), d.socks_listening);
    let active = routes
        .iter()
        .find(|r| r["role"] == "Main")
        .and_then(|r| r["tag"].as_str())
        .map(str::to_owned);
    let nodes = route_catalog::candidate_rows(root, &base, candidates(&base));
    let status = match connection {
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
        "running":d.socks_listening,"connection":connection,"transport":d.proxy_mode,"connectionStatus":status,
        "configuration":{"available":config_error.is_none()&&runtime_error.is_none(),"error":config_error.or(runtime_error)},
        "routing":{"mode":match d.profile.as_str(){"all"=>"full","ru"=>"except-ru",v=>v}},"profile":d.profile,
        "endpoint":{"selected":d.selected_endpoint,"active":active,"activeVerified":active.is_some(),"routes":routes,
          "strategy":if d.selected_endpoint=="auto-maxspeed"{"maxspeed"}else{"leastping"},"candidates":nodes},
        "proxy":{"http":format!("http://127.0.0.1:{}",d.http_port),"socks":format!("socks5h://127.0.0.1:{}",d.socks_port),
            "readbackAvailable":proxy_result.is_ok(),"error":proxy_result.err().map(|error|error.to_string())},
        "proxyManaged":global,"network":services,
        "smartDns":{"configured":dns_configured,"active":dns_applied&&dns_running,"running":dns_running,
            "state":if dns_applied&&dns_running{"running"}else if dns_result.is_err(){"unknown"}else if dns_configured{"configured"}else{"off"},
            "scoped":d.smart_dns_configured,"error":dns_result.err().map(|error|error.to_string())},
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

    #[test]
    fn proxy_supervisor_is_not_a_native_tun_job() {
        let args = |mode: &str| {
            vec![
                "/app/bez-native-xray".into(),
                mode.into(),
                "/app/xray".into(),
                "/app/config.json".into(),
            ]
        };
        assert!(!native_tun_arguments(&args("proxy")));
        assert!(native_tun_arguments(&args("run")));
        assert!(!native_tun_arguments(&args("status")));
        assert!(native_tun_arguments(&[
            "python3".into(),
            "/app/native-xray.py".into(),
            "run".into()
        ]));
    }
    use super::*;
    #[test]
    fn native_tun_readiness_waits_for_route_ack_after_the_listener_is_ready() {
        let start = Instant::now();
        let elapsed = std::cell::Cell::new(Duration::ZERO);
        let observations = std::cell::Cell::new(0);
        // Actual canary: the SOCKS listener was ready while 179 routes were
        // still being installed. No valid state exists before the final ACK.
        let result = wait_native_interface(
            NATIVE_XRAY_READY_TIMEOUT,
            |_| {
                observations.set(observations.get() + 1);
                Ok((elapsed.get() >= Duration::from_secs(18)).then(|| "utun5".into()))
            },
            || Ok(()),
            || start + elapsed.get(),
            |delay| elapsed.set(elapsed.get() + delay),
        )
        .expect("a still-live route phase must be allowed to publish its verified state");
        assert_eq!(result, "utun5");
        assert_eq!(elapsed.get(), Duration::from_secs(18));
        assert!(observations.get() > 1);
    }

    #[test]
    fn native_tun_readiness_bounds_absent_stale_and_late_status() {
        let start = Instant::now();
        let elapsed = std::cell::Cell::new(Duration::ZERO);
        let limit = Duration::from_millis(350);
        let error = wait_native_interface(
            limit,
            |remaining| {
                assert!(remaining <= limit.saturating_sub(elapsed.get()));
                // Absent, stale-PID and invalid-interface status all fail the
                // native adapter readback and cannot certify a working TUN.
                Ok(None)
            },
            || Ok(()),
            || start + elapsed.get(),
            |delay| elapsed.set(elapsed.get() + delay),
        )
        .unwrap_err();
        assert!(error.to_string().contains("did not become ready"));
        assert_eq!(elapsed.get(), limit);

        elapsed.set(Duration::ZERO);
        let error = wait_native_interface(
            limit,
            |_| {
                elapsed.set(limit);
                Ok(Some("utun5".into()))
            },
            || Ok(()),
            || start + elapsed.get(),
            |_| panic!("late status must fail before another wait"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("did not become ready"));
    }

    #[test]
    fn native_tun_readiness_honors_stop_before_and_after_a_probe() {
        let start = Instant::now();
        for stop_during_probe in [false, true] {
            let stopped = std::cell::Cell::new(!stop_during_probe);
            let observations = std::cell::Cell::new(0);
            let error = wait_native_interface(
                NATIVE_XRAY_READY_TIMEOUT,
                |_| {
                    observations.set(observations.get() + 1);
                    stopped.set(true);
                    Ok(Some("utun5".into()))
                },
                || {
                    if stopped.get() {
                        Err("STOP latch".into())
                    } else {
                        Ok(())
                    }
                },
                || start,
                |_| panic!("STOP must not wait or accept a ready result"),
            )
            .unwrap_err();
            assert_eq!(error.to_string(), "STOP latch");
            assert_eq!(observations.get(), usize::from(stop_during_probe));
        }
    }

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
        let root = fixture();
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
