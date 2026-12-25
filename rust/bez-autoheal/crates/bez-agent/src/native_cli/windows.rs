//! Windows implementation of the existing native CLI effects. Policy,
//! selection, probing, leases and HTTP actions remain in their shared owners.
pub(super) use super::plain::*;
use super::*;
use bez_platform::adapters::{windows_native as os, windows_network, windows_proxy};
use bez_platform::runtime_update::hash_bytes;
pub(super) use full_tunnel::{
    guarded, kill_switch, set_kill_switch, smart_dns_on, tunnel_offer, vpn_off_mode, vpn_on,
    vpn_setup,
};
pub(crate) use full_tunnel::{vpn_installed, vpn_status};
use serde::{Deserialize, Serialize};

const PROXY_JOURNAL: &str = "windows-proxy.json";
const ENGINE_JOB: &str = "xray-supervisor";
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProxyJournal {
    schema: String,
    previous: windows_proxy::Settings,
    applied: windows_proxy::Settings,
}

pub(super) fn command_path(program: &Path) -> Result<PathBuf> {
    if program == Path::new("/usr/bin/curl") {
        return os::system_executable("curl.exe").map_err(Into::into);
    }
    if program.extension().is_none() && program.file_name().and_then(|v| v.to_str()) == Some("xray")
    {
        return Ok(program.with_extension("exe"));
    }
    if program.to_string_lossy().starts_with('/') {
        return Err("Unix system command is unavailable on Windows".into());
    }
    Ok(program.to_owned())
}
// Only curl's explicit sink operand is portable to the Windows null device.
// A URL or an argument for another executable must remain byte-for-byte intact.
pub(super) fn command_arguments<'a>(program: &Path, args: &[&'a str]) -> Vec<&'a str> {
    args.iter()
        .enumerate()
        .map(|(index, argument)| {
            if program == Path::new("/usr/bin/curl")
                && *argument == "/dev/null"
                && index > 0
                && matches!(args[index - 1], "-o" | "--output")
            {
                "NUL"
            } else {
                *argument
            }
        })
        .collect()
}

pub(super) fn base_dir() -> Result<PathBuf> {
    os::default_state_dir().map_err(Into::into)
}
pub(super) fn log_file(root: &Path) -> Result<PathBuf> {
    Ok(root.join("runtime-jobs/xray-supervisor.stderr.log"))
}
pub(super) fn loaded(root: &Path) -> Result<bool> {
    Ok(os::job_running(root, ENGINE_JOB)?.is_some())
}
pub(super) fn stop_daemon(root: &Path) -> Result<()> {
    os::stop_job(root, ENGINE_JOB)?;
    // The Rust supervisor owns a kill-on-close Windows job for its Go engine.
    // Never use taskkill by image name or terminate a PID without its identity.
    remove_if_exists(&root.join("native-xray-proxy-state.json"))?;
    Ok(())
}
fn engine_identity(root: &Path) -> Result<u32> {
    let revision = hash_bytes(&read_file(&root.join("config.json"), MAX_FILE, false)?);
    egress::owned_child_pid(root, &revision)
}
/// Whether the running engine leaves through the network card, past the tunnel
/// it carries, just when it has to, and works by the present configuration. One
/// with another configuration ends by itself a moment later, and nobody starts
/// it again.
fn works_as_asked(root: &Path, past_tunnels: bool) -> Result<bool> {
    let revision = hash_bytes(&read_file(&root.join("config.json"), MAX_FILE, false)?);
    Ok(fs::read(root.join("native-xray-proxy-state.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|state| {
            state["pastTunnels"] == past_tunnels && state["configRevision"] == revision
        }))
}
pub(super) fn ensure_daemon(root: &Path) -> Result<()> {
    progress::step(root, ProgressStage::Connecting);
    check_stop()?;
    let runner = native_runner()?;
    if loaded(root)? && !os::job_uses_executable(root, ENGINE_JOB, &runner)? {
        stop_daemon(root)?;
    }
    let past_tunnels = full_tunnel::requested(root)?.is_some();
    if loaded(root)? && !works_as_asked(root, past_tunnels)? {
        stop_daemon(root)?;
    }
    if !loaded(root)? {
        let binary = engine_binary(root).canonicalize()?;
        let config = root.join("config.json").canonicalize()?;
        let mut arguments = vec![
            "proxy".into(),
            binary.to_str().ok_or("invalid engine path")?.into(),
            config.to_str().ok_or("invalid configuration path")?.into(),
        ];
        if past_tunnels {
            arguments.push("past-tunnels".into());
        }
        os::start_job(
            root,
            ENGINE_JOB,
            &runner,
            &arguments,
            &[(
                "XRAY_LOCATION_ASSET".into(),
                root.join("bin")
                    .to_str()
                    .ok_or("invalid asset path")?
                    .into(),
            )],
        )?;
    }
    let desktop = DesktopSnapshot::read(root)?;
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        if let Ok(pid) = engine_identity(root) {
            if os::tcp_listeners_owned(pid, &[desktop.http_port, desktop.socks_port, 28111])
                .unwrap_or(false)
            {
                return full_tunnel::follow_servers(root);
            }
        }
        if Instant::now() >= deadline || !loaded(root)? {
            let _ = stop_daemon(root);
            return Err("Xray did not open its owned loopback proxy/API ports; inspect runtime-jobs/xray-supervisor.stderr.log".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
fn journal(root: &Path) -> Result<Option<ProxyJournal>> {
    let path = root.join(PROXY_JOURNAL);
    if !path.exists() {
        return Ok(None);
    }
    let value: ProxyJournal = serde_json::from_slice(&read_file(&path, 262144, true)?)?;
    if value.schema != "bez.windows.proxy.v1" {
        return Err("unknown Windows proxy journal".into());
    }
    Ok(Some(value))
}
pub(super) fn refusal(words: &[&str]) -> Option<&'static str> {
    if matches!(words, ["source", "reserve", ..]) {
        return Some("Запасной путь на Windows пока недоступен: для неё нет сборки WhiteTransport");
    }
    refusal_without_network_services(words)
}
pub(super) fn apply_proxy(root: &Path, mode: &str) -> Result<()> {
    check_stop()?;
    if !matches!(mode, "http" | "socks") {
        return Err("unsupported Windows proxy mode".into());
    }
    let desktop = DesktopSnapshot::read(root)?;
    let pid = engine_identity(root)?;
    if !os::tcp_listeners_owned(pid, &[desktop.http_port, desktop.socks_port])? {
        return Err("local proxy listeners do not belong to BezVPN".into());
    }
    // Reconcile an earlier transaction first; it preserves external changes.
    if journal(root)?.is_some() {
        restore_proxy(root)?;
    }
    let previous = windows_proxy::read()?;
    let applied = windows_proxy::Settings {
        flags: 3,
        server: if mode == "http" {
            format!(
                "http=127.0.0.1:{};https=127.0.0.1:{}",
                desktop.http_port, desktop.http_port
            )
        } else {
            format!("socks=127.0.0.1:{}", desktop.socks_port)
        },
        bypass: "<local>;localhost;127.*;[::1]".into(),
        auto_config_url: String::new(),
    };
    let value = ProxyJournal {
        schema: "bez.windows.proxy.v1".into(),
        previous,
        applied,
    };
    atomic_write(&root.join(PROXY_JOURNAL), &serde_json::to_vec(&value)?)?;
    if let Err(error) = windows_proxy::write(&value.applied) {
        let restored = restore_proxy(root);
        return Err(format!(
            "{error}; proxy rollback {}",
            if restored.is_ok() {
                "confirmed"
            } else {
                "requires attention"
            }
        )
        .into());
    }
    atomic_write(
        &root.join("proxy-state"),
        b"# bez-proxy-managed-windows-v1\n",
    )?;
    Ok(())
}
pub(super) fn restore_proxy(root: &Path) -> Result<()> {
    if let Some(value) = journal(root)? {
        let current = windows_proxy::read()?;
        let restore = windows_proxy::restore_owned(&current, &value.applied, &value.previous);
        if restore != current {
            windows_proxy::write(&restore)?;
        }
        if windows_proxy::read()? != restore {
            return Err("Windows proxy restoration was not verified".into());
        }
        remove_if_exists(&root.join(PROXY_JOURNAL))?;
    }
    remove_if_exists(&root.join("proxy-state"))?;
    Ok(())
}
pub(super) fn network_context() -> Option<Value> {
    Some(observed_network())
}
pub(super) fn engine_pid(root: &Path) -> Result<u32> {
    os::job_running(root, ENGINE_JOB)?.ok_or_else(|| "Xray supervisor is not observed".into())
}
fn observed_network() -> Value {
    windows_network::observe().unwrap_or_else(|error| json!({"key":"unknown","kind":"unknown","label":"Сеть не определена","evidence":"unknown","path":"unknown","error":error}))
}
pub(super) fn network_status(brief: bool) -> Result<String> {
    let value = windows_network::observe()?;
    Ok(if brief {
        format!(
            "{} · {}\n",
            value["label"].as_str().unwrap_or("Windows"),
            value["ip"].as_str().unwrap_or("?")
        )
    } else {
        format!("{value}\n")
    })
}
/// Whether this very port belongs to the engine of this client.
pub(super) fn engine_listens(root: &Path, port: u16) -> bool {
    engine_identity(root).is_ok_and(|pid| os::tcp_listeners_owned(pid, &[port]).unwrap_or(false))
}
pub(super) fn reading(root: &Path, desktop: &DesktopSnapshot) -> Result<SystemReading> {
    let running = engine_identity(root).ok().is_some_and(|pid| {
        os::tcp_listeners_owned(pid, &[desktop.http_port, desktop.socks_port, 28111])
            .unwrap_or(false)
    });
    let proxy = windows_proxy::read();
    let owned = journal(root)?;
    let requested = owned.is_some() || desktop.global_proxy_requested;
    let applied = owned
        .as_ref()
        .is_some_and(|j| proxy.as_ref().is_ok_and(|p| *p == j.applied));
    let tunnel = full_tunnel::observed(root);
    let connection = if proxy.is_err() || (!running && requested && applied) {
        "unknown"
    } else if tunnel == Some(false) {
        // Asked for and not there: it waits for the engine or for a network.
        "unknown"
    } else if running && tunnel == Some(true) {
        full_tunnel::mode(root)
    } else if !running {
        "off"
    } else if applied {
        "global"
    } else {
        "local"
    };
    let mut network = observed_network();
    network["available"] = json!(false); // Per-service macOS network editing is not a Windows capability.
    network["services"] = json!([]);
    Ok(SystemReading {
        running,
        connection,
        proxy_managed: running && applied,
        proxy_error: proxy.err().map(|error| error.to_string()),
        network,
        smart_dns: full_tunnel::smart_dns_state(root),
    })
}

pub(super) fn resume_requested(root: &Path) -> Result<bool> {
    let _lock = RuntimeLock::acquire(root)?;
    let desired = match text(&root.join("connection-requested")) {
        Ok(value) => value.trim().to_owned(),
        Err(_) if !root.join("connection-requested").exists() => String::new(),
        Err(error) => return Err(error),
    };
    if desired == "off" {
        return Ok(false);
    }
    let owns_proxy = journal(root)?
        .is_some_and(|j| windows_proxy::read().is_ok_and(|current| current == j.applied));
    if desired == "local" || owns_proxy || full_tunnel::requested(root)?.is_some() {
        ensure_daemon(root)?;
        return Ok(true);
    }
    Ok(false)
}

pub(super) const TAILSCALE_HELPER: bool = true;
pub(super) fn tailscale_invoke(
    action: &str,
    config: Option<&bez_platform::adapters::tailscale_smart::ClientConfig>,
) -> Result<Value> {
    if !matches!(action, "status" | "plan" | "apply" | "restore") {
        return Err("unsupported Smart adapter action".into());
    }
    let root = state_dir()?;
    let directory =
        bez_platform::runtime_update::current_directory(&crate::runtime_cli::runtime_root()?)?
            .unwrap_or(
                std::env::current_exe()?
                    .parent()
                    .ok_or("runtime directory missing")?
                    .to_owned(),
            );
    let helper = bez_platform::runtime_update::artifact_path(&directory, "bez-native-dns");
    let fixed = format!("tailscale-smart-{action}");
    if matches!(action, "status" | "plan") {
        let input = config.map(serde_json::to_vec).transpose()?;
        let result = checked(&helper, &[&fixed], input.as_deref(), 45)?;
        return Ok(serde_json::from_str(&result)?);
    }
    let nonce = secure_token()?;
    let request = root.join(format!(".tailscale-{nonce}.request.json"));
    let response = root.join(format!(".tailscale-{nonce}.response.json"));
    atomic_write(
        &request,
        &serde_json::to_vec(
            &json!({"schema":"bez.windows.elevation.request.v1","requestId":nonce,"action":fixed,"config":config}),
        )?,
    )?;
    atomic_write(
        &response,
        &serde_json::to_vec(
            &json!({"schema":"bez.windows.elevation.result.v1","requestId":nonce,"pending":true}),
        )?,
    )?;
    let arguments = vec![
        fixed,
        "--request-file".into(),
        request.to_str().ok_or("invalid request path")?.into(),
        "--response-file".into(),
        response.to_str().ok_or("invalid response path")?.into(),
        "--request-id".into(),
        nonce.clone(),
    ];
    // On an unknown completion the files stay available to the running helper.
    // Do not retry an elevated mutation merely because the caller timed out.
    let code = os::run_elevated(&helper, &arguments, &root)?;
    let result = (|| -> Result<Value> {
        let value: Value = serde_json::from_slice(&read_file(&response, 1024 * 1024, true)?)?;
        if value["schema"] != "bez.windows.elevation.result.v1"
            || value["requestId"] != nonce
            || value["pending"] == true
        {
            return Err(format!("Windows Smart helper exited with {code} without a verified result; inspect Smart status before retrying").into());
        }
        if code != 0 || value["ok"] != true {
            return Err(value["error"]
                .as_str()
                .unwrap_or("Windows Smart operation failed")
                .to_owned()
                .into());
        }
        Ok(value["result"].clone())
    })();
    let _ = remove_if_exists(&request);
    let _ = remove_if_exists(&response);
    result
}

#[cfg(test)]
mod command_tests {
    use super::*;
    #[test]
    fn curl_sink_maps_without_rewriting_urls_or_other_commands() {
        let curl = Path::new("/usr/bin/curl");
        assert_eq!(
            command_arguments(
                curl,
                &["--output", "/dev/null", "https://example.test/dev/null"]
            ),
            ["--output", "NUL", "https://example.test/dev/null"]
        );
        assert_eq!(command_arguments(curl, &["-o", "/dev/null"]), ["-o", "NUL"]);
        assert_eq!(command_arguments(curl, &["/dev/null"]), ["/dev/null"]);
        assert_eq!(
            command_arguments(Path::new("xray.exe"), &["--output", "/dev/null"]),
            ["--output", "/dev/null"]
        );
    }
}
