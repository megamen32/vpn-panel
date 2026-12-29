//! Android: the engine is a child of this program, and this program is a child
//! of the application. What only the application may do is asked through its
//! private socket.
pub(super) use super::plain::*;
use super::*;
use bez_core::policy::own_entrances;
use bez_platform::adapters::{android_network, linux_process};
pub(super) use full_tunnel::{
    guarded, kill_switch, set_kill_switch, smart_dns_on, tunnel_offer, vpn_off_mode, vpn_on,
    vpn_setup,
};
pub(crate) use full_tunnel::{vpn_installed, vpn_status};
use std::os::unix::net::UnixStream;

/// The process number of the supervisor that was started last.
const ENGINE: &str = "engine.pid";
/// The application listens here.
const APPLICATION: &str = "application.sock";
const NO_PROXY: &str = "На Android вместо системного прокси включается VPN";

/// Android runs only programs that were installed with the application, and
/// installs only files that are named like libraries.
pub(crate) fn program(name: &str) -> Result<PathBuf> {
    Ok(std::env::current_exe()?
        .parent()
        .ok_or("не найдена папка с программой")?
        .join(format!("lib{name}.so")))
}
/// `libxray.so` is the program `xray`.
fn plain_name(file: &str) -> &str {
    file.strip_prefix("lib")
        .and_then(|name| name.strip_suffix(".so"))
        .unwrap_or(file)
}
/// There is no curl in Android, so the application brings its own.
/// The doors of the engine open only to the words added here.
pub(super) fn command(program: &Path, args: &[&str]) -> Result<(PathBuf, Vec<String>)> {
    const CURL: &str = "/usr/bin/curl";
    let password = std::env::var(bez_probes::PASSWORD).ok();
    let own = |rest: &[&str]| {
        let words = own_entrances::for_curl(rest, password.as_deref());
        Ok((self::program("curl")?, words))
    };
    match args {
        _ if program == Path::new(CURL) => own(args),
        [_, CURL, rest @ ..] if program == Path::new("/usr/bin/env") => own(rest),
        _ => {
            let control = state_dir()?.join(own_entrances::CONTROL);
            let words = own_entrances::for_control(args, &control.to_string_lossy());
            Ok((program.to_owned(), words))
        }
    }
}

pub(super) fn base_dir() -> Result<PathBuf> {
    Ok(home()?.join("bezvpn"))
}
pub(super) fn log_file(root: &Path) -> Result<PathBuf> {
    Ok(root.join("runtime-jobs/bezvpn.log"))
}

/// Asks the application and waits for its `ok`.
pub(super) fn ask(root: &Path, word: &str, patience: Duration) -> Result<()> {
    let mut socket = UnixStream::connect(root.join(APPLICATION))
        .map_err(|_| "приложение BezVPN не отвечает: откройте его ещё раз")?;
    socket.set_read_timeout(Some(patience))?;
    socket.write_all(format!("{word}\n").as_bytes())?;
    let mut answer = String::new();
    socket.take(4096).read_to_string(&mut answer)?;
    match answer.trim() {
        "ok" => Ok(()),
        "" => Err("приложение BezVPN не ответило".into()),
        refusal => Err(refusal.into()),
    }
}

pub(super) fn process_status(pid: u32) -> Result<String> {
    let found = linux_process::process(pid).ok_or("the engine process is not observed")?;
    let file = linux_process::executable(pid).ok_or("the engine program is not observed")?;
    let file = file.file_name().unwrap_or_default().to_string_lossy();
    Ok(format!(
        "{} {} {} {}",
        found.pid,
        found.parent,
        found.owner,
        plain_name(&file)
    ))
}
fn supervisor(root: &Path) -> Option<u32> {
    let pid = text(&root.join(ENGINE)).ok()?.trim().parse().ok()?;
    let runs = linux_process::process(pid).is_some_and(|found| found.owner == uid())
        && linux_process::executable(pid) == native_runner().ok();
    runs.then_some(pid)
}
pub(super) fn loaded(root: &Path) -> Result<bool> {
    Ok(supervisor(root).is_some())
}
pub(super) fn engine_pid(root: &Path) -> Result<u32> {
    supervisor(root).ok_or_else(|| "Xray supervisor is not observed".into())
}
fn signal(pid: u32, signal: i32) {
    if let Ok(pid) = i32::try_from(pid) {
        // SAFETY: only sends a signal to a process that was just identified.
        unsafe { libc::kill(pid, signal) };
    }
}
pub(super) fn stop_daemon(root: &Path) -> Result<()> {
    if let Some(pid) = supervisor(root) {
        signal(pid, libc::SIGTERM);
        let deadline = Instant::now() + Duration::from_secs(5);
        while supervisor(root).is_some() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(30));
        }
        if supervisor(root).is_some() {
            signal(pid, libc::SIGKILL);
        }
    }
    remove_if_exists(&root.join(ENGINE))?;
    remove_if_exists(&root.join("native-xray-proxy-state.json"))
}
fn engine_identity(root: &Path) -> Result<u32> {
    let revision = bez_platform::runtime_update::hash_bytes(&read_file(
        &root.join("config.json"),
        MAX_FILE,
        false,
    )?);
    egress::owned_child_pid(root, &revision)
}
/// Android does not tell whose port it is. Only our own engine is asked, and
/// it ends when it cannot have its ports.
fn open(port: u16) -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(300),
    )
    .is_ok()
}
pub(super) fn engine_listens(root: &Path, port: u16) -> bool {
    engine_identity(root).is_ok() && open(port)
}
pub(super) fn answers(root: &Path, desktop: &DesktopSnapshot) -> bool {
    engine_identity(root).is_ok()
        && [desktop.http_port, desktop.socks_port]
            .into_iter()
            .all(open)
        && UnixStream::connect(root.join(own_entrances::CONTROL)).is_ok()
}
/// Whether the running engine carries the tunnel just when it has to.
pub(super) fn supervised(root: &Path, tunnel: bool) -> bool {
    loaded(root).unwrap_or(false)
        && read_file(&root.join("native-xray-proxy-state.json"), 262_144, false)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .is_some_and(|state| state["pastTunnels"] == tunnel)
}
fn start(root: &Path) -> Result<()> {
    let log = log_file(root)?;
    if let Some(folder) = log.parent() {
        fs::create_dir_all(folder)?;
    }
    let log = OpenOptions::new().create(true).append(true).open(log)?;
    let mut command = Command::new(native_runner()?);
    command
        .arg("proxy")
        .arg(engine_binary(root).canonicalize()?)
        .arg(root.join("config.json").canonicalize()?)
        .args(full_tunnel::requested(root).then_some("past-tunnels"))
        .env("XRAY_LOCATION_ASSET", root.join("bin"))
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    let mut child = command.spawn()?;
    let pid = child.id();
    // Nobody else would notice its end, and it would stay in the list.
    std::thread::spawn(move || child.wait());
    atomic_write(&root.join(ENGINE), format!("{pid}\n").as_bytes())
}
pub(super) fn ensure_daemon(root: &Path) -> Result<()> {
    ensure_remembering(root, &autoheal::Choices::new())
}
/// `before`: the servers of the engine that was stopped for this start.
pub(super) fn ensure_remembering(root: &Path, before: &autoheal::Choices) -> Result<()> {
    progress::step(root, ProgressStage::Connecting);
    check_stop()?;
    let desktop = DesktopSnapshot::read(root)?;
    let tunnel = full_tunnel::requested(root);
    let fresh = !(supervised(root, tunnel) && answers(root, &desktop));
    if fresh {
        stop_daemon(root)?;
        start(root)?;
    }
    progress::step(root, ProgressStage::Verifying);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !answers(root, &desktop) {
        if Instant::now() >= deadline || !loaded(root)? {
            let _ = stop_daemon(root);
            return Err("ядро не запустилось: посмотрите журнал на странице".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if fresh {
        // A server picked by hand needs no choice, and a round comes anyway.
        let _ = autoheal::first_pick(root, before);
    }
    Ok(())
}
/// Android has no service manager, so this program brings back an engine that
/// ended by itself while the VPN is on.
pub(crate) fn keep_engine() -> Result<()> {
    let root = state_dir()?;
    if !full_tunnel::requested(&root) || loaded(&root)? {
        return Ok(());
    }
    // Somebody is switching the connection at this very moment.
    let Some(_lock) = RuntimeLock::try_acquire(&root)? else {
        return Ok(());
    };
    if full_tunnel::requested(&root) && !loaded(&root)? {
        ensure_daemon(&root)?;
    }
    Ok(())
}
pub(super) fn apply_proxy(_root: &Path, _mode: &str) -> Result<()> {
    Err(NO_PROXY.into())
}
pub(super) fn restore_proxy(_root: &Path) -> Result<()> {
    Ok(())
}
pub(super) fn refusal(words: &[&str]) -> Option<&'static str> {
    match words {
        ["connection" | "tray-connection", "global" | "http" | "socks", ..] => Some(NO_PROXY),
        ["connection" | "tray-connection", "smart-dns", ..] => {
            Some(full_tunnel::smart_dns_refusal())
        }
        ["browser", ..] => Some("Расширение для браузера работает только на компьютере"),
        ["tailscale-smart", rest @ ..] if !matches!(rest, [] | ["status"]) => {
            Some("Tailscale Smart на Android недоступен")
        }
        _ => refusal_without_network_services(words),
    }
}
pub(super) fn network_context() -> Option<Value> {
    state_dir().ok().map(|root| android_network::observe(&root))
}
pub(super) fn network_status(brief: bool) -> Result<String> {
    let value = android_network::observe(&state_dir()?);
    let label = value["label"].as_str().unwrap_or("Сеть не определена");
    Ok(if brief {
        format!("{label}\n")
    } else {
        format!("{value}\n")
    })
}
pub(super) fn reading(root: &Path, desktop: &DesktopSnapshot) -> Result<SystemReading> {
    let running = answers(root, desktop);
    let mut network = android_network::observe(root);
    network["available"] = json!(false);
    network["services"] = json!([]);
    Ok(SystemReading {
        running,
        connection: match (running, full_tunnel::observed(root)) {
            // Asked for and not there: it is on its way or has broken.
            (_, Some(false)) => "unknown",
            (_, Some(true)) => "vpn",
            (true, None) => "local",
            (false, None) => "off",
        },
        proxy_managed: false,
        proxy_error: None,
        network,
        smart_dns: json!({"configured":false,"active":false,"running":false,"scoped":false,"state":"off"}),
    })
}
pub(super) const TAILSCALE_HELPER: bool = false;
pub(super) fn tailscale_invoke(
    _action: &str,
    _config: Option<&bez_platform::adapters::tailscale_smart::ClientConfig>,
) -> Result<Value> {
    Err("Tailscale Smart на Android недоступен".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_curl_is_replaced_by_our_own() {
        let ours = program("curl").unwrap();
        let (found, args) =
            command(Path::new("/usr/bin/curl"), &["-q", "https://a.example"]).unwrap();
        assert_eq!(
            (found, args),
            (ours.clone(), vec!["-q".into(), "https://a.example".into()])
        );
        let through_env = command(
            Path::new("/usr/bin/env"),
            &["LC_ALL=C", "/usr/bin/curl", "-q"],
        );
        assert_eq!(through_env.unwrap(), (ours, vec!["-q".to_owned()]));
        let (other, _) = command(Path::new("/data/xray"), &["api"]).unwrap();
        assert_eq!(other, Path::new("/data/xray"));
    }
}
