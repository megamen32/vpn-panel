//! Measures a started connection and performs what
//! `bez_platform::policy::connection_check` decides. No decision lives here.
use super::*;
use bez_platform::policy::connection_check::{
    self as policy, Check, Choice, Evidence, Exit, Problem, Status, Step,
};
use bez_platform::policy::connection_pulse::{self as pulse, Identity, Pulse};
use std::collections::BTreeSet;

const FILE: &str = "connection-check.json";
/// Several independent sites: one outage must not look like a broken VPN.
const SITES: [&str; 3] = [
    "https://www.gstatic.com/generate_204",
    "https://ya.ru/",
    "https://cp.cloudflare.com/generate_204",
];
/// Numeric, so neither system DNS nor Smart DNS takes part in the answer.
const DIRECT: [([u8; 4], u16); 3] = [
    ([77, 88, 8, 8], 443),
    ([1, 1, 1, 1], 443),
    ([8, 8, 8, 8], 443),
];
/// Abroad only: a server outside Russia may be unable to open a Russian site.
const LANE_URLS: [&str; 3] = [
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
    "https://www.apple.com/library/test/success.html",
];
const LANE_TIMEOUT_MS: u64 = 6_000;
/// A person waits for the switch, the background watcher does the rest.
const INLINE_WAIT: Duration = Duration::from_secs(15);

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}
fn read(root: &Path) -> Option<Check> {
    read_file(&root.join(FILE), 65_536, false)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Check>(&bytes).ok())
        .filter(|check| check.schema == policy::SCHEMA)
}
fn write(root: &Path, check: &Check) -> Result<()> {
    atomic_write(&root.join(FILE), &serde_json::to_vec(check)?)
}
pub(super) fn canonical(mode: &str) -> &str {
    match mode {
        "http" | "socks" => "global",
        other => other,
    }
}
pub(super) fn observed(root: &Path) -> String {
    snapshot_base(root)
        .ok()
        .and_then(|value| value["connection"].as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into())
}
/// The root part looks after Smart DNS more often than this watcher does and
/// turns a broken one off first. Then nothing is left to be found broken here.
fn gone(root: &Path, connected: &str) -> bool {
    policy::lost_smart_dns(read(root).as_ref(), connected, system::smart_dns_gave_up())
}
pub(super) fn lost_smart_dns(root: &Path) -> bool {
    gone(root, &observed(root))
}
fn healing_enabled(root: &Path) -> bool {
    optional_json(&root.join("auto-heal.json"), json!({}))
        .map(|value| value["backgroundEnabled"] != false)
        .unwrap_or(true)
}
fn automatic(root: &Path) -> bool {
    DesktopSnapshot::read(root).is_ok_and(|state| state.selected_endpoint.starts_with("auto"))
        && group_exits::main_pick(root).is_none()
        && healing_enabled(root)
}

fn connect(address: SocketAddr, interface: Option<&str>, timeout: Duration) -> bool {
    #[cfg(unix)]
    if let Some(interface) = interface {
        return bound_connect(address, interface, timeout).unwrap_or(false);
    }
    #[cfg(windows)]
    if interface.is_some() {
        return bez_platform::adapters::windows_network::connects_directly(address, timeout);
    }
    TcpStream::connect_timeout(&address, timeout).is_ok()
}
/// Keeps a socket on one network card.
#[cfg(target_os = "macos")]
fn bind_to_card(socket: libc::c_int, card: &std::ffi::CStr) -> io::Result<()> {
    // SAFETY: the pointers refer to live values of the stated size.
    unsafe {
        let index = libc::if_nametoindex(card.as_ptr());
        if index == 0
            || libc::setsockopt(
                socket,
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                (&index as *const libc::c_uint).cast(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_to_card(socket: libc::c_int, card: &std::ffi::CStr) -> io::Result<()> {
    let name = card.to_bytes_with_nul();
    // SAFETY: the pointer refers to a live value of the stated size.
    let done = unsafe {
        libc::setsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.len() as libc::socklen_t,
        )
    };
    if done == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
/// Opens a connection past our own tunnel, through the physical interface.
#[cfg(unix)]
fn bound_connect(address: SocketAddr, interface: &str, timeout: Duration) -> io::Result<bool> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let SocketAddr::V4(address) = address else {
        return Ok(false);
    };
    let name = std::ffi::CString::new(interface)?;
    // SAFETY: every pointer refers to a live value of the stated size, and the
    // descriptor is owned from the moment it exists.
    unsafe {
        let raw = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = OwnedFd::from_raw_fd(raw);
        bind_to_card(socket.as_raw_fd(), &name)?;
        if libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut target: libc::sockaddr_in = std::mem::zeroed();
        #[cfg(target_os = "macos")]
        {
            target.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        target.sin_family = libc::AF_INET as libc::sa_family_t;
        target.sin_port = address.port().to_be();
        target.sin_addr.s_addr = u32::from_ne_bytes(address.ip().octets());
        let started = libc::connect(
            socket.as_raw_fd(),
            (&target as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        if started == 0 {
            return Ok(true);
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) {
            return Ok(false);
        }
        let mut poll = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        if libc::poll(&mut poll, 1, timeout.as_millis() as libc::c_int) != 1 {
            return Ok(false);
        }
        let mut failure: libc::c_int = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        Ok(libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut failure as *mut libc::c_int).cast(),
            &mut length,
        ) == 0
            && failure == 0)
    }
}
fn any_parallel<T: Copy + Send + Sync>(items: &[T], test: impl Fn(T) -> bool + Sync) -> bool {
    std::thread::scope(|scope| {
        items
            .iter()
            .map(|item| scope.spawn(|| test(*item)))
            .collect::<Vec<_>>()
            .into_iter()
            .fold(false, |found, task| task.join().unwrap_or(false) || found)
    })
}
fn direct_reachable(mode: &str) -> bool {
    let network = matches!(mode, "vpn" | "unknown").then(crate::web::current_network_context);
    let interface = network
        .as_ref()
        .and_then(|value| value["interface"].as_str());
    any_parallel(&DIRECT, |target| {
        connect(SocketAddr::from(target), interface, Duration::from_secs(4))
    })
}
fn site_opens(url: &str, proxy: Option<&str>) -> bool {
    let route = match proxy {
        Some(proxy) => ["--proxy", proxy],
        None => ["--noproxy", "*"],
    };
    let args = [
        "-q",
        route[0],
        route[1],
        "--silent",
        "--connect-timeout",
        "4",
        "--max-time",
        "6",
        "--output",
        "/dev/null",
        "--write-out",
        "%{http_code}",
        url,
    ];
    run(Path::new("/usr/bin/curl"), &args, None, 8).is_ok_and(|reply| {
        reply.status == 0
            && reply
                .stdout
                .trim()
                .parse::<u16>()
                .is_ok_and(|code| (200..400).contains(&code))
    })
}
fn path_works(desktop: &DesktopSnapshot, mode: &str) -> bool {
    match mode {
        #[cfg(target_os = "macos")]
        "smart-dns" => smart_dns_probe::verify().is_ok(),
        #[cfg(not(target_os = "macos"))]
        "smart-dns" => any_parallel(&SITES, |url| site_opens(url, None)),
        // This app is outside its own tunnel, so it asks the engine behind it.
        #[cfg(target_os = "android")]
        "vpn" => {
            vpn_status().is_ok_and(|tunnel| tunnel.running() == Some(true))
                && path_works(desktop, "local")
        }
        #[cfg(not(target_os = "android"))]
        "vpn" => any_parallel(&SITES, |url| site_opens(url, None)),
        "global" | "local" => {
            let proxy = if desktop.proxy_mode == "socks" {
                format!("socks5h://127.0.0.1:{}", desktop.socks_port)
            } else {
                format!("http://127.0.0.1:{}", desktop.http_port)
            };
            any_parallel(&SITES, |url| site_opens(url, Some(&proxy)))
        }
        _ => false,
    }
}
/// The lane without a VPN server. It answers whenever the internet works, so
/// it can never prove that a server does.
const SYSTEM_LANE: &str = "bez-system";
fn servers(lanes: Vec<String>) -> Vec<String> {
    lanes
        .into_iter()
        .filter(|lane| lane != SYSTEM_LANE)
        .collect()
}
/// The server that carries the main traffic. A server chosen by hand is wired
/// into the rules directly, so the balancer readback says nothing about it.
fn carrying(selected: &str, readback: impl FnOnce() -> Option<String>) -> Option<String> {
    if selected.starts_with("auto") {
        readback()
    } else {
        Some(selected.to_owned())
    }
}
/// Which of the answering servers matters. Pure, so it is tested directly.
fn exit_evidence(active: Option<&str>, answering: &BTreeSet<String>) -> Exit {
    match active {
        _ if answering.is_empty() => Exit::None,
        Some(active) if !answering.contains(active) => Exit::Other,
        _ => Exit::Active,
    }
}
fn exit_works(root: &Path, selected: &str) -> Exit {
    let Ok(executor) = bez_probes::SocksProbeExecutor::from_xray_config(root.join("config.json"))
    else {
        return Exit::Unknown;
    };
    let configured = servers(executor.candidate_ids());
    if configured.is_empty() {
        return Exit::Unknown;
    }
    let active = carrying(selected, || {
        snapshot_base(root)
            .ok()
            .and_then(|value| value["endpoint"]["active"].as_str().map(str::to_owned))
    })
    .filter(|active| configured.contains(active));
    let probe = |candidates: Vec<String>, urls: &'static [&'static str]| {
        autoheal::live::block_on(async {
            let mut tasks = tokio::task::JoinSet::new();
            for (candidate, url) in candidates
                .into_iter()
                .take(64)
                .flat_map(|candidate| urls.iter().map(move |url| (candidate.clone(), *url)))
            {
                let executor = executor.clone();
                tasks.spawn(async move {
                    let reply = executor.probe_http(&candidate, url, LANE_TIMEOUT_MS).await;
                    reply
                        .is_ok_and(|(code, _)| (200..400).contains(&code))
                        .then_some(candidate)
                });
            }
            let mut answering = BTreeSet::new();
            while let Some(result) = tasks.join_next().await {
                answering.extend(result.ok().flatten());
            }
            answering
        })
        .unwrap_or_default()
    };
    // The healthy case costs one request, not one per server and site.
    if let Some(active) = &active {
        if !probe(vec![active.clone()], &LANE_URLS[..1]).is_empty() {
            return Exit::Active;
        }
    }
    // One site that is down or blocked must not make a working server look dead.
    exit_evidence(active.as_deref(), &probe(configured, &LANE_URLS))
}
fn measure(root: &Path, mode: &str) -> Evidence {
    let Ok(desktop) = DesktopSnapshot::read(root) else {
        return Evidence {
            engine: false,
            path: false,
            exit: Exit::Unknown,
            direct: direct_reachable(mode),
        };
    };
    let engine = desktop.socks_listening;
    let selected = group_exits::main_endpoint(root, &desktop.selected_endpoint);
    let (path, exit) = if engine {
        std::thread::scope(|scope| {
            let exit = scope.spawn(|| exit_works(root, &selected));
            let path = path_works(&desktop, mode);
            (path, exit.join().unwrap_or(Exit::None))
        })
    } else {
        (false, Exit::Unknown)
    };
    let healthy = engine && path && matches!(exit, Exit::Active | Exit::Unknown);
    Evidence {
        engine,
        path,
        exit,
        direct: healthy || direct_reachable(mode),
    }
}

fn restore(root: &Path, check: Check, problem: Problem) -> Result<Check> {
    let target = policy::fallback(&check, problem).to_owned();
    let outcome = if check.mode == "local" {
        Ok("local")
    } else if apply_connection(root, &target).is_ok() {
        Ok(target.as_str())
    } else if shutdown(root).is_ok() {
        // Everything is off: that also is ordinary internet.
        Ok("local")
    } else {
        Err(())
    };
    let done = policy::restored(check, problem, outcome, now_ms());
    write(root, &done)?;
    Ok(done)
}
/// The latest measurement, kept in a file so that the page, the tray, the
/// scheduler of rounds and the command line all see the same one.
const PULSE: &str = "connection-pulse.json";
/// Between measurements the watcher looks this often whether the mode or the
/// network has changed.
const LOOK_PAUSE: Duration = Duration::from_secs(30);

fn latest(root: &Path) -> Option<Pulse> {
    read_file(&root.join(PULSE), 65_536, false)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}
fn identity(root: &Path, mode: &str, selected: &str, network: &Value) -> Identity {
    let text = |key: &str| network[key].as_str().unwrap_or_default();
    Identity {
        mode: mode.into(),
        selected: selected.into(),
        engine: engine_generation(root),
        network: format!("{}|{}", text("key"), text("observedRouteInterface")),
    }
}
fn identity_now(root: &Path, mode: &str) -> Option<Identity> {
    let common = DesktopSnapshot::read(root).ok()?.selected_endpoint;
    let selected = group_exits::main_endpoint(root, &common);
    let network = crate::web::current_network_context();
    Some(identity(root, mode, &selected, &network))
}
/// Measures the connection and keeps the result, unless the connection changed
/// meanwhile: such a result speaks for neither the old one nor the new one.
fn measure_and_keep(root: &Path, mode: &str) -> Evidence {
    let before = identity_now(root, mode);
    let evidence = measure(root, mode);
    let kept = before
        .zip(identity_now(root, mode))
        .and_then(|(before, after)| pulse::measured(before, &after, evidence, now_ms()));
    if let Some(kept) = kept {
        if let Ok(bytes) = serde_json::to_vec(&kept) {
            // Losing the record only means that the page keeps saying "checking".
            let _ = atomic_write(&root.join(PULSE), &bytes);
        }
    }
    evidence
}
/// What was last measured about exactly the connection of this state.
pub(super) fn evidence(
    root: &Path,
    mode: &str,
    selected: &str,
    network: &Value,
) -> Option<Evidence> {
    let identity = identity(root, mode, selected, network);
    pulse::known(latest(root).as_ref(), &identity, now_ms())
}
/// The next round of the automatic choice must not wait for its turn.
pub(super) fn round_urgent(root: &Path, last_round: Option<u64>) -> bool {
    pulse::urgent(latest(root).as_ref(), last_round, now_ms())
}

/// What a failure may do, by the wish of the person.
fn choice(root: &Path) -> Choice {
    Choice {
        automatic: automatic(root),
        guarded: guarded(root),
    }
}

/// Called right after a mode was applied, under the runtime lock.
pub(super) fn settle(root: &Path, mode: &str, previous: &str) -> Result<()> {
    let mut check = policy::begin(mode, previous, read(root), now_ms());
    write(root, &check)?;
    if mode == "local" {
        // Nothing in the system changed. The watcher reports a dead server.
        return Ok(());
    }
    let deadline = Instant::now() + INLINE_WAIT;
    loop {
        check_stop()?;
        let evidence = measure_and_keep(root, mode);
        match policy::decide(&check, choice(root), evidence, now_ms()) {
            Step::Confirm => return write(root, &policy::confirmed(check)),
            Step::Hold => return write(root, &policy::held(check, now_ms())),
            Step::Restore(problem) => {
                check = restore(root, check, problem)?;
                return Err(check.message.unwrap_or_default().into());
            }
            Step::Close(problem) => {
                let check = policy::closed(check, problem, now_ms());
                write(root, &check)?;
                return Err(check.message.unwrap_or_default().into());
            }
            Step::Wait if Instant::now() >= deadline => return Ok(()),
            Step::Wait => std::thread::sleep(Duration::from_secs(2)),
        }
    }
}
/// The mode did not come up; the switch has already undone its own changes.
pub(super) fn switch_failed(root: &Path, mode: &str, previous: &str) {
    let check = policy::begin(mode, previous, read(root), now_ms());
    let _ = write(root, &policy::failed(check, now_ms()));
}
/// The person switched BezVPN off or took over: nothing is left to verify, and
/// what they left behind is not brought back by itself. `mode` is what they
/// have now.
pub(super) fn dismiss(root: &Path, mode: &str) {
    if let Some(check) = read(root) {
        let mode = mode.to_owned();
        let _ = write(root, &policy::confirmed(Check { mode, ..check }));
    }
}
/// Quick setup switched the connection and measures it by itself. The record
/// still has to name the new one, or its loss later goes unnoticed.
pub(super) fn taken(root: &Path, mode: &str) {
    let check = policy::begin(canonical(mode), "local", read(root), now_ms());
    let _ = write(root, &policy::confirmed(check));
}
/// After a start the system may already use our proxy, DNS or tunnel.
pub(super) fn started(root: &Path) -> Result<()> {
    started_after(root, || snapshot_base(root))
}
/// Reading the system takes seconds, so it happens without the lock: a person's
/// switch must not wait for it. A switch made meanwhile leaves its own record,
/// and that one stays.
fn started_after(root: &Path, look: impl FnOnce() -> Result<Value>) -> Result<()> {
    let earlier = read(root);
    let state = look()?;
    let mode = state["connection"].as_str().unwrap_or("unknown");
    if mode == "off" || state["configuration"]["available"] != true {
        return Ok(());
    }
    let _lock = RuntimeLock::acquire(root)?;
    if read(root) != earlier {
        return Ok(());
    }
    if gone(root, mode) {
        // Smart DNS went away while nobody watched: the watcher goes on from here.
        return Ok(());
    }
    write(root, &policy::begin(mode, "local", earlier, now_ms()))
}
/// What the watcher remembers between its ticks.
#[derive(Default)]
pub(crate) struct Watcher {
    looked: Option<Instant>,
    /// How many times in a row Smart DNS itself was found broken.
    broken: u8,
}
impl Watcher {
    /// Nothing waits for a decision: keep the measurement fresh.
    fn follow(&mut self, root: &Path) {
        if check_stop().is_err()
            || !DesktopSnapshot::read(root).is_ok_and(|desktop| desktop.socks_listening)
        {
            return;
        }
        let latest = latest(root);
        let due = pulse::due(latest.as_ref(), now_ms());
        if !due && self.looked.is_some_and(|at| at.elapsed() < LOOK_PAUSE) {
            return;
        }
        self.looked = Some(Instant::now());
        let mode = observed(root);
        if healing_enabled(root)
            && gone(root, &mode)
            // Without the internet the VPN has nothing to show either.
            && direct_reachable(&mode)
        {
            return self.leave(root);
        }
        let same = || {
            identity_now(root, &mode)
                .is_some_and(|now| latest.is_some_and(|latest| latest.identity == now))
        };
        if !due && same() {
            return;
        }
        let evidence = measure_and_keep(root, &mode);
        if mode != "smart-dns" || !healing_enabled(root) {
            self.broken = 0;
            return;
        }
        let (broken, leave) = pulse::way_broken(self.broken, evidence);
        self.broken = broken;
        if leave {
            self.leave(root);
        }
    }
    fn leave(&mut self, root: &Path) {
        // Busy with a wish of the person: that decides about the connection.
        if let Ok(Some(_lock)) = RuntimeLock::try_acquire(root) {
            if let Err(error) = switching::leave_smart_dns(root) {
                eprintln!("BezVPN: Smart DNS broke, the VPN did not start: {error}");
            }
        }
    }
}
pub(super) fn watch(root: &Path, watcher: &mut Watcher) -> Result<()> {
    let Some(check) = read(root).filter(|check| check.status == Status::Pending) else {
        watcher.follow(root);
        return Ok(());
    };
    if check_stop().is_err() {
        return Ok(());
    }
    let mode = match observed(root) {
        seen if seen == "unknown" => check.mode.clone(),
        seen => seen,
    };
    let evidence = measure_and_keep(root, &mode);
    let Some(_lock) = RuntimeLock::try_acquire(root)? else {
        return Ok(());
    };
    // Another operation may have replaced the connection while we measured.
    if read(root).as_ref() != Some(&check) {
        return Ok(());
    }
    if check.mode != "unknown" && mode != check.mode {
        return write(root, &policy::confirmed(check));
    }
    let check = Check { mode, ..check };
    match policy::decide(&check, choice(root), evidence, now_ms()) {
        Step::Confirm => write(root, &policy::confirmed(check)),
        Step::Hold => write(root, &policy::held(check, now_ms())),
        Step::Wait => write(root, &policy::waiting(check)),
        // Smart DNS does not work here: the same mode goes on through the VPN.
        Step::Restore(Problem::Path)
            if check.mode == "smart-dns" && switching::leave_smart_dns(root).is_ok() =>
        {
            Ok(())
        }
        Step::Restore(problem) => restore(root, check, problem).map(|_| ()),
        Step::Close(problem) => write(root, &policy::closed(check, problem, now_ms())),
    }
}
pub(super) fn view(root: &Path) -> Option<Value> {
    let check = read(root)?;
    Some(json!({
        "status":check.status,"mode":check.mode,
        "problem":check.problem.map(Problem::code),"message":check.message,
        "lastIncident":check.last_incident.map(|value|json!({
            "code":value.problem.code(),"mode":value.mode,"atUnixMs":value.at_unix_ms})),
    }))
}

#[cfg(test)]
mod tests {
    // Protects: the measurement names the right server state and a stored
    // record survives a restart of the client.
    use super::*;

    #[test]
    fn a_kept_measurement_is_found_only_for_the_same_connection() {
        let root = directory("pulse");
        let network = json!({"key":"home","observedRouteInterface":"en0"});
        let evidence_of = |network: &Value| evidence(&root, "global", "auto", network);
        assert_eq!(evidence_of(&network), None);
        let measured = Evidence {
            engine: true,
            path: true,
            exit: Exit::Other,
            direct: true,
        };
        let kept = Pulse {
            identity: identity(&root, "global", "auto", &network),
            evidence: measured,
            at_unix_ms: now_ms(),
        };
        atomic_write(&root.join(PULSE), &serde_json::to_vec(&kept).unwrap()).unwrap();
        assert_eq!(evidence_of(&network), Some(measured));
        assert_eq!(
            evidence_of(&json!({"key":"cafe","observedRouteInterface":"en0"})),
            None
        );
        assert!(round_urgent(&root, None));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn what_the_person_left_is_not_brought_back() {
        let root = directory("dismiss");
        let lost = || policy::lost_smart_dns(read(&root).as_ref(), "local", true);
        let check = policy::confirmed(policy::begin("smart-dns", "local", None, 1));
        write(&root, &check).unwrap();
        assert!(lost());
        dismiss(&root, "local");
        assert!(!lost());
        assert_eq!(read(&root).unwrap().status, Status::Confirmed);
        // Quick setup turned Smart DNS on again: its loss has to be seen.
        taken(&root, "smart-dns");
        assert!(lost());
        assert_eq!(read(&root).unwrap().status, Status::Confirmed);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_switch_made_while_the_start_reads_the_system_stays() {
        let root = directory("start");
        let state = || json!({"connection":"smart-dns","configuration":{"available":true}});
        started_after(&root, || Ok(state())).unwrap();
        assert_eq!(read(&root).unwrap().mode, "smart-dns");
        started_after(&root, || {
            taken(&root, "global");
            Ok(state())
        })
        .unwrap();
        assert_eq!(read(&root).unwrap().mode, "global");
        fs::remove_dir_all(root).unwrap();
    }

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }
    fn directory(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("bez-check-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn only_the_server_carrying_traffic_counts_as_active() {
        assert_eq!(
            exit_evidence(Some("de"), &names(&["de", "us"])),
            Exit::Active
        );
        assert_eq!(exit_evidence(Some("de"), &names(&["us"])), Exit::Other);
        assert_eq!(exit_evidence(Some("de"), &names(&[])), Exit::None);
        assert_eq!(exit_evidence(None, &names(&["us"])), Exit::Active);
    }

    #[test]
    fn a_server_chosen_by_hand_is_checked_itself() {
        let readback = || Some("unused-fallback".to_owned());
        assert_eq!(carrying("de", readback).as_deref(), Some("de"));
        for selected in ["auto", "auto-balanced", "auto-maxspeed"] {
            assert_eq!(
                carrying(selected, readback).as_deref(),
                Some("unused-fallback")
            );
        }
        // The chosen server is dead while another one answers.
        let active = carrying("de", readback);
        assert_eq!(
            exit_evidence(active.as_deref(), &names(&["unused-fallback"])),
            Exit::Other
        );
    }

    #[test]
    fn the_lane_without_a_server_never_proves_a_working_vpn() {
        let lanes = vec!["bez-system".to_owned(), "de".to_owned()];
        assert_eq!(servers(lanes), ["de"]);
    }

    #[test]
    fn direct_check_sees_a_listener_and_notices_a_closed_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        assert!(connect(address, None, Duration::from_secs(1)));
        drop(listener);
        assert!(!connect(address, None, Duration::from_secs(1)));
    }

    #[test]
    fn a_stored_problem_is_shown_until_the_person_moves_on() {
        let root = directory("view");
        assert!(view(&root).is_none());
        let check = policy::begin("vpn", "off", None, 1);
        write(
            &root,
            &policy::restored(check, Problem::NoExit, Ok("local"), 2),
        )
        .unwrap();
        let shown = view(&root).unwrap();
        assert_eq!(shown["problem"], "no-exit");
        assert_eq!(shown["lastIncident"]["mode"], "vpn");
        dismiss(&root, "off");
        let shown = view(&root).unwrap();
        assert_eq!(shown["problem"], Value::Null);
        assert_eq!(shown["lastIncident"]["code"], "no-exit");
        fs::remove_dir_all(root).unwrap();
    }
}
