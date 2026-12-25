use super::package_renewal;
use super::policy::{Ipv4Net, Policy};
use bez_core::policy::release::{disk_name, Release, MAC_SYSTEM, TUNNEL};
use bez_platform::adapters::macos_xray::{
    prepare_native_tun_config, send_tun_fd, MacosXrayAdapter, MacosXrayPlan, XrayStatus,
    ENGINE_SERVICES, HELPER, NATIVE_XRAY_ROUTE_SETUP_TIMEOUT,
};
use bez_platform::release_files;
use std::ffi::{CStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const SUPPORT: &str = "/Library/Application Support/BezVPN";
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(18);
static SIGNAL: AtomicI32 = AtomicI32::new(0);

type Result<T> = std::result::Result<T, String>;

pub fn execute(arguments: &[String]) -> Result<i32> {
    match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["check", "--owner-uid", uid] => {
            let uid = owner_argument(uid)?;
            let policy = read_policy(uid)?;
            let _ = policy.routes()?;
            Ok(0)
        }
        ["lend", "--owner-uid", uid] => {
            lend(owner_argument(uid)?)?;
            Ok(0)
        }
        ["renewal-check", "--owner-uid", uid] => {
            read_policy(owner_argument(uid)?)?;
            if release_files::trusted().is_empty() {
                return Err("в этой сборке нет ключа обновлений, она не обновляется сама".into());
            }
            Ok(0)
        }
        ["renew", "--owner-uid", uid] => {
            renew(owner_argument(uid)?)?;
            Ok(0)
        }
        ["renewal-back", "--owner-uid", uid] => {
            read_policy(owner_argument(uid)?)?;
            package_renewal::back(Path::new(SUPPORT), settle_in)?;
            Ok(0)
        }
        ["renewal-done", "--owner-uid", uid] => {
            read_policy(owner_argument(uid)?)?;
            package_renewal::done(Path::new(SUPPORT))?;
            Ok(0)
        }
        ["run", binary, config] => run(Path::new(binary), Path::new(config)),
        ["status", config] => status(Path::new(config)),
        ["--help"] => {
            println!("bezvpn-engine run <xray> <config> | status <config> | plan-routes");
            Ok(0)
        }
        _ => Err("unsupported native Xray arguments".into()),
    }
}

/// Takes the signed version from the folder that comes by the standard input.
/// The setup of the package gives its rights to whoever sits at the computer,
/// so the update waits until this is the person who asks.
fn renew(owner: u32) -> Result<()> {
    read_policy(owner)?;
    let at_the_computer = fs::metadata("/dev/console").map_err(|error| error.to_string())?;
    if at_the_computer.uid() != owner {
        return Err("системная часть обновится, когда вы войдёте в систему".into());
    }
    let mut folder = Vec::new();
    std::io::stdin()
        .take(4096)
        .read_to_end(&mut folder)
        .map_err(|error| error.to_string())?;
    let folder = PathBuf::from(OsString::from_vec(folder));
    if !folder.is_absolute() {
        return Err("нечитаемый путь обновления".into());
    }
    let here = package_renewal::Here {
        support: Path::new(SUPPORT),
        version: env!("BEZ_RELEASE_VERSION"),
        commit: env!("BEZ_SOURCE_COMMIT"),
        keys: &release_files::trusted(),
    };
    package_renewal::renew(&here, &folder, new_programs_start, settle_in)
}
fn new_programs_start(next: &Path, release: &Release) -> Result<()> {
    let identity = package_renewal::answer(&next.join(disk_name("bez")), &["runtime", "identity"])?;
    if !identity.contains(&release.commit) {
        return Err("программа называет другую версию".into());
    }
    ["xray", TUNNEL]
        .into_iter()
        .try_for_each(|name| package_renewal::answer(&next.join(name), &["version"]).map(drop))
}
/// The package itself puts its helper, the rights and the policies in order, as
/// after an installation.
fn settle_in(runtime: &Path) -> Result<()> {
    let setup = runtime.join(disk_name(MAC_SYSTEM));
    let setup = setup.to_str().ok_or("нечитаемый путь")?;
    package_renewal::answer(Path::new("/bin/bash"), &[setup])?;
    package_renewal::answer(Path::new(HELPER), &["check"]).map(drop)
}

fn owner_argument(value: &str) -> Result<u32> {
    value
        .parse::<u32>()
        .ok()
        .filter(|uid| *uid > 0)
        .ok_or_else(|| "invalid installing user".into())
}

fn trusted_metadata(path: &Path, directory: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| format!("missing trusted component: {}", path.display()))?;
    if metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.file_type().is_symlink()
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        }
    {
        return Err(format!(
            "untrusted native Xray component: {}",
            path.display()
        ));
    }
    Ok(())
}

fn read_policy(uid: u32) -> Result<Policy> {
    for directory in ["/Library", "/Library/Application Support", SUPPORT] {
        trusted_metadata(Path::new(directory), true)?;
    }
    let path = Path::new(SUPPORT).join("native-xray-policy.json");
    trusted_metadata(&path, false)?;
    let policy: Policy = serde_json::from_slice(&read_bounded(&path, 65536)?)
        .map_err(|_| "invalid native Xray policy")?;
    if policy.owner_uid != uid {
        return Err("native Xray policy belongs to another installing user".into());
    }
    let _ = policy.routes()?;
    Ok(policy)
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| error.to_string())?;
    if !file
        .metadata()
        .map_err(|error| error.to_string())?
        .is_file()
    {
        return Err("native Xray input is not a regular file".into());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > limit {
        return Err("native Xray input exceeds size limit".into());
    }
    Ok(bytes)
}

fn user_home(uid: u32) -> Result<PathBuf> {
    let entry = unsafe { libc::getpwuid(uid) };
    if entry.is_null() {
        return Err("installing account is unavailable".into());
    }
    let entry = unsafe { &*entry };
    if entry.pw_uid != uid || entry.pw_dir.is_null() {
        return Err("installing account is invalid".into());
    }
    let path = PathBuf::from(OsString::from_vec(
        unsafe { CStr::from_ptr(entry.pw_dir) }.to_bytes().to_vec(),
    ));
    if !path.is_absolute() {
        return Err("installing account home is invalid".into());
    }
    Ok(path)
}

fn stop_requested(uid: u32) -> bool {
    let Ok(home) = user_home(uid) else {
        return true;
    };
    let path = home.join("Library/Application Support/BezCanary/STOP.json");
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

fn authorization(uid: u32, channel: &UnixStream) -> Result<()> {
    if unsafe { libc::getuid() } != 0
        || unsafe { libc::geteuid() } != 0
        || std::env::var("SUDO_UID")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            != Some(uid)
    {
        return Err("unexpected native Xray helper caller".into());
    }
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&address) as libc::socklen_t;
    if unsafe {
        libc::getsockname(
            channel.as_raw_fd(),
            (&mut address as *mut libc::sockaddr_storage).cast(),
            &mut length,
        )
    } != 0
        || address.ss_family as i32 != libc::AF_UNIX
    {
        return Err("native Xray receiver is not a local socket".into());
    }
    let mut peer_uid = 0;
    let mut peer_gid = 0;
    if unsafe { libc::getpeereid(channel.as_raw_fd(), &mut peer_uid, &mut peer_gid) } != 0
        || peer_uid != uid
    {
        return Err("unexpected native Xray descriptor receiver".into());
    }
    if stop_requested(uid) {
        return Err("manual STOP latch blocks native Xray".into());
    }
    Ok(())
}

fn create_utun() -> Result<(String, OwnedFd)> {
    let raw = unsafe { libc::socket(libc::AF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if raw < 0 {
        return Err(format!(
            "cannot create utun: {}",
            std::io::Error::last_os_error()
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err("cannot protect utun descriptor".into());
    }
    let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
    let control = b"com.apple.net.utun_control";
    for (target, source) in info.ctl_name.iter_mut().zip(control) {
        *target = *source as _;
    }
    if unsafe { libc::ioctl(raw, libc::CTLIOCGINFO, &mut info) } < 0 {
        return Err(format!(
            "cannot resolve utun control: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut address: libc::sockaddr_ctl = unsafe { std::mem::zeroed() };
    address.sc_len = std::mem::size_of_val(&address) as _;
    address.sc_family = libc::AF_SYSTEM as _;
    address.ss_sysaddr = libc::AF_SYS_CONTROL as _;
    address.sc_id = info.ctl_id;
    address.sc_unit = 0;
    if unsafe {
        libc::connect(
            raw,
            (&address as *const libc::sockaddr_ctl).cast(),
            std::mem::size_of_val(&address) as _,
        )
    } < 0
    {
        return Err(format!(
            "cannot connect utun: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut name = [0u8; 64];
    let mut length = name.len() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            raw,
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &mut length,
        )
    } < 0
    {
        return Err("cannot read utun name".into());
    }
    let end = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len());
    let name = std::str::from_utf8(&name[..end])
        .map_err(|_| "invalid kernel utun name")?
        .to_owned();
    if !bez_platform::adapters::macos_xray::is_utun_name(&name) {
        return Err("invalid kernel utun name".into());
    }
    Ok((name, fd))
}

fn command(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<Vec<u8>> {
    if timeout.is_zero() {
        return Err("native Xray operation deadline expired".into());
    }
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| error.to_string())?;
    let stdout = child.stdout.take().ok_or("missing native command stdout")?;
    let stderr = child.stderr.take().ok_or("missing native command stderr")?;
    let read = |stream: Box<dyn Read + Send>| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stream.take(65537).read_to_end(&mut bytes);
            bytes
        })
    };
    let out = read(Box::new(stdout));
    let err = read(Box::new(stderr));
    if let Some(input) = input {
        if let Some(mut pipe) = child.stdin.take() {
            let _ = pipe.write_all(input);
        }
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(10));
    };
    let stdout = out.join().map_err(|_| "native command output failed")?;
    let stderr = err
        .join()
        .map_err(|_| "native command error capture failed")?;
    if stdout.len() > 65536 || stderr.len() > 65536 {
        return Err("native command exceeded output limit".into());
    }
    let status = status.ok_or_else(|| format!("{program}: operation deadline expired"))?;
    if !status.success() {
        return Err(format!(
            "{program}: native operation failed (exit {:?})",
            status.code()
        ));
    }
    Ok(stdout)
}

fn remaining(deadline: Instant, max: Duration) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .map(|value| value.min(max))
        .ok_or_else(|| "native TUN handshake deadline expired".into())
}

struct RouteRollback {
    name: String,
    routes: Vec<Ipv4Net>,
    committed: bool,
}
impl Drop for RouteRollback {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        for route in self.routes.iter().rev() {
            let Ok(budget) = remaining(deadline, Duration::from_millis(500)) else {
                break;
            };
            let _ = command(
                "/sbin/route",
                &[
                    "-n",
                    "delete",
                    "-net",
                    &route.to_string(),
                    "-interface",
                    &self.name,
                ],
                None,
                budget,
            );
        }
    }
}

fn caller_alive(channel: &UnixStream) -> bool {
    let mut byte = 0u8;
    let result = unsafe {
        libc::recv(
            channel.as_raw_fd(),
            (&mut byte as *mut u8).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    result < 0
        && matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EWOULDBLOCK)
        )
}

fn lend(uid: u32) -> Result<()> {
    let duplicate = unsafe { libc::dup(1) };
    if duplicate < 0 {
        return Err("missing native Xray socket channel".into());
    }
    let mut channel = unsafe { UnixStream::from_raw_fd(duplicate) };
    authorization(uid, &channel)?;
    let policy = read_policy(uid)?;
    let routes = policy.routes()?;
    let deadline = Instant::now() + HANDSHAKE_BUDGET;
    channel
        .set_read_timeout(Some(HANDSHAKE_BUDGET))
        .map_err(|error| error.to_string())?;
    channel
        .set_write_timeout(Some(HANDSHAKE_BUDGET))
        .map_err(|error| error.to_string())?;
    let lock_path = Path::new(SUPPORT).join("native-xray.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)
        .map_err(|error| error.to_string())?;
    let meta = lock.metadata().map_err(|error| error.to_string())?;
    if meta.uid() != 0 || meta.mode() & 0o077 != 0 || !meta.is_file() {
        return Err("untrusted native Xray lock".into());
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("native Xray broker is busy".into());
    }
    if stop_requested(uid) {
        return Err("manual STOP latch blocks native Xray".into());
    }
    let (name, tun) = create_utun()?;
    command(
        "/sbin/ifconfig",
        &[
            &name,
            "inet",
            "172.19.0.2",
            "172.19.0.1",
            "netmask",
            "255.255.255.252",
            "mtu",
            "1500",
            "up",
        ],
        None,
        remaining(deadline, Duration::from_secs(4))?,
    )?;
    send_tun_fd(&channel, &name, tun.as_raw_fd()).map_err(|error| error.to_string())?;
    channel
        .set_read_timeout(Some(remaining(deadline, HANDSHAKE_BUDGET)?))
        .map_err(|error| error.to_string())?;
    let mut ready = [0u8; 1];
    channel
        .read_exact(&mut ready)
        .map_err(|_| "native Xray caller did not acknowledge readiness")?;
    if ready != [b'A'] {
        return Err("invalid native Xray readiness acknowledgement".into());
    }
    // The listener's ACK starts the route phase. A slow Xray boot must
    // not consume the bounded time needed for the complete policy route set.
    let deadline = Instant::now() + NATIVE_XRAY_ROUTE_SETUP_TIMEOUT;
    let mut rollback = RouteRollback {
        name: name.clone(),
        routes: Vec::new(),
        committed: false,
    };
    for route in routes {
        if stop_requested(uid) || !caller_alive(&channel) {
            return Err("native TUN activation cancelled".into());
        }
        command(
            "/sbin/route",
            &["-n", "add", "-net", &route.to_string(), "-interface", &name],
            None,
            remaining(deadline, Duration::from_secs(3))?,
        )?;
        rollback.routes.push(route);
    }
    if stop_requested(uid) || !caller_alive(&channel) {
        return Err("native TUN activation cancelled".into());
    }
    channel
        .set_write_timeout(Some(remaining(deadline, NATIVE_XRAY_ROUTE_SETUP_TIMEOUT)?))
        .map_err(|error| error.to_string())?;
    channel
        .write_all(b"R")
        .map_err(|_| "native Xray caller disappeared before route acknowledgement")?;
    rollback.committed = true;
    drop(tun);
    Ok(())
}

extern "C" fn signal_handler(signal: i32) {
    SIGNAL.store(signal, Ordering::Relaxed);
}

fn primary_interface() -> Result<String> {
    let output = command(
        "/usr/sbin/scutil",
        &[],
        Some(b"show State:/Network/Global/IPv4\n"),
        Duration::from_secs(4),
    )?;
    let text = std::str::from_utf8(&output).map_err(|_| "invalid physical network state")?;
    let interface = text
        .lines()
        .filter_map(|line| line.trim().split_once(':'))
        .find_map(|(key, value)| {
            (key.trim() == "PrimaryInterface").then(|| value.trim().to_owned())
        })
        .ok_or("no physical IPv4 primary interface")?;
    if interface.starts_with("utun")
        || interface.starts_with("lo")
        || interface.is_empty()
        || interface.len() > 63
        || !interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err("no physical IPv4 primary interface".into());
    }
    Ok(interface)
}

struct TemporaryConfig(PathBuf);
impl Drop for TemporaryConfig {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn run(binary: &Path, config: &Path) -> Result<i32> {
    let uid = unsafe { libc::getuid() };
    if uid == 0 || unsafe { libc::geteuid() } != uid {
        return Err("native Xray must run as the installing user".into());
    }
    let _ = read_policy(uid)?;
    if stop_requested(uid) {
        return Err("manual STOP latch blocks native Xray".into());
    }
    if !binary.is_absolute() || !config.is_absolute() {
        return Err("native Xray paths must be absolute".into());
    }
    let root = config.parent().ok_or("invalid Xray config path")?;
    let physical = primary_interface()?;
    let source = read_bounded(config, 8 * 1024 * 1024)?;
    let source_revision = bez_platform::runtime_update::hash_bytes(&source);
    let (prepared, socks) =
        prepare_native_tun_config(&source, &physical).map_err(|error| error.to_string())?;
    let runtime_config: serde_json::Value =
        serde_json::from_slice(&prepared).map_err(|error| error.to_string())?;
    let temporary = TemporaryConfig(root.join(format!(".native-rust-{}.json", std::process::id())));
    if fs::symlink_metadata(&temporary.0).is_ok() {
        return Err("native Xray prepared config already exists".into());
    }
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        unsafe {
            libc::signal(signal, signal_handler as *const () as libc::sighandler_t);
        }
    }
    let plan = MacosXrayPlan::new(
        binary,
        &temporary.0,
        prepared,
        root.join("native-xray-state.json"),
        HELPER,
        ENGINE_SERVICES[0],
        uid,
        &physical,
        socks,
    )
    .with_config_revision(source_revision.clone());
    let mut second =
        super::second::Second::beside(binary, root, &runtime_config, Some(physical.as_str()));
    let mut child = MacosXrayAdapter
        .apply(&plan)
        .map_err(|error| error.to_string())?;
    let mut checked = Instant::now();
    let mut guard = super::guard::GuardWatch::new(source_revision);
    let mut guard_checked = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    loop {
        if SIGNAL.load(Ordering::Relaxed) != 0 {
            child.stop().map_err(|error| error.to_string())?;
            return Ok(0);
        }
        if stop_requested(uid) {
            child.stop().map_err(|error| error.to_string())?;
            return Ok(76);
        }
        if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
            return Ok(status.code().unwrap_or(1));
        }
        if guard_checked.elapsed() >= Duration::from_secs(1) {
            if let Err(error) = guard.tick(binary, config, Some(&runtime_config), child.child_pid())
            {
                child.stop().map_err(|error| error.to_string())?;
                return Err(error);
            }
            second.iter_mut().for_each(super::second::Second::tick);
            guard_checked = Instant::now();
        }
        if checked.elapsed() >= Duration::from_secs(5) {
            if primary_interface()? != physical {
                child.stop().map_err(|error| error.to_string())?;
                return Ok(75);
            }
            checked = Instant::now();
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn status(config: &Path) -> Result<i32> {
    let root = config.parent().ok_or("invalid Xray config path")?;
    let state = root.join("native-xray-state.json");
    for service in ENGINE_SERVICES {
        let seen = MacosXrayAdapter
            .status(&state, service)
            .map_err(|error| error.to_string())?;
        if let XrayStatus::Running(state) = seen {
            println!("{}", state.interface);
            return Ok(0);
        }
    }
    Ok(1)
}
