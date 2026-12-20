#[path = "dns_service_scope.rs"]
mod dns_service_scope;
#[path = "guarded_resolver_admission.rs"]
mod guarded_resolver_approval;

use super::policy::{Ipv4Net, Policy};
use bez_platform::adapters::macos_xray::{
    prepare_native_tun_config, send_tun_fd, MacosXrayAdapter, MacosXrayPlan, XrayStatus,
    NATIVE_XRAY_ROUTE_SETUP_TIMEOUT,
};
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
const HELPER: &str = "/Library/PrivilegedHelperTools/com.bezrabotnyi.bez";
const SERVICE: &str = "com.bezrabotnyi.bez";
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
        ["authorize-guarded-dns", "--owner-uid", uid] => {
            authorize_guarded_dns(owner_argument(uid)?)?;
            Ok(0)
        }
        ["guarded-resolver-admission", "--owner-uid", uid] => {
            guarded_resolver_admission(owner_argument(uid)?)?;
            Ok(0)
        }
        ["guarded-resolver-undo-receipt", "--owner-uid", uid] => {
            guarded_resolver_undo_receipt(owner_argument(uid)?)?;
            Ok(0)
        }
        ["guarded-resolver-apply", "--owner-uid", uid] => {
            guarded_resolver_apply(owner_argument(uid)?)?;
            Ok(0)
        }
        ["guarded-resolver-undo", "--owner-uid", uid] => {
            guarded_resolver_undo(owner_argument(uid)?)?;
            Ok(0)
        }
        ["verify-routes-off", "--owner-uid", uid] => {
            verify_routes_off(owner_argument(uid)?)?;
            Ok(0)
        }
        ["readback-watchdog", "--owner-uid", uid] => {
            readback_watchdog(owner_argument(uid)?)?;
            Ok(0)
        }
        ["enroll-watchdog", "--owner-uid", uid] => {
            enroll_watchdog(owner_argument(uid)?)?;
            Ok(0)
        }
        ["lend", "--owner-uid", uid] => {
            lend(owner_argument(uid)?, false)?;
            Ok(0)
        }
        ["guarded-lend", "--owner-uid", uid] => {
            lend(owner_argument(uid)?, true)?;
            Ok(0)
        }
        ["run", binary, config] => run(Path::new(binary), Path::new(config), None),
        ["run-guarded", binary, config, binding] => {
            run(Path::new(binary), Path::new(config), Some(binding))
        }
        ["status", config] => status(Path::new(config)),
        ["--help"] => {
            println!("bez-native-xray run <xray> <config> | status <config> | plan-routes");
            Ok(0)
        }
        _ => Err("unsupported native Xray arguments".into()),
    }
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

// These are kernel observations, never caller supplied. A reboot or backward
// uptime invalidates the short receipt rather than starting a fresh window.
fn enrollment_clock() -> Result<(u64, u64)> {
    let output = command(
        "/usr/sbin/sysctl",
        &["-n", "kern.boottime"],
        None,
        Duration::from_secs(2),
    )?;
    let text = std::str::from_utf8(&output).map_err(|_| "invalid boot observation")?;
    let boot: u64 = text
        .split_once("sec = ")
        .and_then(|(_, tail)| tail.split(',').next())
        .and_then(|seconds| seconds.trim().parse().ok())
        .filter(|seconds| *seconds > 0)
        .ok_or("missing kernel boot identity")?;
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } != 0
        || time.tv_sec < 0
        || !(0..1_000_000_000).contains(&time.tv_nsec)
    {
        return Err("native enrollment clock unavailable".into());
    }
    let now_ms = (time.tv_sec as u64)
        .checked_mul(1000)
        .and_then(|value| value.checked_add(time.tv_nsec as u64 / 1_000_000))
        .ok_or("invalid native enrollment clock")?;
    Ok((boot, now_ms))
}

// The root helper authenticates the fixed installing account, and the root
// writer is the sole source of freshness. The binding is opaque: a user file
// or PID is never elevated to an authority and this command cannot activate.
fn read_fixed_root_request(limit: usize) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut bytes = Vec::new();
    while bytes.len() <= limit {
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or("root request timed out")?;
        let mut descriptor = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        let result =
            unsafe { libc::poll(&mut descriptor, 1, left.as_millis().max(1) as libc::c_int) };
        if result < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if result <= 0 || descriptor.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err("root request did not complete".into());
        }
        let mut buffer = [0; 66];
        let count = unsafe { libc::read(0, buffer.as_mut_ptr().cast(), buffer.len()) };
        if count < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if count < 0 {
            return Err("cannot read root request".into());
        }
        if count == 0 {
            return String::from_utf8(bytes).map_err(|_| "invalid root request encoding".into());
        }
        bytes.extend_from_slice(&buffer[..count as usize]);
    }
    Err("root request exceeds its bound".into())
}

fn verify_routes_off(uid: u32) -> Result<()> {
    if unsafe { libc::getuid() } != 0
        || unsafe { libc::geteuid() } != 0
        || std::env::var("SUDO_UID")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            != Some(uid)
    {
        return Err("native route-off readback denied".into());
    }
    let _ = read_policy(uid)?;
    let directory = Path::new(SUPPORT);
    let approval = directory.join("native-route-off-verification.enabled");
    trusted_metadata(&approval, false)?;
    if read_bounded(&approval, 64)? != b"bez.native-route-off-verification.v1\n" {
        return Err("native route-off verification not provisioned".into());
    }
    let request = read_fixed_root_request(16)?;
    let expected = request
        .strip_suffix('\n')
        .ok_or("invalid native route-off request")?;
    let lock_path = directory.join("native-xray.lock");
    trusted_metadata(&lock_path, false)?;
    let lock = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|error| error.to_string())?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        return Err("native route writer has not quiesced".into());
    }
    let path = directory.join("native-xray-route-preimage");
    trusted_metadata(&path, false)?;
    let metadata = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
    if metadata.mode() & 0o777 != 0o600 || metadata.nlink() != 1 {
        return Err("untrusted native route-off witness".into());
    }
    let checkpoint = read_bounded(&path, 65536)?;
    let output = command(
        "/usr/sbin/netstat",
        &["-rn", "-f", "inet"],
        None,
        Duration::from_secs(3),
    )?;
    super::route_preimage::check_owned_off_preimage(
        std::str::from_utf8(&checkpoint)
            .map_err(|_| "invalid native route-off witness encoding")?,
        uid,
        expected,
        std::str::from_utf8(&output).map_err(|_| "invalid native route readback encoding")?,
    )?;
    println!("native-route-off-verified");
    Ok(())
}

fn read_watchdog_binding() -> Result<String> {
    let request = read_fixed_root_request(65)?;
    let binding = request
        .strip_suffix('\n')
        .ok_or("invalid watchdog enrollment framing")?;
    if binding.len() != 64
        || !binding
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid watchdog enrollment binding".into());
    }
    Ok(binding.to_owned())
}

fn root_route_observation(uid: u32) -> Result<(Vec<String>, String, usize)> {
    let routes: Vec<_> = read_policy(uid)?
        .routes()?
        .iter()
        .map(ToString::to_string)
        .collect();
    let command = command(
        "/usr/sbin/netstat",
        &["-rn", "-f", "inet"],
        None,
        Duration::from_secs(3),
    )?;
    let table =
        std::str::from_utf8(&command).map_err(|_| "invalid native route observation encoding")?;
    let absent = super::route_preimage::absent_count(table, routes.iter().map(String::as_str))?;
    let fingerprint = bez_platform::runtime_update::hash_bytes(routes.join("\n").as_bytes());
    Ok((routes, fingerprint, absent))
}

fn root_dns_observation(uid: u32, require_service: bool) -> Result<(String, usize)> {
    let path = Path::new(SUPPORT).join("native-watchdog-dns-scope.approved");
    let approval = match fs::symlink_metadata(&path) {
        Ok(_) => Some(read_guarded_root_file(&path, 128)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !require_service => None,
        Err(_) => return Err("guarded DNS service scope is not provisioned".into()),
    };
    let scope = approval
        .as_ref()
        .map(|bytes| {
            dns_service_scope::parse(bytes, uid).ok_or("invalid guarded DNS service scope")
        })
        .transpose()?;
    let input = Path::new(SUPPORT).join("smart-dns-preferences");
    trusted_metadata(&input, false)?;
    let executable = input.to_str().ok_or("invalid fixed DNS readback path")?;
    let args = match scope.as_ref() {
        Some(scope) => vec!["watchdog-preimage-service", scope.location, scope.service],
        None => vec!["watchdog-preimage"],
    };
    let bytes = command(executable, &args, None, Duration::from_secs(3))?;
    let decoded: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid DNS preimage readback")?;
    if decoded["schema"].as_str() != Some("bez.native-watchdog-dns-preimage.v1")
        || decoded["location"]
            .as_str()
            .filter(|value| !value.is_empty())
            .is_none()
    {
        return Err("unverified DNS preimage scope".into());
    }
    let count = decoded["services"]
        .as_object()
        .map(|services| services.len())
        .filter(|count| (1..=256).contains(count))
        .ok_or("invalid DNS preimage count")?;
    if let Some(scope) = scope {
        if count != 1
            || decoded["location"].as_str() != Some(scope.location)
            || decoded["services"].get(scope.service).is_none()
        {
            return Err("guarded DNS readback did not match the approved SC service".into());
        }
    }
    Ok((bez_platform::runtime_update::hash_bytes(&bytes), count))
}

fn readback_watchdog(uid: u32) -> Result<()> {
    let (report, _, _) = inspect_watchdog_readback(uid, false)?;
    println!("{report}");
    Ok(())
}

fn inspect_watchdog_readback(
    uid: u32,
    require_service: bool,
) -> Result<(serde_json::Value, String, String)> {
    use super::watchdog_enrollment::Enrollment;
    if unsafe { libc::getuid() } != 0
        || unsafe { libc::geteuid() } != 0
        || std::env::var("SUDO_UID")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            != Some(uid)
    {
        return Err("native watchdog readback denied".into());
    }
    let binding = read_watchdog_binding()?;
    let path = Path::new(SUPPORT).join(format!("native-watchdog-enrollment-{uid}"));
    trusted_metadata(&path, false)?;
    let meta = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
    if meta.mode() & 0o777 != 0o600 || meta.nlink() != 1 {
        return Err("untrusted native watchdog receipt".into());
    }
    let bytes = read_bounded(&path, 320)?;
    let receipt = Enrollment::decode(
        std::str::from_utf8(&bytes).map_err(|_| "invalid watchdog receipt encoding")?,
    )?;
    let (routes, scope, absent) = root_route_observation(uid)?;
    let (dns_scope, dns_count) = root_dns_observation(uid, require_service)?;
    let (boot, now) = enrollment_clock()?;
    if !receipt.allows_route_readback(uid, &binding, boot, now, &scope, routes.len())
        || read_bounded(&path, 320)? != bytes
    {
        return Err("native watchdog readback does not match the exact expired root scope".into());
    }
    let checkpoint_verified =
        guarded_route_checkpoint_verified(uid, &bytes, &routes, routes.len() == absent)?;
    let dns_checkpoint = Path::new(SUPPORT).join("native-watchdog-dns-generation");
    let dns_writer_verified = match fs::symlink_metadata(&dns_checkpoint) {
        Ok(_) => {
            read_guarded_root_file(&dns_checkpoint, 256)?
                == format!(
                    "bez.native-watchdog-dns-generation.v1\n{uid}\n{}\n",
                    bez_platform::runtime_update::hash_bytes(&bytes)
                )
                .as_bytes()
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.to_string()),
    };
    let report = serde_json::json!({"schema":"bez.native-watchdog-network-readback.v1",
        "expectedRoutesAbsent":routes.len(),"confirmedRoutesAbsent":absent,
         "routePreimageMatches":routes.len()==absent,"dnsPreimageMatches":receipt.exact_dns_scope(&dns_scope, dns_count),
        "expectedDNSServices":receipt.expected_dns_count(),"observedDNSServices":dns_count,
        "guardedRouteCheckpointVerified":checkpoint_verified,
        "guardedDNSCheckpointVerified":dns_writer_verified,
        "activationPermitted":false});
    Ok((
        report,
        bez_platform::runtime_update::hash_bytes(&bytes),
        dns_scope,
    ))
}

fn guarded_resolver_undo_receipt(uid: u32) -> Result<()> {
    if !stop_requested(uid) {
        return Err("guarded resolver undo requires the current STOP latch".into());
    }
    let (report, generation, dns_preimage) = inspect_watchdog_readback(uid, true)?;
    let support = Path::new(SUPPORT);
    let approval_bytes =
        read_guarded_root_file(&support.join("native-watchdog-lab-resolver.approved"), 256)?;
    let approval = guarded_resolver_approval::parse(&approval_bytes, uid, &generation)
        .ok_or("guarded resolver undo belongs to another lab generation")?;
    let restored =
        read_guarded_root_file(&support.join("native-watchdog-scoped-dns-restored"), 256)?;
    if report["dnsPreimageMatches"].as_bool() != Some(true)
        || report["expectedDNSServices"].as_u64() != Some(1)
        || report["guardedDNSCheckpointVerified"].as_bool() != Some(true)
        || restored
            != format!(
                "bez.native-watchdog-scoped-dns-restored.v1\n{uid}\n{generation}\n{dns_preimage}\n"
            )
            .as_bytes()
    {
        return Err("guarded scoped DNS undo was not proven".into());
    }
    println!(
        "{}",
        serde_json::json!({
            "schema": "bez.native-watchdog-lab-resolver-undo.v1",
            "ownerUid": uid, "generation": generation, "dnsPreimageSha256": dns_preimage,
            "resolverSha256": approval.binary, "configSha256": approval.configuration,
            "restored": true, "activationPermitted": false
        })
    );
    Ok(())
}

fn enroll_watchdog(uid: u32) -> Result<()> {
    use super::watchdog_enrollment::Enrollment;
    if unsafe { libc::getuid() } != 0
        || unsafe { libc::geteuid() } != 0
        || std::env::var("SUDO_UID")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            != Some(uid)
        || stop_requested(uid)
    {
        return Err("native watchdog enrollment denied".into());
    }
    let _ = read_policy(uid)?;
    let directory = Path::new(SUPPORT);
    let approval = directory.join("native-watchdog-enrollment.enabled");
    trusted_metadata(&approval, false)?;
    let mode = fs::symlink_metadata(&approval).map_err(|error| error.to_string())?;
    if mode.mode() & 0o777 != 0o600
        || mode.nlink() != 1
        || read_bounded(&approval, 64)? != b"bez.native-watchdog-enrollment.v1\n"
    {
        return Err("native watchdog enrollment is not provisioned".into());
    }
    let binding = read_watchdog_binding()?;
    let (routes, scope, absent) = root_route_observation(uid)?;
    let (dns_scope, dns_count) = root_dns_observation(uid, false)?;
    if absent != routes.len() {
        return Err("native watchdog enrollment found an existing exact route".into());
    }
    let (boot, now_ms) = enrollment_clock()?;
    let receipt = Enrollment::issue_scoped(
        uid,
        &binding,
        boot,
        now_ms,
        &scope,
        routes.len(),
        &dns_scope,
        dns_count,
    )?;
    let path = directory.join(format!("native-watchdog-enrollment-{uid}"));
    let previous = fs::symlink_metadata(&path);
    match previous {
        Ok(meta) => {
            if meta.uid() != 0
                || meta.mode() & 0o777 != 0o600
                || meta.nlink() != 1
                || !meta.is_file()
            {
                return Err("untrusted previous watchdog enrollment".into());
            }
            let bytes = read_bounded(&path, 320)?;
            let previous = Enrollment::decode(
                std::str::from_utf8(&bytes).map_err(|_| "invalid watchdog receipt encoding")?,
            )?;
            if !previous.matches(uid, &binding, boot, now_ms)
                || !previous.exact_scope(&scope, routes.len())
                || !previous.exact_dns_scope(&dns_scope, dns_count)
                || stop_requested(uid)
            {
                return Err("prior watchdog enrollment cannot be renewed or replaced".into());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let temp = directory.join(format!(
                ".native-watchdog-enrollment-{uid}.{}",
                std::process::id()
            ));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temp)
                .map_err(|error| error.to_string())?;
            let result = (|| -> Result<()> {
                file.write_all(receipt.encode().as_bytes())
                    .map_err(|error| error.to_string())?;
                file.sync_all().map_err(|error| error.to_string())?;
                if stop_requested(uid) {
                    return Err("STOP arrived before watchdog enrollment commit".into());
                }
                // no-overwrite publication; concurrent issuers cannot replace.
                fs::hard_link(&temp, &path).map_err(|error| error.to_string())?;
                Ok(())
            })();
            fs::remove_file(&temp).map_err(|error| error.to_string())?;
            result?;
            fs::File::open(directory)
                .and_then(|directory| directory.sync_all())
                .map_err(|error| error.to_string())?;
        }
        Err(error) => return Err(error.to_string()),
    }
    println!("native-watchdog-enrollment-bound");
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

// Called only under the existing root-owned broker lock and before any
// explicit route add. Retain the checkpoint until exact absence is observed.
fn record_route_preimage(
    uid: u32,
    interface: &str,
    intended: &[String],
    table: &str,
) -> Result<()> {
    let directory = Path::new(SUPPORT);
    let path = directory.join("native-xray-route-preimage");
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.uid() != 0
                || meta.mode() & 0o777 != 0o600
                || meta.nlink() != 1
                || !meta.is_file()
            {
                return Err("untrusted retained native route preimage".into());
            }
            let bytes = read_bounded(&path, 65536)?;
            let previous = std::str::from_utf8(&bytes)
                .map_err(|_| "invalid native route preimage encoding")?;
            super::route_preimage::check_retained_preimage(previous, uid, table)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.to_string()),
    }
    let record = super::route_preimage::absent_preimage(uid, interface, intended)?;
    let temp = directory.join(format!(
        ".native-xray-route-preimage.{}",
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp)
        .map_err(|error| error.to_string())?;
    let write = (|| -> std::io::Result<()> {
        file.write_all(record.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, &path)?;
        fs::File::open(directory)?.sync_all()
    })();
    if write.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write.map_err(|error| error.to_string())
}

const SYNTHETIC_GUARDED_ROUTE: &str = "198.18.254.249/32";
const GUARDED_ROUTE_GENERATION: &str = "native-xray-guarded-route-generation";
fn read_guarded_root_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    trusted_metadata(path, false)?;
    let meta = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if meta.mode() & 0o777 != 0o600 || meta.nlink() != 1 {
        return Err("untrusted guarded root checkpoint".into());
    }
    read_bounded(path, limit)
}

fn matches_product_scope(uid: u32, hash: &str) -> Result<Option<bool>> {
    let path = Path::new(SUPPORT).join("native-watchdog-product-routes.approved");
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
        Ok(_) => (),
    }
    let bytes = read_guarded_root_file(&path, 96)?;
    Ok(Some(
        bytes == format!("bez.native-route-scope.v1\n{uid}:{hash}\n").as_bytes(),
    ))
}

fn authorize_guarded_dns(uid: u32) -> Result<()> {
    let (generation, _, _) = guarded_dns_witness(uid)?;
    println!("guarded-dns-preimage-bound:{generation}");
    Ok(())
}

fn guarded_dns_witness(uid: u32) -> Result<(String, String, Vec<String>)> {
    use super::watchdog_enrollment::Enrollment;
    if unsafe { libc::getuid() } != 0
        || unsafe { libc::geteuid() } != 0
        || std::env::var("SUDO_UID")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            != Some(uid)
        || stop_requested(uid)
    {
        return Err("guarded DNS ownership denied".into());
    }
    let binding = read_watchdog_binding()?;
    let directory = Path::new(SUPPORT);
    let path = directory.join(format!("native-watchdog-enrollment-{uid}"));
    let bytes = read_guarded_root_file(&path, 320)?;
    let receipt = Enrollment::decode(
        std::str::from_utf8(&bytes).map_err(|_| "invalid guarded DNS receipt")?,
    )?;
    let (routes, scope, absent) = root_route_observation(uid)?;
    if matches_product_scope(uid, &scope)? != Some(true)
        || absent != 0
        || !guarded_route_checkpoint_verified(uid, &bytes, &routes, true)?
    {
        return Err("guarded DNS has no exact root-approved current route generation".into());
    }
    let checkpoint = read_guarded_root_file(&directory.join("native-xray-route-preimage"), 65536)?;
    let interface = std::str::from_utf8(&checkpoint)
        .map_err(|_| "invalid guarded DNS route scope")?
        .lines()
        .nth(2)
        .ok_or("guarded DNS route scope has no interface")?;
    let table = command(
        "/usr/sbin/netstat",
        &["-rn", "-f", "inet"],
        None,
        Duration::from_secs(3),
    )?;
    if !super::route_preimage::all_scoped_routes_owned(
        std::str::from_utf8(&table).map_err(|_| "invalid guarded DNS route observation")?,
        routes.iter().map(String::as_str),
        interface,
    )? {
        return Err("guarded DNS route moved or was replaced".into());
    }
    let (dns_scope, dns_count) = root_dns_observation(uid, true)?;
    let (boot, now) = enrollment_clock()?;
    if !receipt.matches(uid, &binding, boot, now)
        || !receipt.exact_scope(&scope, routes.len())
        || !receipt.exact_dns_scope(&dns_scope, dns_count)
        || stop_requested(uid)
        || read_guarded_root_file(&path, 320)? != bytes
        || read_guarded_root_file(&directory.join("native-xray-route-preimage"), 65536)?
            != checkpoint
    {
        return Err("guarded DNS pre-effect witness has changed or expired".into());
    }
    Ok((
        bez_platform::runtime_update::hash_bytes(&bytes),
        dns_scope,
        routes,
    ))
}

fn bounded_guarded_resolver_artifact(path: &Path, mode: u32, limit: u64) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "guarded resolver artifact missing")?;
    let before = file
        .metadata()
        .map_err(|_| "guarded resolver artifact metadata missing")?;
    if !before.is_file()
        || before.uid() != 0
        || before.mode() & 0o777 != mode
        || before.nlink() != 1
        || before.len() == 0
        || before.len() > limit
    {
        return Err("untrusted guarded resolver artifact".into());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "guarded resolver artifact read failed")?;
    let after = fs::symlink_metadata(path).map_err(|_| "guarded resolver artifact disappeared")?;
    if bytes.len() as u64 != before.len()
        || before.ino() != after.ino()
        || before.dev() != after.dev()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
    {
        return Err("guarded resolver artifact changed during read".into());
    }
    Ok(bytes)
}

fn verify_guarded_resolver_lab(
    uid: u32,
    generation: &str,
    routes: &[String],
) -> Result<(String, String)> {
    // This isolated test permission is not a signed production package
    // admission. No installed policy grants this command by default.
    if routes != [SYNTHETIC_GUARDED_ROUTE] {
        return Err("guarded resolver lab scope is not isolated".into());
    }
    let support = Path::new(SUPPORT);
    let runtime = support.join("runtime");
    trusted_metadata(&runtime, true)?;
    let approval_path = support.join("native-watchdog-lab-resolver.approved");
    let approval_bytes = read_guarded_root_file(&approval_path, 256)?;
    let approval = guarded_resolver_approval::parse(&approval_bytes, uid, generation)
        .ok_or("guarded resolver lab approval does not match this generation")?;
    let binary =
        bounded_guarded_resolver_artifact(&runtime.join("bez-smart-dns-go"), 0o755, 64 << 20)?;
    let config_bytes = bounded_guarded_resolver_artifact(
        &support.join("native-watchdog-lab-resolver.json"),
        0o644,
        4096,
    )?;
    let bind = serde_json::from_slice::<serde_json::Value>(&config_bytes)
        .map_err(|_| "invalid guarded loopback resolver configuration")?;
    let cfg = &bind["standaloneDns"];
    if bind.as_object().is_none_or(|rows| {
        rows.keys().any(|key| {
            !matches!(
                key.as_str(),
                "standaloneDns" | "defaultClientId" | "clients" | "rules"
            )
        })
    }) || cfg["host"].as_str() != Some("127.0.0.1")
        || cfg["dnsPort"].as_u64() != Some(28153)
        || cfg
            .get("dohPort")
            .is_some_and(|port| port.as_u64() != Some(0))
        || cfg["answerMode"].as_str() != Some("local_tun")
        || cfg["ruleScope"].as_str() != Some("desktop")
        || bez_platform::runtime_update::hash_bytes(&binary) != approval.binary
        || bez_platform::runtime_update::hash_bytes(&config_bytes) != approval.configuration
        || read_guarded_root_file(&approval_path, 256)? != approval_bytes
        || stop_requested(uid)
    {
        return Err("guarded resolver artifacts or approval changed".into());
    }
    Ok((
        approval.binary.to_owned(),
        approval.configuration.to_owned(),
    ))
}

fn guarded_resolver_admission(uid: u32) -> Result<()> {
    let (generation, dns_preimage, routes) = guarded_dns_witness(uid)?;
    let (binary_sha, config_sha) = verify_guarded_resolver_lab(uid, &generation, &routes)?;
    let parent = Path::new(SUPPORT);
    let path = parent.join("native-watchdog-lab-resolver-owner");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|_| "guarded resolver direct-owner permit was already consumed")?;
    file.write_all(
        format!("bez.native-watchdog-lab-resolver-owner.v1\n{uid}\n{generation}\n").as_bytes(),
    )
    .map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| error.to_string())?;
    println!(
        "{}",
        serde_json::json!({
            "schema": "bez.native-watchdog-lab-resolver-admission.v1",
            "ownerUid": uid, "generation": generation, "dnsPreimageSha256": dns_preimage,
            "resolverSha256": binary_sha, "configSha256": config_sha,
            "port": 28153, "labExecutionPermitted": true, "activationPermitted": false
        })
    );
    Ok(())
}

fn record_guarded_dns_generation(uid: u32, generation: &str) -> Result<()> {
    let parent = Path::new(SUPPORT);
    let path = parent.join("native-watchdog-dns-generation");
    let bytes = format!("bez.native-watchdog-dns-generation.v1\n{uid}\n{generation}\n");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|_| "guarded DNS generation already reserved or unavailable")?;
    file.write_all(bytes.as_bytes())
        .map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| error.to_string())
}

fn guarded_resolver_scoped_cas(uid: u32, generation: &str, dns: &str, apply: bool) -> Result<()> {
    let parent = Path::new(SUPPORT);
    let bytes = read_guarded_root_file(&parent.join("native-watchdog-dns-scope.approved"), 128)?;
    let scope = dns_service_scope::parse(&bytes, uid).ok_or("invalid guarded DNS service scope")?;
    let executable = parent.join("smart-dns-preferences");
    trusted_metadata(&executable, false)?;
    let executable = executable
        .to_str()
        .ok_or("invalid fixed preferences path")?;
    command(
        executable,
        &[
            "scoped-dns-cas",
            if apply { "apply" } else { "undo" },
            &uid.to_string(),
            generation,
            scope.location,
            scope.service,
            dns,
        ],
        None,
        Duration::from_secs(8),
    )?;
    Ok(())
}

fn guarded_resolver_apply(uid: u32) -> Result<()> {
    let (generation, dns, routes) = guarded_dns_witness(uid)?;
    verify_guarded_resolver_lab(uid, &generation, &routes)?;
    let owner = Path::new(SUPPORT).join("native-watchdog-lab-resolver-owner");
    if read_guarded_root_file(&owner, 128)?
        != format!("bez.native-watchdog-lab-resolver-owner.v1\n{uid}\n{generation}\n").as_bytes()
    {
        return Err("guarded resolver direct owner was not admitted".into());
    }
    let probe = command(
        "/usr/bin/dig",
        &[
            "@127.0.0.1",
            "-p",
            "28153",
            "+short",
            "+time=1",
            "+tries=1",
            "bez-smart-dns.invalid",
            "A",
        ],
        None,
        Duration::from_secs(3),
    )?;
    if probe != b"127.0.0.1\n" || stop_requested(uid) {
        return Err("guarded lab resolver not ready".into());
    }
    record_guarded_dns_generation(uid, &generation)?;
    guarded_resolver_scoped_cas(uid, &generation, &dns, true)
}

fn guarded_resolver_undo(uid: u32) -> Result<()> {
    if !stop_requested(uid) {
        return Err("guarded resolver undo requires the current STOP latch".into());
    }
    let (_, generation, _) = inspect_watchdog_readback(uid, true)?;
    let parent = Path::new(SUPPORT);
    let bytes = read_guarded_root_file(
        &parent.join(format!("native-watchdog-enrollment-{uid}")),
        320,
    )?;
    let receipt = super::watchdog_enrollment::Enrollment::decode(
        std::str::from_utf8(&bytes).map_err(|_| "invalid scoped undo enrollment encoding")?,
    )?;
    let (routes, scope, _) = root_route_observation(uid)?;
    let approval =
        read_guarded_root_file(&parent.join("native-watchdog-lab-resolver.approved"), 256)?;
    if bez_platform::runtime_update::hash_bytes(&bytes) != generation
        || routes.as_slice() != [SYNTHETIC_GUARDED_ROUTE]
        || matches_product_scope(uid, &scope)? != Some(true)
        || guarded_resolver_approval::parse(&approval, uid, &generation).is_none()
        || receipt.expected_dns_count() != 1
    {
        return Err("guarded scope changed before root undo".into());
    }
    guarded_resolver_scoped_cas(uid, &generation, receipt.expected_dns_digest(), false)
}

fn guarded_fd_generation(uid: u32, channel: &mut UnixStream) -> Result<String> {
    use super::watchdog_enrollment::Enrollment;
    channel
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|error| error.to_string())?;
    let mut request = [0u8; 65];
    channel
        .read_exact(&mut request)
        .map_err(|_| "missing exact guarded FD binding")?;
    let binding = std::str::from_utf8(&request)
        .map_err(|_| "invalid guarded FD binding encoding")?
        .strip_suffix('\n')
        .ok_or("invalid guarded FD binding framing")?;
    let path = Path::new(SUPPORT).join(format!("native-watchdog-enrollment-{uid}"));
    let bytes = read_guarded_root_file(&path, 320)?;
    let receipt = Enrollment::decode(
        std::str::from_utf8(&bytes).map_err(|_| "invalid guarded FD receipt encoding")?,
    )?;
    let (routes, scope, absent) = root_route_observation(uid)?;
    let allowed = match matches_product_scope(uid, &scope)? {
        Some(approved) => approved,
        None => routes.as_slice() == [SYNTHETIC_GUARDED_ROUTE], // isolated fixture only
    };
    if !allowed || routes.is_empty() || absent != routes.len() {
        return Err("guarded FD scope is not exactly root-approved and absent".into());
    }
    let (dns_scope, dns_count) = root_dns_observation(uid, false)?;
    let (boot, now) = enrollment_clock()?;
    if !receipt.matches(uid, binding, boot, now)
        || !receipt.exact_scope(&scope, routes.len())
        || !receipt.exact_dns_scope(&dns_scope, dns_count)
        || stop_requested(uid)
        || read_guarded_root_file(&path, 320)? != bytes
    {
        return Err("guarded FD request does not match the live enrolled network preimages".into());
    }
    Ok(bez_platform::runtime_update::hash_bytes(&bytes))
}

fn record_guarded_route_generation(generation: &str, checkpoint: &[u8]) -> Result<()> {
    let directory = Path::new(SUPPORT);
    let path = directory.join(GUARDED_ROUTE_GENERATION);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| error.to_string())?;
    let digest = bez_platform::runtime_update::hash_bytes(checkpoint);
    writeln!(
        file,
        "bez.guarded-route-generation.v1\n{generation}\n{digest}"
    )
    .map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())?;
    fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| error.to_string())
}

fn guarded_route_checkpoint_verified(
    uid: u32,
    root_receipt: &[u8],
    routes: &[String],
    table_absent: bool,
) -> Result<bool> {
    let directory = Path::new(SUPPORT);
    let path = directory.join(GUARDED_ROUTE_GENERATION);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.to_string()),
        Ok(_) => (),
    }
    let data = read_guarded_root_file(&path, 256)?;
    let text = std::str::from_utf8(&data).map_err(|_| "invalid guarded route generation")?;
    let checkpoint = read_guarded_root_file(&directory.join("native-xray-route-preimage"), 65536)?;
    let expected = format!(
        "bez.guarded-route-generation.v1\n{}\n{}\n",
        bez_platform::runtime_update::hash_bytes(root_receipt),
        bez_platform::runtime_update::hash_bytes(&checkpoint)
    );
    let checkpoint_text =
        std::str::from_utf8(&checkpoint).map_err(|_| "invalid guarded route preimage")?;
    // Compare the entire normalized broker policy scope, not a subset inferred
    // from a caller-selected route, and preserve the original root generation.
    Ok(table_absent
        && text == expected
        && checkpoint_text
            .lines()
            .nth(1)
            .and_then(|value| value.parse::<u32>().ok())
            == Some(uid)
        && checkpoint_text
            .lines()
            .skip(3)
            .eq(routes.iter().map(String::as_str)))
}

fn lend(uid: u32, guarded: bool) -> Result<()> {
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
    let approval = Path::new(SUPPORT).join("native-watchdog-enrollment.enabled");
    let generation = if guarded {
        if read_guarded_root_file(&approval, 64)? != b"bez.native-watchdog-enrollment.v1\n" {
            return Err("guarded native FD fixture is not provisioned".into());
        }
        let generation = guarded_fd_generation(uid, &mut channel)?;
        if fs::symlink_metadata(Path::new(SUPPORT).join(GUARDED_ROUTE_GENERATION)).is_ok() {
            return Err("guarded native FD generation already attempted".into());
        }
        Some(generation)
    } else {
        match fs::symlink_metadata(&approval) {
            Ok(_) => return Err("guarded native route activation requires authoritative same-generation DNS readback".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.to_string()),
        }
        None
    };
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
    // This writer can add absent routes only. Do not start a partial commit
    // over any exact existing route, even if a different interface owns it.
    let route_before = command(
        "/usr/sbin/netstat",
        &["-rn", "-f", "inet"],
        None,
        remaining(deadline, Duration::from_secs(3))?,
    )?;
    let intended: Vec<_> = routes.iter().map(ToString::to_string).collect();
    let route_before =
        std::str::from_utf8(&route_before).map_err(|_| "native route table is not UTF-8")?;
    super::route_preimage::require_absent(route_before, intended.iter().map(String::as_str))?;
    record_route_preimage(uid, &name, &intended, route_before)?;
    if let Some(ref generation) = generation {
        let route_checkpoint = read_guarded_root_file(
            &Path::new(SUPPORT).join("native-xray-route-preimage"),
            65536,
        )?;
        record_guarded_route_generation(generation, &route_checkpoint)?;
    }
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

fn run(binary: &Path, config: &Path, guarded_binding: Option<&str>) -> Result<i32> {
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
        SERVICE,
        uid,
        &physical,
        socks,
    )
    .with_config_revision(source_revision.clone());
    let plan = match guarded_binding {
        Some(binding) => plan
            .with_guarded_binding(binding)
            .map_err(|error| error.to_string())?,
        None => plan,
    };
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
    match MacosXrayAdapter
        .status(&root.join("native-xray-state.json"), SERVICE)
        .map_err(|error| error.to_string())?
    {
        XrayStatus::Running(state) => {
            println!("{}", state.interface);
            Ok(0)
        }
        XrayStatus::NotRunning => Ok(1),
    }
}
