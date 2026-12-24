//! The administrator's part of the full VPN on Linux. It is installed once and
//! belongs to root; the client may only hand it a port and a list of servers.
use bez_core::policy::full_tunnel::{self as rules, Act, Request, Stack, CARD, CLOSED};
use bez_platform::runtime_update::hash_bytes;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, String>;

const PROGRAMS: &str = "/usr/local/lib/bezvpn";
const REQUEST: &str = "/var/lib/bezvpn/tunnel.json";
const RUN: &str = "/run/bezvpn";
const SERVICE: &str = "bezvpn-tunnel.service";
const UNIT: &str = "/etc/systemd/system/bezvpn-tunnel.service";
const RIGHTS: &str = "/etc/sudoers.d";
/// The client asks for a new installation only when this number has changed.
const PROTOCOL: &str = "1";
#[cfg(target_arch = "aarch64")]
const SING_BOX: &str = "85f570b96754cd7c354d28e50f66e9340b374e06b5d77ec9e15e8d04f0c87a25";
#[cfg(not(target_arch = "aarch64"))]
const SING_BOX: &str = "68aeab83cc4ab2659a5b92232261a20746ccdafc3b3d1e19b2d63247eec3bbf7";

const UNIT_TEXT: &str = "[Unit]
Description=BezVPN: полный VPN
Wants=network-pre.target
Before=network-pre.target
StartLimitIntervalSec=0

[Service]
ExecStartPre=/usr/local/lib/bezvpn/tunnel tunnel guard
ExecStart=/usr/local/lib/bezvpn/tunnel tunnel serve
ExecStopPost=/usr/local/lib/bezvpn/tunnel tunnel settle
Restart=always
RestartSec=1
TimeoutStopSec=10
RuntimeDirectory=bezvpn
RuntimeDirectoryMode=0755
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
";

/// Requests to stop, taken from the queue of the kernel by whoever waits.
struct Stop(libc::sigset_t);
impl Stop {
    fn listen() -> Self {
        unsafe {
            let mut signals = std::mem::zeroed();
            libc::sigemptyset(&mut signals);
            libc::sigaddset(&mut signals, libc::SIGTERM);
            libc::sigaddset(&mut signals, libc::SIGINT);
            libc::pthread_sigmask(libc::SIG_BLOCK, &signals, std::ptr::null_mut());
            Self(signals)
        }
    }
    fn within(&self, time: Duration) -> bool {
        let time = libc::timespec {
            tv_sec: time.as_secs() as libc::time_t,
            tv_nsec: time.subsec_nanos() as libc::c_long,
        };
        unsafe { libc::sigtimedwait(&self.0, std::ptr::null_mut(), &time) > 0 }
    }
}

fn tool(name: &str) -> Result<PathBuf> {
    ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|folder| Path::new(folder).join(name))
        .find(|path| path.is_file())
        .ok_or_else(|| format!("для полного VPN нужна программа {name}, а в системе её нет"))
}
fn call(name: &str, arguments: &[&str], input: &str) -> Result<()> {
    let mut child = Command::new(tool(name)?)
        .args(arguments)
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| error.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|error| error.to_string())?;
    }
    let done = child
        .wait_with_output()
        .map_err(|error| error.to_string())?;
    if done.status.success() {
        return Ok(());
    }
    let reason = String::from_utf8_lossy(&done.stderr);
    Err(format!(
        "{name}: {}",
        reason.trim().chars().take(300).collect::<String>()
    ))
}
/// Replaces a file as a whole, so nobody reads half of it.
fn place(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let folder = path.parent().ok_or("no folder")?;
    if !folder.exists() {
        fs::create_dir_all(folder).map_err(|error| error.to_string())?;
        fs::set_permissions(folder, fs::Permissions::from_mode(0o755))
            .map_err(|error| error.to_string())?;
    }
    let owner = fs::symlink_metadata(folder).map_err(|error| error.to_string())?;
    if !owner.is_dir() || owner.uid() != 0 || owner.mode() & 0o022 != 0 {
        return Err(format!(
            "папка {} доступна не только администратору",
            folder.display()
        ));
    }
    let mut name = path.file_name().ok_or("no file name")?.to_owned();
    name.push(".new");
    let new = path.with_file_name(name);
    let write = || -> std::io::Result<()> {
        let _ = fs::remove_file(&new);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&new)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&new, path)
    };
    write().map_err(|error| format!("{}: {error}", path.display()))
}
fn forget(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{}: {error}", path.display()))
        }
        _ => Ok(()),
    }
}
fn ipv6() -> bool {
    Path::new("/proc/net/if_inet6").exists()
}
/// Every network card but the loopback, the tunnel's included.
fn cards() -> BTreeSet<String> {
    fs::read_to_string("/proc/net/dev")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| Some(line.split_once(':')?.0.trim().to_owned()))
        .filter(|card| card != "lo")
        .collect()
}
fn answers(port: u16) -> bool {
    let engine = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&engine, Duration::from_millis(300)).is_ok()
}

fn ip(rule: &[String]) -> Result<()> {
    call(
        "ip",
        &rule.iter().map(String::as_str).collect::<Vec<_>>(),
        "",
    )
}
/// Shuts every way past the tunnel. Rules that are already there stay, so a
/// restart or another network card never leaves a moment without them.
fn shut(cards: &BTreeSet<String>) -> Result<()> {
    rules::kill_switch(cards, ipv6())
        .iter()
        .try_for_each(|rule| match ip(rule) {
            Err(reason) if reason.contains("File exists") => Ok(()),
            done => done,
        })
}
/// Opens every way past the tunnel again.
fn open_ways() {
    for family in ["-4", "-6"] {
        for place in CLOSED {
            let rule = [family, "rule", "del", "pref", &place.to_string()].map(str::to_owned);
            while ip(&rule).is_ok() {}
        }
    }
}
/// Leaves nothing of ours in the network settings.
fn clean() {
    let _ = call("nft", &["-f", "-"], rules::NO_GUARD);
    open_ways();
}

/// What the client and its page read. It names no server.
fn report(phase: &str, reason: Option<&str>) -> Result<()> {
    let text = json!({"schema":1,"protocol":PROTOCOL,"phase":phase,"reason":reason}).to_string();
    place(&Path::new(RUN).join("status.json"), text.as_bytes(), 0o644)
}
fn phase() -> Value {
    fs::read(Path::new(RUN).join("status.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_else(|| json!({"phase":"off"}))
}

struct Tunnel(Child);
impl Tunnel {
    fn open(request: &Request) -> Result<Self> {
        let tunnel = Self::start(request, Stack::System)?;
        if tunnel.passes()? {
            return Ok(tunnel);
        }
        drop(tunnel);
        Self::start(request, Stack::Own)
    }
    fn start(request: &Request, stack: Stack) -> Result<Self> {
        // Without the guard a program tied to the network card could still ask
        // the local network, so the tunnel does not open without it.
        call("nft", &["-f", "-"], &rules::names_guard(request))?;
        let config = Path::new(RUN).join("sing-box.json");
        let text = rules::tunnel(request, ipv6(), stack).to_string();
        place(&config, text.as_bytes(), 0o600)?;
        let mut command = Command::new(Path::new(PROGRAMS).join("sing-box"));
        command
            .args(["run", "-c"])
            .arg(&config)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .current_dir(RUN)
            .stdin(Stdio::null());
        let parent = unsafe { libc::getpid() };
        unsafe {
            command.pre_exec(move || {
                // The parent keeps its signals waiting, the child must not.
                let mut none = std::mem::zeroed();
                libc::sigemptyset(&mut none);
                if libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    libc::_exit(127);
                }
                Ok(())
            });
        }
        let mut tunnel = Self(command.spawn().map_err(|error| error.to_string())?);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !cards().contains(CARD) {
            if tunnel.ended() || Instant::now() >= deadline {
                return Err(
                    "sing-box не открыл туннель, причина в журнале: journalctl -u bezvpn-tunnel"
                        .into(),
                );
            }
            thread::sleep(Duration::from_millis(50));
        }
        Ok(tunnel)
    }
    /// Whether a program gets through. The card is there a little before its
    /// routes, so one refusal says nothing about a firewall.
    fn passes(&self) -> Result<bool> {
        let probe = rules::PROBE.parse().map_err(|_| "no probe address")?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match TcpStream::connect_timeout(&probe, Duration::from_millis(500)) {
                Ok(_) => return Ok(true),
                Err(reason) if Instant::now() >= deadline => {
                    eprintln!("система не пускает соединения в туннель ({reason}), веду их сам");
                    return Ok(false);
                }
                Err(_) => thread::sleep(Duration::from_millis(100)),
            }
        }
    }
    fn ended(&mut self) -> bool {
        !matches!(self.0.try_wait(), Ok(None))
    }
}
impl Drop for Tunnel {
    fn drop(&mut self) {
        // It takes its routes away itself when it is asked to stop.
        unsafe {
            libc::kill(self.0.id() as i32, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.ended() {
            if Instant::now() >= deadline {
                let _ = self.0.kill();
                let _ = self.0.wait();
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

fn read_request() -> Result<Request> {
    let bytes = fs::read(REQUEST).map_err(|error| error.to_string())?;
    serde_json::from_slice::<Request>(&bytes)
        .map_err(|error| error.to_string())?
        .checked()
}
/// Every card a program may leave through: the tunnel's own is not one.
fn outer_cards() -> BTreeSet<String> {
    let mut cards = cards();
    cards.remove(CARD);
    cards
}
/// systemd calls this before `serve`, at the start of the computer even before
/// the network comes up.
fn guard() -> Result<()> {
    if read_request()?.kill_switch {
        shut(&outer_cards())?;
    }
    Ok(())
}
/// systemd calls this after every end of `serve`, also after a crash. Only the
/// kill switch may keep the internet closed.
fn settle() -> Result<()> {
    if !read_request().is_ok_and(|request| request.kill_switch) {
        clean();
    }
    Ok(())
}
fn serve() -> Result<()> {
    let stop = Stop::listen();
    let request = read_request()?;
    let mut tunnel: Option<Tunnel> = None;
    let mut shut_for = BTreeSet::new();
    let mut silent_since = Some(Instant::now());
    let mut retry = Instant::now();
    // What a crash left behind goes away, but never what the kill switch holds.
    settle()?;
    report("waiting", None)?;
    loop {
        if request.kill_switch {
            let cards = outer_cards();
            if cards != shut_for {
                shut(&cards)?;
                shut_for = cards;
            }
        }
        silent_since = if answers(request.socks_port) {
            None
        } else {
            silent_since.or_else(|| Some(Instant::now()))
        };
        if tunnel.as_mut().is_some_and(Tunnel::ended) {
            tunnel = None;
            report("waiting", Some("sing-box остановился, запускаю снова"))?;
        }
        let silent = silent_since.map(|since| since.elapsed());
        match rules::act(tunnel.is_some(), silent, request.kill_switch) {
            Act::Open if Instant::now() >= retry => match Tunnel::open(&request) {
                Ok(open) => {
                    tunnel = Some(open);
                    report("open", None)?;
                }
                Err(reason) => {
                    if !request.kill_switch {
                        let _ = call("nft", &["-f", "-"], rules::NO_GUARD);
                    }
                    report("waiting", Some(&reason))?;
                    eprintln!("{reason}");
                    retry = Instant::now() + Duration::from_secs(5);
                }
            },
            Act::Close => {
                tunnel = None;
                let _ = call("nft", &["-f", "-"], rules::NO_GUARD);
                report("waiting", Some("ядро BezVPN не отвечает"))?;
            }
            Act::Open | Act::Hold => {}
        }
        if stop.within(Duration::from_millis(500)) {
            break;
        }
    }
    // `settle` puts the network back after us, unless the kill switch holds it.
    drop(tunnel);
    report("off", None)
}

fn owner() -> u32 {
    std::env::var("SUDO_UID")
        .ok()
        .and_then(|uid| uid.parse().ok())
        .unwrap_or(0)
}
fn on() -> Result<()> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(262_144)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    let request = serde_json::from_slice::<Request>(&bytes)
        .map_err(|error| error.to_string())?
        .checked()?;
    let text = serde_json::to_vec(&request).map_err(|error| error.to_string())?;
    place(Path::new(REQUEST), &text, 0o600)?;
    let _ = fs::remove_file(Path::new(RUN).join("status.json"));
    call("systemctl", &["enable", "--quiet", SERVICE], "")?;
    call("systemctl", &["restart", SERVICE], "")?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let now = phase();
        if now["phase"] == "open" {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let reason = now["reason"].as_str().unwrap_or("ядро BezVPN не отвечает");
            if request.kill_switch {
                return Err(format!(
                    "полный VPN не включился: {reason}. Интернет закрыт, потому что включён kill switch, BezVPN продолжает пробовать"
                ));
            }
            let reason = format!("полный VPN не включился: {reason}");
            off()?;
            return Err(reason);
        }
        thread::sleep(Duration::from_millis(100));
    }
}
fn off() -> Result<()> {
    if Path::new(UNIT).exists() {
        call("systemctl", &["disable", "--now", "--quiet", SERVICE], "")?;
    }
    clean();
    forget(Path::new(REQUEST))
}

fn rights(uid: u32) -> String {
    let commands = ["on", "off", "uninstall"]
        .map(|action| format!("{PROGRAMS}/tunnel tunnel {action}"))
        .join(", ");
    format!("# BezVPN: полный VPN без пароля при каждом включении\n#{uid} ALL=(root) NOPASSWD: {commands}\n")
}
fn install(sing_box: &str) -> Result<()> {
    for name in ["systemctl", "nft", "ip"] {
        tool(name)?;
    }
    let engine = fs::read(sing_box).map_err(|error| format!("{sing_box}: {error}"))?;
    if hash_bytes(&engine) != SING_BOX {
        return Err("файл sing-box не тот, который выпущен вместе с BezVPN".into());
    }
    let own = std::env::current_exe()
        .and_then(fs::read)
        .map_err(|error| error.to_string())?;
    let programs = Path::new(PROGRAMS);
    place(&programs.join("sing-box"), &engine, 0o755)?;
    place(&programs.join("tunnel"), &own, 0o755)?;
    place(&programs.join("protocol"), PROTOCOL.as_bytes(), 0o644)?;
    place(Path::new(UNIT), UNIT_TEXT.as_bytes(), 0o644)?;
    call("systemctl", &["daemon-reload"], "")?;
    let uid = owner();
    if uid != 0 {
        let text = rights(uid);
        let draft = programs.join("rights");
        place(&draft, text.as_bytes(), 0o440)?;
        let checked = call("visudo", &["-cf", &draft.to_string_lossy()], "");
        forget(&draft)?;
        checked?;
        // Later files win: the general rule that asks for a password comes first.
        place(
            &Path::new(RIGHTS).join(format!("zz-bezvpn-{uid}")),
            text.as_bytes(),
            0o440,
        )?;
    }
    Ok(())
}
fn uninstall() -> Result<()> {
    off()?;
    forget(Path::new(UNIT))?;
    call("systemctl", &["daemon-reload"], "")?;
    forget(&Path::new(RIGHTS).join(format!("zz-bezvpn-{}", owner())))?;
    for name in ["sing-box", "tunnel", "protocol"] {
        forget(&Path::new(PROGRAMS).join(name))?;
    }
    for folder in [Path::new(PROGRAMS), Path::new("/var/lib/bezvpn")] {
        let _ = fs::remove_dir(folder);
    }
    Ok(())
}

pub fn execute(arguments: &[&str]) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("эту часть BezVPN запускает администратор".into());
    }
    match arguments {
        ["serve"] => serve(),
        ["guard"] => guard(),
        ["settle"] => settle(),
        ["on"] => on(),
        ["off"] => off(),
        ["install", sing_box] => install(sing_box),
        ["uninstall"] => uninstall(),
        _ => Err("Usage: tunnel on|off|serve|install SING_BOX|uninstall".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: the client gets no right beyond its own three commands.
    #[test]
    fn the_rights_name_only_our_program() {
        let text = rights(1000);
        assert!(text.ends_with(
            "#1000 ALL=(root) NOPASSWD: /usr/local/lib/bezvpn/tunnel tunnel on, /usr/local/lib/bezvpn/tunnel tunnel off, /usr/local/lib/bezvpn/tunnel tunnel uninstall\n"
        ));
        assert!(!text.contains('*') && !text.contains("install S"));
    }
}
