//! Linux: systemd keeps the service, `ip` and `nft` hold what must not leave.
#[path = "tunnel_card.rs"]
mod card;
use super::{read_request, Names, Result, PROTOCOL};
use bez_core::policy::full_tunnel::{self as rules, Request, System, CARD, CLOSED};
use bez_core::policy::tunnel_xray::{self, Place};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub(super) const PLACE: System = System::Linux;
pub(super) const ENGINE_NAME: &str = "xray";
/// What versions before 1.6 have left here. It carries the tunnel until the
/// client has brought Xray, which it does by itself and without a password.
// REMOVE_AFTER(2027-06-30): with `Carrier`; until then clients of 1.5 update.
const EARLIER_NAME: &str = "sing-box";
pub(super) const PROGRAM_NAME: &str = "tunnel";
pub(super) const SLOWEST_START: Duration = Duration::from_secs(10);
pub(super) const NOT_OPENED: &str =
    "ядро не открыло туннель, причина в журнале: journalctl -u bezvpn-tunnel";
const PROGRAMS: &str = "/usr/local/lib/bezvpn";
/// systemd-resolved keeps its files here while it runs.
const RESOLVED: &str = "/run/systemd/resolve";
const REQUEST: &str = "/var/lib/bezvpn/tunnel.json";
const RUN: &str = "/run/bezvpn";
const SERVICE: &str = "bezvpn-tunnel.service";
const UNIT: &str = "/etc/systemd/system/bezvpn-tunnel.service";
const RIGHTS: &str = "/etc/sudoers.d";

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

pub(super) fn programs() -> Result<PathBuf> {
    Ok(PROGRAMS.into())
}
pub(super) fn state() -> Result<PathBuf> {
    Ok(RUN.into())
}
pub(super) fn wish() -> Result<Vec<u8>> {
    fs::read(REQUEST).map_err(|error| error.to_string())
}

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
pub(super) fn place(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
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
pub(super) fn ipv6() -> bool {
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
pub(super) fn card_ready() -> bool {
    cards().contains(CARD)
}
/// systemd-resolved learns of the card a little late. Until then a name still
/// goes to the home network, and a site gets the address from there.
pub(super) fn names() -> Names {
    let resolver = Path::new(RESOLVED).is_dir();
    match tool("resolvectl") {
        Ok(program) if resolver => names_by(answer_of(&program, &["dns", CARD]).as_deref()),
        // Without this program nobody can tell the resolver either.
        _ => Names::Unwatched,
    }
}
/// What a program of the system says. It is not waited for longer than three
/// seconds: a resolver that has been stopped may never answer.
fn answer_of(program: &Path, words: &[&str]) -> Option<String> {
    let mut asked = Command::new(program)
        .args(words)
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    while matches!(asked.try_wait(), Ok(None)) {
        if Instant::now() >= deadline {
            let _ = asked.kill();
        }
        thread::sleep(Duration::from_millis(10));
    }
    let mut answer = String::new();
    asked.stdout.take()?.read_to_string(&mut answer).ok()?;
    asked.wait().ok()?.success().then_some(answer)
}
/// Pure: `Link 6 (bezvpn0): 172.19.0.2` names a server for the card.
fn names_by(answer: Option<&str>) -> Names {
    match answer.map(|text| text.split_once("):").map_or("", |(_, servers)| servers)) {
        None => Names::Unwatched,
        Some(servers) if servers.trim().is_empty() => Names::GoPast,
        Some(_) => Names::GoThrough,
    }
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
/// Whom the system asks. A small resolver of its own on this computer passes
/// the questions on to those that the other files name.
pub(super) fn resolvers() -> Vec<IpAddr> {
    [
        "/etc/resolv.conf",
        "/run/systemd/resolve/resolv.conf",
        "/run/NetworkManager/no-stub-resolv.conf",
    ]
    .iter()
    .filter_map(|file| fs::read_to_string(file).ok())
    .flat_map(|text| {
        text.lines()
            .filter_map(|line| line.trim().strip_prefix("nameserver"))
            .filter_map(|address| address.trim().parse().ok())
            .collect::<Vec<_>>()
    })
    .collect()
}
/// Leaves nothing of ours in the network settings.
pub(super) fn clean() -> Result<()> {
    let _ = call("nft", &["-f", "-"], rules::NO_GUARD);
    card::lead_out(ipv6());
    open_ways();
    Ok(())
}

pub(super) fn hold_names(request: &Request) -> Result<()> {
    call("nft", &["-f", "-"], &rules::names_guard(request))
}
pub(super) fn release_names() {
    let _ = call("nft", &["-f", "-"], rules::NO_GUARD);
}
/// Every card a program may leave through: the tunnel's own is not one.
fn outer_cards() -> BTreeSet<String> {
    let mut cards = cards();
    cards.remove(CARD);
    cards
}
/// What the kill switch has shut so far.
#[derive(Default)]
pub(super) struct Doors(Option<BTreeSet<String>>);
impl Doors {
    pub(super) fn keep_shut(&mut self, _socks_port: u16) -> Result<()> {
        let cards = outer_cards();
        if self.0.as_ref() != Some(&cards) {
            shut(&cards)?;
            self.0 = Some(cards);
        }
        Ok(())
    }
}

/// The mark leads past the tunnel here, whatever the card is.
pub(super) fn way() -> Option<String> {
    None
}

/// Who carries the tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Carrier {
    Xray,
    /// It leads packets into its card by itself.
    Earlier,
}
impl Carrier {
    pub(super) fn installed() -> Self {
        let has = |name: &str| Path::new(PROGRAMS).join(name).is_file();
        if !has(ENGINE_NAME) && has(EARLIER_NAME) {
            Self::Earlier
        } else {
            Self::Xray
        }
    }
    pub(super) fn program(self) -> &'static str {
        match self {
            Self::Xray => ENGINE_NAME,
            Self::Earlier => EARLIER_NAME,
        }
    }
    pub(super) fn settings(
        self,
        request: &Request,
        stack: rules::Stack,
        resolvers: &BTreeSet<IpAddr>,
        _way: Option<&str>,
    ) -> Value {
        match self {
            Self::Xray => tunnel_xray::config(request, ipv6(), resolvers, Place::Linux),
            Self::Earlier => rules::tunnel(request, ipv6(), stack, PLACE, resolvers),
        }
    }
    /// Xray has a way of its own through every firewall.
    pub(super) fn has_two_stacks(self) -> bool {
        self == Self::Earlier
    }
    /// The names of the servers are asked past the tunnel, so past the system.
    pub(super) fn needs_resolvers(self) -> bool {
        self == Self::Xray
    }
    pub(super) fn lead_in(self, request: &Request, resolvers: &BTreeSet<IpAddr>) -> Result<()> {
        match self {
            Self::Xray => card::lead_in(request, resolvers, ipv6()),
            Self::Earlier => Ok(()),
        }
    }
    pub(super) fn lead_out(self) {
        if self == Self::Xray {
            card::lead_out(ipv6());
        }
    }
}

/// The kernel ends the carrier together with us, see `prepare`.
pub(super) struct Lifetime;
impl Lifetime {
    pub(super) fn of(_child: &Child) -> Result<Self> {
        Ok(Self)
    }
}
pub(super) fn prepare(command: &mut Command) {
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let parent = unsafe { libc::getpid() };
    unsafe {
        command.pre_exec(move || {
            // The parent keeps its signals waiting, the child must not.
            let mut none = std::mem::zeroed();
            libc::sigemptyset(&mut none);
            if libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut()) != 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                libc::_exit(127);
            }
            Ok(())
        });
    }
}
pub(super) fn ask_to_end(child: &mut Child) {
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
}

/// systemd calls this before `serve`, at the start of the computer even before
/// the network comes up.
fn guard() -> Result<()> {
    if read_request()?.0.kill_switch {
        shut(&outer_cards())?;
    }
    Ok(())
}
/// systemd calls this after every end of `serve`, also after a crash. Only the
/// kill switch may keep the internet closed.
fn settle() -> Result<()> {
    if !read_request().is_ok_and(|(request, _)| request.kill_switch) {
        clean()?;
    }
    Ok(())
}
fn phase() -> Value {
    fs::read(Path::new(RUN).join("status.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_else(|| json!({"phase":"off"}))
}

pub(super) use bez_platform::release_files::read_plain;
pub(super) fn hide(_command: &mut Command) {}
/// Whether the full VPN was on and whether it was open.
pub(super) struct Work {
    on: bool,
    open: bool,
}
/// Programs that run keep their files here, so nothing has to stop yet.
pub(super) fn pause() -> Result<Work> {
    let on = call("systemctl", &["is-active", "--quiet", SERVICE], "").is_ok();
    Ok(Work {
        on,
        open: on && phase()["phase"] == "open",
    })
}
/// The kill switch holds what it has closed while the service starts again.
pub(super) fn resume(work: &Work) -> Result<()> {
    if !work.on {
        return Ok(());
    }
    let _ = fs::remove_file(Path::new(RUN).join("status.json"));
    call("systemctl", &["restart", SERVICE], "")?;
    if work.open {
        return opened();
    }
    Ok(())
}
/// Waits until the tunnel is open.
fn opened() -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let now = phase();
        if now["phase"] == "open" {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let reason = now["reason"].as_str().unwrap_or("ядро BezVPN не отвечает");
            return Err(reason.into());
        }
        thread::sleep(Duration::from_millis(100));
    }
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
        .take(rules::LONGEST_REQUEST)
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
    let Err(reason) = opened() else {
        return Ok(());
    };
    if request.kill_switch {
        return Err(format!(
            "полный VPN не включился: {reason}. Интернет закрыт, потому что включён kill switch, BezVPN продолжает пробовать"
        ));
    }
    off()?;
    let mode = request.names.map_or("полный VPN", |_| "Smart DNS");
    Err(format!("{mode} не включился: {reason}"))
}
fn off() -> Result<()> {
    if Path::new(UNIT).exists() {
        call("systemctl", &["disable", "--now", "--quiet", SERVICE], "")?;
    }
    clean()?;
    forget(Path::new(REQUEST))
}

fn rights(uid: u32) -> String {
    let commands = ["on", "off", "update", "uninstall"]
        .map(|action| format!("{PROGRAMS}/tunnel tunnel {action}"))
        .join(", ");
    format!("# BezVPN: полный VPN без пароля при каждом включении\n#{uid} ALL=(root) NOPASSWD: {commands}\n")
}
fn install(engine: &str) -> Result<()> {
    for name in ["systemctl", "nft", "ip"] {
        tool(name)?;
    }
    let engine = super::released_engine(engine)?;
    let own = std::env::current_exe()
        .and_then(fs::read)
        .map_err(|error| error.to_string())?;
    let programs = Path::new(PROGRAMS);
    place(&programs.join(ENGINE_NAME), &engine, 0o755)?;
    place(&programs.join(PROGRAM_NAME), &own, 0o755)?;
    forget_earlier()?;
    arrange()
}
/// Xray is here and works, so nothing needs the earlier program.
pub(super) fn forget_earlier() -> Result<()> {
    forget(&Path::new(PROGRAMS).join(EARLIER_NAME))
}
/// The folder with the new version comes as text: the right to ask names no
/// file.
fn update() -> Result<()> {
    let mut folder = String::new();
    std::io::stdin()
        .take(4096)
        .read_to_string(&mut folder)
        .map_err(|error| error.to_string())?;
    super::renewal::renew(Path::new(&folder))
}
/// Everything around the two programs, as this version wants it.
fn arrange() -> Result<()> {
    let programs = Path::new(PROGRAMS);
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
    place(&programs.join("protocol"), PROTOCOL.as_bytes(), 0o644)
}
fn uninstall() -> Result<()> {
    off()?;
    forget(Path::new(UNIT))?;
    call("systemctl", &["daemon-reload"], "")?;
    forget(&Path::new(RIGHTS).join(format!("zz-bezvpn-{}", owner())))?;
    let _ = fs::remove_dir("/var/lib/bezvpn");
    match fs::remove_dir_all(PROGRAMS) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{PROGRAMS}: {error}"))
        }
        _ => Ok(()),
    }
}

pub fn execute(arguments: &[&str]) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("эту часть BezVPN запускает администратор".into());
    }
    match arguments {
        ["serve"] => {
            let stop = Stop::listen();
            super::serve(|time| stop.within(time))
        }
        ["guard"] => guard(),
        ["settle"] => settle(),
        ["on"] => on(),
        ["off"] => off(),
        ["install", engine] => install(engine),
        ["update"] => update(),
        ["arrange"] => arrange(),
        ["ready"] => Ok(()),
        ["uninstall"] => uninstall(),
        _ => Err("Usage: tunnel on|off|serve|install XRAY|update|uninstall".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: "connected" is not said while names still go past the tunnel,
    // and a computer without this resolver is not refused.
    #[test]
    fn the_resolver_says_whether_names_go_through() {
        assert_eq!(names_by(Some("Link 6 (bezvpn0):\n")), Names::GoPast);
        assert_eq!(names_by(Some("")), Names::GoPast);
        assert_eq!(
            names_by(Some("Link 6 (bezvpn0): 172.19.0.2\n")),
            Names::GoThrough
        );
        assert_eq!(names_by(None), Names::Unwatched);
    }

    // Protects: the client gets no right beyond its own four commands.
    #[test]
    fn the_rights_name_only_our_program() {
        let text = rights(1000);
        assert!(text.ends_with(
            "#1000 ALL=(root) NOPASSWD: /usr/local/lib/bezvpn/tunnel tunnel on, /usr/local/lib/bezvpn/tunnel tunnel off, /usr/local/lib/bezvpn/tunnel tunnel update, /usr/local/lib/bezvpn/tunnel tunnel uninstall\n"
        ));
        assert!(!text.contains('*') && !text.contains("install S"));
    }
}
