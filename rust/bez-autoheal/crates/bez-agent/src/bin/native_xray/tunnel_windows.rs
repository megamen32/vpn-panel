//! Windows: a service of the system carries the tunnel. The user it was
//! installed for may start and stop it and leave a wish in one folder.
use super::{Names, Result, PROTOCOL};
use crate::windows_job::Job;
use bez_core::policy::doors::doors;
use bez_core::policy::full_tunnel::{self as rules, Request, System, CARD, LONGEST_REQUEST};
use bez_platform::adapters::windows_doors;
use bez_platform::adapters::windows_native as os;
use bez_platform::adapters::windows_network;
use bez_platform::adapters::windows_service::{self as services, Service, Stop};
use bez_platform::tunnel_files as files;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(super) const PLACE: System = System::Windows;
pub(super) const ENGINE_NAME: &str = "sing-box.exe";
pub(super) const PROGRAM_NAME: &str = "tunnel.exe";
/// For whom the services were installed: `arrange` gives them the same rights.
const USER: &str = "user";
/// The first start also installs the driver of the tunnel's network card.
pub(super) const SLOWEST_START: Duration = Duration::from_secs(30);
pub(super) const NOT_OPENED: &str = "sing-box не открыл туннель";
const NO_WINDOW: u32 = 0x0800_0000;

pub(super) fn programs() -> Result<PathBuf> {
    files::programs()
}
pub(super) fn state() -> Result<PathBuf> {
    files::state()
}
pub(super) fn wish() -> Result<Vec<u8>> {
    let bytes = read_plain(&files::wish()?, LONGEST_REQUEST)?;
    if bytes.len() as u64 > LONGEST_REQUEST {
        return Err("непонятная просьба клиента".into());
    }
    Ok(bytes)
}
/// The folder belongs to the user, so a link from it leads nowhere. What is
/// longer than `most` is not read to its end.
pub(super) fn read_plain(path: &Path, most: u64) -> Result<Vec<u8>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x0020_0000)
        .open(path)
        .map_err(|error| error.to_string())?;
    let meta = file.metadata().map_err(|error| error.to_string())?;
    if meta.file_attributes() & 0x400 != 0 {
        return Err("вместо файла лежит ссылка".into());
    }
    let mut bytes = Vec::new();
    file.take(most + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    Ok(bytes)
}
pub(super) fn hide(command: &mut Command) {
    command.creation_flags(NO_WINDOW);
}
/// Whether the full VPN was on and whether it was open.
pub(super) struct Work {
    on: bool,
    open: bool,
}
fn phase_is_open() -> bool {
    state()
        .ok()
        .and_then(|folder| fs::read(folder.join("status.json")).ok())
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|status| status["phase"] == "open")
}
/// The kill switch holds what it has closed also without the service.
pub(super) fn pause() -> Result<Work> {
    let on = services::running(files::SERVICE)?;
    let open = on && phase_is_open();
    services::stop(files::SERVICE)?;
    Ok(Work { on, open })
}
pub(super) fn resume(work: &Work) -> Result<()> {
    if !work.on {
        return Ok(());
    }
    super::report("", "waiting", None)?;
    services::stop(files::SERVICE)?;
    services::start(files::SERVICE)?;
    let deadline = Instant::now() + SLOWEST_START + Duration::from_secs(5);
    while work.open && !phase_is_open() {
        if Instant::now() >= deadline {
            return Err(NOT_OPENED.into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}
/// Replaces a file as a whole, so nobody reads half of it. Who may read it is
/// decided by its folder.
pub(super) fn place(path: &Path, bytes: &[u8], _mode: u32) -> Result<()> {
    let mut name = path.file_name().ok_or("no file name")?.to_owned();
    name.push(".new");
    let new = path.with_file_name(name);
    fs::write(&new, bytes)
        .and_then(|()| fs::rename(&new, path))
        .map_err(|error| format!("{}: {error}", path.display()))
}
pub(super) fn ipv6() -> bool {
    std::net::UdpSocket::bind("[::1]:0").is_ok()
}
pub(super) fn card_ready() -> bool {
    windows_network::card_exists(CARD)
}
/// The card comes with its name server.
pub(super) fn names() -> Names {
    Names::GoThrough
}
/// The card and all its settings go away together with sing-box, only the kill
/// switch stays until somebody opens it.
pub(super) fn clean() -> Result<()> {
    windows_doors::remove()
}
/// sing-box itself forbids the other cards to ask for names.
pub(super) fn hold_names(_request: &Request) -> Result<()> {
    Ok(())
}
pub(super) fn release_names() {}
/// Nobody here has to be caught: sing-box forbids Windows to ask past it.
pub(super) fn resolvers() -> Vec<IpAddr> {
    Vec::new()
}
/// Who may leave besides the home network: the tunnel's card and the engine.
#[derive(Default)]
pub(super) struct Doors {
    kept: Option<(Option<u64>, Option<PathBuf>)>,
}
impl Doors {
    pub(super) fn keep_shut(&mut self, socks_port: u16) -> Result<()> {
        // An engine that starts again is the same program.
        let engine = os::listening_program(socks_port)
            .ok()
            .flatten()
            .or_else(|| self.kept.as_ref().and_then(|(_, engine)| engine.clone()));
        let now = (windows_network::card_number(CARD), engine);
        if self.kept.as_ref() == Some(&now) {
            return Ok(());
        }
        let programs = [programs()?.join(ENGINE_NAME)]
            .into_iter()
            .chain(now.1.clone())
            .map(|path| path.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        windows_doors::keep(&doors(now.0, &programs))?;
        self.kept = Some(now);
        Ok(())
    }
}
/// Here sing-box still carries the tunnel.
#[derive(Clone, Copy, Debug)]
pub(super) struct Carrier;
impl Carrier {
    pub(super) fn installed() -> Self {
        Self
    }
    pub(super) fn program(self) -> &'static str {
        ENGINE_NAME
    }
    pub(super) fn settings(
        self,
        request: &Request,
        stack: rules::Stack,
        resolvers: &BTreeSet<IpAddr>,
    ) -> Value {
        let mut settings = rules::tunnel(request, ipv6(), stack, PLACE, resolvers);
        keep_log(&mut settings);
        settings
    }
    pub(super) fn has_two_stacks(self) -> bool {
        true
    }
    pub(super) fn needs_resolvers(self) -> bool {
        false
    }
    /// sing-box leads packets into its card by itself.
    pub(super) fn lead_in(self, _: &Request, _: &BTreeSet<IpAddr>) -> Result<()> {
        Ok(())
    }
    pub(super) fn lead_out(self) {}
}
/// Nothing here comes from an earlier version.
pub(super) fn forget_earlier() -> Result<()> {
    Ok(())
}

/// Windows ends sing-box together with this process.
pub(super) struct Lifetime(#[allow(dead_code)] Job);
impl Lifetime {
    pub(super) fn of(child: &Child) -> Result<Self> {
        Job::own(child).map(Self)
    }
}
pub(super) fn prepare(command: &mut Command) {
    command.creation_flags(NO_WINDOW);
}
/// A service has nobody to talk to: sing-box writes into its own folder, only
/// about this start.
fn keep_log(settings: &mut Value) {
    const LOG: &str = "sing-box.log";
    if let Ok(folder) = state() {
        let _ = fs::remove_file(folder.join(LOG));
    }
    settings["log"]["output"] = LOG.into();
}
pub(super) fn ask_to_end(child: &mut Child) {
    let _ = child.kill();
}

struct Part;
impl Service for Part {
    const NAME: &'static str = files::SERVICE;
    fn run(stop: &Stop) -> bool {
        // Without a wish the full VPN is off, also after a start of Windows,
        // and nothing may stay closed.
        let done = if files::wish().is_ok_and(|wish| wish.exists()) {
            super::serve(|time| stop.within(time))
        } else {
            clean().and_then(|()| super::report("", "off", None))
        };
        if let Err(reason) = &done {
            let _ = super::report("", "waiting", Some(reason));
        }
        done.is_ok()
    }
}

/// Started by the client, ends by itself.
struct Updater;
impl Service for Updater {
    const NAME: &'static str = files::UPDATER;
    fn run(_stop: &Stop) -> bool {
        let done = files::renewal().and_then(|folder| super::renewal::renew(&folder));
        let reason = done.err().unwrap_or_default();
        files::renewal_result()
            .and_then(|path| place(&path, reason.as_bytes(), 0))
            .is_ok()
    }
}

fn call(name: &str, arguments: &[&str]) -> Result<()> {
    let done = Command::new(os::system_executable(name)?)
        .args(arguments)
        .stdin(Stdio::null())
        .creation_flags(NO_WINDOW)
        .output()
        .map_err(|error| format!("{name}: {error}"))?;
    if done.status.success() {
        return Ok(());
    }
    Err(format!(
        "{name} {} закончилась с кодом {}",
        arguments.first().unwrap_or(&""),
        done.status.code().unwrap_or(-1)
    ))
}
fn is_user(sid: &str) -> bool {
    sid.len() < 192
        && sid.starts_with("S-1-")
        && sid[4..]
            .bytes()
            .all(|letter| letter.is_ascii_digit() || letter == b'-')
}
/// Who may do what with the service: the system and administrators all, the
/// user only see it, start and stop it.
fn rights(user: &str) -> String {
    let all = "CCDCLCSWRPWPDTLOCRSDRCWDWO";
    format!("D:(A;;{all};;;SY)(A;;{all};;;BA)(A;;LCRPWPLORC;;;{user})")
}
/// Only the named ones get into the folder, whatever was allowed above it.
fn allow(folder: &Path, user: &str, user_may: &str) -> Result<()> {
    let folder = folder.to_str().ok_or("нечитаемый путь")?;
    call(
        "icacls.exe",
        &[
            folder,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            &format!("*{user}:(OI)(CI){user_may}"),
        ],
    )
}
fn install(sing_box: &str, user: &str) -> Result<()> {
    if !is_user(user) {
        return Err("неизвестный пользователь".into());
    }
    let engine = super::released_engine(sing_box)?;
    let own = std::env::current_exe()
        .and_then(fs::read)
        .map_err(|error| error.to_string())?;
    let programs = programs()?;
    services::stop(files::SERVICE)?;
    let wishes = files::wish()?
        .parent()
        .ok_or("no folder for wishes")?
        .to_owned();
    for folder in [&programs, &state()?, &wishes] {
        fs::create_dir_all(folder).map_err(|error| error.to_string())?;
    }
    allow(&state()?, user, "RX")?;
    allow(&wishes, user, "M")?;
    place(&programs.join(ENGINE_NAME), &engine, 0)?;
    place(&programs.join(PROGRAM_NAME), &own, 0)?;
    place(&programs.join(USER), user.as_bytes(), 0)?;
    arrange()
}
/// A service of this program that `user` may start and stop.
fn keep_service(name: &str, shown: &str, word: &str, start: &str, user: &str) -> Result<()> {
    let program = programs()?.join(PROGRAM_NAME);
    let line = format!("\"{}\" tunnel {word}", program.display());
    let words = ["binPath=", &line, "start=", start, "DisplayName=", shown];
    let known = services::exists(name)?;
    let action = if known { "config" } else { "create" };
    call("sc.exe", &[&[action, name], words.as_slice()].concat())?;
    call("sc.exe", &["sdset", name, &rights(user)])
}
/// Everything around the two programs, as this version wants it.
fn arrange() -> Result<()> {
    let programs = programs()?;
    let user = fs::read_to_string(programs.join(USER)).map_err(|error| error.to_string())?;
    if !is_user(&user) {
        return Err("неизвестный пользователь".into());
    }
    keep_service(files::SERVICE, "BezVPN", "serve", "auto", &user)?;
    keep_service(
        files::UPDATER,
        "BezVPN: обновление",
        "renew",
        "demand",
        &user,
    )?;
    call(
        "sc.exe",
        &[
            "failure",
            files::SERVICE,
            "reset=",
            "60",
            "actions=",
            "restart/1000/restart/1000/restart/5000",
        ],
    )?;
    call("sc.exe", &["failureflag", files::SERVICE, "1"])?;
    place(&programs.join("protocol"), PROTOCOL.as_bytes(), 0)
}
fn uninstall() -> Result<()> {
    services::stop(files::SERVICE)?;
    clean()?;
    services::stop(files::UPDATER)?;
    for name in [files::SERVICE, files::UPDATER] {
        if services::exists(name)? {
            call("sc.exe", &["delete", name])?;
        }
    }
    match fs::remove_dir_all(programs()?) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.to_string()),
        _ => Ok(()),
    }
}

pub fn execute(arguments: &[&str]) -> Result<()> {
    match arguments {
        ["serve"] => services::dispatch::<Part>(),
        ["renew"] => services::dispatch::<Updater>(),
        ["arrange"] => arrange(),
        ["ready"] => Ok(()),
        ["install", sing_box, user] => {
            let done = install(sing_box, user);
            if let Err(reason) = &done {
                // This window is hidden, the client reads the reason there.
                let _ = place(&state()?.join("install-error.txt"), reason.as_bytes(), 0);
            }
            done
        }
        ["uninstall"] => uninstall(),
        _ => Err("Usage: tunnel serve|install SING_BOX USER|uninstall".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: the user of the client may start and stop, not change.
    #[test]
    fn the_user_may_not_change_the_service() {
        let text = rights("S-1-5-21-1-2-3-1001");
        assert!(text.ends_with("(A;;LCRPWPLORC;;;S-1-5-21-1-2-3-1001)"));
        assert!(is_user("S-1-5-21-1-2-3-1001"));
        for other in ["", "S-1-5-21)(A;;GA;;;WD", "*S-1-1-0", "Everyone"] {
            assert!(!is_user(other), "{other}");
        }
    }
}
