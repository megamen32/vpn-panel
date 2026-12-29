//! The administrator's part of the full VPN on Linux and Windows. It is
//! installed once and belongs to the administrator; the client may only hand it
//! a port and a list of servers.
use bez_core::policy::full_tunnel::{self as rules, Act, Request, Stack};
use bez_platform::runtime_update::hash_bytes;
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[path = "tunnel_renewal.rs"]
mod renewal;
#[cfg(target_os = "linux")]
#[path = "tunnel_linux.rs"]
mod system;
#[cfg(windows)]
#[path = "tunnel_windows.rs"]
mod system;
pub use system::execute;

type Result<T> = std::result::Result<T, String>;

/// The client asks for a new installation only when this number has changed.
const PROTOCOL: &str = "4";
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const SING_BOX: &str = "85f570b96754cd7c354d28e50f66e9340b374e06b5d77ec9e15e8d04f0c87a25";
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const SING_BOX: &str = "68aeab83cc4ab2659a5b92232261a20746ccdafc3b3d1e19b2d63247eec3bbf7";
#[cfg(all(windows, target_arch = "aarch64"))]
const SING_BOX: &str = "0a9b94ff47406e7875bbbcc05086403a9aeeb7e139c1a4ee0a540bf595cc9cd8";
#[cfg(all(windows, not(target_arch = "aarch64")))]
const SING_BOX: &str = "db0d779948214cf761011d154c3a5da36df20394fa01a9fc798f1dc39fe9d183";

fn answers(port: u16) -> bool {
    let engine = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&engine, Duration::from_millis(300)).is_ok()
}
fn status_file() -> Result<PathBuf> {
    Ok(system::state()?.join("status.json"))
}
/// What the client and its page read. It names no server.
fn report(asked: &str, phase: &str, reason: Option<&str>) -> Result<()> {
    let text = json!({"schema":1,"protocol":PROTOCOL,"phase":phase,"reason":reason,"asked":asked})
        .to_string();
    system::place(&status_file()?, text.as_bytes(), 0o644)
}
/// Reads the wish together with its fingerprint, which tells the client that a
/// status speaks of this very wish.
fn read_request() -> Result<(Request, String)> {
    let bytes = system::wish()?;
    // The text comes from an ordinary user: a complaint repeats none of it.
    let request = serde_json::from_slice::<Request>(&bytes)
        .map_err(|_| "непонятная просьба клиента".to_owned())?
        .checked()?;
    Ok((request, hash_bytes(&bytes)))
}
/// The program that will be installed, if it is the one released with BezVPN.
fn sing_box(path: &str) -> Result<Vec<u8>> {
    let engine = fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    if hash_bytes(&engine) != SING_BOX {
        return Err("файл sing-box не тот, который выпущен вместе с BezVPN".into());
    }
    Ok(engine)
}

/// Where the names of sites go once the tunnel's card is up.
#[cfg_attr(windows, allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Names {
    GoThrough,
    GoPast,
    /// Nobody here can tell, and nobody has to learn of the card.
    Unwatched,
}
/// Smart DNS that does not get the questions would only look as if it worked.
fn names_go_through(deadline: Instant, look: impl Fn() -> Names) -> Result<()> {
    loop {
        match look() {
            Names::GoThrough => return Ok(()),
            _ if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Names::Unwatched => return Ok(()),
            Names::GoPast => {
                return Err("система не передала имена сайтов в туннель (systemd-resolved)".into())
            }
        }
    }
}

/// Whom this computer asks for names. Only Smart DNS has to know them.
fn resolvers(request: &Request) -> BTreeSet<IpAddr> {
    if request.names.is_none() {
        return BTreeSet::new();
    }
    rules::outer_resolvers(system::resolvers())
}

struct Tunnel {
    child: Child,
    resolvers: BTreeSet<IpAddr>,
    _lifetime: system::Lifetime,
}
impl Tunnel {
    fn open(request: &Request, doors: &mut system::Doors) -> Result<Self> {
        let tunnel = Self::start(request, Stack::System, doors)?;

        if tunnel.passes()? {
            return Ok(tunnel);
        }
        drop(tunnel);
        Self::start(request, Stack::Own, doors)
    }
    fn start(request: &Request, stack: Stack, doors: &mut system::Doors) -> Result<Self> {
        // Without the guard a program tied to the network card could still ask
        // the local network, so the tunnel does not open without it.
        if request.names.is_none() {
            system::hold_names(request)?;
        }
        let folder = system::state()?;
        let config = folder.join("sing-box.json");
        let mut settings = rules::tunnel(
            request,
            system::ipv6(),
            stack,
            system::PLACE,
            &resolvers(request),
        );
        system::keep_log(&mut settings);
        let text = settings.to_string();
        system::place(&config, text.as_bytes(), 0o600)?;
        let mut command = Command::new(system::programs()?.join(system::SING_BOX_NAME));
        command
            .args(["run", "-c"])
            .arg(&config)
            .current_dir(folder)
            .stdin(Stdio::null());
        system::prepare(&mut command);
        let child = command.spawn().map_err(|error| error.to_string())?;
        let mut tunnel = Self {
            _lifetime: system::Lifetime::of(&child)?,
            child,
            resolvers: resolvers(request),
        };
        let deadline = Instant::now() + system::SLOWEST_START;
        while !system::card_ready() {
            if tunnel.ended() || Instant::now() >= deadline {
                return Err(system::NOT_OPENED.into());
            }
            thread::sleep(Duration::from_millis(50));
        }
        // A new card is a new way out, the kill switch has to know it.
        if request.kill_switch {
            doors.keep_shut(request.socks_port)?;
        }
        // In the full VPN the guard closes the way to every other resolver.
        if request.names.is_some() {
            names_go_through(Instant::now() + Duration::from_secs(3), system::names)?;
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
        !matches!(self.child.try_wait(), Ok(None))
    }
}
impl Drop for Tunnel {
    fn drop(&mut self) {
        // It takes its routes away itself when it is asked to stop.
        system::ask_to_end(&mut self.child);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.ended() {
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Keeps the tunnel open while the engine answers. `stop` waits for that long
/// and says whether the end was asked for.
fn serve(stop: impl Fn(Duration) -> bool) -> Result<()> {
    let (request, asked) = read_request()?;
    let mut tunnel: Option<Tunnel> = None;
    let mut doors = system::Doors::default();
    let mut silent_since = Some(Instant::now());
    let mut retry = Instant::now();
    // What a crash left behind goes away, but never what the kill switch holds.
    if !request.kill_switch {
        system::clean()?;
    }
    report(&asked, "waiting", None)?;
    loop {
        if request.kill_switch {
            doors.keep_shut(request.socks_port)?;
        }
        silent_since = if answers(request.socks_port) {
            None
        } else {
            silent_since.or_else(|| Some(Instant::now()))
        };
        if tunnel.as_mut().is_some_and(Tunnel::ended) {
            tunnel = None;
            report(
                &asked,
                "waiting",
                Some("sing-box остановился, запускаю снова"),
            )?;
        }
        // Another network has other resolvers.
        if tunnel
            .as_ref()
            .is_some_and(|open| open.resolvers != resolvers(&request))
        {
            tunnel = None;
        }
        let silent = silent_since.map(|since| since.elapsed());
        match rules::act(tunnel.is_some(), silent, request.kill_switch) {
            Act::Open if Instant::now() >= retry => match Tunnel::open(&request, &mut doors) {
                Ok(open) => {
                    tunnel = Some(open);
                    report(&asked, "open", None)?;
                }
                Err(reason) => {
                    if !request.kill_switch {
                        system::release_names();
                    }
                    report(&asked, "waiting", Some(&reason))?;
                    eprintln!("{reason}");
                    retry = Instant::now() + Duration::from_secs(5);
                }
            },
            Act::Close => {
                tunnel = None;
                system::release_names();
                report(&asked, "waiting", Some("ядро BezVPN не отвечает"))?;
            }
            Act::Open | Act::Hold => {}
        }
        if stop(Duration::from_millis(500)) {
            break;
        }
    }
    drop(tunnel);
    report(&asked, "off", None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    // Protects: Smart DNS never says that it works while names go past it.
    #[test]
    fn smart_dns_opens_only_with_the_names() {
        let soon = || Instant::now() + Duration::from_millis(120);
        let asked = Cell::new(0);
        let late = || {
            asked.set(asked.get() + 1);
            if asked.get() < 2 {
                Names::GoPast
            } else {
                Names::GoThrough
            }
        };
        assert!(names_go_through(soon(), late).is_ok());
        assert!(names_go_through(soon(), || Names::GoPast).is_err());
        assert!(names_go_through(soon(), || Names::Unwatched).is_ok());
    }
}
