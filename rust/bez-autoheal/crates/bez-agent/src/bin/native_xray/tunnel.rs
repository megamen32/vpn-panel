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

#[path = "tunnel_carrier.rs"]
mod carrier;
#[path = "tunnel_renewal.rs"]
mod renewal;
#[path = "tunnel_silent.rs"]
mod silent;
#[cfg(target_os = "linux")]
#[path = "tunnel_linux.rs"]
mod system;
#[cfg(windows)]
#[path = "tunnel_windows.rs"]
mod system;
use carrier::Carrier;
pub use system::execute;

type Result<T> = std::result::Result<T, String>;

/// The client asks for a new installation only when this number has changed.
const PROTOCOL: &str = "4";
/// The program that carries the tunnel, the Xray that is
/// released with BezVPN.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const ENGINE: &str = "8c93d7893cbd54510232fa30c3e0a53282b1b531bc949f077976f86ee473bd42";
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const ENGINE: &str = "1c5640ac2686869b34620ced0677c46482279bd371fb290dc4bade4a5fec7fcd";
#[cfg(all(windows, target_arch = "aarch64"))]
const ENGINE: &str = "5e77064687a93750903f51d5c2686bc6f3530014fd5c09696f50020a35c82977";
#[cfg(all(windows, not(target_arch = "aarch64")))]
const ENGINE: &str = "ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb";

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
fn released_engine(path: &str) -> Result<Vec<u8>> {
    let engine = fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    if hash_bytes(&engine) != ENGINE {
        return Err("ядро не то, которое выпущено вместе с BezVPN".into());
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

/// Whom this computer asks for names. Smart DNS has to know them, and a carrier
/// that cannot ask the system by itself.
fn resolvers(request: &Request, carrier: Carrier) -> BTreeSet<IpAddr> {
    if request.names.is_none() && !carrier.needs_resolvers() {
        return BTreeSet::new();
    }
    rules::outer_resolvers(system::resolvers())
}

/// Windows takes the card of a carrier that was killed away a little later. A new
/// carrier that finds it takes it for its own and loses it a moment after.
fn wait_for_room() {
    let deadline = Instant::now() + Duration::from_secs(5);
    while system::card_is_here() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
}

struct Tunnel {
    child: Child,
    carrier: Carrier,
    resolvers: BTreeSet<IpAddr>,
    /// The card with the internet, where a carrier has to know it.
    way: Option<String>,
    _lifetime: system::Lifetime,
}
impl Tunnel {
    fn open(request: &Request, doors: &mut system::Doors) -> Result<Self> {
        let carrier = Carrier::installed();
        let tunnel = Self::start(request, Stack::System, doors)?;
        if tunnel.passes()? {
            return Ok(tunnel);
        }
        if !carrier.has_two_stacks() {
            return Err("соединения не проходят в туннель".into());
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
        let carrier = Carrier::installed();
        wait_for_room();
        let config = folder.join("carrier.json");
        let resolvers = resolvers(request, carrier);
        let way = system::way();
        let text = carrier
            .settings(request, stack, &resolvers, way.as_deref())
            .to_string();
        system::place(&config, text.as_bytes(), 0o600)?;
        let mut command = Command::new(system::programs()?.join(carrier.program()));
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
            carrier,
            resolvers,
            way,
        };
        let deadline = Instant::now() + system::SLOWEST_START;
        while !system::card_ready() {
            if tunnel.ended() || Instant::now() >= deadline {
                return Err(system::NOT_OPENED.into());
            }
            thread::sleep(Duration::from_millis(50));
        }
        carrier.lead_in(request, &tunnel.resolvers)?;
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
    /// Whether nothing goes through any more: a carrier may outlive its card.
    fn is_broken(&mut self) -> bool {
        self.ended() || !system::card_is_here()
    }
    /// Whether the computer has moved to another network. One that has none for
    /// a moment has moved nowhere.
    fn is_elsewhere(&self, request: &Request) -> bool {
        self.resolvers != resolvers(request, self.carrier)
            || system::way().is_some_and(|way| self.way.as_ref() != Some(&way))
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
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        self.carrier.lead_out();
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
        if tunnel.as_mut().is_some_and(Tunnel::is_broken) {
            tunnel = None;
            report(
                &asked,
                "waiting",
                Some("ядро туннеля остановилось, запускаю снова"),
            )?;
        }
        if tunnel
            .as_ref()
            .is_some_and(|open| open.is_elsewhere(&request))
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
