//! `bezvpn-dns serve` reads one JSON object to EOF (<=1 MiB):
//! {"port":28153,"policy":{"rules":[["proxy",["chatgpt.com"],[]]]},
//!  "snapshot":"/private/dir/slots.json","routes":"/private/dir/routes.sock"}.
//! Use a dedicated private directory. The adapter owns the Unix listener before
//! startup. Per connection read one ASCII IPv4 CIDR plus LF, ensure its Xray
//! route idempotently, write `OK\n` within two seconds. Replay precedes bind.
//! Route ACK -> atomic name array -> DNS reply. A failed save can leave an
//! unused route; reject unmapped traffic. For each new flow read the current
//! array by path and use SmartSlots::new(&policy, &snapshot)?.destination(ip)
//! (site(ip, host, port) for Sites). Never cache misses or recycle slots.
//! Keep the literal DOH address outside the tunnel. Port zero selects ephemeral.
use super::Result;
use bez_core::policy::smart_dns::native::upstream_reply;
use bez_platform::adapters::macos_xray::{Answer, SmartSlots};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::{fs::OpenOptionsExt, net::UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};
use upstream::Upstream;

#[path = "upstream.rs"]
mod upstream;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    port: u16,
    policy: serde_json::Value,
    snapshot: PathBuf,
    routes: PathBuf,
}

/// What the listener and the workers share.
struct Shared {
    device: Option<String>,
    config: Config,
    slots: Mutex<SmartSlots>,
    udp: UdpSocket,
    /// The saved addresses may differ from the ones in memory: start again.
    broken: Mutex<Option<String>>,
    _lock: File,
}

struct Server {
    shared: Arc<Shared>,
    tcp: TcpListener,
    queue: SyncSender<Job>,
}

/// Work that may wait for the network or for a slow client.
enum Job {
    Ask(Vec<u8>, SocketAddr, Instant),
    Stream(TcpStream, Instant),
}

/// Questions asked outside at the same time. Each worker keeps one connection.
const WORKERS: usize = 16;
const QUEUE: usize = 1024;
/// The system asks again after this time, an older question helps nobody.
const STALE: Duration = Duration::from_secs(5);

fn err(e: io::Error) -> String {
    e.to_string()
}
const TIMEOUT: Option<Duration> = Some(Duration::from_secs(2));

fn ensure_route(path: &Path, route: &str) -> io::Result<()> {
    let mut peer = UnixStream::connect(path)?;
    peer.set_read_timeout(TIMEOUT)?;
    peer.set_write_timeout(TIMEOUT)?;
    writeln!(peer, "{route}")?;
    let mut ack = [0; 3];
    peer.read_exact(&mut ack)?;
    if &ack != b"OK\n" {
        return Err(io::Error::other("route rejected"));
    }
    Ok(())
}

fn persist(path: &Path, data: &str) -> io::Result<()> {
    let parent = path.parent().unwrap();
    let tmp = parent.join(format!(
        ".slots-{}-{}",
        std::process::id(),
        super::TEMP_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        file.write_all(data.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

/// UDP and TCP on one loopback port. The system picks an ephemeral port for UDP
/// alone, so its TCP twin can be taken: then another port is tried.
fn bind_pair(port: u16) -> io::Result<(UdpSocket, TcpListener)> {
    let mut attempts = if port == 0 { 32 } else { 1 };
    loop {
        attempts -= 1;
        let udp = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port))?;
        match TcpListener::bind(udp.local_addr()?) {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempts > 0 => {}
            Err(e) => return Err(e),
        }
    }
}

impl Server {
    fn open(input: impl Read, device: Option<String>) -> Result<Self> {
        let mut bytes = Vec::new();
        input
            .take(super::MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(err)?;
        if bytes.len() > super::MAX_BYTES {
            return Err("oversized daemon input".into());
        }
        let config: Config = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if !config.routes.is_absolute()
            || !config.snapshot.is_absolute()
            || config.snapshot.file_name().is_none()
        {
            return Err("absolute daemon paths required".into());
        }
        let lock = File::open(config.snapshot.parent().unwrap()).map_err(err)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("slot directory busy".into());
        }
        let snapshot = match fs::read_to_string(&config.snapshot) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => "[]".into(),
            Err(e) => return Err(err(e)),
        };
        let slots = SmartSlots::new(&config.policy, &snapshot)?;
        for route in slots.routes() {
            install(&config, device.as_deref(), &route)?;
        }
        let (udp, tcp) = bind_pair(config.port).map_err(err)?;
        let shared = Arc::new(Shared {
            device,
            config,
            slots: Mutex::new(slots),
            udp,
            broken: Mutex::new(None),
            _lock: lock,
        });
        Ok(Self {
            queue: workers(&shared),
            shared,
            tcp,
        })
    }

    /// Answers from the rules leave at once, whatever the network does.
    fn step(&self) -> Result<()> {
        if let Some(error) = lock(&self.shared.broken).take() {
            return Err(error);
        }
        let mut fds = [self.shared.udp.as_raw_fd(), self.tcp.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, 500) } < 0 {
            return Err(err(io::Error::last_os_error()));
        }
        if fds[0].revents & libc::POLLIN != 0 {
            note(self.datagram());
        }
        if fds[1].revents & libc::POLLIN != 0 {
            let stream = self.tcp.accept().map_err(err)?.0;
            self.hand_over(Job::Stream(stream, Instant::now()));
        }
        Ok(())
    }

    fn datagram(&self) -> Result<()> {
        let mut packet = vec![0; 65535];
        let (n, peer) = self.shared.udp.recv_from(&mut packet).map_err(err)?;
        if !peer.ip().is_loopback() {
            return Err("non-local DNS request".into());
        }
        match self.shared.decide(&packet[..n], false)? {
            Answer::Ready(reply) => self.shared.udp.send_to(&reply, peer).map_err(err)?,
            Answer::Ask(raw) => {
                self.hand_over(Job::Ask(raw, peer, Instant::now()));
                0
            }
        };
        Ok(())
    }

    /// A full queue drops the question: the client repeats it.
    fn hand_over(&self, job: Job) {
        let _ = self.queue.try_send(job);
    }
}

impl Shared {
    fn decide(&self, query: &[u8], tcp: bool) -> Result<Answer> {
        // One lock from the choice of an address to its record on the disk.
        lock(&self.slots).decide(query, tcp, |data, route| {
            install(&self.config, self.device.as_deref(), route)?;
            persist(&self.config.snapshot, data).map_err(|e| {
                // The rename may have succeeded although the directory sync failed.
                *lock(&self.broken) = Some(err(e));
                "snapshot failed".to_owned()
            })
        })
    }

    fn work(&self, job: Job, upstream: &mut Upstream) -> Result<()> {
        match job {
            Job::Ask(_, _, at) | Job::Stream(_, at) if at.elapsed() > STALE => Ok(()),
            Job::Ask(raw, peer, _) => {
                let reply = upstream_reply(&raw, &upstream.ask(&raw)?, false)?;
                self.udp.send_to(&reply, peer).map(drop).map_err(err)
            }
            Job::Stream(mut stream, _) => {
                let query = read_frame(&mut stream).map_err(err)?;
                let reply = match self.decide(&query, true)? {
                    Answer::Ready(reply) => reply,
                    Answer::Ask(raw) => upstream_reply(&raw, &upstream.ask(&raw)?, true)?,
                };
                stream.write_all(&reply).map_err(err)
            }
        }
    }
}

fn workers(shared: &Arc<Shared>) -> SyncSender<Job> {
    let (queue, jobs) = sync_channel(QUEUE);
    let jobs = Arc::new(Mutex::new(jobs));
    for _ in 0..WORKERS {
        let (shared, jobs) = (shared.clone(), jobs.clone());
        thread::spawn(move || {
            let mut upstream = Upstream::default();
            loop {
                let job = lock(&jobs).recv();
                match job {
                    Ok(job) => note(shared.work(job, &mut upstream)),
                    Err(_) => return,
                }
            }
        });
    }
    queue
}

fn read_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    if !stream.peer_addr()?.ip().is_loopback() {
        return Err(io::Error::other("non-local DNS request"));
    }
    stream.set_read_timeout(TIMEOUT)?;
    stream.set_write_timeout(TIMEOUT)?;
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    let mut packet = vec![0; 2 + u16::from_be_bytes(length) as usize];
    packet[..2].copy_from_slice(&length);
    stream.read_exact(&mut packet[2..])?;
    Ok(packet)
}

fn note(result: Result<()>) {
    if result.is_err() {
        eprintln!("Smart DNS request rejected");
    }
}

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(|e| e.into_inner())
}

fn install(config: &Config, device: Option<&str>, route: &str) -> Result<()> {
    match device {
        Some(name) => super::smart::install(name, route),
        None => ensure_route(&config.routes, route).map_err(err),
    }
}
pub(super) fn native(input: String, name: &str) -> Result<i32> {
    let daemon = Server::open(input.as_bytes(), Some(name.into()))?;
    loop {
        daemon.step()?;
    }
}
pub(super) fn serve(input: impl Read) -> Result<i32> {
    let daemon = Server::open(input, None)?;
    println!("{}", daemon.shared.udp.local_addr().map_err(err)?);
    loop {
        daemon.step()?;
    }
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
