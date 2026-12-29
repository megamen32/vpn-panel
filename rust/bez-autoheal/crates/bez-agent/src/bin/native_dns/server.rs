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
use bez_core::policy::smart_dns::native::DOH;
use bez_platform::adapters::macos_xray::SmartSlots;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::{fs::OpenOptionsExt, net::UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    port: u16,
    policy: serde_json::Value,
    snapshot: PathBuf,
    routes: PathBuf,
}

struct Server {
    device: Option<String>,
    config: Config,
    slots: SmartSlots,
    udp: UdpSocket,
    tcp: TcpListener,
    _lock: File,
}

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
        Ok(Self {
            device,
            config,
            slots,
            udp,
            tcp,
            _lock: lock,
        })
    }

    fn step(&mut self, forward: impl FnOnce(&[u8]) -> Result<Vec<u8>>) -> Result<()> {
        let mut fds = [self.udp.as_raw_fd(), self.tcp.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
            return Err(err(io::Error::last_os_error()));
        }
        let mut disk_error = None;
        let commit = |data: &str, route: &str| {
            install(&self.config, self.device.as_deref(), route)?;
            persist(&self.config.snapshot, data).map_err(|e| {
                disk_error = Some(err(e));
                "snapshot failed".to_owned()
            })
        };
        let result = if fds[0].revents & libc::POLLIN != 0 {
            self.slots.udp_once(&self.udp, commit, forward)
        } else {
            let mut stream = self.tcp.accept().map_err(err)?.0;
            stream.set_read_timeout(TIMEOUT).map_err(err)?;
            stream.set_write_timeout(TIMEOUT).map_err(err)?;
            self.slots.tcp_once(&mut stream, commit, forward)
        };
        // Restart from disk if rename succeeded but the directory sync failed.
        if let Some(error) = disk_error {
            return Err(error);
        }
        if result.is_err() {
            eprintln!("Smart DNS request rejected");
        }
        Ok(())
    }
}

// Use the OS HTTPS library in-process. A fresh easy handle keeps certificate
// and hostname verification enabled and redirect following disabled.
fn doh(raw: &[u8]) -> Result<Vec<u8>> {
    use std::ffi::{c_char, c_int, c_long, c_void, CStr, CString};
    type Handle = *mut c_void;
    #[cfg_attr(
        target_os = "linux",
        link(name = "libcurl.so.4", kind = "dylib", modifiers = "+verbatim")
    )]
    #[cfg_attr(not(target_os = "linux"), link(name = "curl"))]
    unsafe extern "C" {
        fn curl_easy_init() -> Handle;
        fn curl_easy_cleanup(h: Handle);
        fn curl_easy_setopt(h: Handle, opt: c_int, ...) -> c_int;
        fn curl_easy_getinfo(h: Handle, key: c_int, ...) -> c_int;
        fn curl_easy_perform(h: Handle) -> c_int;
        fn curl_slist_append(list: Handle, value: *const c_char) -> Handle;
        fn curl_slist_free_all(list: Handle);
    }
    extern "C" fn receive(p: *const u8, size: usize, count: usize, ctx: Handle) -> usize {
        let n = size.saturating_mul(count);
        let bytes = unsafe { &mut *ctx.cast::<Vec<u8>>() };
        if n == 0 || n > 65535 - bytes.len() {
            return 0;
        }
        bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(p, n) });
        n
    }
    let (ip, host) = DOH;
    let url = CString::new(format!("https://{host}/dns-query")).unwrap();
    #[cfg(test)]
    let url = std::env::var("BEZ_DNS_TEST_PORT")
        .ok()
        .map(|port| CString::new(format!("http://127.0.0.1:{port}/dns-query")).unwrap())
        .unwrap_or(url);
    let entry = CString::new(format!("{host}:443:{ip}")).unwrap();
    let mut bytes = Vec::<u8>::new();
    // All borrowed buffers and lists outlive synchronous perform and cleanup.
    unsafe {
        let h = curl_easy_init();
        if h.is_null() {
            return Err("HTTPS initialization failed".into());
        }
        let resolve = curl_slist_append(std::ptr::null_mut(), entry.as_ptr());
        let content = curl_slist_append(
            std::ptr::null_mut(),
            c"Content-Type: application/dns-message".as_ptr(),
        );
        let headers = if content.is_null() {
            content
        } else {
            curl_slist_append(content, c"Accept: application/dns-message".as_ptr())
        };
        let mut status: c_long = 0;
        let mut media: *const c_char = std::ptr::null();
        let ok = !resolve.is_null() && !headers.is_null()
            && curl_easy_setopt(h,10002,url.as_ptr())==0 // URL
            && curl_easy_setopt(h,10004,c"".as_ptr())==0 // disable environment proxies
            && curl_easy_setopt(h,10203,resolve)==0 // RESOLVE
            && curl_easy_setopt(h,13,4 as c_long)==0 // TIMEOUT
            && curl_easy_setopt(h,10023,headers)==0 // HTTPHEADER
            && curl_easy_setopt(h,60,raw.len() as c_long)==0 // POSTFIELDSIZE
            && curl_easy_setopt(h,10015,raw.as_ptr())==0 // POSTFIELDS
            && curl_easy_setopt(h,10001,&mut bytes as *mut Vec<u8>)==0 // WRITEDATA
            && curl_easy_setopt(h,20011,receive as extern "C" fn(_,_,_,_)->_)==0
            && curl_easy_perform(h)==0
            && curl_easy_getinfo(h,0x200002,&mut status)==0 && status==200
            && curl_easy_getinfo(h,0x100012,&mut media)==0 && !media.is_null()
            && CStr::from_ptr(media).to_bytes().eq_ignore_ascii_case(b"application/dns-message");
        curl_easy_cleanup(h);
        curl_slist_free_all(resolve);
        curl_slist_free_all(if headers.is_null() { content } else { headers });
        ok.then_some(bytes)
            .ok_or_else(|| "direct DoH failed".into())
    }
}

fn install(config: &Config, device: Option<&str>, route: &str) -> Result<()> {
    match device {
        Some(name) => super::smart::install(name, route),
        None => ensure_route(&config.routes, route).map_err(err),
    }
}
pub(super) fn native(input: String, name: &str) -> Result<i32> {
    let mut daemon = Server::open(input.as_bytes(), Some(name.into()))?;
    loop {
        daemon.step(doh)?;
    }
}
pub(super) fn serve(input: impl Read) -> Result<i32> {
    let mut daemon = Server::open(input, None)?;
    println!("{}", daemon.udp.local_addr().map_err(err)?);
    loop {
        daemon.step(doh)?;
    }
}

#[cfg(test)]
#[test]
fn daemon_loopback() {
    use std::process::{Command, Stdio};
    if std::env::var_os("BEZ_DNS_TEST_PORT").is_some() {
        super::execute(&["serve".into()]).unwrap();
        return;
    }
    use std::io::{BufRead, BufReader};
    use std::net::TcpStream;
    use std::os::unix::net::UnixListener;
    let dir = std::env::temp_dir().join(format!("dns-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let routes = dir.join("routes");
    let listener = UnixListener::bind(&routes).unwrap();
    let snapshot = dir.join("slots");
    let query = b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0\x04site\x07chatgpt\x03com\0\0\x01\0\x01";
    let mut direct = *query;
    direct[18] = b'b';
    let adapter = std::thread::spawn(move || {
        for ok in [false, true, true] {
            let mut stream = listener.accept().unwrap().0;
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            assert_eq!(line, "198.18.0.1/32\n");
            stream
                .write_all(if ok { b"OK\n" } else { b"NO\n" })
                .unwrap();
        }
    });
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = upstream.local_addr().unwrap().port();
    let fixture = std::thread::spawn(move || {
        let mut peer = BufReader::new(upstream.accept().unwrap().0);
        let mut line = String::new();
        peer.read_line(&mut line).unwrap();
        assert!(line.starts_with("POST /dns-query "));
        while line != "\r\n" {
            line.clear();
            assert!(peer.read_line(&mut line).unwrap() > 0);
        }
        let mut reply = *query;
        peer.read_exact(&mut reply).unwrap();
        assert_eq!(reply, direct);
        reply[2] = 0x81;
        reply[3] = 0x80;
        write!(peer.get_mut(),"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",reply.len()).unwrap();
        peer.get_mut().write_all(&reply).unwrap();
    });
    for first in [true, false] {
        let config = serde_json::json!({"port":0,"snapshot":snapshot,"routes":routes,"policy":{"rules":[["proxy",["chatgpt.com"],[]]]}});
        let mut worker = Command::new(std::env::current_exe().unwrap())
            .args(["daemon_loopback", "--nocapture"])
            .env("BEZ_DNS_TEST_PORT", port.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        worker
            .stdin
            .take()
            .unwrap()
            .write_all(config.to_string().as_bytes())
            .unwrap();
        let addr = BufReader::new(worker.stdout.take().unwrap())
            .lines()
            .find_map(|line| line.unwrap().parse::<std::net::SocketAddr>().ok())
            .unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0; 512];
        if first {
            udp.send_to(b"bad", addr).unwrap();
            let mut tcp = TcpStream::connect(addr).unwrap();
            tcp.write_all(&[&[0, query.len() as u8][..], query].concat())
                .unwrap();
            assert_eq!(tcp.read(&mut buf).unwrap(), 0);
            assert!(!snapshot.exists());
            udp.send_to(&direct, addr).unwrap();
            assert_eq!(udp.recv(&mut buf).unwrap(), direct.len());
            udp.send_to(query, addr).unwrap();
            let n = udp.recv(&mut buf).unwrap();
            assert_eq!(&buf[n - 4..n], &[198, 18, 0, 1]);
        }
        let mut tcp = TcpStream::connect(addr).unwrap();
        udp.send_to(query, addr).unwrap();
        tcp.write_all(&[&[0, query.len() as u8][..], query].concat())
            .unwrap();
        tcp.read_exact(&mut buf[..2]).unwrap();
        let n = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        tcp.read_exact(&mut buf[..n]).unwrap();
        assert_eq!(&buf[n - 4..n], &[198, 18, 0, 1]);
        let n = udp.recv(&mut buf).unwrap();
        assert_eq!(&buf[n - 4..n], &[198, 18, 0, 1]);
        worker.kill().unwrap();
        worker.wait().unwrap();
        let slots =
            SmartSlots::new(&config["policy"], &fs::read_to_string(&snapshot).unwrap()).unwrap();
        assert_eq!(
            slots.destination([198, 18, 0, 1].into()).unwrap(),
            "site.chatgpt.com"
        );
    }
    fixture.join().unwrap();
    adapter.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}
