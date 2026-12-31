use bez_gateway::dns;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

pub type Failure = String;

pub struct Home(pub PathBuf);
impl Home {
    pub fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

/// Written once by `install`, free to edit by hand.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settings {
    /// `https://panel/sub/TOKEN` without the format at the end.
    pub subscription: String,
    #[serde(default = "resolvers")]
    pub resolvers: Vec<Ipv4Addr>,
    #[serde(default = "servers")]
    pub servers: usize,
    #[serde(default = "memory")]
    pub xray_memory: String,
}
impl Settings {
    pub fn resolver(&self) -> Result<Ipv4Addr, Failure> {
        let first = self.resolvers.first().copied();
        first.ok_or_else(|| "settings.json lists no resolvers".into())
    }
}
pub fn resolvers() -> Vec<Ipv4Addr> {
    vec![
        Ipv4Addr::new(77, 88, 8, 8),
        Ipv4Addr::new(77, 88, 8, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(1, 1, 1, 1),
    ]
}
fn servers() -> usize {
    10
}
fn memory() -> String {
    "28MiB".into()
}

/// The last subscription that gave a working configuration.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Stored {
    pub servers: Value,
    pub policy: Value,
    pub chosen: Vec<String>,
    pub resolver: Option<Ipv4Addr>,
}

pub fn say<E: std::fmt::Display>(what: &str) -> impl Fn(E) -> Failure + '_ {
    move |error| format!("{what}: {error}")
}

pub fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, Failure> {
    let bytes = std::fs::read(path).map_err(say(&path.display().to_string()))?;
    serde_json::from_slice(&bytes).map_err(say(&path.display().to_string()))
}

/// Whole or not at all, readable by root only: these files hold keys.
pub fn write<T: Serialize>(path: &Path, value: &T) -> Result<(), Failure> {
    let name = path.display().to_string();
    let bytes = serde_json::to_vec(value).map_err(say(&name))?;
    if std::fs::read(path).is_ok_and(|old| old == bytes) {
        return Ok(());
    }
    let fresh = path.with_extension("new");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&fresh)
        .map_err(say(&name))?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .and_then(|_| std::fs::set_permissions(&fresh, PermissionsExt::from_mode(0o600)))
        .and_then(|_| std::fs::rename(&fresh, path))
        .map_err(say(&name))
}

/// The address other home devices see. No packet is sent. `BEZ_LAN` replaces
/// it in tests and on devices with several networks.
pub fn lan() -> Option<Ipv4Addr> {
    if let Ok(fixed) = std::env::var("BEZ_LAN") {
        return fixed.parse().ok();
    }
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("77.88.8.8:53").ok()?;
    match socket.local_addr().ok()? {
        SocketAddr::V4(a) if a.ip().is_private() => Some(*a.ip()),
        _ => None,
    }
}

pub fn ask(server: Ipv4Addr, host: &str) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    socket.connect((server, 53)).ok()?;
    let id = std::process::id() as u16 ^ socket.local_addr().ok()?.port();
    socket.send(&dns::question(id, host)).ok()?;
    let mut buffer = [0; 1500];
    let size = socket.recv(&mut buffer).ok()?;
    dns::address(id, &buffer[..size])
}

/// A JSON page of a program on this device.
pub fn local(listen: &str, path: &str) -> Result<Value, Failure> {
    let limit = Some(Duration::from_secs(3));
    let mut stream = TcpStream::connect(listen).map_err(say(listen))?;
    stream
        .set_read_timeout(limit)
        .and_then(|_| write!(stream, "GET {path} HTTP/1.0\r\n\r\n"))
        .map_err(say(listen))?;
    let mut text = String::new();
    stream.read_to_string(&mut text).map_err(say(listen))?;
    let (_, body) = text.split_once("\r\n\r\n").ok_or("no answer")?;
    serde_json::from_str(body).map_err(say(listen))
}

/// The link goes to curl through a pipe, so it is not in the process list.
fn get(url: &str, host: &str, port: &str, address: Option<Ipv4Addr>) -> Result<Vec<u8>, Failure> {
    get_with_command(Command::new("curl"), url, host, port, address)
}

fn get_with_command(
    mut command: Command,
    url: &str,
    host: &str,
    port: &str,
    address: Option<Ipv4Addr>,
) -> Result<Vec<u8>, Failure> {
    let mut child = command
        .args(["-q", "-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // curl diagnostics can contain the subscription URL or its token.
        // Keep only the process exit classification, never any raw stderr.
        .stderr(Stdio::null())
        .spawn()
        .map_err(say("curl"))?;
    let resolve = address.map_or(String::new(), |a| {
        format!("resolve = \"{host}:{port}:{a}\"\n")
    });
    let config = format!(
        "url = \"{url}\"\n{resolve}silent\nshow-error\nfail\nmax-time = 40\nmax-filesize = 8000000\nproto = \"=http,https\"\nuser-agent = \"bez-gateway/{}\"\n",
        env!("CARGO_PKG_VERSION")
    );
    let mut input = child.stdin.take().ok_or("curl has no input")?;
    input.write_all(config.as_bytes()).map_err(say("curl"))?;
    drop(input);
    let output = child.wait_with_output().map_err(say("curl"))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(match output.status.code() {
            Some(code) => {
                let reason = match code {
                    5 | 6 => "name resolution failed",
                    7 => "connection failed",
                    22 => "HTTP error",
                    23 | 26 => "local I/O failed",
                    28 => "timeout",
                    35 | 51 | 58 | 60 => "TLS verification or connection failed",
                    63 => "response too large",
                    _ => "transfer failed",
                };
                format!("curl subscription download failed (exit {code}: {reason})")
            }
            None => "curl subscription download failed (terminated)".to_owned(),
        })
    }
}

/// The system resolver may be this very device, so on failure the address is
/// asked from the outside resolvers directly.
pub fn download(settings: &Settings, format: &str) -> Result<Value, Failure> {
    let url = format!("{}/{format}", settings.subscription);
    let (scheme, rest) = url.split_once("://").ok_or("bad subscription link")?;
    let authority = rest.split('/').next().unwrap_or_default();
    let port = if scheme == "http" { "80" } else { "443" };
    let (host, port) = authority.split_once(':').unwrap_or((authority, port));
    let bytes = get(&url, host, port, None).or_else(|first| {
        settings
            .resolvers
            .iter()
            .find_map(|r| ask(*r, host))
            .ok_or(first)
            .and_then(|address| get(&url, host, port, Some(address)))
    })?;
    serde_json::from_slice(&bytes).map_err(say("subscription"))
}

/// `https://panel/sub/TOKEN` with or without a format after the token.
pub fn subscription(link: &str) -> Result<String, Failure> {
    let link = link.trim();
    let bad = || "This is not a subscription link. It looks like https://…/sub/…".to_owned();
    let (base, rest) = link.split_once("/sub/").ok_or_else(bad)?;
    let token = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let plain = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/~%".contains(&b))
    };
    let scheme = base.starts_with("https://") || base.starts_with("http://");
    if !scheme || token.is_empty() || !plain(base) || !plain(token) {
        return Err(bad());
    }
    Ok(format!("{base}/sub/{token}"))
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;

    const URL: &str = "https://fixture.invalid/sub/fictional-token/xray-json";

    fn fake(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn diagnostics_curl_failure_is_status_only() {
        let error = get_with_command(
            fake("cat >/dev/null; printf '%s\n' 'https://fixture.invalid/sub/fictional-token' >&2; exit 22"),
            URL,
            "fixture.invalid",
            "443",
            None,
        )
        .unwrap_err();
        assert_eq!(
            error,
            "curl subscription download failed (exit 22: HTTP error)"
        );
        assert!(!error.contains("fictional-token"));
    }

    #[test]
    fn diagnostics_curl_success_still_returns_body() {
        let bytes = get_with_command(
            fake("cat >/dev/null; printf '%s' '{\"fixture\":true}'; printf '%s' 'fictional-token' >&2"),
            URL,
            "fixture.invalid",
            "443",
            None,
        )
        .unwrap();
        assert_eq!(bytes, br#"{"fixture":true}"#);
    }
}
