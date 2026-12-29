//! Bind before serializing the prepared Smart config. Keep accepting while Xray runs.
use super::SmartSlots;
use serde_json::{json, Value};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    path::PathBuf,
    time::Duration,
};

pub struct Bridge {
    listener: TcpListener,
    policy: Value,
    snapshot: PathBuf,
    port: u16,
}

pub fn bind(engine: &mut Value, policy: &Value, snapshot: PathBuf) -> io::Result<Bridge> {
    let bad = || io::Error::from(io::ErrorKind::InvalidInput);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = engine["inbounds"]
        .as_array()
        .ok_or_else(bad)?
        .iter()
        .find(|i| i["tag"] == "socks-in" && i["listen"] == "127.0.0.1")
        .and_then(|i| i["port"].as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(bad)?;
    // Keep the original IP intact even when a stale slot carries a valid SNI.
    let tun = engine["inbounds"]
        .as_array_mut()
        .ok_or_else(bad)?
        .iter_mut()
        .find(|i| i["tag"] == "bez-native-tun")
        .ok_or_else(bad)?;
    tun["sniffing"] = json!({"enabled":false});
    let out = engine["outbounds"].as_array_mut().ok_or_else(bad)?;
    out.push(json!({"tag":"bez-slots","protocol":"socks","streamSettings":{"sockopt":{"interface":if cfg!(target_os="macos"){"lo0"}else{"lo"}}},"settings":{"servers":[{"address":"127.0.0.1","port":listener.local_addr()?.port()}]}}));
    out.push(json!({"tag":"bez-slots-deny","protocol":"blackhole"}));
    // Only DNS-acknowledged /32 routes enter the TUN. Never route SOCKS re-entry here.
    engine["routing"]["rules"].as_array_mut().ok_or_else(bad)?.splice(0..0,[
 json!({"type":"field","inboundTag":["bez-native-tun"],"network":"tcp","ip":["198.18.0.0/15","203.0.113.1/32"],"outboundTag":"bez-slots"}),
 json!({"type":"field","ip":["198.18.0.0/15","203.0.113.1/32"],"outboundTag":"bez-slots-deny"})]);
    Ok(Bridge {
        listener,
        policy: policy.clone(),
        snapshot,
        port,
    })
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn take<'a>(s: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (a, b) = s.split_at_checked(n)?;
    *s = b;
    Some(a)
}
fn field<'a>(s: &mut &'a [u8], width: usize) -> Option<&'a [u8]> {
    let len = take(s, width)?.iter().fold(0, |n, b| n * 256 + *b as usize);
    take(s, len)
}
fn sni(mut record: &[u8]) -> Option<&str> {
    if take(&mut record, 1)? != [1] {
        return None;
    }
    let mut hello = field(&mut record, 3)?;
    take(&mut hello, 34)?;
    for width in [1, 2, 1] {
        field(&mut hello, width)?;
    }
    let mut extensions = field(&mut hello, 2)?;
    while !extensions.is_empty() {
        let kind = take(&mut extensions, 2)?;
        let mut data = field(&mut extensions, 2)?;
        if kind == [0, 0] {
            let mut names = field(&mut data, 2)?;
            if take(&mut names, 1)? != [0] {
                return None;
            }
            return std::str::from_utf8(field(&mut names, 2)?).ok();
        }
    }
    None
}
fn shared_host(client: &mut TcpStream, port: u16) -> io::Result<(String, Vec<u8>)> {
    let mut data = Vec::new();
    let host = match port {
        443 => {
            let mut head = [0; 5];
            client.read_exact(&mut head)?;
            let len = u16::from_be_bytes([head[3], head[4]]) as usize;
            if head[0] != 22 || len > 16384 {
                return Err(invalid());
            }
            data.extend(head);
            data.resize(5 + len, 0);
            client.read_exact(&mut data[5..])?;
            sni(&data[5..])
        }
        80 => {
            while !data.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut buf = [0; 2048];
                let n = client.read(&mut buf)?;
                if n == 0 || data.len() + n > 16384 {
                    return Err(invalid());
                }
                data.extend(&buf[..n]);
            }
            let end = data
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .ok_or_else(invalid)?;
            let mut hosts = std::str::from_utf8(&data[..end])
                .map_err(|_| invalid())?
                .lines()
                .skip(1)
                .filter_map(|l| l.split_once(':'))
                .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.trim());
            let h = hosts.next().ok_or_else(invalid)?;
            if hosts.next().is_some() {
                return Err(invalid());
            }
            Some(h.strip_suffix(":80").unwrap_or(h))
        }
        _ => None,
    }
    .ok_or_else(invalid)?
    .to_owned();
    Ok((host, data))
}

impl Bridge {
    pub fn accept_once(&self) -> io::Result<()> {
        let (client, _) = self.listener.accept()?;
        let snapshot = self.snapshot.clone();
        let policy = self.policy.clone();
        let port = self.port;
        std::thread::Builder::new().spawn(move || {
            let _ = forward(client, port, policy, snapshot);
        })?;
        Ok(())
    }
}
fn forward(mut client: TcpStream, socks: u16, policy: Value, snapshot: PathBuf) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(5));
    client.set_read_timeout(timeout)?;
    let mut greeting = [0; 3];
    client.read_exact(&mut greeting)?;
    if greeting != [5, 1, 0] {
        return Err(invalid());
    }
    client.write_all(&[5, 0])?;
    let mut request = [0; 10];
    client.read_exact(&mut request)?;
    if request[..4] != [5, 1, 0, 1] {
        return Err(invalid());
    }
    let ip = Ipv4Addr::new(request[4], request[5], request[6], request[7]);
    let port = u16::from_be_bytes([request[8], request[9]]);
    let shared = ip.octets() == [203, 0, 113, 1];
    let slots = SmartSlots::new(
        &policy,
        if shared {
            "[]".into()
        } else {
            std::fs::read_to_string(snapshot)?
        }
        .as_str(),
    )
    .map_err(io::Error::other)?;
    let success = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    client.write_all(&success)?;
    let (name, prefix) = if shared {
        let (host, prefix) = shared_host(&mut client, port)?;
        (
            slots
                .site(ip, Some(&host), port)
                .map_err(io::Error::other)?,
            prefix,
        )
    } else {
        (
            slots.destination(ip).map_err(io::Error::other)?.to_owned(),
            Vec::new(),
        )
    };
    if !name.contains('.')
        || name
            .split('.')
            .next_back()
            .is_none_or(|t| !t.bytes().any(|b| b.is_ascii_alphabetic()))
        || [".local", ".localhost", ".internal", ".home.arpa"]
            .iter()
            .any(|s| name.ends_with(s))
    {
        return Err(invalid());
    }
    let mut upstream = TcpStream::connect((Ipv4Addr::LOCALHOST, socks))?;
    upstream.set_read_timeout(timeout)?;
    upstream.write_all(&greeting)?;
    let mut method = [0; 2];
    upstream.read_exact(&mut method)?;
    if method != [5, 0] {
        return Err(invalid());
    }
    upstream.write_all(&[5, 1, 0, 3, name.len() as u8])?;
    upstream.write_all(name.as_bytes())?;
    upstream.write_all(&port.to_be_bytes())?;
    let mut reply = [0; 10];
    upstream.read_exact(&mut reply)?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err(invalid());
    }
    upstream.write_all(&prefix)?;
    client.set_read_timeout(None)?;
    upstream.set_read_timeout(None)?;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let _ = io::copy(&mut &client, &mut &upstream);
            let _ = upstream.shutdown(Shutdown::Write);
        });
        let _ = io::copy(&mut &upstream, &mut &client);
        let _ = client.shutdown(Shutdown::Both);
    });
    Ok(())
}
