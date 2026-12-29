//! A Chrome native port owns one answer and its short-lived ICE responder.
use super::*;
use crate::browser_recovery::Voice;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::{
    fs::{FileTypeExt, PermissionsExt},
    net::{UnixListener, UnixStream},
};

#[cfg(any(target_os = "macos", test))]
fn consumed(request: &Value, output: &str) -> bool {
    serde_json::from_str::<Value>(output)
        .is_ok_and(|v| v == json!({"version":1,"ips":request["ips"],"port":request["port"]}))
}

#[test]
fn old_helper_cannot_acknowledge_voice() {
    let request = json!({"ips":["1.1.1.1"],"port":31000});
    for stale in ["", "ok", "{}", r#"{"version":1,"ips":[],"port":31000}"#] {
        assert!(!consumed(&request, stale));
    }
}

pub(super) fn apply(root: &Path, input: &Voice) -> Result<Reply> {
    let until = Instant::now() + Duration::from_secs(60);
    let Some(_lock) = RuntimeLock::try_acquire(root)? else {
        return Ok(Reply::new(Status::Busy));
    };
    check_stop()?;
    if snapshot_at(root)?["profile"] != "smart" {
        return Ok(Reply::new(Status::Disabled));
    }
    let config = optional_json(&root.join("config.json"), json!({}))?;
    let port = bez_core::policy::smart_dns::voice_port(&config);
    let Some(number) = port.as_u64().and_then(|n| u16::try_from(n).ok()) else {
        return Ok(Reply::new(Status::Unsupported));
    };
    socks_ready(&([127, 0, 0, 1], number).into(), Duration::from_millis(300))?;
    let request = json!({"ips":input.ips,"port":port});
    #[cfg(target_os = "macos")]
    match super::super::macos::privileged("dns-voice", Some(&serde_json::to_vec(&request)?), 6) {
        Ok(r) if consumed(&request, &r.stdout) => (),
        Ok(r) if r.stdout.trim() == "busy" => return Ok(Reply::new(Status::Busy)),
        _ => return Ok(Reply::new(Status::Unsupported)),
    }
    atomic_write(
        &root.join("voice-live.json"),
        &serde_json::to_vec(&request)?,
    )?;
    let socket = root.join("voice.sock");
    if socket
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_socket())
    {
        fs::remove_file(&socket)?;
    }
    if input.key.is_some() {
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let root = root.to_owned();
        let session = input.clone();
        std::thread::spawn(move || {
            while Instant::now() < until {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        let states = probe(&root, &mut client, &session).unwrap_or(json!([]));
                        if Instant::now() < until {
                            let _ = serde_json::to_writer(client, &states);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(40))
                    }
                    Err(_) => break,
                }
            }
        });
    }
    Ok(Reply::new(Status::Ready))
}

fn probe(root: &Path, client: &mut UnixStream, session: &Voice) -> Result<Value> {
    client.set_read_timeout(Some(Duration::from_millis(300)))?;
    let mut stream = serde_json::Deserializer::from_reader(client.take(1024)).into_iter::<Value>();
    let query = stream.next().ok_or("missing query")??;
    let config = optional_json(&root.join("config.json"), json!({}))?;
    let ports = query["ports"].as_array().ok_or("missing ports")?;
    if ports.len() > 5
        || query["ips"] != json!(session.ips)
        || optional_json(&root.join("voice-live.json"), json!(null))?
            != json!({"ips":session.ips,"port":bez_core::policy::smart_dns::voice_port(&config)})
    {
        return Err("inactive routes".into());
    }
    let inbounds = config["inbounds"].as_array().ok_or("missing listeners")?;
    let states = std::thread::scope(|scope| {
        let jobs = ports
            .iter()
            .map(|port| {
                let valid = inbounds.iter().any(|i| {
                    i["port"] == *port
                        && i["listen"] == "127.0.0.1"
                        && i["protocol"] == "socks"
                        && i["settings"]["udp"] == true
                        && i["tag"]
                            .as_str()
                            .is_some_and(|s| s.starts_with("bez-canary-node-"))
                });
                let port = port
                    .as_u64()
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|_| valid);
                port.map(|p| {
                    session
                        .ips
                        .iter()
                        .flat_map(|&ip| {
                            [false, true]
                                .map(|tcp| scope.spawn(move || check(p, ip, tcp, session).ok()))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>();
        jobs.into_iter()
            .map(|jobs| {
                let results = jobs?
                    .into_iter()
                    .map(|job| job.join().ok().flatten())
                    .collect::<Vec<_>>();
                if results.contains(&Some(true)) {
                    Some(true)
                } else if results.contains(&None) {
                    None
                } else {
                    Some(false)
                }
            })
            .collect::<Vec<_>>()
    });
    Ok(json!(states))
}

// RFC 8489: length includes MESSAGE-INTEGRITY for signing, then FINGERPRINT on wire.
fn binding(name: &str, key: &hmac::Key) -> Result<Vec<u8>> {
    let mut nonce = [0; 20];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "no randomness")?;
    let mut b = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
    b.extend(&nonce[..12]);
    b.extend([0, 6]);
    b.extend((name.len() as u16).to_be_bytes());
    b.extend(name.as_bytes());
    b.resize(b.len().next_multiple_of(4), 0);
    b.extend([0, 0x24, 0, 4, 0x6e, 0, 0, 1, 0x80, 0x2a, 0, 8]);
    b.extend(&nonce[12..]);
    let len = (b.len() + 4) as u16;
    b[2..4].copy_from_slice(&len.to_be_bytes());
    let tag = hmac::sign(key, &b);
    b.extend([0, 8, 0, 20]);
    b.extend(tag.as_ref());
    b[2..4].copy_from_slice(&(len + 8).to_be_bytes());
    let crc = b.iter().fold(!0u32, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte), |v, _| {
            (v >> 1) ^ if v & 1 == 1 { 0xedb88320 } else { 0 }
        })
    });
    b.extend([0x80, 0x28, 0, 4]);
    b.extend((!crc ^ 0x5354554e).to_be_bytes());
    Ok(b)
}

fn verified(data: &[u8], request: &[u8], key: &hmac::Key) -> bool {
    if data.len() < 44
        || data[..2] != [1, 1]
        || usize::from(u16::from_be_bytes([data[2], data[3]])) + 20 != data.len()
        || data[4..20] != request[4..20]
    {
        return false;
    }
    let mut i = 20;
    while i + 4 <= data.len() {
        let n = usize::from(u16::from_be_bytes([data[i + 2], data[i + 3]]));
        if data[i..i + 2] == [0, 8] {
            let mut prefix = data[..i].to_vec();
            prefix[2..4].copy_from_slice(&((i + 4) as u16).to_be_bytes());
            return n == 20
                && i + 24 <= data.len()
                && hmac::verify(key, &prefix, &data[i + 4..i + 24]).is_ok();
        }
        i += 4 + n.next_multiple_of(4);
    }
    false
}

fn socks_ready(proxy: &SocketAddr, timeout: Duration) -> Result<TcpStream> {
    let mut sock = TcpStream::connect_timeout(proxy, timeout)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    sock.write_all(&[5, 1, 0])?;
    let mut response = [0; 2];
    sock.read_exact(&mut response)?;
    if response != [5, 0] {
        return Err("SOCKS unavailable".into());
    }
    Ok(sock)
}

fn check(port: u16, ip: Ipv4Addr, tcp: bool, session: &Voice) -> Result<bool> {
    let key = hmac::Key::new(
        hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        session.key.as_ref().ok_or("key")?.as_bytes(),
    );
    let packet = binding(session.username.as_ref().ok_or("username")?, &key)?;
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut header = vec![0, 0, 0, 1];
    header.extend(ip.octets());
    header.extend(if tcp { 443u16 } else { 3478u16 }.to_be_bytes());
    let mut response = [0; 2048];
    let timeout = Duration::from_millis(650);
    if !tcp {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.connect(proxy)?;
        socket.set_read_timeout(Some(timeout))?;
        let datagram = [header.as_slice(), &packet].concat();
        for _ in 0..2 {
            socket.send(&datagram)?;
            match socket.recv(&mut response) {
                Ok(n)
                    if n >= 10
                        && response[..10] == header
                        && verified(&response[10..n], &packet, &key) =>
                {
                    return Ok(true)
                }
                Err(e)
                    if !matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(e.into())
                }
                _ => (),
            }
        }
        return Ok(false);
    }
    let mut sock = socks_ready(&proxy, timeout)?;
    header[..2].copy_from_slice(&[5, 1]);
    sock.write_all(&header)?;
    sock.read_exact(&mut response[..4])?;
    if response[1] != 0 {
        return Ok(false);
    }
    let address = match response[3] {
        1 => 6,
        4 => 18,
        _ => return Ok(false),
    };
    sock.read_exact(&mut response[..address])?;
    sock.write_all(&(packet.len() as u16).to_be_bytes())?;
    sock.write_all(&packet)?;
    sock.read_exact(&mut response[..2])?;
    let n = usize::from(u16::from_be_bytes([response[0], response[1]]));
    if n > response.len() {
        return Ok(false);
    }
    sock.read_exact(&mut response[..n])?;
    Ok(verified(&response[..n], &packet, &key))
}

#[test]
fn voice_authenticated_success() {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, b"fixture");
    let request = binding("remote:local", &key).unwrap();
    let mut reply = request[..20].to_vec();
    reply[..4].copy_from_slice(&[1, 1, 0, 24]);
    let tag = hmac::sign(&key, &reply);
    reply.extend([0, 8, 0, 20]);
    reply.extend(tag.as_ref());
    assert!(verified(&reply, &request, &key));
    reply[43] ^= 1;
    assert!(!verified(&reply, &request, &key));
}
