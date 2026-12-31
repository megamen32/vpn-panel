//! Read-only macOS desktop facts. Never derives an active VPN from a probe lease.
use serde::Serialize;
use std::fmt;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopSnapshot {
    pub profile: String,
    pub selected_endpoint: String,
    pub proxy_mode: String,
    pub http_port: u16,
    pub socks_port: u16,
    pub socks_listening: bool,
    pub smart_dns_configured: bool,
    pub global_proxy_requested: bool,
    pub vpn_configured: bool,
}

#[derive(Debug)]
pub struct DesktopStateError {
    pub path: PathBuf,
    pub message: String,
}
impl fmt::Display for DesktopStateError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "invalid desktop state {}: {}",
            self.path.display(),
            self.message
        )
    }
}
impl std::error::Error for DesktopStateError {}

fn read_bounded(path: &Path) -> Result<Option<String>, DesktopStateError> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(DesktopStateError {
                path: path.into(),
                message: e.to_string(),
            })
        }
    };
    if bytes.len() > 1024 {
        return Err(DesktopStateError {
            path: path.into(),
            message: "state file exceeds 1024 bytes".into(),
        });
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| DesktopStateError {
            path: path.into(),
            message: "invalid UTF-8".into(),
        })
}

fn one_line(root: &Path, name: &str, prefix: &str) -> Result<String, DesktopStateError> {
    let path = root.join(name);
    let text = read_bounded(&path)?.ok_or_else(|| DesktopStateError {
        path: path.clone(),
        message: "missing installed state".into(),
    })?;
    let value = text.trim_end_matches(['\n', '\r']);
    let value = value
        .strip_prefix(prefix)
        .ok_or_else(|| DesktopStateError {
            path: path.clone(),
            message: "missing expected field".into(),
        })?;
    if value.is_empty() || value.contains(['\n', '\r', '\0']) {
        return Err(DesktopStateError {
            path,
            message: "invalid field".into(),
        });
    }
    Ok(value.into())
}

fn selected(root: &Path) -> Result<String, DesktopStateError> {
    let path = root.join("endpoint");
    let value = one_line(root, "endpoint", "")?;
    if value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DesktopStateError {
            path,
            message: "unsafe endpoint identifier".into(),
        });
    }
    Ok(value)
}

fn ports(root: &Path) -> Result<(u16, u16), DesktopStateError> {
    let path = root.join("ports");
    let text = read_bounded(&path)?.ok_or_else(|| DesktopStateError {
        path: path.clone(),
        message: "missing local ports".into(),
    })?;
    let mut socks = None;
    let mut http = None;
    for line in text.lines() {
        let (key, value) = line.split_once('=').ok_or_else(|| DesktopStateError {
            path: path.clone(),
            message: "invalid port assignment".into(),
        })?;
        let port = value
            .parse::<u16>()
            .ok()
            .filter(|port| *port >= 1024)
            .ok_or_else(|| DesktopStateError {
                path: path.clone(),
                message: "invalid port".into(),
            })?;
        let target = match key {
            "socks" => &mut socks,
            "http" => &mut http,
            _ => {
                return Err(DesktopStateError {
                    path,
                    message: "unknown port field".into(),
                })
            }
        };
        if target.replace(port).is_some() {
            return Err(DesktopStateError {
                path,
                message: "duplicate port".into(),
            });
        }
    }
    let socks = socks.ok_or_else(|| DesktopStateError {
        path: path.clone(),
        message: "missing socks port".into(),
    })?;
    let http = http.ok_or_else(|| DesktopStateError {
        path: path.clone(),
        message: "missing http port".into(),
    })?;
    if socks == http {
        return Err(DesktopStateError {
            path,
            message: "proxy ports overlap".into(),
        });
    }
    Ok((socks, http))
}

impl DesktopSnapshot {
    pub fn read(root: &Path) -> Result<Self, DesktopStateError> {
        let profile = one_line(root, "state", "mode=")?;
        if !matches!(profile.as_str(), "smart" | "all" | "custom")
            && !bez_domain::except_country::ExceptCountry::from_profile(&profile)
                .is_some_and(|country| country.profile() == profile)
        {
            return Err(DesktopStateError {
                path: root.join("state"),
                message: "unsupported profile".into(),
            });
        }
        let proxy_mode = one_line(root, "proxy-mode", "mode=")?;
        if !matches!(proxy_mode.as_str(), "socks" | "http") {
            return Err(DesktopStateError {
                path: root.join("proxy-mode"),
                message: "unsupported proxy mode".into(),
            });
        }
        let (socks_port, http_port) = ports(root)?;
        let socks_listening = TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)),
            Duration::from_millis(100),
        )
        .is_ok();
        Ok(Self {
            profile,
            selected_endpoint: selected(root)?,
            proxy_mode,
            socks_port,
            http_port,
            socks_listening,
            smart_dns_configured: root.join("service-smart-dns").exists(),
            global_proxy_requested: root.join("proxy-state").exists(),
            vpn_configured: root.join("vpn-native").exists(),
        })
    }

    /// Return unknown rather than invent a connected Global/SmartDNS/VPN state
    /// from marker files without verifying the privileged system readback.
    pub fn observed_connection(&self) -> &'static str {
        if !self.socks_listening {
            "off"
        } else if self.smart_dns_configured || self.global_proxy_requested || self.vpn_configured {
            "unknown"
        } else {
            "local"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fixture() -> (PathBuf, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let root = std::env::temp_dir().join(format!(
            "bez-desktop-readonly-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("state"), "mode=smart\n").unwrap();
        fs::write(root.join("endpoint"), "auto-maxspeed\n").unwrap();
        fs::write(root.join("proxy-mode"), "mode=socks\n").unwrap();
        fs::write(root.join("ports"), format!("socks={port}\nhttp=28109\n")).unwrap();
        (root, listener)
    }

    #[test]
    fn reads_current_client_without_claiming_system_vpn() {
        let (root, listener) = fixture();
        let state = DesktopSnapshot::read(&root).unwrap();
        assert_eq!(state.profile, "smart");
        assert_eq!(state.selected_endpoint, "auto-maxspeed");
        assert!(state.socks_listening);
        assert_eq!(state.observed_connection(), "local");
        fs::write(root.join("service-smart-dns"), "").unwrap();
        assert_eq!(
            DesktopSnapshot::read(&root).unwrap().observed_connection(),
            "unknown"
        );
        drop(listener);
        assert_eq!(
            DesktopSnapshot::read(&root).unwrap().observed_connection(),
            "off"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_shadow_or_malformed_state_instead_of_faking_success() {
        let (root, _listener) = fixture();
        fs::write(root.join("state"), "mode=other\n").unwrap();
        assert!(DesktopSnapshot::read(&root).is_err());
        fs::write(root.join("state"), "mode=smart\n").unwrap();
        fs::write(root.join("endpoint"), "../secret\n").unwrap();
        assert!(DesktopSnapshot::read(&root).is_err());
        fs::write(root.join("endpoint"), "de-grpc\n").unwrap();
        fs::write(root.join("ports"), "socks=28108\nhttp=28108\n").unwrap();
        assert!(DesktopSnapshot::read(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
