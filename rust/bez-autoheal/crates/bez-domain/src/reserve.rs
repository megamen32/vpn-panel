//! A way out through another program on this computer, such as WhiteTransport.
//!
//! The program gives a local proxy, and BezVPN treats the proxy as one more
//! server that is taken only when no ordinary one works. sing-box speaks to
//! it (see `second_engine`), so choosing and measuring need nothing new.
use serde_json::{json, Value};

const TAG: &str = "reserve-";

/// Whether this route is taken only when nothing else works.
pub fn is_reserve(tag: &str) -> bool {
    tag.starts_with(TAG)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Socks,
    Http,
}

/// Whether an HTTP proxy took a wish for a place nobody has, from the start of
/// its answer. "No way there" is a good answer; a web server that knows no such
/// wish and a proxy that wants a password are not.
pub fn lets_in(answer: &[u8; 12]) -> bool {
    let Some((b"HTTP/1.0 " | b"HTTP/1.1 ", code)) = answer.split_first_chunk::<9>() else {
        return false;
    };
    matches!(
        code,
        [b'2', _, _] | b"403" | b"500" | b"502" | b"503" | b"504"
    )
}

/// The local proxy of the other program.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reserve {
    pub kind: Kind,
    pub port: u16,
}
impl Reserve {
    /// Reads `socks5://127.0.0.1:1080` or `http://127.0.0.1:8080`. Only this
    /// computer: a proxy elsewhere would see the traffic without encryption.
    pub fn read(text: &str) -> Result<Self, &'static str> {
        const SHAPE: &str = "Нужен адрес вида socks5://127.0.0.1:1080 или http://127.0.0.1:8080";
        let (scheme, place) = text.trim().split_once("://").ok_or(SHAPE)?;
        let kind = match scheme.to_ascii_lowercase().as_str() {
            "socks" | "socks5" | "socks5h" => Kind::Socks,
            "http" => Kind::Http,
            _ => return Err(SHAPE),
        };
        let (host, port) = place.trim_end_matches('/').rsplit_once(':').ok_or(SHAPE)?;
        if !matches!(host, "127.0.0.1" | "localhost") {
            return Err("Запасной путь может быть только программой на этом же компьютере");
        }
        let port = port.parse().ok().filter(|port| *port > 0).ok_or(SHAPE)?;
        Ok(Self { kind, port })
    }
    pub fn protocol(self) -> &'static str {
        match self.kind {
            Kind::Socks => "SOCKS",
            Kind::Http => "HTTP",
        }
    }
    pub fn tag(self) -> String {
        format!(
            "{TAG}{}-{}",
            self.protocol().to_ascii_lowercase(),
            self.port
        )
    }
    pub fn outbound(self) -> Option<Value> {
        let tag = self.tag();
        let kind = self.protocol().to_ascii_lowercase();
        let mark = format!("{:08x}{:08x}", self.kind as u32 + 1, self.port);
        let beyond =
            json!({"type": kind, "tag": tag, "server": "127.0.0.1", "server_port": self.port});
        crate::second_engine::door(&tag, &mark, beyond)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: the traffic never goes unencrypted to another computer.
    #[test]
    fn only_a_program_on_this_computer_can_be_the_reserve() {
        assert_eq!(
            Reserve::read(" socks5://127.0.0.1:1080/ "),
            Ok(Reserve {
                kind: Kind::Socks,
                port: 1080
            })
        );
        assert_eq!(
            Reserve::read("http://localhost:8080").map(Reserve::tag),
            Ok("reserve-http-8080".into())
        );
        for bad in [
            "",
            "127.0.0.1:1080",
            "socks5://192.168.1.2:1080",
            "socks5://127.0.0.1.example.org:1080",
            "socks5://user@127.0.0.1:1080",
            "socks5://127.0.0.1:0",
            "socks5://127.0.0.1:99999",
            "https://127.0.0.1:8080",
        ] {
            assert!(Reserve::read(bad).is_err(), "{bad}");
        }
    }

    // Protects: a reserve that would refuse every site is not taken.
    #[test]
    fn a_proxy_with_a_password_is_no_reserve() {
        for good in [
            b"HTTP/1.1 200",
            b"HTTP/1.0 200",
            b"HTTP/1.1 502",
            b"HTTP/1.1 403",
        ] {
            assert!(lets_in(good));
        }
        for bad in [
            b"HTTP/1.1 407",
            b"HTTP/1.1 400",
            b"HTTP/1.1 405",
            b"SSH-2.0-Open",
        ] {
            assert!(!lets_in(bad));
        }
    }

    // Protects: two programs never share a door.
    #[test]
    fn each_program_has_its_own_door() {
        let outbound = |text| Reserve::read(text).unwrap().outbound().unwrap();
        let (socks, http) = (
            outbound("socks5://127.0.0.1:1080"),
            outbound("http://127.0.0.1:1080"),
        );
        let id = |outbound: &Value| outbound["settings"]["vnext"][0]["users"][0]["id"].clone();
        assert_ne!(id(&socks), id(&http));
        assert!(is_reserve(socks["tag"].as_str().unwrap()));
        assert!(!is_reserve("import-0123456789abcdef"));
    }
}
