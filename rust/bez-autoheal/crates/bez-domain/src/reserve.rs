//! A way out through another program on this computer, such as WhiteTransport.
//!
//! The program gives a local proxy, and BezVPN treats the proxy as one more
//! server that is taken only when no ordinary one works. The engine speaks to it
//! as to any other server, so choosing and measuring need nothing new.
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
    pub fn outbound(self) -> Value {
        json!({
            "tag": self.tag(),
            "protocol": self.protocol().to_ascii_lowercase(),
            "settings": {"servers": [{"address": "127.0.0.1", "port": self.port}]},
        })
    }
}

/// Leads nowhere, under the name that choosing already knows.
fn closed(tag: Value) -> Value {
    json!({"tag": tag, "protocol": "blackhole"})
}
/// The same settings for the time when every program goes into the tunnel. The
/// other program would then go there too, its traffic would come back to it and
/// go round for ever, so it takes no part.
pub fn past_tunnels(mut config: Value) -> Value {
    for outbound in config["outbounds"].as_array_mut().into_iter().flatten() {
        if outbound["tag"].as_str().is_some_and(is_reserve) {
            *outbound = closed(outbound["tag"].take());
        }
    }
    config
}

/// An outbound that 1.5 has saved for sing-box: the other program is reached by
/// the engine itself, and nothing reaches a server of TUIC any more.
// REMOVE_AFTER(2027-06-30): until then clients of 1.5 update.
pub fn without_sing_box(mut outbound: Value) -> Value {
    let Some(beyond) = outbound
        .as_object_mut()
        .and_then(|outbound| outbound.remove("bezBeyond"))
    else {
        return outbound;
    };
    let kind = match beyond["type"].as_str() {
        Some("socks") => Some(Kind::Socks),
        Some("http") => Some(Kind::Http),
        _ => None,
    };
    let port = beyond["server_port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok());
    match (kind, port) {
        (Some(kind), Some(port)) => Reserve { kind, port }.outbound(),
        _ => closed(outbound["tag"].take()),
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

    // Protects: two programs on one port are not taken for one.
    #[test]
    fn each_program_has_its_own_name() {
        let outbound = |text| Reserve::read(text).unwrap().outbound();
        let socks = outbound("socks5://127.0.0.1:1080");
        let http = outbound("http://127.0.0.1:1080");
        assert_ne!(socks["tag"], http["tag"]);
        assert!(is_reserve(socks["tag"].as_str().unwrap()));
        assert!(!is_reserve("import-0123456789abcdef"));
    }

    // Protects: with the full VPN the program is not asked to carry its own
    // traffic, and the other servers go on.
    #[test]
    fn the_program_takes_no_part_in_the_full_vpn() {
        let program = Reserve::read("socks5://127.0.0.1:1080").unwrap();
        let server = json!({"tag": "de-1", "protocol": "vless"});
        let config = past_tunnels(json!({"outbounds": [server, program.outbound()]}));
        assert_eq!(
            config["outbounds"],
            json!([server, {"tag": "reserve-socks-1080", "protocol": "blackhole"}])
        );
    }

    // Protects: a reserve that was added in 1.5 works on, and a server of TUIC
    // leads nowhere instead of to a port where nobody listens.
    #[test]
    fn what_was_saved_for_sing_box_is_read() {
        let program = Reserve::read("http://127.0.0.1:8080").unwrap();
        let saved = |tag: &str, beyond: Value| {
            json!({"tag": tag, "protocol": "vless", "bezBeyond": beyond,
                "settings": {"vnext": [{"address": "127.0.0.1", "port": 28114}]}})
        };
        let old = saved(
            "reserve-http-8080",
            json!({"type": "http", "server": "127.0.0.1", "server_port": 8080}),
        );
        assert_eq!(without_sing_box(old), program.outbound());
        let tuic = saved(
            "import-a",
            json!({"type": "tuic", "server": "tu.example", "server_port": 443}),
        );
        assert_eq!(
            without_sing_box(tuic),
            json!({"tag": "import-a", "protocol": "blackhole"})
        );
        assert_eq!(without_sing_box(program.outbound()), program.outbound());
    }
}
