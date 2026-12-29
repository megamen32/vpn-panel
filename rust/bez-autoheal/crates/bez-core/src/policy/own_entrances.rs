//! Pure rules that keep other programs of the phone out of the engine.
//!
//! Every program of an Android phone can reach a local address. So the
//! engine's proxies there ask for a password, its control is a file in the
//! private folder, and an entrance nobody of ours uses does not exist.
use serde_json::{json, Value};

pub const USER: &str = "bez";
/// The control of the engine, in the client's private folder.
pub const CONTROL: &str = "engine-api.sock";
/// The control of the engine on other systems.
const CONTROL_PORT: &str = "--server=127.0.0.1:28111";
const LOOPBACK: &str = "127.0.0.1:";

/// One entrance as the engine should have it; `None` leaves it out.
fn entrance(source: &Value, password: &str, control: &str) -> Option<Value> {
    let accounts = json!([{"user":USER,"pass":password}]);
    let mut kept = source.clone();
    match source["protocol"].as_str()? {
        "socks" => {
            // Packets without a connection would come in without a password.
            kept["settings"] = json!({"auth":"password","accounts":accounts,"udp":false});
        }
        "http" => kept["settings"] = json!({"accounts":accounts}),
        "tun" => {}
        _ if source["tag"] == "bez-api" => {
            kept["listen"] = json!(format!("{control},0600"));
            kept.as_object_mut()?.remove("port");
        }
        _ => return None,
    }
    Some(kept)
}
/// The engine's configuration with every entrance closed to strangers.
pub fn closed(config: &Value, password: &str, control: &str) -> Value {
    let mut next = config.clone();
    next["inbounds"] = config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|one| entrance(one, password, control))
        .collect();
    next
}

/// Whether this argument is the address of a proxy on this phone.
fn own_proxy(address: &str) -> bool {
    let place = address
        .split_once("://")
        .map_or(address, |(_, place)| place);
    place.starts_with(LOOPBACK)
}
/// The words for curl, with the password where it goes through our proxy.
pub fn for_curl(args: &[&str], password: Option<&str>) -> Vec<String> {
    let through = args.windows(2).position(|pair| {
        matches!(pair[0], "--proxy" | "-x" | "--socks5-hostname") && own_proxy(pair[1])
    });
    let mut words: Vec<String> = args.iter().map(|word| word.to_string()).collect();
    if let (Some(at), Some(password)) = (through, password) {
        let pass = ["--proxy-user".into(), format!("{USER}:{password}")];
        words.splice(at + 2..at + 2, pass);
    }
    words
}
/// The words for the engine's control, sent to the private file.
pub fn for_control(args: &[&str], control: &str) -> Vec<String> {
    args.iter()
        .map(|word| match *word {
            CONTROL_PORT => format!("--server=unix:{control}"),
            other => other.to_owned(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "/private/engine-api.sock";

    #[test]
    fn no_entrance_is_left_open() {
        let source = json!({"inbounds":[
            {"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":28108,"settings":{"auth":"noauth","udp":true}},
            {"tag":"http-in","protocol":"http","listen":"127.0.0.1","port":28109},
            {"tag":"bez-dns-tls","protocol":"dokodemo-door","listen":"127.0.0.1","port":28113},
            {"tag":"bez-api","protocol":"dokodemo-door","listen":"127.0.0.1","port":28111,"settings":{"address":"127.0.0.1"}},
            {"tag":"bez-tunnel","protocol":"tun"},
            {"tag":"unknown"},
        ]});
        let accounts = json!([{"user":"bez","pass":"secret"}]);
        assert_eq!(
            closed(&source, "secret", FILE)["inbounds"],
            json!([
                {"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":28108,
                 "settings":{"auth":"password","accounts":accounts,"udp":false}},
                {"tag":"http-in","protocol":"http","listen":"127.0.0.1","port":28109,"settings":{"accounts":accounts}},
                {"tag":"bez-api","protocol":"dokodemo-door","listen":"/private/engine-api.sock,0600","settings":{"address":"127.0.0.1"}},
                {"tag":"bez-tunnel","protocol":"tun"},
            ])
        );
    }

    #[test]
    fn curl_gets_the_password_only_for_our_proxy() {
        let through = [
            "-q",
            "--proxy",
            "socks5h://127.0.0.1:28108",
            "https://a.example",
        ];
        assert_eq!(
            for_curl(&through, Some("secret")),
            [
                "-q",
                "--proxy",
                "socks5h://127.0.0.1:28108",
                "--proxy-user",
                "bez:secret",
                "https://a.example"
            ]
        );
        assert_eq!(for_curl(&through, None), through);
        for other in [
            &["-q", "https://a.example"][..],
            &[
                "-q",
                "--proxy",
                "http://proxy.example:80",
                "https://a.example",
            ],
        ] {
            assert_eq!(for_curl(other, Some("secret")), other);
        }
        let short = ["--socks5-hostname", "127.0.0.1:28108"];
        assert!(for_curl(&short, Some("x")).contains(&"bez:x".to_owned()));
    }

    #[test]
    fn the_control_is_asked_through_the_file() {
        assert_eq!(
            for_control(&["api", "bi", CONTROL_PORT, "group"], FILE),
            [
                "api",
                "bi",
                "--server=unix:/private/engine-api.sock",
                "group"
            ]
        );
    }
}
