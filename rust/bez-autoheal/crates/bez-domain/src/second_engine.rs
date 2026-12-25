//! Servers that the main engine cannot reach by itself, such as TUIC.
//!
//! Such a server stays an ordinary outbound of the main engine, so choosing,
//! measuring and rules need to know nothing new. The outbound leads to a door
//! on this computer, and sing-box behind the door goes on to the server. Its
//! part of the settings travels inside the outbound, where the main engine
//! ignores it, so one file always describes both.
use serde_json::{json, Value};

/// The settings of sing-box inside an outbound of the main engine.
const BEYOND: &str = "bezBeyond";
/// Next to the engine's API (28111) and the doors for names (28112, 28113).
pub const PORT: u16 = 28114;

/// An outbound of the main engine that leads through sing-box. `mark` is 16
/// hexadecimal digits that belong to this server alone.
pub fn door(tag: &str, mark: &str, beyond: Value) -> Option<Value> {
    let (first, rest) = mark.split_at_checked(8)?;
    let (second, third) = rest.split_at_checked(4)?;
    let id = format!("{first}-{second}-{third}-8000-000000000000");
    Some(json!({
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": "127.0.0.1", "port": PORT,
            "users": [{"id": id, "encryption": "none"}]
        }]},
        "streamSettings": {"network": "tcp"},
        BEYOND: beyond,
    }))
}

/// The host of the real server behind a door.
pub fn address(outbound: &Value) -> Option<&str> {
    outbound[BEYOND]["server"].as_str()
}

/// The configuration of sing-box for all doors of the main engine, or nothing
/// when there are none. With `card` it reaches its servers past every tunnel,
/// but asks for their names like any other program: the tunnel answers those.
/// A program on this computer takes no part then: its own traffic would come
/// back through the tunnel and go round for ever.
pub fn config(engine: &Value, card: Option<&str>) -> Option<Value> {
    let doors = engine["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|outbound| {
            let beyond = outbound.get(BEYOND)?;
            if card.is_some() && beyond["server"] == "127.0.0.1" {
                return None;
            }
            let id = outbound["settings"]["vnext"][0]["users"][0]["id"].as_str()?;
            Some((id, beyond, beyond["tag"].as_str()?))
        })
        .collect::<Vec<_>>();
    if doors.is_empty() {
        return None;
    }
    let users = doors
        .iter()
        .map(|(id, _, tag)| json!({"name": tag, "uuid": id}))
        .collect::<Vec<_>>();
    let rules = doors
        .iter()
        .map(|(_, _, tag)| json!({"auth_user": [tag], "action": "route", "outbound": tag}))
        // Whoever has no server of their own gets nowhere, never past the VPN.
        .chain([json!({"action": "reject"})])
        .collect::<Vec<_>>();
    let mut config = json!({
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "local", "tag": "system"}]},
        "inbounds": [{
            "type": "vless", "tag": "door", "listen": "127.0.0.1",
            "listen_port": PORT, "users": users
        }],
        "outbounds": doors.iter().map(|(_, beyond, _)| (*beyond).clone()).collect::<Vec<_>>(),
        "route": {"rules": rules, "default_domain_resolver": "system"},
    });
    if let Some(card) = card {
        for outbound in config["outbounds"].as_array_mut().into_iter().flatten() {
            outbound["bind_interface"] = json!(card);
        }
    }
    Some(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine() -> Value {
        let beyond = json!({"type": "tuic", "tag": "import-a", "server": "tu.example.com"});
        json!({"outbounds": [
            door("import-a", "0123456789abcdef", beyond).unwrap(),
            {"tag": "direct", "protocol": "freedom"},
        ]})
    }

    // Protects: each server is reached through its own door, and a stranger at
    // the door does not get to the internet past the VPN.
    #[test]
    fn a_door_leads_to_its_own_server_and_strangers_nowhere() {
        let config = config(&engine(), None).unwrap();
        assert_eq!(
            config["inbounds"][0]["users"],
            json!([{"name": "import-a", "uuid": "01234567-89ab-cdef-8000-000000000000"}])
        );
        assert_eq!(config["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(
            config["route"]["rules"],
            json!([
                {"auth_user": ["import-a"], "action": "route", "outbound": "import-a"},
                {"action": "reject"}
            ])
        );
        assert!(config["outbounds"][0].get("bind_interface").is_none());
        assert_eq!(address(&engine()["outbounds"][0]), Some("tu.example.com"));
        assert_eq!(address(&engine()["outbounds"][1]), None);
    }

    // Protects: with the full VPN the reserve program is not asked to carry its
    // own traffic, and the other servers go on.
    #[test]
    fn a_program_on_this_computer_takes_no_part_in_the_full_vpn() {
        let program = crate::reserve::Reserve::read("socks5://127.0.0.1:1080").unwrap();
        let mut engine = engine();
        engine["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(program.outbound().unwrap());
        let count = |card| {
            config(&engine, card).unwrap()["outbounds"]
                .as_array()
                .unwrap()
                .len()
        };
        assert_eq!((count(None), count(Some("en0"))), (2, 1));
    }

    // Protects: in the full VPN sing-box does not go into its own tunnel, and
    // without such servers it is not started at all.
    #[test]
    fn it_follows_the_card_and_is_absent_without_need() {
        let with_card = config(&engine(), Some("en0")).unwrap();
        assert_eq!(with_card["outbounds"][0]["bind_interface"], "en0");
        assert_eq!(config(&json!({"outbounds": []}), Some("en0")), None);
        assert_eq!(door("a", "short", json!({})), None);
    }
}
