use serde_json::{json, Value};
use std::net::Ipv4Addr;

pub fn select(input: &Value) -> Result<Value, &'static str> {
    let listen = input["listenAddress"]
        .as_str()
        .filter(|value| value.parse::<Ipv4Addr>().is_ok())
        .ok_or("LAN Smart Edge requires an IPv4 listen address")?;
    let tags = input["tags"]
        .as_array()
        .ok_or("expected Xray listener tags")?;
    let selected = tags
        .iter()
        .enumerate()
        .filter_map(|(index, tag)| {
            matches!(tag.as_str(), Some("in-lan-smart-http" | "in-lan-smart-tls")).then_some(index)
        })
        .collect::<Vec<_>>();
    if selected.len() != 2 {
        return Err(
            "Xray config must contain both in-lan-smart-http and in-lan-smart-tls inbounds",
        );
    }
    Ok(json!({"indices": selected, "listenAddress": listen}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_source_order_and_rejects_non_ipv4_or_missing_listeners() {
        let tags = json!([null, "in-lan-smart-tls", "other", "in-lan-smart-http"]);
        assert_eq!(
            select(&json!({"tags":tags,"listenAddress":"192.0.2.1"})),
            Ok(json!({"indices":[1,3],"listenAddress":"192.0.2.1"}))
        );
        assert!(select(&json!({"tags":tags,"listenAddress":"::1"})).is_err());
        assert!(select(&json!({"tags":["in-lan-smart-tls"],"listenAddress":"192.0.2.1"})).is_err());
    }
}
