use serde_json::{json, Value};

pub fn normalize(input: &Value) -> Result<Value, &'static str> {
    let node = input["targetId"]
        .as_str()
        .ok_or("legacy targetId must be a string")?;
    let engine = match &input["engine"] {
        Value::Null => "",
        Value::String(engine) => engine,
        _ => return Err("legacy engine must be a string or null"),
    };
    let (wire, network) = if ["android", "4g", "mobile"]
        .iter()
        .any(|name| node.contains(name))
    {
        ("4g", "external-mobile")
    } else if ["mac", "external"].iter().any(|name| node.contains(name)) {
        ("wire-external", "external-wired")
    } else {
        ("wire-internal", "lan")
    };
    let host_role = if node.contains("android") {
        "android"
    } else if node.contains("mac") {
        "mac"
    } else if node.contains("44") {
        "server-44"
    } else if node.contains("88") {
        "server-88"
    } else {
        "server-100"
    };
    let client = if engine.contains("sing-box") {
        "sing-box"
    } else if engine.contains("smartdns") {
        "smartdns"
    } else {
        "xray"
    };
    let profile = match input["profile"].as_str() {
        Some(profile @ ("quick" | "health")) => profile,
        _ => "benchmark",
    };
    Ok(json!({
        "target": {
            "id": node, "networkClass": network, "client": client, "accessMethod": "socks-proxy",
            "wireMethod": wire, "hostRole": host_role
        },
        "profile": profile
    }))
}
