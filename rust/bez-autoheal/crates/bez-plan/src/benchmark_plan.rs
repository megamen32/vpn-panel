//! Pure benchmark-plan projection from a validated, non-secret input fixture.
//! Neither this module nor the fixture CLI reads owner configuration or performs DNS.

use bez_domain::benchmark_expectation::{
    endpoint_expectation, endpoint_region, CandidateHosts, Mode, Region,
};
use serde_json::{json, Map, Value};
use std::net::Ipv4Addr;

fn text<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

fn flag(object: &Value, key: &str) -> bool {
    object.get(key).and_then(Value::as_bool) == Some(true)
}

fn region_name(region: Region) -> &'static str {
    match region {
        Region::De => "DE",
        Region::Us => "US",
        Region::Fi => "FI",
    }
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Smart => "smart",
        Mode::Full => "full",
        Mode::Diagnostic => "diagnostic",
    }
}

pub fn render(template: Value, fixture: &Value) -> Result<(Value, usize), &'static str> {
    let source = template
        .as_object()
        .ok_or("template must be a JSON object")?;
    let nodes = fixture
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or("fixture.nodes must be an array")?;
    let empty = Value::Null;
    let hosts = fixture.get("hosts").unwrap_or(&empty);
    let hosts = CandidateHosts {
        germany: text(hosts, "germany"),
        us: text(hosts, "us"),
        us_relay_override: text(hosts, "usRelayOverride"),
    };
    let geo = flag(fixture, "geoAuto");
    let rotate = flag(fixture, "rotateProxy5Us");
    let resolved = fixture.get("resolvedIpv4").and_then(Value::as_object);
    let (catalog, expectations) = nodes
        .iter()
        .filter(|node| flag(node, "enabled"))
        .map(|node| {
            let id = text(node, "id").ok_or("enabled node has no string id")?;
            let label = text(node, "label").unwrap_or(id);
            let kind = text(node, "kind").ok_or("enabled node has no string kind")?;
            let address = text(node, "address").ok_or("enabled node has no string address")?;
            let port = node
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .ok_or("enabled node has no valid port")?;
            let row = json!({
                "id": id, "label": label, "kind": kind, "address": address, "port": port,
                "enabled": true, "region": endpoint_region(id).map(region_name)
            });
            let expected = endpoint_expectation(id, geo, rotate, hosts);
            let mut item = Map::from_iter([("mode".into(), json!(mode_name(expected.mode)))]);
            if let Some(region) = expected.region {
                item.insert("region".into(), json!(region_name(region)));
            }
            if let Some(ip) = expected
                .lookup_host
                .and_then(|host| resolved.and_then(|m| m.get(host)))
                .and_then(Value::as_str)
                .and_then(|value| value.parse::<Ipv4Addr>().ok())
            {
                item.insert("exitIp".into(), json!(ip.to_string()));
            }
            Ok((row, (id.to_owned(), Value::Object(item))))
        })
        .collect::<Result<Vec<_>, &'static str>>()?
        .into_iter()
        .unzip::<_, _, Vec<_>, Vec<_>>();
    let enabled = catalog.len();
    let catalog: Vec<_> = catalog.iter().cloned().chain(
        (!catalog.iter().any(|row| row["id"] == "fi-helsinki-relay")).then(||
            json!({"id":"fi-helsinki-relay","label":"🇫🇮 Helsinki, Finland","kind":"vless-reality",
                "address":"192.0.2.17","port":443,"enabled":true,"region":"FI"}))
    ).collect();
    let expectations: Map<_, _> = expectations
        .into_iter()
        .filter(|(id, _)| id != "__proto__")
        .chain(std::iter::once((
            "fi-helsinki-relay".into(),
            json!({"mode":"full","region":"FI"}),
        )))
        .collect();
    let output = source
        .clone()
        .into_iter()
        .chain([
            ("schemaVersion".into(), json!(1)),
            ("generatedFrom".into(), json!("secure.json:nodes")),
            ("endpointCatalog".into(), json!(catalog)),
            ("endpointExpectations".into(), Value::Object(expectations)),
        ])
        .collect::<Map<_, _>>();
    Ok((Value::Object(output), enabled))
}
