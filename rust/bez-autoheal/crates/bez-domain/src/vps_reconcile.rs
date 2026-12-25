use serde::{Deserialize, Serialize};
use std::io;

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum RegistryId {
    Vpn2,
    Vusa,
    Finland,
}

impl RegistryId {
    fn default_vps_id(self) -> &'static str {
        match self {
            Self::Vpn2 => "vpn2-example-com",
            Self::Vusa => "192-0-2-10",
            Self::Finland => "finland-helsinki",
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    address: Option<String>,
    port: Option<u16>,
    sni: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transport {
    port: Option<u16>,
    sni: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ManagedEntry {
    endpoint: String,
    registry_id: RegistryId,
    address: Option<String>,
    domain: Option<String>,
    vps_id: Option<String>,
    client_route: Option<Route>,
    transport: Option<Transport>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Target {
    endpoint: String,
    registry_id: RegistryId,
    address: String,
    port: u16,
    sni: String,
    exit_vps_id: String,
}

fn nonempty(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.is_empty())
}

fn plan(entry: ManagedEntry) -> Result<Target, &'static str> {
    let route = entry.client_route.unwrap_or_default();
    let transport = entry.transport.unwrap_or_default();
    if entry.endpoint.is_empty() {
        return Err("managed endpoint ID is empty");
    }
    Ok(Target {
        endpoint: entry.endpoint,
        registry_id: entry.registry_id,
        address: nonempty(route.address)
            .or_else(|| nonempty(entry.address))
            .ok_or("managed endpoint has no address")?,
        port: route
            .port
            .filter(|port| *port != 0)
            .or_else(|| transport.port.filter(|port| *port != 0))
            .unwrap_or(24443),
        sni: nonempty(route.sni)
            .or_else(|| nonempty(transport.sni))
            .or_else(|| nonempty(entry.domain))
            .ok_or("managed endpoint has no SNI")?,
        exit_vps_id: nonempty(entry.vps_id)
            .unwrap_or_else(|| entry.registry_id.default_vps_id().to_owned()),
    })
}

pub fn render(bytes: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let entries: Vec<ManagedEntry> = serde_json::from_slice(bytes)?;
    if !(1..=3).contains(&entries.len()) {
        return Err(io::Error::other("expected up to three managed VPS entries").into());
    }
    let targets = entries
        .into_iter()
        .map(plan)
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    Ok(serde_json::to_string(&targets)?)
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    #[test]
    fn relay_route_precedes_transport_and_registry_defaults() {
        let input = json!([
            {"endpoint":"de","registryId":"vpn2","address":"192.0.2.1","domain":"de.example.test",
             "transport":{"port":2444,"sni":"origin.example.test"},
             "clientRoute":{"address":"192.0.2.7","port":3444,"sni":"relay.example.test"}},
            {"endpoint":"us","registryId":"vusa","address":"192.0.2.2","domain":"us.example.test",
             "clientRoute":{"port":0,"sni":""},"transport":{"port":0},"vpsId":"override"}
        ]);
        let actual = super::render(input.to_string().as_bytes()).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&actual).unwrap(),
            json!([
                {"endpoint":"de","registryId":"vpn2","address":"192.0.2.7","port":3444,"sni":"relay.example.test","exitVpsId":"vpn2-example-com"},
                {"endpoint":"us","registryId":"vusa","address":"192.0.2.2","port":24443,"sni":"us.example.test","exitVpsId":"override"}
            ])
        );
    }
}
