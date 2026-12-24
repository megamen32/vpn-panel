//! Pure VLESS link serialization. Only call with an authorized bundle and typed endpoint.
use crate::subscription_hysteria2::{encoded, endpoint_icon_name, nonempty};

#[derive(Clone, Copy)]
pub enum VlessKind {
    Reality,
    Transport,
}

pub struct VlessEndpoint<'a> {
    pub id: &'a str,
    pub label: &'a str,
    pub address: &'a str,
    pub port: u16,
    pub enabled: bool,
    pub kind: VlessKind,
    pub query: &'a [(&'a str, &'a str)],
    pub public_key: Option<&'a str>,
    pub short_id: Option<&'a str>,
    pub flow: Option<&'a str>,
    pub sni: Option<&'a str>,
    pub fingerprint: Option<&'a str>,
    pub fragment: Option<&'a str>,
}

pub struct VlessDefaults<'a> {
    pub flow: &'a str,
    pub sni: &'a str,
    pub fingerprint: &'a str,
    pub fragment: Option<&'a str>,
}

#[derive(Default)]
pub struct VlessOptions<'a> {
    pub fingerprint: Option<&'a str>,
    pub name_suffix: Option<&'a str>,
}

fn index_key(key: &str) -> Option<u32> {
    let n: u32 = key.parse().ok()?;
    (n < u32::MAX && n.to_string() == key).then_some(n)
}

fn set<'a>(query: &mut Vec<(&'a str, &'a str)>, key: &'static str, value: &'a str) {
    if let Some((_, current)) = query.iter_mut().find(|(name, _)| *name == key) {
        *current = value;
    } else {
        query.push((key, value));
    }
}

pub fn vless_link(
    endpoint: &VlessEndpoint<'_>,
    uuid: &str,
    defaults: &VlessDefaults<'_>,
    opts: &VlessOptions<'_>,
) -> Option<String> {
    if !endpoint.enabled {
        return None;
    }
    // Incoming query models the legacy JS record (unique keys). Numeric keys
    // are enumerated first; all other keys retain input insertion order.
    let mut query = endpoint.query.to_vec();
    query.sort_by_key(|(key, _)| index_key(key).unwrap_or(u32::MAX));
    let override_fp = nonempty(opts.fingerprint);
    if matches!(endpoint.kind, VlessKind::Reality) {
        let public_key = nonempty(endpoint.public_key)?;
        let short_id = nonempty(endpoint.short_id)?;
        for (key, value) in [
            ("flow", nonempty(endpoint.flow).unwrap_or(defaults.flow)),
            ("security", "reality"),
            ("encryption", "none"),
            ("type", "tcp"),
            ("sni", nonempty(endpoint.sni).unwrap_or(defaults.sni)),
            ("sid", short_id),
            (
                "fp",
                override_fp
                    .or_else(|| nonempty(endpoint.fingerprint))
                    .unwrap_or(defaults.fingerprint),
            ),
            ("pbk", public_key),
            ("headerType", "none"),
            (
                "fragment",
                nonempty(endpoint.fragment)
                    .or_else(|| nonempty(defaults.fragment))
                    .unwrap_or("1-10,5-20,tlshello"),
            ),
        ] {
            set(&mut query, key, value);
        }
        query.retain(|(key, _)| *key != "noises");
    } else {
        let get = |key| {
            query
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| *value)
        };
        nonempty(get("type"))?;
        let encryption = nonempty(get("encryption")).unwrap_or("none");
        set(&mut query, "encryption", encryption);
        if let Some(fp) = override_fp {
            set(&mut query, "fp", fp);
        }
    }
    let params = query
        .into_iter()
        .map(|(key, value)| format!("{}={}", encoded(key, true), encoded(value, true)))
        .collect::<Vec<_>>()
        .join("&");
    let title = endpoint_icon_name(endpoint.id, endpoint.label) + opts.name_suffix.unwrap_or("");
    Some(format!(
        "vless://{uuid}@{}:{}?{params}#{}",
        endpoint.address,
        endpoint.port,
        encoded(&title, false)
    ))
}
