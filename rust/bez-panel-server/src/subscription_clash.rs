//! An ordered Clash document over prepared output. YAML encoding is delegated.
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Ru,
    All,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ShapeError {
    InvalidMode,
    MissingPanelUrl,
    NoCompatibleEndpoints,
    MissingGeoData,
    UnexpectedGeoData,
}

impl Mode {
    pub fn from_query(query: Option<&str>) -> Result<Self, ShapeError> {
        match query {
            None | Some("ru") => Ok(Self::Ru),
            Some("all") => Ok(Self::All),
            Some(_) => Err(ShapeError::InvalidMode),
        }
    }
}

pub struct PreparedGeo<'a> {
    pub geoip: &'a str,
    pub geosite: &'a str,
}

pub struct PreparedSections<'a> {
    pub proxies: Vec<Value>,
    pub groups: Vec<Value>,
    pub rules: Vec<String>,
    pub geo: Option<PreparedGeo<'a>>,
    pub comments: Vec<String>,
}

#[derive(Debug)]
pub struct ClashDocument {
    pub comments: Vec<String>,
    // Vec is intentional; a normal JSON Value map would sort its keys.
    pub sections: Vec<(&'static str, Value)>,
}

pub fn shape(
    mode: Mode,
    public_base_url: &str,
    prepared: PreparedSections<'_>,
) -> Result<ClashDocument, ShapeError> {
    if mode == Mode::Ru && public_base_url.is_empty() {
        return Err(ShapeError::MissingPanelUrl);
    }
    if prepared.proxies.is_empty() {
        return Err(ShapeError::NoCompatibleEndpoints);
    }
    let mut sections = vec![
        ("mixed-port", json!(7890)),
        ("allow-lan", json!(false)),
        ("mode", json!("rule")),
        ("ipv6", json!(false)),
        ("log-level", json!("info")),
    ];
    match (mode, prepared.geo) {
        (Mode::Ru, Some(geo)) if !geo.geoip.is_empty() && !geo.geosite.is_empty() => {
            sections.extend([
                ("geodata-mode", json!(true)),
                ("geo-auto-update", json!(false)),
                (
                    "geox-url",
                    json!({"geoip": geo.geoip, "geosite": geo.geosite}),
                ),
            ]);
        }
        (Mode::Ru, _) => return Err(ShapeError::MissingGeoData),
        (Mode::All, Some(_)) => return Err(ShapeError::UnexpectedGeoData),
        (Mode::All, None) => {}
    }
    sections.extend([
        ("proxies", json!(prepared.proxies)),
        ("proxy-groups", json!(prepared.groups)),
        ("rules", json!(prepared.rules)),
    ]);
    Ok(ClashDocument {
        comments: prepared.comments,
        sections,
    })
}

/// Must preserve ordered top-level entries and YAML scalar types, treating
/// comments strictly as comments. Do not write raw user data with interpolation.
pub trait ClashYamlEncoder {
    type Error;
    fn encode_ordered(&self, document: &ClashDocument) -> Result<String, Self::Error>;
}

pub fn encode_clash<E: ClashYamlEncoder>(
    document: &ClashDocument,
    encoder: &E,
) -> Result<String, E::Error> {
    encoder.encode_ordered(document)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_ordered_mapping_matches_real_clash_yaml_capture() {
        let wire: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/clash-boundary/wire.json"
        ))
        .unwrap();
        for case in ["default", "ru", "all"] {
            let item = &wire["cases"][case];
            let value = &item["value"];
            let mode = Mode::from_query((case != "default").then_some(case)).unwrap();
            let document = shape(
                mode,
                "https://panel.invalid",
                PreparedSections {
                    proxies: value["proxies"].as_array().unwrap().clone(),
                    groups: value["proxy-groups"].as_array().unwrap().clone(),
                    rules: serde_json::from_value(value["rules"].clone()).unwrap(),
                    geo: (mode == Mode::Ru).then(|| PreparedGeo {
                        geoip: value["geox-url"]["geoip"].as_str().unwrap(),
                        geosite: value["geox-url"]["geosite"].as_str().unwrap(),
                    }),
                    comments: serde_json::from_value(item["comments"].clone()).unwrap(),
                },
            )
            .unwrap();
            let keys: Vec<_> = document.sections.iter().map(|(key, _)| *key).collect();
            assert_eq!(json!(keys), item["keys"]);
            let semantic: serde_json::Map<String, Value> = document
                .sections
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect();
            assert_eq!(Value::Object(semantic), *value);
            assert_eq!(json!(document.comments), item["comments"]);
        }
    }

    #[test]
    fn no_geo_or_endpoints_are_invented() {
        let sections = || PreparedSections {
            proxies: vec![],
            groups: vec![],
            rules: vec![],
            geo: None,
            comments: vec![],
        };
        assert_eq!(
            shape(Mode::Ru, "", sections()).unwrap_err(),
            ShapeError::MissingPanelUrl
        );
        assert_eq!(
            shape(Mode::All, "", sections()).unwrap_err(),
            ShapeError::NoCompatibleEndpoints
        );
        let mut prepared = sections();
        prepared.proxies.push(json!({"server": "fixture.invalid"}));
        assert_eq!(
            shape(Mode::Ru, "https://panel.invalid", prepared).unwrap_err(),
            ShapeError::MissingGeoData
        );
    }
}

/// Established YAML encoder for the detached document.
pub struct NativeYamlEncoder;

impl ClashYamlEncoder for NativeYamlEncoder {
    type Error = yaml_serde::Error;

    fn encode_ordered(&self, document: &ClashDocument) -> Result<String, Self::Error> {
        // yaml_serde Mapping preserves insertion order. Do not convert the
        // top-level sections to a serde_json::Map before serializing.
        let mut mapping = yaml_serde::Mapping::new();
        for (key, value) in &document.sections {
            mapping.insert(
                yaml_serde::Value::String((*key).to_owned()),
                yaml_serde::to_value(value)?,
            );
        }
        let yaml = yaml_serde::to_string(&mapping)?;
        let mut output = String::new();
        for line in document
            .comments
            .iter()
            .filter(|line| !line.trim().is_empty())
        {
            output.push_str("# ");
            let mut in_break = false;
            for ch in line.chars() {
                if matches!(ch, '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}') {
                    if !in_break {
                        output.push(' ');
                    }
                    in_break = true;
                } else {
                    in_break = false;
                    output.push(if ch.is_control() && ch != '\t' {
                        ' '
                    } else {
                        ch
                    });
                }
            }
            output.push('\n');
        }
        output.push_str(&yaml);
        Ok(output)
    }
}

#[cfg(test)]
mod native_yaml_tests {
    use super::*;

    fn wire() -> Value {
        serde_json::from_str(include_str!(
            "../../../tests/fixtures/clash-boundary/wire.json"
        ))
        .unwrap()
    }

    #[test]
    fn native_yaml_round_trips_captured_semantics_order_and_comments() {
        let captured = wire();
        for mode in ["default", "ru", "all"] {
            let item = &captured["cases"][mode];
            let sections = item["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|name| {
                    let key = [
                        "mixed-port",
                        "allow-lan",
                        "mode",
                        "ipv6",
                        "log-level",
                        "geodata-mode",
                        "geo-auto-update",
                        "geox-url",
                        "proxies",
                        "proxy-groups",
                        "rules",
                    ]
                    .into_iter()
                    .find(|key| Some(*key) == name.as_str())
                    .unwrap();
                    (key, item["value"][key].clone())
                })
                .collect();
            let comments = serde_json::from_value(item["comments"].clone()).unwrap();
            let yaml =
                encode_clash(&ClashDocument { sections, comments }, &NativeYamlEncoder).unwrap();
            assert!(yaml.ends_with('\n'));
            let mapping: yaml_serde::Mapping = yaml_serde::from_str(&yaml).unwrap();
            let keys: Vec<_> = mapping.keys().map(|key| key.as_str().unwrap()).collect();
            assert_eq!(json!(keys), item["keys"], "{mode}");
            let value: Value = yaml_serde::from_str(&yaml).unwrap();
            assert_eq!(value, item["value"], "{mode}");
            let comments: Vec<_> = yaml
                .lines()
                .take_while(|line| line.starts_with("# "))
                .map(|line| &line[2..])
                .collect();
            assert_eq!(json!(comments), item["comments"], "{mode}");
        }
    }

    #[test]
    fn ambiguous_strings_and_multiline_comments_stay_data_and_comments() {
        let captured = wire();
        let data = &captured["scalarFixture"]["inputs"];
        let legacy: Value =
            yaml_serde::from_str(captured["scalarFixture"]["legacyYaml"].as_str().unwrap())
                .unwrap();
        let doc = ClashDocument {
            sections: vec![("scalars", data.clone())],
            comments: vec![
                "  ".into(),
                "fixture comment\r\nnot-a-key: yes\u{85}still-comment".into(),
            ],
        };
        let yaml = encode_clash(&doc, &NativeYamlEncoder).unwrap();
        assert_eq!(
            yaml.lines().next(),
            Some("# fixture comment not-a-key: yes still-comment")
        );
        let actual: Value = yaml_serde::from_str(&yaml).unwrap();
        assert_eq!(actual, legacy);
        assert_eq!(actual, json!({"scalars": data}));
    }
}
