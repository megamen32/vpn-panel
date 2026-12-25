//! Detached shape of the sing-box document over already prepared policy.
//! Explicit wire projection; endpoint admission and routing effects remain caller-owned.
#[path = "subscription_sing_box_http.rs"]
pub mod http;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Ru,
    All,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShapeError {
    InvalidMode,
    NoCompatibleEndpoints,
    MissingPanelUrl,
}

/// Endpoints have already been filtered, converted and assigned their existing
/// automatic status. Preserve source order and duplicate tags.
pub struct PreparedEndpoint<'a, E> {
    pub tag: &'a str,
    pub automatic: bool,
    pub output: E,
}

pub struct PreparedPolicy<D, R, I, A> {
    pub dns: D,
    pub route: R,
    pub inbounds: I,
    pub urltest_options: A,
}

#[derive(Debug, PartialEq)]
pub struct Selector<'a> {
    pub outbounds: Vec<&'a str>,
    pub default: &'a str,
}

pub struct SingBoxShape<'a, E, D, R, I, A> {
    pub selector: Selector<'a>,
    pub urltest: Option<(Vec<&'a str>, A)>,
    pub outbounds: Vec<E>,
    pub dns: D,
    pub route: R,
    pub inbounds: I,
}

pub fn shape<'a, E, D, R, I, A>(
    endpoints: Vec<PreparedEndpoint<'a, E>>,
    mode: Mode,
    public_base_url: &str,
    policy: PreparedPolicy<D, R, I, A>,
) -> Result<SingBoxShape<'a, E, D, R, I, A>, ShapeError> {
    let Some(first) = endpoints.first() else {
        return Err(ShapeError::NoCompatibleEndpoints);
    };
    if mode == Mode::Ru && public_base_url.is_empty() {
        return Err(ShapeError::MissingPanelUrl);
    }
    let automatic: Vec<_> = endpoints
        .iter()
        .filter(|row| row.automatic)
        .map(|row| row.tag)
        .collect();
    let mut tags = Vec::new();
    if !automatic.is_empty() {
        tags.push("auto");
    }
    tags.extend(endpoints.iter().map(|row| row.tag));
    let default = if automatic.is_empty() {
        first.tag
    } else {
        "auto"
    };
    Ok(SingBoxShape {
        selector: Selector {
            outbounds: tags,
            default,
        },
        urltest: (!automatic.is_empty()).then_some((automatic, policy.urltest_options)),
        outbounds: endpoints.into_iter().map(|row| row.output).collect(),
        dns: policy.dns,
        route: policy.route,
        inbounds: policy.inbounds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> PreparedPolicy<&'static str, &'static str, &'static str, &'static str> {
        PreparedPolicy {
            dns: "dns",
            route: "route",
            inbounds: "in",
            urltest_options: "opts",
        }
    }
    #[test]
    fn keeps_overlay_and_selects_only_existing_automatic_outputs() {
        let out = shape(
            vec![
                PreparedEndpoint {
                    tag: "manual",
                    automatic: false,
                    output: 1,
                },
                PreparedEndpoint {
                    tag: "fixture.invalid",
                    automatic: true,
                    output: 2,
                },
            ],
            Mode::All,
            "",
            policy(),
        )
        .unwrap();
        assert_eq!(
            out.selector.outbounds,
            ["auto", "manual", "fixture.invalid"]
        );
        assert_eq!(out.selector.default, "auto");
        assert_eq!(out.urltest, Some((vec!["fixture.invalid"], "opts")));
        assert_eq!(out.outbounds, [1, 2]);
        assert_eq!((out.dns, out.route, out.inbounds), ("dns", "route", "in"));
        let manual = || {
            vec![PreparedEndpoint {
                tag: "manual",
                automatic: false,
                output: 1,
            }]
        };
        let out = shape(manual(), Mode::All, "", policy()).unwrap();
        assert_eq!(out.selector.default, "manual");
        assert!(out.urltest.is_none());
        assert_eq!(
            shape(manual(), Mode::Ru, "", policy()).err(),
            Some(ShapeError::MissingPanelUrl)
        );
        assert_eq!(
            shape::<i32, _, _, _, _>(vec![], Mode::Ru, "", policy()).err(),
            Some(ShapeError::NoCompatibleEndpoints)
        );
        assert_eq!(Mode::from_query(None), Ok(Mode::Ru));
        assert_eq!(
            Mode::from_query(Some("other")),
            Err(ShapeError::InvalidMode)
        );
    }
}

/// Only the wire projection lives here. The caller supplies complete DNS,
/// inbound, route and probe options; the serializer never infers policy.
pub struct UrlTestOptions<'a> {
    pub url: &'a str,
    pub interval: &'a str,
    pub tolerance: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SerializationError {
    Shape(ShapeError),
    InvalidPreparedPolicy,
    InvalidPreparedEndpoint,
    MissingProbeOptions,
}

pub fn serialize_sing_box(
    endpoints: Vec<PreparedEndpoint<'_, serde_json::Value>>,
    mode: Mode,
    public_base_url: &str,
    policy: PreparedPolicy<
        serde_json::Value,
        serde_json::Value,
        serde_json::Value,
        Option<UrlTestOptions<'_>>,
    >,
) -> Result<serde_json::Value, SerializationError> {
    use serde_json::{json, Value};
    if endpoints.iter().any(|row| {
        row.tag.is_empty() || row.output.get("tag").and_then(Value::as_str) != Some(row.tag)
    }) {
        return Err(SerializationError::InvalidPreparedEndpoint);
    }
    let built =
        shape(endpoints, mode, public_base_url, policy).map_err(SerializationError::Shape)?;
    if !built.dns.is_object() || !built.route.is_object() || !built.inbounds.is_array() {
        return Err(SerializationError::InvalidPreparedPolicy);
    }
    let mut outbounds = vec![json!({
        "type": "selector", "tag": "proxy", "outbounds": built.selector.outbounds,
        "default": built.selector.default,
    })];
    if let Some((tags, probe)) = built.urltest {
        let options = probe
            .filter(|value| !value.url.is_empty() && !value.interval.is_empty())
            .ok_or(SerializationError::MissingProbeOptions)?;
        outbounds.push(json!({
            "type": "urltest", "tag": "auto", "outbounds": tags,
            "url": options.url, "interval": options.interval, "tolerance": options.tolerance,
        }));
    }
    outbounds.extend(built.outbounds);
    outbounds.push(json!({"type": "direct", "tag": "direct"}));
    outbounds.push(json!({"type": "block", "tag": "block"}));
    Ok(json!({
        "log": {"level": "info"}, "dns": built.dns, "inbounds": built.inbounds,
        "outbounds": outbounds, "route": built.route,
    }))
}

#[cfg(test)]
mod wire_tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn exact_semantic_json_matches_captured_fastify_documents() {
        let legacy: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/sing-box-shape/wire.json"
        ))
        .unwrap();
        for (case, mode, auto) in [
            ("default", Mode::from_query(None).unwrap(), true),
            ("?mode=all", Mode::All, true),
            ("?mode=ru", Mode::Ru, true),
            ("manual", Mode::All, false),
        ] {
            let expected = &legacy[case];
            let mut rows = vec![PreparedEndpoint {
                tag: "manual",
                automatic: false,
                output: json!({"tag":"manual","server":"manual.invalid"}),
            }];
            if auto {
                rows.push(PreparedEndpoint {
                    tag: "fixture.invalid",
                    automatic: true,
                    output: json!({"tag":"fixture.invalid","server":"fixture.invalid"}),
                });
            }
            // Opaque segments are supplied by the existing TS policy boundary.
            let probe = auto.then(|| UrlTestOptions {
                url: expected["outbounds"][1]["url"].as_str().unwrap(),
                interval: expected["outbounds"][1]["interval"].as_str().unwrap(),
                tolerance: expected["outbounds"][1]["tolerance"].as_u64().unwrap() as u32,
            });
            let actual = serialize_sing_box(
                rows,
                mode,
                "https://panel.invalid",
                PreparedPolicy {
                    dns: expected["dns"].clone(),
                    route: expected["route"].clone(),
                    inbounds: expected["inbounds"].clone(),
                    urltest_options: probe,
                },
            )
            .unwrap();
            assert_eq!(actual, *expected, "{case}");
        }
    }

    #[test]
    fn mandatory_values_fail_without_choosing_policy() {
        let rows = || {
            vec![PreparedEndpoint {
                tag: "node",
                automatic: true,
                output: json!({"tag":"node"}),
            }]
        };
        let policy = || PreparedPolicy {
            dns: json!({}),
            route: json!({}),
            inbounds: json!([]),
            urltest_options: None,
        };
        assert_eq!(
            serialize_sing_box(vec![], Mode::All, "", policy()).unwrap_err(),
            SerializationError::Shape(ShapeError::NoCompatibleEndpoints)
        );
        assert_eq!(
            serialize_sing_box(rows(), Mode::Ru, "", policy()).unwrap_err(),
            SerializationError::Shape(ShapeError::MissingPanelUrl)
        );
        assert_eq!(
            serialize_sing_box(rows(), Mode::All, "", policy()).unwrap_err(),
            SerializationError::MissingProbeOptions
        );
        let mut malformed = policy();
        malformed.route = Value::Null;
        assert_eq!(
            serialize_sing_box(rows(), Mode::All, "", malformed).unwrap_err(),
            SerializationError::InvalidPreparedPolicy
        );
    }
}

/// Construct the existing subscription policy without changing endpoint
/// admission or ranking. RU rule sets are served by the configured panel; a
/// Full configuration does not depend on fetching them.
pub fn standard_sing_box_subscription(
    endpoints: Vec<PreparedEndpoint<'_, serde_json::Value>>,
    mode: Mode,
    public_base_url: &str,
) -> Result<serde_json::Value, SerializationError> {
    use serde_json::json;

    let dns = json!({
        "servers": [
            {"type":"local","tag":"local"},
            {"type":"https","tag":"remote","server":"1.1.1.1","detour":"proxy"},
            {"type":"https","tag":"bootstrap","server":"1.1.1.1","path":"/dns-query"}
        ],
        "rules": [{"ip_is_private":true,"server":"local"},{"server":"remote","strategy":"ipv4_only"}],
        "final":"remote",
    });
    let inbounds =
        json!([{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":2080}]);
    let mut rules = vec![json!({"ip_is_private":true,"outbound":"direct"})];
    if mode == Mode::Ru {
        rules.extend([
            json!({"rule_set":"geosite-ru","outbound":"direct"}),
            json!({"rule_set":"geoip-ru","outbound":"direct"}),
        ]);
    }

    let mut route = json!({
        "default_domain_resolver":{"server":"bootstrap","strategy":"ipv4_only"},
        "rules":rules,
        "final":"proxy",
        "auto_detect_interface":true,
    });
    if mode == Mode::Ru {
        let base = public_base_url.trim_end_matches('/');
        route["rule_set"] = json!([
            {"type":"remote","tag":"geosite-ru","format":"source","url":format!("{base}/geo/singbox-ru-domains.json"),"download_detour":"direct","update_interval":"24h"},
            {"type":"remote","tag":"geoip-ru","format":"source","url":format!("{base}/geo/singbox-ru-ips.json"),"download_detour":"direct","update_interval":"24h"}
        ]);
    }
    serialize_sing_box(
        endpoints,
        mode,
        public_base_url,
        PreparedPolicy {
            dns,
            route,
            inbounds,
            urltest_options: Some(UrlTestOptions {
                url: "https://www.gstatic.com/generate_204",
                interval: "30s",
                tolerance: 50,
            }),
        },
    )
}
