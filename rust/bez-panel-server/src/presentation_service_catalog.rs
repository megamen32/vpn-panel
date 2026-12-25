use crate::presentation_shell::html_text;
use serde_json::Value;

const CARD: &str = include_str!("presentation_assets/service-catalog-card.html");
const EMPTY: &str = "<p class=\"empty-state\">No services configured.</p>";

fn field<'a>(input: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    input[key].as_str().ok_or("expected service catalog string")
}

fn array<'a>(input: &'a Value, key: &str) -> Result<&'a [Value], &'static str> {
    input[key]
        .as_array()
        .map(Vec::as_slice)
        .ok_or("expected service catalog array")
}

fn checked(value: bool) -> &'static str {
    if value {
        " checked"
    } else {
        ""
    }
}

fn checkbox(name: &str, value: Option<&str>, label: &str, on: bool, disabled: bool) -> String {
    let attribute = value.map_or_else(String::new, |value| {
        format!(" value=\"{}\"", html_text(value))
    });
    let disabled = if disabled { " disabled" } else { "" };
    format!(
        "<label><input type=\"checkbox\" name=\"{name}\"{attribute}{}{disabled}> {}</label>",
        checked(on),
        html_text(label)
    )
}

fn interpolate(template: &str, slots: &[(&str, &str)]) -> String {
    let (mut output, tail) = slots.iter().fold(
        (String::new(), template),
        |(mut output, tail), (key, value)| {
            let (prefix, rest) = tail.split_once(key).expect("static service editor slot");
            output.push_str(prefix);
            output.push_str(value);
            (output, rest)
        },
    );
    output.push_str(tail);
    output
}

fn target_reason(pool: bool, lan: bool, external: bool, target: &Value) -> String {
    if !pool {
        return "Direct routing does not use a VPS edge".into();
    }
    [
        (lan && target["lanEgress"] != true, "requires LAN egress"),
        (
            lan && !target["lanBalancerTag"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "requires a LAN balancer tag",
        ),
        (
            external && target["publicDnsEdge"] != true,
            "requires a public DNS edge",
        ),
    ]
    .into_iter()
    .filter_map(|(needed, reason)| needed.then_some(reason))
    .collect::<Vec<_>>()
    .join(" and ")
}

fn render_card(
    service: &Value,
    revision: &str,
    targets: &[Value],
    action: &str,
) -> Result<String, &'static str> {
    let route = &service["routeTo"];
    let pool = match field(route, "kind")? {
        "direct" => false,
        "vps-pool" => true,
        _ => return Err("unknown service route kind"),
    };
    let (lan, external) = match field(service, "workIn")? {
        "lan-only" => (true, false),
        "external" => (false, true),
        "both" => (true, true),
        _ => return Err("unknown service route scope"),
    };
    let ids = if pool {
        array(route, "allowedVpsIds")?
    } else {
        &[]
    };
    let domains = array(service, "domains")?
        .iter()
        .map(|rule| {
            Ok(format!(
                "<tr><td>{}</td><td>{}</td></tr>",
                html_text(field(rule, "match")?),
                html_text(field(rule, "value")?),
            ))
        })
        .collect::<Result<String, &'static str>>()?;
    let members = if targets.is_empty() {
        "<p>No VPS targets available.</p>".into()
    } else {
        targets
            .iter()
            .map(|target| {
                let id = field(target, "id")?;
                let reason = target_reason(pool, lan, external, target);
                let disabled = !reason.is_empty();
                let control = checkbox(
                    "allowedVpsIds",
                    Some(id),
                    id,
                    ids.iter().any(|value| value == id),
                    disabled,
                );
                let reason = if disabled {
                    format!(
                        " <span class=\"service-target-reason\">({})</span>",
                        html_text(&reason)
                    )
                } else {
                    String::new()
                };
                Ok(format!(
                    "<div class=\"service-target\">{control}{reason}</div>"
                ))
            })
            .collect::<Result<String, &'static str>>()?
    };
    let fallback = if pool {
        let text = if route["onNoHealthyTarget"] == "servfail" {
            "Fail closed"
        } else {
            "Fall back to direct"
        };
        format!("<p class=\"route-fallback\">When no healthy target: {text}</p>")
    } else {
        String::new()
    };
    let id = html_text(field(service, "id")?);
    Ok(interpolate(
        CARD,
        &[
            ("@@ACTION@@", action),
            ("@@SERVICE_ATTRIBUTE@@", &id),
            ("@@SERVICE_INPUT@@", &id),
            ("@@REVISION@@", revision),
            ("@@LABEL@@", &html_text(field(service, "label")?)),
            ("@@SERVICE_TEXT@@", &id),
            (
                "@@ENABLED@@",
                &checkbox(
                    "enabled",
                    None,
                    "Enabled",
                    service["enabled"] != false,
                    false,
                ),
            ),
            ("@@LAN@@", &checkbox("workInLan", None, "LAN", lan, false)),
            (
                "@@EXTERNAL@@",
                &checkbox("workInExternal", None, "External", external, false),
            ),
            ("@@DIRECT@@", checked(!pool)),
            ("@@POOL@@", checked(pool)),
            ("@@FALLBACK@@", &fallback),
            ("@@TARGETS@@", &members),
            ("@@DOMAINS@@", &domains),
        ],
    ))
}

/// Render only the editor from a prepared, authorized presentation input.
/// Does not load policy, validate a mutation, or perform a save.
pub fn service_catalog_editor_html(input: &Value) -> Result<String, &'static str> {
    service_catalog_editor_parts(
        &input["catalog"],
        &input["targets"],
        input["saveAction"].as_str(),
        "service-catalog",
    )
}

pub(super) fn service_catalog_editor_parts(
    catalog: &Value,
    target_values: &Value,
    action: Option<&str>,
    section_id: &'static str,
) -> Result<String, &'static str> {
    let services = array(catalog, "services")?;
    let body = if services.is_empty() {
        EMPTY.into()
    } else {
        let targets = target_values
            .as_array()
            .ok_or("expected service catalog targets")?;
        let revision = html_text(field(catalog, "updatedAt")?);
        let action = html_text(action.ok_or("expected service catalog action")?);
        services
            .iter()
            .map(|service| render_card(service, &revision, targets, &action))
            .collect::<Result<Vec<_>, _>>()?
            .join("\n")
    };
    Ok(format!("<section class=\"card\" id=\"{section_id}\"><h2>Service routes</h2><p>Direct routing does not use a SmartDNS edge or VPS.</p>{body}</section>"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn text_that_matches_a_template_slot_is_not_rewritten() {
        assert_eq!(
            interpolate("@@A@@ -> @@B@@", &[("@@A@@", "@@B@@"), ("@@B@@", "value")]),
            "@@B@@ -> value"
        );
    }

    #[test]
    fn malformed_projection_has_no_partial_html() {
        assert!(service_catalog_editor_html(&json!({"catalog": {"services": {}}})).is_err());
    }
}
