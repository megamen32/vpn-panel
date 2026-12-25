use crate::presentation_shell::html_text;
use serde_json::Value;

const TEMPLATE: &str = include_str!("presentation_assets/smart-dns-policy-delivery.html");
const LABELS: [(&str, &str); 5] = [
    ("pending", "Saved; waiting for delivery"),
    ("applying", "Applying policy"),
    ("applied", "Applied on HAOS and standby"),
    ("failed", "Delivery failed"),
    ("disabled", "Automatic delivery disabled"),
];

pub(super) fn script_string(value: &str) -> String {
    Value::String(value.to_owned())
        .to_string()
        .replace('<', "\\u003c")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn poll_labels() -> String {
    let labels = LABELS
        .iter()
        .map(|(key, value)| format!("{}:{}", script_string(key), script_string(value)))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{{labels}}}")
}

fn insert_fields(fields: &[(&str, &str)]) -> String {
    let (mut output, last) = fields.iter().fold(
        (String::new(), TEMPLATE),
        |(mut output, rest), (key, value)| {
            let (before, after) = rest.split_once(key).expect("static policy delivery slot");
            output.push_str(before);
            output.push_str(value);
            (output, after)
        },
    );
    output.push_str(last);
    output
}

/// Render the prepared policy-delivery section of the admin Smart DNS page.
/// Does not query gateways, issue a retry, or change authorization.
pub fn smart_dns_delivery_section_html(status: Option<&Value>) -> Result<String, &'static str> {
    let Some(status) = status else {
        return Ok(String::new());
    };
    let state = status["state"]
        .as_str()
        .ok_or("missing policy delivery state")?;
    let label = LABELS
        .iter()
        .find(|(key, _)| *key == state)
        .map(|(_, label)| *label)
        .ok_or("unknown policy delivery state")?;
    let revision = status["desiredRevision"]
        .as_str()
        .ok_or("missing delivery revision")?;
    let updated = status["updatedAt"]
        .as_str()
        .ok_or("missing delivery update time")?;
    let applied = state == "applied";
    let confirmed = |target: &str| {
        if applied && status["targets"][target]["appliedPolicyRevision"].as_str() == Some(revision)
        {
            "confirmed"
        } else {
            "unconfirmed"
        }
    };
    let state_json = script_string(state);
    Ok(insert_fields(&[
        (
            "@@TAG@@",
            if applied {
                "tag-success"
            } else {
                "tag-warning"
            },
        ),
        ("@@LABEL@@", label),
        ("@@HAOS@@", confirmed("haos")),
        ("@@STANDBY@@", confirmed("standby")),
        (
            "@@ERROR@@",
            &html_text(status["error"].as_str().unwrap_or("")),
        ),
        ("@@UPDATED@@", &html_text(updated)),
        ("@@FORM_REVISION@@", &html_text(revision)),
        ("@@LABELS_JSON@@", &poll_labels()),
        ("@@SCRIPT_REVISION@@", &script_string(revision)),
        ("@@STATE_FIRST@@", &state_json),
        ("@@STATE_SECOND@@", &state_json),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn state_never_confirms_a_gateway_without_the_expected_ack() {
        let status = |state| {
            json!({"state": state, "updatedAt": "time", "desiredRevision": "new",
            "targets": {"haos": {"appliedPolicyRevision": "new"}, "standby": {"appliedPolicyRevision": "old"}}})
        };
        let pending = smart_dns_delivery_section_html(Some(&status("pending"))).unwrap();
        assert!(pending.contains("HAOS: unconfirmed · Standby: unconfirmed"));
        let applied = smart_dns_delivery_section_html(Some(&status("applied"))).unwrap();
        assert!(applied.contains("HAOS: confirmed · Standby: unconfirmed"));
    }

    #[test]
    fn uses_same_revision_in_retry_form_and_poller_with_contextual_escaping() {
        let input = json!({"state": "failed", "updatedAt": "time", "desiredRevision": "</script>@@SCRIPT_REVISION@@",
            "error": "<failed>"});
        let html = smart_dns_delivery_section_html(Some(&input)).unwrap();
        assert!(html.contains("value=\"&lt;/script&gt;@@SCRIPT_REVISION@@\""));
        assert!(html.contains("const revision = \"\\u003c/script>@@SCRIPT_REVISION@@\";"));
        assert!(html.contains("&lt;failed&gt;"));
        assert_eq!(html.matches("</script>").count(), 1);
    }
}
