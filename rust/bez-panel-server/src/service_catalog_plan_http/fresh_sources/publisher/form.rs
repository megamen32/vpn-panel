//! Pure form normalization matching Node's current serviceCatalogFromForm.
use crate::service_catalog_draft_reader::prepare as admit_draft;
use serde_json::{json, Value};

fn js_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\u{0009}'..='\u{000d}' | ' ' | '\u{00a0}' | '\u{1680}' |
        '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' |
        '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}'
    )
}

fn scalar(value: Option<&Value>) -> Result<&str, ()> {
    value
        .and_then(Value::as_str)
        .map(|value| value.trim_matches(js_whitespace))
        .filter(|value| !value.is_empty())
        .ok_or(())
}

fn checkbox(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Array(values)) => !values.is_empty(),
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) => matches!(value.as_str(), "on" | "true" | "1"),
        Some(_) => true,
    }
}

fn allowed_ids(value: Option<&Value>) -> Result<Vec<&str>, ()> {
    match value {
        None => Ok(vec![]),
        Some(Value::Array(values)) => values.iter().map(|value| scalar(Some(value))).collect(),
        Some(value) => Ok(vec![scalar(Some(value))?]),
    }
}

pub(super) fn expected_revision(form: &Value) -> Result<&str, ()> {
    if !form.is_object() {
        return Err(());
    }
    scalar(form.get("revision"))
}

/// Transform only the selected service, preserving all other metadata and
/// existing vps-pool fallback. Both the input and result are admitted drafts.
pub(super) fn edit(catalog: &Value, form: &Value) -> Result<Value, ()> {
    expected_revision(form)?;
    let id = scalar(form.get("serviceId"))?;
    let services = catalog
        .get("services")
        .and_then(Value::as_array)
        .ok_or(())?;
    let index = services
        .iter()
        .position(|row| row["id"].as_str() == Some(id))
        .ok_or(())?;
    let work_in = match (
        checkbox(form.get("workInLan")),
        checkbox(form.get("workInExternal")),
    ) {
        (true, true) => "both",
        (true, false) => "lan-only",
        (false, true) => "external",
        (false, false) => return Err(()),
    };
    let route = match scalar(form.get("routeKind"))? {
        "direct" => json!({"kind":"direct"}),
        "vps-pool" => {
            let previous = &services[index]["routeTo"];
            let fallback = if previous["kind"] == "vps-pool" {
                previous["onNoHealthyTarget"].as_str().ok_or(())?
            } else {
                "servfail"
            };
            json!({"kind":"vps-pool","allowedVpsIds":allowed_ids(form.get("allowedVpsIds"))?,"onNoHealthyTarget":fallback})
        }
        _ => return Err(()),
    };
    let mut updated = catalog.clone();
    updated["services"][index]["enabled"] = json!(checkbox(form.get("enabled")));
    updated["services"][index]["workIn"] = json!(work_in);
    updated["services"][index]["routeTo"] = route;
    admit_draft(updated, true)
        .map(|admitted| admitted.catalog().clone())
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn editor_changes_only_selected_service_and_retains_pool_fallback() {
        let catalog = json!({
            "schemaVersion":2,"updatedAt":"2024-02-29","description":"fixture",
            "services":[{"id":"one","label":"One","domains":[{"match":"suffix","value":"one.test"}],
                "workIn":"both","routeTo":{"kind":"vps-pool","allowedVpsIds":["vpn2"],"onNoHealthyTarget":"direct"}},
                {"id":"two","label":"Two","domains":[{"match":"suffix","value":"two.test"}],
                 "workIn":"external","routeTo":{"kind":"direct"}}]
        });
        let mut form = json!({"revision":" 2024-02-29 ","serviceId":" one ","workInLan":["on"],
            "workInExternal":"off","routeKind":"vps-pool","allowedVpsIds":[" vpn2 ","vusa"],"enabled":false});
        let saved = edit(&catalog, &form).unwrap();
        assert_eq!(saved["services"][0]["workIn"], "lan-only");
        assert_eq!(saved["services"][0]["enabled"], false);
        assert_eq!(
            saved["services"][0]["routeTo"],
            json!({"kind":"vps-pool","allowedVpsIds":["vpn2","vusa"],"onNoHealthyTarget":"direct"})
        );
        assert_eq!(saved["services"][1], catalog["services"][1]);
        assert_eq!(expected_revision(&form), Ok("2024-02-29"));
        form["workInLan"] = json!("off");
        assert!(edit(&catalog, &form).is_err());
    }
}
