//! Happ JSON presentation only. Selection, quality sorting and all routing
//! transformations are the caller's policy boundary.
#[path = "subscription_happ_json_http.rs"]
pub mod http;

use serde_json::{json, Map, Value};

pub const AUTO_UNAVAILABLE: &str =
    "No verified Russian relay hop available for AUTO; refusing direct foreign fallback";

pub struct ManualProfile<'a> {
    pub endpoint_id: &'a str,
    pub label: &'a str,
    pub outbound: Value,
    pub rules: Vec<Value>,
}

pub enum PreparedAuto {
    NoEligibleRelay,
    Ready(Map<String, Value>),
}

pub fn happ_json_document(
    auto: PreparedAuto,
    manual: Vec<ManualProfile<'_>>,
) -> Result<Vec<Value>, &'static str> {
    let mut documents = Vec::new();
    if let PreparedAuto::Ready(mut auto) = auto {
        auto.remove("bezPolicy");
        auto.insert("remarks".into(), json!("⚡ Авто · стабильный"));
        auto.insert("meta".into(), json!({
            "serverDescription":
                "Автоматический выбор опубликованного маршрута: история стабильности и живая проверка каждые 10 с"
        }));
        documents.push(Value::Object(auto));
    }
    let mut seen = std::collections::HashSet::new();
    documents.extend(manual.into_iter().filter(|row| seen.insert(row.endpoint_id)).map(|row| {
        json!({
            "remarks": row.label,
            "meta": {"serverDescription":"Закреплённый профиль для ручного выбора"},
            "log": {"loglevel":"warning"},
            "inbounds":[
                {"tag":"socks-in","port":10808,"listen":"127.0.0.1","protocol":"socks","settings":{"auth":"noauth","udp":true}},
                {"tag":"http-in","port":10809,"listen":"127.0.0.1","protocol":"http"},
            ],
            "outbounds":[row.outbound,{"tag":"direct","protocol":"freedom"}],
            "routing":{"domainStrategy":"IPIfNonMatch","rules":row.rules},
        })
    }));
    if documents.is_empty() {
        return Err(AUTO_UNAVAILABLE);
    }
    Ok(documents)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn manual<'a>() -> ManualProfile<'a> {
        ManualProfile {
            endpoint_id: "manual.invalid",
            label: "Ручной выбор",
            outbound: json!({"tag":"manual.invalid","protocol":"fixture"}),
            rules: vec![json!({"fixture":"approved policy shape"})],
        }
    }

    #[test]
    fn auto_first_then_manual_without_internal_metadata_or_policy_changes() {
        let auto = json!({"bezPolicy":"internal","routing":{"rules":[{"fixture":"same"}]}});
        let docs = happ_json_document(
            PreparedAuto::Ready(auto.as_object().unwrap().clone()),
            vec![manual(), manual()],
        )
        .unwrap();
        assert_eq!(docs.len(), 2);
        assert!(docs[0].get("bezPolicy").is_none());
        assert_eq!(docs[0]["routing"], auto["routing"]);
        assert_eq!(docs[0]["remarks"], "⚡ Авто · стабильный");
        assert_eq!(
            docs[1]["routing"]["rules"],
            json!([{"fixture":"approved policy shape"}])
        );
        assert_eq!(docs[1]["outbounds"][0]["tag"], "manual.invalid");
    }

    #[test]
    fn absent_auto_returns_only_manual_or_legacy_error() {
        let docs = happ_json_document(PreparedAuto::NoEligibleRelay, vec![manual()]).unwrap();
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0]["remarks"], "Ручной выбор");
        assert_eq!(
            happ_json_document(PreparedAuto::NoEligibleRelay, vec![]),
            Err(AUTO_UNAVAILABLE)
        );
    }
}
