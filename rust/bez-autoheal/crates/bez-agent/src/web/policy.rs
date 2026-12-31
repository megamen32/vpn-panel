//! Policy API adaptation over the same native transaction used by the CLI.
use super::{
    native_command, native_failure, operations, ContentType, StatusCode, WebResponse,
    NATIVE_ACTION_LOCK,
};
use bez_platform::model::network::{route_facts, RouteRevisionInput};
use bez_platform::policy::site_rules::{validate_site_policy, SiteHost, SitePolicy};
use serde_json::{json, Value};

fn revision(policy: &Value) -> String {
    route_facts(
        None,
        None,
        false,
        false,
        &[RouteRevisionInput {
            tag: "policy".into(),
            route: policy.clone(),
        }],
    )
    .ok()
    .and_then(|facts| facts.revisions.get("policy").cloned())
    .unwrap_or_default()
}
fn response(policy: Value) -> Value {
    let catalog = crate::native_cli::route_catalog_status().unwrap_or_else(|_| {
        json!({"schema":1,"available":false,"legacyFallback":false,"routes":[],"error":"Каталог выходов недоступен"})
    });
    let countries = crate::native_cli::exit_countries(&catalog)
        .into_iter()
        .map(|country| json!({"label":country.label(),"code":country}))
        .collect::<Vec<_>>();
    json!({"revision":revision(&policy),"sites":policy["sites"],"groups":policy["groups"],
        "portablePolicy":{"schema":1,"sites":policy["sites"],"groups":policy["groups"]},
        "countries":countries,"routeCatalog":catalog,
        "guardCountryCodes":bez_core::policy::shared_policy::ISO_COUNTRY_CODES.split_whitespace().collect::<Vec<_>>(),
        "checks":[{"id":"neutral","label":"Нейтральная проверка"},{"id":"chatgpt","label":"ChatGPT"},
            {"id":"claude","label":"Claude"},{"id":"youtube","label":"YouTube"},{"id":"telegram","label":"Telegram"}]})
}
pub(super) async fn read() -> WebResponse {
    match tokio::task::spawn_blocking(crate::native_cli::effective_site_policy).await {
        Ok(Ok(policy)) => WebResponse::new(
            StatusCode::Ok,
            ContentType::Json,
            response(policy).to_string(),
        ),
        _ => native_failure("policy_unavailable", "Не удалось прочитать правила сайтов"),
    }
}
fn conflict() -> WebResponse {
    WebResponse::new(StatusCode::Conflict,ContentType::Json,
        "{\"error\":\"Правила изменились; обновите список и повторите изменение\",\"code\":\"policy_conflict\"}")
}
// Old clients omit the new fields. An edit must preserve the group's identity
// and enabled state unless the caller explicitly changes them.
fn saved_group(current: Option<&Value>, mut input: Value, id: &str) -> Value {
    for key in ["enabled", "routingTag", "selection", "egressGuard", "check"] {
        if input.get(key).is_none() {
            if let Some(value) = current.and_then(|group| group.get(key)) {
                input[key] = value.clone();
            }
        }
    }
    if let Some(selection) = input.get_mut("selection").and_then(Value::as_object_mut) {
        for key in ["allowSystem", "switchGainPercent"] {
            if selection.contains_key(key) {
                continue;
            }
            if let Some(kept) = current
                .and_then(|group| group.get("selection"))
                .and_then(|selection| selection.get(key))
            {
                selection.insert(key.into(), kept.clone());
            }
        }
    }
    if let Some(current) = current.filter(|_| input.get("preferredCountries").is_none()) {
        // Unchanged legacy edits (such as renaming a group) preserve the set.
        // A newly selected legacy country replaces it deliberately.
        if current.get("preferredCountries").is_some() && input["country"] == current["country"] {
            input["preferredCountries"] = current["preferredCountries"].clone();
        }
    }
    input["id"] = json!(id);
    input
}
pub(super) async fn apply(path: &str, payload: &Value) -> WebResponse {
    let _guard = match NATIVE_ACTION_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(_) => return WebResponse::new(
            StatusCode::Conflict,
            ContentType::Json,
            "{\"error\":\"Другая операция BezVPN ещё выполняется\",\"code\":\"operation_busy\"}",
        ),
    };
    if path == "/api/policy" {
        let expected = match crate::native_cli::state_dir() {
            Ok(root) => {
                if root.join("custom-policy.json").exists() {
                    match operations::read_json(&root.join("custom-policy.json")) {
                        Ok(value) => value,
                        Err(error) => return native_failure("policy_unavailable", &error),
                    }
                } else {
                    json!({"block":[],"direct":[],"proxy":[]})
                }
            }
            Err(error) => return native_failure("policy_unavailable", &error.to_string()),
        };
        let wrapped = payload.get("policy").is_some();
        let source = if wrapped { &payload["policy"] } else { payload };
        let allowed = if wrapped {
            ["policy", "apply", "scope"].as_slice()
        } else {
            ["block", "direct", "proxy"].as_slice()
        };
        if !payload
            .as_object()
            .is_some_and(|object| object.keys().all(|key| allowed.contains(&key.as_str())))
            || !source.as_object().is_some_and(|object| {
                object.len() == 3
                    && ["block", "direct", "proxy"]
                        .iter()
                        .all(|key| object.get(*key).is_some_and(Value::is_array))
            })
            || payload
                .get("apply")
                .is_some_and(|value| !value.is_boolean())
            || payload
                .get("scope")
                .is_some_and(|value| !matches!(value.as_str(), Some("local" | "global")))
        {
            return super::action_error_response("invalid_value");
        }
        let desired =
            json!({"block":source["block"],"direct":source["direct"],"proxy":source["proxy"]});
        if let Err(response) = native_command(vec![
            "custom-policy".into(),
            desired.to_string(),
            expected.to_string(),
            "save".into(),
        ])
        .await
        {
            return response;
        }
        if payload["apply"] == true {
            if let Err(response) = native_command(vec!["profile".into(), "custom".into()]).await {
                if native_command(vec![
                    "custom-policy".into(),
                    expected.to_string(),
                    desired.to_string(),
                    "save".into(),
                ])
                .await
                .is_err()
                {
                    return native_failure("policy_rollback_failed","Применение не завершилось; правила изменились во время возврата. Перечитайте состояние.");
                }
                return response;
            }
        }
        return WebResponse::new(StatusCode::Ok,ContentType::Json,json!({"policy":desired,"message":if payload["apply"]==true{"Правила Custom применены"}else{"Правила Custom сохранены на Mac"}}).to_string());
    }
    let previous = match tokio::task::spawn_blocking(crate::native_cli::effective_site_policy).await
    {
        Ok(Ok(policy)) => policy,
        _ => return native_failure("policy_unavailable", "Не удалось прочитать правила сайтов"),
    };
    let mut desired = previous.clone();
    let mut changed_host = None;
    if path == "/api/site-rule" {
        let host = match payload["address"]
            .as_str()
            .and_then(|host| SiteHost::parse(host).ok())
        {
            Some(host) => host,
            None => return super::action_error_response("invalid_hostname"),
        };
        changed_host = Some(host.as_str().to_owned());
        let action = payload["action"].as_str().unwrap_or("");
        if action == "check" {
            return match native_command(vec!["route-check".into(), host.as_str().into()]).await {
                Ok(output) => WebResponse::new(
                    StatusCode::Ok,
                    ContentType::Json,
                    super::json_output(&output).to_string(),
                ),
                Err(response) => response,
            };
        }
        let sites = match desired["sites"].as_object_mut() {
            Some(sites) => sites,
            None => return native_failure("policy_unavailable", "Некорректный список сайтов"),
        };
        match action {
            "direct" | "proxy" => {
                sites.insert(host.as_str().into(), json!(action));
            }
            "default" => {
                let base = match crate::native_cli::recommended_site_policy() {
                    Ok(base) => base,
                    Err(error) => return native_failure("policy_unavailable", &error.to_string()),
                };
                if let Some(value) = base["sites"].get(host.as_str()) {
                    sites.insert(host.as_str().into(), value.clone());
                } else {
                    sites.remove(host.as_str());
                }
            }
            _ => return super::action_error_response("invalid_value"),
        }
    } else if path == "/api/site-groups" {
        if payload["revision"].as_str() != Some(revision(&previous).as_str()) {
            return conflict();
        }
        match payload["action"].as_str().unwrap_or("") {
            "sync-policy" => {
                return match native_command(vec!["policy-sync".into()]).await {
                    Ok(_) => {
                        if let Some(host) = changed_host {
                            match native_command(vec!["route-check".into(), host]).await {
                                Ok(output) => WebResponse::new(
                                    StatusCode::Ok,
                                    ContentType::Json,
                                    super::json_output(&output).to_string(),
                                ),
                                Err(response) => response,
                            }
                        } else {
                            read().await
                        }
                    }
                    Err(response) => response,
                }
            }
            "reset-policy" => {
                desired = match crate::native_cli::recommended_site_policy() {
                    Ok(policy) => policy,
                    Err(error) => return native_failure("policy_unavailable", &error.to_string()),
                }
            }
            "import-policy" => {
                let policy = &payload["policy"];
                if policy["schema"] != 1
                    || !policy.as_object().is_some_and(|object| {
                        object.len() == 3
                            && object.contains_key("sites")
                            && object.contains_key("groups")
                    })
                {
                    return super::action_error_response("invalid_value");
                }
                desired = json!({"sites":policy["sites"],"groups":policy["groups"]});
            }
            "delete" => {
                let id = match payload["id"].as_str() {
                    Some(id) => id,
                    None => return super::action_error_response("invalid_value"),
                };
                let groups = match desired["groups"].as_array_mut() {
                    Some(groups) => groups,
                    None => return super::action_error_response("invalid_value"),
                };
                let length = groups.len();
                groups.retain(|group| group["id"] != id);
                if length == groups.len() {
                    return super::action_error_response("invalid_value");
                }
            }
            "save" => {
                let group = payload["group"].clone();
                if !group.is_object() {
                    return super::action_error_response("invalid_value");
                }
                let groups = match desired["groups"].as_array_mut() {
                    Some(groups) => groups,
                    None => return super::action_error_response("invalid_value"),
                };
                let id = payload["id"]
                    .as_str()
                    .or(group["id"].as_str())
                    .filter(|id| !id.is_empty())
                    .map(str::to_owned);
                if let Some(id) = id {
                    let current = match groups.iter_mut().find(|row| row["id"] == id) {
                        Some(row) => row,
                        None => return super::action_error_response("invalid_value"),
                    };
                    *current = saved_group(Some(current), group, &id);
                } else {
                    let id = match crate::native_cli::secure_token() {
                        Ok(value) => value[..12].to_owned(),
                        Err(error) => {
                            return native_failure("random_unavailable", &error.to_string())
                        }
                    };
                    groups.push(saved_group(None, group, &id));
                }
            }
            _ => return super::action_error_response("invalid_value"),
        }
    } else {
        return super::action_error_response("unknown_action");
    }
    let normalized: SitePolicy = match serde_json::from_value(desired) {
        Ok(policy) => policy,
        Err(error) => {
            return super::render_error(&super::WebError::InvalidInput(if error.is_data() {
                "Некорректные поля правила сайта"
            } else {
                "Не удалось разобрать правила"
            }))
        }
    };
    if let Err(error) = validate_site_policy(&normalized) {
        return WebResponse::new(
            StatusCode::BadRequest,
            ContentType::Json,
            json!({"error":error.to_string(),"code":"invalid_policy"}).to_string(),
        );
    }
    let desired = match serde_json::to_value(normalized) {
        Ok(value) => value,
        Err(_) => return super::action_error_response("invalid_value"),
    };
    match native_command(vec![
        "site-policy".into(),
        desired.to_string(),
        previous.to_string(),
    ])
    .await
    {
        Ok(_) => {
            if let Some(host) = changed_host {
                match native_command(vec!["route-check".into(), host]).await {
                    Ok(output) => WebResponse::new(
                        StatusCode::Ok,
                        ContentType::Json,
                        super::json_output(&output).to_string(),
                    ),
                    Err(response) => response,
                }
            } else {
                read().await
            }
        }
        Err(response) => response,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_group_api_preserves_disabled_state_for_old_clients_and_serializes_explicit_toggles()
    {
        let current = json!({"id":"bez-ai-us","routingTag":"bez-ai-us","enabled":false,
            "name":"Работа","domains":["chatgpt.com"],"country":"us","strategy":"maxspeed",
            "check":"chatgpt","maxLatencyMs":850,"minSpeedMbps":5});
        let mut old_client = current.clone();
        old_client.as_object_mut().unwrap().remove("enabled");
        old_client.as_object_mut().unwrap().remove("routingTag");
        old_client["name"] = json!("Рабочие сервисы");
        let preserved = saved_group(Some(&current), old_client, "bez-ai-us");
        assert_eq!(preserved["enabled"], false);
        assert_eq!(preserved["routingTag"], "bez-ai-us");
        for enabled in [true, false] {
            let mut input = preserved.clone();
            input["enabled"] = json!(enabled);
            let saved = saved_group(Some(&preserved), input, "bez-ai-us");
            let policy: SitePolicy =
                serde_json::from_value(json!({"sites":{},"groups":[saved]})).unwrap();
            validate_site_policy(&policy).unwrap();
            let readback = serde_json::to_value(policy).unwrap();
            assert_eq!(readback["groups"][0]["enabled"], enabled);
            assert_eq!(readback["groups"][0]["routingTag"], "bez-ai-us");
            assert_eq!(readback["groups"][0]["domains"], json!(["chatgpt.com"]));
        }
    }

    #[test]
    fn old_group_editor_preserves_sticky_and_guard_unless_explicitly_cleared() {
        let current = json!({"id":"work","enabled":true,"name":"Work","domains":["claude.ai"],
            "country":"us","strategy":"leastping","check":"claude",
            "selection":{"mode":"sticky","affinity":"egress-ip"},
            "egressGuard":{"denyCountries":["RU"],"unknown":"block"}});
        let mut input = current.clone();
        for field in ["selection", "egressGuard", "check"] {
            input.as_object_mut().unwrap().remove(field);
        }
        let saved = saved_group(Some(&current), input, "work");
        assert_eq!(saved["selection"], current["selection"]);
        assert_eq!(saved["egressGuard"], current["egressGuard"]);
        assert_eq!(saved["check"], "claude");
        let mut cleared = saved.clone();
        cleared["egressGuard"] = Value::Null;
        cleared["selection"] = json!({"mode":"adaptive","affinity":"egress-ip"});
        let cleared = saved_group(Some(&saved), cleared, "work");
        assert!(cleared["egressGuard"].is_null());
        assert_eq!(cleared["selection"]["mode"], "adaptive");
    }

    #[test]
    fn preferred_countries_survive_legacy_edits_or_are_replaced_on_request() {
        let current = json!({"country":"de","preferredCountries":["de","fi"]});
        let rename = saved_group(
            Some(&current),
            json!({"country":"de","name":"Edited"}),
            "work",
        );
        assert_eq!(rename["preferredCountries"], current["preferredCountries"]);
        let changed = saved_group(Some(&current), json!({"country":"us"}), "work");
        assert!(changed.get("preferredCountries").is_none());
        let cleared = saved_group(
            Some(&current),
            json!({"country":"auto","preferredCountries":[]}),
            "work",
        );
        assert_eq!(cleared["preferredCountries"], json!([]));
    }

    #[test]
    fn generic_group_api_defaults_legacy_user_groups_to_enabled() {
        let saved = saved_group(
            None,
            json!({"name":"Video","domains":["video.test"],
            "country":"auto","strategy":"leastping"}),
            "abcdef123456",
        );
        let policy: SitePolicy =
            serde_json::from_value(json!({"sites":{},"groups":[saved]})).unwrap();
        validate_site_policy(&policy).unwrap();
        assert_eq!(
            serde_json::to_value(policy).unwrap()["groups"][0]["enabled"],
            true
        );
    }
    #[test]
    fn old_group_editor_preserves_omitted_system_permission_but_honors_false() {
        let current = json!({"id":"work","selection":{"mode":"sticky","affinity":"egress-ip","allowSystem":true}});
        let input = json!({"selection":{"mode":"adaptive","affinity":"egress-ip"}});
        let saved = saved_group(Some(&current), input, "work");
        assert_eq!(saved["selection"]["allowSystem"], true);
        let explicit =
            json!({"selection":{"mode":"adaptive","affinity":"egress-ip","allowSystem":false}});
        let saved = saved_group(Some(&current), explicit, "work");
        assert_eq!(saved["selection"]["allowSystem"], false);
    }
}
