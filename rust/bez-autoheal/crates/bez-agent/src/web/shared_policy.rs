//! The page block that shares this person's site rules with followers.
use super::*;
use serde_json::{json, Value};

pub(super) async fn read() -> WebResponse {
    native_json_read(&["policy-share"]).await
}

/// The command for a request of the page, or nothing for a malformed one.
fn command(payload: &Value) -> Option<Vec<String>> {
    let names = |field: &str| {
        payload[field]
            .as_array()
            .filter(|rows| rows.len() <= 1000 && rows.iter().all(Value::is_string))
    };
    let choice = json!({
        "enabled":payload["enabled"].as_bool()?,
        "name":payload["name"].as_str()?,
        "privateSites":names("privateSites")?,
        "privateGroups":names("privateGroups")?,
    });
    Some(vec![
        "policy-share".into(),
        "set".into(),
        choice.to_string(),
    ])
}

pub(super) async fn apply(payload: &Value) -> WebResponse {
    let Some(arguments) = command(payload) else {
        return action_error_response("invalid_value");
    };
    let Ok(_guard) = NATIVE_ACTION_LOCK.try_lock() else {
        return WebResponse::new(
            StatusCode::Conflict,
            ContentType::Json,
            "{\"error\":\"Другая операция BezVPN ещё выполняется\",\"code\":\"operation_busy\"}",
        );
    };
    if let Err(response) = native_command(arguments).await {
        return response;
    }
    // The choice is saved. A failed sending or taking back is shown on the page
    // and repeated.
    if let Err(response) = native_command(vec!["policy-sync".into()]).await {
        return response;
    }
    read().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_choices_become_commands() {
        let choice =
            json!({"enabled":true,"name":"Аня","privateSites":["a.example"],"privateGroups":[]});
        let command_line = command(&choice).unwrap();
        assert_eq!(command_line[..2], ["policy-share", "set"]);
        assert_eq!(
            serde_json::from_str::<Value>(&command_line[2]).unwrap(),
            choice
        );
        for bad in [
            json!({}),
            json!({"enabled":true}),
            json!({"enabled":true,"privateSites":[],"privateGroups":[]}),
            json!({"enabled":"yes","name":"","privateSites":[],"privateGroups":[]}),
            json!({"enabled":true,"name":"","privateSites":[1],"privateGroups":[]}),
        ] {
            assert!(command(&bad).is_none(), "{bad}");
        }
    }
}
