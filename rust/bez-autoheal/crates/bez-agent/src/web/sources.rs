//! Subscriptions of other VPNs on the page: what is there, add, refresh,
//! rename, remove and the choice of whose servers to use.
use super::*;

const CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(60 * 60);

pub(super) async fn read() -> WebResponse {
    native_json_read(&["source", "list", "--json"]).await
}

/// The command for a request of the page, or nothing for a malformed one.
fn command(payload: &serde_json::Value) -> Option<Vec<String>> {
    let text = |field: &str| {
        payload[field]
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };
    let action = payload["action"].as_str()?;
    let rest = match action {
        "add" => vec![text("input")?, text("name").unwrap_or_default()],
        "refresh" => text("id").into_iter().collect(),
        "rename" => vec![text("id")?, text("name")?],
        "remove" => vec![text("id")?],
        "use" => vec![text("choice")?],
        _ => return None,
    };
    Some(
        ["source".to_owned(), action.to_owned()]
            .into_iter()
            .chain(rest)
            .collect(),
    )
}

pub(super) async fn apply(payload: &serde_json::Value) -> WebResponse {
    let Some(arguments) = command(payload) else {
        return action_error_response("invalid_value");
    };
    let message = {
        let Ok(_guard) = NATIVE_ACTION_LOCK.try_lock() else {
            return WebResponse::new(
                StatusCode::Conflict,
                ContentType::Json,
                "{\"error\":\"Другая операция Bez ещё выполняется\",\"code\":\"operation_busy\"}",
            );
        };
        match native_command(arguments).await {
            Ok(message) => message,
            Err(response) => return response,
        }
    };
    let list = read().await;
    if list.status != StatusCode::Ok {
        return list;
    }
    WebResponse::new(
        StatusCode::Ok,
        ContentType::Json,
        serde_json::json!({"message": message.trim(), "list": json_output(&list.body)}).to_string(),
    )
}

/// Providers change servers without a word, so the lists refresh by themselves.
pub(super) async fn keep_fresh() {
    loop {
        tokio::time::sleep(CHECK_EVERY).await;
        // A busy client is asked again in an hour; the page shows failures.
        let _ = native_command(vec!["source".into(), "refresh-due".into()]).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_complete_requests_become_commands() {
        let add = command(&json!({"action":"add","input":" https://sub.example/x ","name":""}));
        assert_eq!(add.unwrap(), ["source", "add", "https://sub.example/x", ""]);
        assert_eq!(
            command(&json!({"action":"refresh"})).unwrap(),
            ["source", "refresh"]
        );
        for bad in [
            json!({"action":"add","input":" "}),
            json!({"action":"remove"}),
            json!({"action":"rename","id":"source-1"}),
            json!({"action":"list"}),
            json!({}),
        ] {
            assert_eq!(command(&bad), None);
        }
    }
}
