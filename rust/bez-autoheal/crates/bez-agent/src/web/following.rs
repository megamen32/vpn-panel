//! The page block about the person whose site rules this computer follows.
use super::*;
use serde_json::Value;

pub(super) async fn read() -> WebResponse {
    native_json_read(&["follow"]).await
}

/// The command for a request of the page, or nothing for a malformed one.
fn command(payload: &Value) -> Option<Vec<String>> {
    let whom = match payload["action"].as_str()? {
        "follow" => payload["author"]
            .as_str()
            .map(str::trim)
            // The word of the command line that unfollows is not an ID.
            .filter(|author| !author.is_empty() && *author != "off")?,
        "unfollow" => "off",
        _ => return None,
    };
    Some(vec!["follow".into(), whom.into()])
}

pub(super) async fn apply(payload: &Value) -> WebResponse {
    let Some(arguments) = command(payload) else {
        return action_error_response("invalid_value");
    };
    {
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
    }
    read().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_complete_requests_become_commands() {
        let id = "K7QM-4TXD-9R2H";
        assert_eq!(
            command(&json!({"action":"follow","author":format!(" {id} ")})).unwrap(),
            ["follow", id]
        );
        assert_eq!(
            command(&json!({"action":"unfollow"})).unwrap(),
            ["follow", "off"]
        );
        for bad in [
            json!({}),
            json!({"action":"follow"}),
            json!({"action":"follow","author":" "}),
            json!({"action":"follow","author":"off"}),
            json!({"action":"remove"}),
        ] {
            assert_eq!(command(&bad), None);
        }
    }
}
