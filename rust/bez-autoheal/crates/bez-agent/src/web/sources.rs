//! Subscriptions of other VPNs on the page: what is there, add, refresh,
//! rename, remove and the choice of whose servers to use.
use super::*;
use bez_platform::policy::join_link::Invitation;

const CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(60 * 60);
const AFTER_START: std::time::Duration = std::time::Duration::from_secs(30);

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
        // An account comes only through the question that names its site.
        "add" if Invitation::read(&text("input")?).is_some() => return None,
        "add" => vec![text("input")?, text("name").unwrap_or_default()],
        "reserve" => vec![text("input")?, text("name").unwrap_or_default()],
        // The page has already asked the person, naming the site.
        "join" if payload["replace"] == true => vec![text("input")?, "--replace".into()],
        "join" => vec![text("input")?],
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
                "{\"error\":\"Другая операция BezVPN ещё выполняется\",\"code\":\"operation_busy\"}",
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
    // A phone may stop the client long before an hour is over.
    let mut pause = if cfg!(target_os = "android") {
        AFTER_START
    } else {
        CHECK_EVERY
    };
    loop {
        tokio::time::sleep(pause).await;
        pause = CHECK_EVERY;
        // A busy client is asked again in an hour; the page shows failures.
        let _ = native_command(vec!["source".into(), "refresh-due".into()]).await;
        // Elsewhere the update service brings the rules; a phone has none.
        if cfg!(target_os = "android") {
            let _ = native_command(vec!["policy-sync".into()]).await;
        }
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
        assert_eq!(
            command(&json!({"action":"reserve","input":"socks5://127.0.0.1:1080"})).unwrap(),
            ["source", "reserve", "socks5://127.0.0.1:1080", ""]
        );
        let link = "https://vpn.example/join/0ABC-DEFG-HJKM-NPQR";
        assert_eq!(
            command(&json!({"action":"join","input":link})).unwrap(),
            ["source", "join", link]
        );
        assert_eq!(
            command(&json!({"action":"join","input":link,"replace":true})).unwrap(),
            ["source", "join", link, "--replace"]
        );
        for bad in [
            json!({"action":"add","input":" "}),
            json!({"action":"remove"}),
            json!({"action":"rename","id":"source-1"}),
            json!({"action":"list"}),
            json!({"action":"add","input":format!("{link}?from=chat")}),
            json!({"action":"login","site":"vpn.example","login":"me","password":"p"}),
            json!({}),
        ] {
            assert_eq!(command(&bad), None);
        }
    }
}
