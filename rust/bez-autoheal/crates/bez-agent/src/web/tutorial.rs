//! The tutorial opens by itself once per device. The client remembers that, not
//! the browser: the tray may open the page in another one the next day.
use super::*;
use std::path::Path;

fn seen(folder: &Path) -> bool {
    folder.join("tutorial").exists()
}

fn remember(folder: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(folder)?;
    std::fs::write(folder.join("tutorial"), "seen\n")
}

fn answer(seen: bool) -> WebResponse {
    WebResponse::new(
        StatusCode::Ok,
        ContentType::Json,
        serde_json::json!({ "seen": seen }).to_string(),
    )
}

/// An unreadable folder counts as seen, so nobody meets the tutorial every time.
pub(super) fn read() -> WebResponse {
    answer(crate::native_cli::state_dir().map_or(true, |folder| seen(&folder)))
}

pub(super) fn apply(payload: &serde_json::Value) -> WebResponse {
    if *payload != serde_json::json!({ "seen": true }) {
        return action_error_response("invalid_value");
    }
    let saved = crate::native_cli::state_dir()
        .map_err(|error| error.to_string())
        .and_then(|folder| remember(&folder).map_err(|error| error.to_string()));
    match saved {
        Ok(()) => answer(true),
        Err(error) => native_failure("tutorial_not_saved", &error),
    }
}

/// The page with the tutorial in it.
pub(super) fn into_page(page: &str) -> String {
    page.replace(
        "/* __BEZ_TUTORIAL_CSS__ */",
        include_str!("assets/tutorial.css"),
    )
    .replace(
        "/* __BEZ_TUTORIAL_JS__ */",
        include_str!("assets/tutorial.js"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_visit_is_remembered_in_a_folder_that_was_not_there() {
        let folder =
            std::env::temp_dir().join(format!("bez-tutorial-{}/state", std::process::id()));
        assert!(!seen(&folder));
        remember(&folder).unwrap();
        assert!(seen(&folder));
        std::fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_page_carries_the_tutorial() {
        let page = into_page(include_str!("assets/advanced.html"));
        assert!(!page.contains("__BEZ_TUTORIAL"));
        assert!(page.contains("function tutorialView("));
        assert!(page.contains("#tutorial {"));
    }

    #[test]
    fn only_the_known_answer_is_accepted() {
        for payload in [
            serde_json::json!({}),
            serde_json::json!({"seen":false}),
            serde_json::json!({"seen":true,"x":1}),
        ] {
            assert_eq!(apply(&payload).status, StatusCode::BadRequest);
        }
    }
}
