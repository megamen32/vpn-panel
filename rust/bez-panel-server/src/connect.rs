//! "Sign in on the site": the client opens this page, the person signs in here,
//! and the page gives the client on the same computer a link for one device.
//! The client itself never asks for a password.
use super::{private, read_session, sid, HeaderMap, Reply, Role, Router, Shared, State};
use axum::{extract::RawQuery, response::Html, routing::get};
use bez_panel_server::presentation::{login_page, LoginKind};

const PAGE: &str = include_str!("presentation_assets/connect.html");

pub(super) fn routes() -> Router<Shared> {
    Router::new().route("/connect", get(page))
}

async fn page(State(c): State<Shared>, RawQuery(query): RawQuery, headers: HeaderMap) -> Reply {
    let signed_in = read_session(&c.store, sid(&headers))
        .await?
        .is_some_and(|account| account.role == Role::User);
    Ok(private(Html(shown(signed_in, query.as_deref()))))
}

/// The cookie of the site comes only with requests of its own pages. So nobody
/// else can lead a signed-in person to `?go`, which connects without a question.
fn shown(signed_in: bool, query: Option<&str>) -> String {
    let step = match (signed_in, query) {
        (true, Some("go")) => "go",
        (true, _) => "ask",
        (false, None) => "again",
        (false, Some(_)) => return login_page(LoginKind::Connect, None),
    };
    PAGE.replacen("__STEP__", step, 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: only who has just typed the password is connected without a
    // question, and who came from another page is not asked for it in vain.
    #[test]
    fn the_question_is_skipped_only_right_after_the_password() {
        let step = |signed_in, query| {
            ["go", "ask", "again"]
                .into_iter()
                .find(|step| shown(signed_in, query).contains(&format!("data-step=\"{step}\"")))
        };
        assert_eq!(step(true, Some("go")), Some("go"));
        assert_eq!(step(true, None), Some("ask"));
        assert_eq!(step(true, Some("here")), Some("ask"));
        assert_eq!(step(false, None), Some("again"));
        assert_eq!(step(false, Some("here")), None);
        assert_eq!(step(false, Some("go")), None);
        assert!(shown(false, Some("go")).contains("name=\"password\""));
    }
}
