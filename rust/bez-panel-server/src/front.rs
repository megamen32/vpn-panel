//! What a stranger sees first: what BezVPN is and where to take it. Before 1.5.0
//! these were pages with commands to copy, and a site that still gives such a
//! version keeps them.
use crate::packages::{published, Catalog, PLATFORMS};
use axum::{
    extract::State,
    http::header,
    response::{Html, IntoResponse, Response},
    routing::get,
    Router,
};
use bez_panel_server::{invitation, old_pages, InstallBaseUrl};
use std::{io, sync::Arc};

const PAGE: &str = include_str!("presentation_assets/start.html");
const ICON: &str = include_str!("../../bez-autoheal/assets/icon/app-small.svg");

struct Front {
    catalog: Catalog,
    /// Everything but the list of what is published.
    page: String,
    script: String,
}
pub fn router(catalog: Option<&Catalog>, site: &str) -> io::Result<Router> {
    let wrong = |_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid configured public base URL",
        )
    };
    let base = InstallBaseUrl::parse(site).map_err(wrong)?;
    let Some(catalog) = catalog.filter(|catalog| invitation::read_by(&catalog.version)) else {
        return old_pages(site).map_err(wrong);
    };
    let packages = format!("{}/install/bez-package", base.as_str());
    let state = Arc::new(Front {
        catalog: catalog.clone(),
        page: page(&base),
        script: invitation::linux_script(None, &packages),
    });
    Ok(Router::new()
        .route("/", get(start))
        .route("/install", get(start))
        .route("/install/linux", get(linux))
        .with_state(state))
}
fn page(base: &InstallBaseUrl) -> String {
    // As an address in quotes.
    let icon = ICON.replace('"', "'").replace('#', "%23");
    PAGE.replace("__CHOOSE__", invitation::CHOOSE)
        .replace("__ICON__", &icon)
        .replace("__SITE__", &base.as_str().replace('&', "&amp;"))
}
const FRESH: (header::HeaderName, &str) = (header::CACHE_CONTROL, "no-store");
async fn start(State(front): State<Arc<Front>>) -> Response {
    let mut ready = Vec::new();
    for platform in PLATFORMS {
        if published(&front.catalog, platform).await {
            ready.push(platform);
        }
    }
    let page = front.page.replacen("__READY__", &ready.join(" "), 1);
    ([FRESH], Html(page)).into_response()
}
async fn linux(State(front): State<Arc<Front>>) -> Response {
    let plain = [FRESH, (header::CONTENT_TYPE, "text/plain; charset=utf-8")];
    (plain, front.script.clone()).into_response()
}

#[cfg(test)]
mod tests {
    // Protects: nothing is left unfilled, and the page never tells people to
    // copy a command where a file is enough.
    use super::*;

    #[test]
    fn the_page_is_whole() {
        let base = InstallBaseUrl::parse("https://panel.example/a&b/").unwrap();
        let page = page(&base).replacen("__READY__", "windows-x64", 1);
        assert!(!page.contains("__"), "{page}");
        assert!(
            page.contains(r#"data-ready="windows-x64" data-site="https://panel.example/a&amp;b""#)
        );
        assert!(page.contains(r#"href="https://panel.example/a&amp;b/account""#));
        assert!(!page.contains("bez install") && !page.contains("bez update"));
    }
}
