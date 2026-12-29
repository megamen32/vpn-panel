use axum::{
    body::{to_bytes, Body},
    http::Request,
};
use bez_panel_server::presentation::{landing_page, login_page, LoginKind};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

fn digest(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[tokio::test]
async fn synthetic_pages_match_frozen_response_bytes() {
    let contract: serde_json::Value =
        serde_json::from_str(include_str!("page-contract.json")).unwrap();
    assert_eq!(contract["landing"], digest(landing_page()));
    for row in contract["login"].as_array().unwrap() {
        let kind = match row[0].as_str().unwrap() {
            "admin" => LoginKind::Admin,
            "user" => LoginKind::User,
            _ => panic!("unknown login kind"),
        };
        assert_eq!(row[2], digest(login_page(kind, row[1].as_str())), "{row}");
    }
    for row in contract["install"].as_array().unwrap() {
        let app = bez_panel_server::old_pages(row[0].as_str().unwrap()).unwrap();
        let response = app
            .oneshot(Request::get("/install").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            row[1],
            digest(to_bytes(response.into_body(), 256 * 1024).await.unwrap()),
            "{row}"
        );
    }
}
