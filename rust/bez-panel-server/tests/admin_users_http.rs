use std::sync::{Arc, Mutex};

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
};
use bez_panel_server::{
    admin_users_http::{mount_admin_users, AdminUsersService},
    router,
    session_admission::{Role, SessionPrincipal},
};
use serde_json::{json, Value};
use tower::ServiceExt;

#[derive(Clone, Default)]
struct Fixture {
    calls: Arc<Mutex<Vec<&'static str>>>,
}

impl AdminUsersService for Fixture {
    async fn eligible_session(&self, cookie: &str) -> Result<Option<SessionPrincipal>, ()> {
        self.calls.lock().unwrap().push("session");
        match cookie {
            "fixture-admin" => Ok(Some(SessionPrincipal {
                account_id: "a".into(),
                role: Role::Admin,
            })),
            "fixture-user" => Ok(Some(SessionPrincipal {
                account_id: "b".into(),
                role: Role::User,
            })),
            "store-offline" => Err(()),
            _ => Ok(None),
        }
    }

    async fn list_users(&self) -> Result<Vec<Value>, ()> {
        self.calls.lock().unwrap().push("users");
        Ok(vec![
            json!({"account_id":"synthetic-account","token":null,"profiles":[],"enabled":true}),
        ])
    }
}

#[tokio::test]
async fn candidate_gateway_mounts_the_real_admin_route_after_trusted_admission() {
    let source = Fixture::default();
    let public = router(std::env::temp_dir(), "https://panel.example.test").unwrap();
    let request = |cookie: Option<&str>, accept: Option<&str>| {
        let mut builder = Request::builder().uri("/api/admin/users");
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        if let Some(accept) = accept {
            builder = builder.header(header::ACCEPT, accept);
        }
        builder.body(Body::empty()).unwrap()
    };
    assert_eq!(
        public
            .clone()
            .oneshot(request(None, None))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let gateway = mount_admin_users(public, source.clone());
    let refused = gateway.clone().oneshot(request(None, None)).await.unwrap();
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        refused.headers()[header::CONTENT_TYPE],
        "application/json; charset=utf-8"
    );
    assert_eq!(
        to_bytes(refused.into_body(), 1024).await.unwrap(),
        r#"{"error":"unauthorized"}"#
    );
    assert!(source.calls.lock().unwrap().is_empty());

    let user = gateway
        .clone()
        .oneshot(request(
            Some("vpn_panel_sid=fixture-user"),
            Some("text/html"),
        ))
        .await
        .unwrap();
    assert_eq!(user.status(), StatusCode::FOUND);
    assert_eq!(user.headers()[header::LOCATION], "/admin");
    let store_error = gateway
        .clone()
        .oneshot(request(Some("vpn_panel_sid=store-offline"), None))
        .await
        .unwrap();
    assert_eq!(store_error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(*source.calls.lock().unwrap(), ["session", "session"]);

    let admitted = gateway
        .oneshot(request(
            Some("other=abc; vpn_panel_sid=fixture%2Dadmin; vpn_panel_sid=fixture-user"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(admitted.status(), StatusCode::OK);
    let payload: Value =
        serde_json::from_slice(&to_bytes(admitted.into_body(), 1024).await.unwrap()).unwrap();
    assert_eq!(
        payload,
        json!({"users":[{"account_id":"synthetic-account","token":null,"profiles":[],"enabled":true}]})
    );
    assert_eq!(
        *source.calls.lock().unwrap(),
        ["session", "session", "session", "users"]
    );
}
