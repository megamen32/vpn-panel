use axum::{
    body::{to_bytes, Body},
    http::Request,
};
use serde_json::{json, Value};
use tower::ServiceExt;

#[tokio::test]
async fn vps_registry_requires_host_and_label() {
    let app: axum::Router = super::routes();
    let response = app
        .oneshot(
            Request::post("/api/admin/vps/config")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    assert_eq!(
        response.headers()["content-type"],
        "application/json; charset=utf-8"
    );
    let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"error":"Host and label are required"})
    );
}

use super::{edit, update, vps_io, BAD, IO};
use axum::http::{Method, StatusCode};
use std::os::unix::fs::{symlink, PermissionsExt};

#[test]
fn edits_keep_unknown_fields_and_only_clear_explicit_credentials() {
    let source = json!({"extra":[1],"vps_list":[{
        "id":"stable","host":"a","label":"A","port":222,
        "password":"fixture","private_key":"key","passphrase":"phrase","other":true
    }]});
    let patch = json!({"id":"stable","host":"B","label":"","port":0,
        "private_key":"","passphrase":"ignored"});
    let (doc, reply) = edit(source.clone(), &Method::PUT, &patch).unwrap();
    assert_eq!(reply, json!({"ok":true}));
    let mut expected = source;
    expected["vps_list"][0]["host"] = json!("B");
    expected["vps_list"][0]["private_key"] = json!("");
    assert_eq!(doc, expected);
    assert_eq!(
        edit(doc.clone(), &Method::DELETE, &json!({"id":"stable"})).unwrap_err(),
        (BAD, "Cannot delete the last VPS")
    );
    assert_eq!(
        edit(doc, &Method::PUT, &json!({"id":"absent"})).unwrap_err(),
        (StatusCode::NOT_FOUND, "VPS not found")
    );
}

#[tokio::test]
async fn concurrent_writes_retain_legacy_and_are_visible_to_shared_reader() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secure.json");
    let alias = dir.path().join("alias");
    symlink(&path, &alias).unwrap();
    std::fs::write(&path, br#"{"vps":{"host":"old.invalid"},"extra":42}"#).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let create = |p, host: &str| {
        update(
            p,
            Method::POST,
            json!({"host":host,"label":"fixture","port":0,"username":""}),
        )
    };
    let (a, b) = tokio::join!(
        create(path.clone(), "AB.test"),
        create(alias.clone(), "C.test")
    );
    assert_eq!(a.unwrap(), json!({"ok":true,"id":"ab-test"}));
    assert_eq!(b.unwrap(), json!({"ok":true,"id":"c-test"}));
    assert_eq!(
        create(path.clone(), "ab-test").await.unwrap_err(),
        (BAD, "VPS with this host already exists")
    );
    let cfg = vps_io::read_config(&alias).await.unwrap();
    assert_eq!(cfg["extra"], 42);
    assert_eq!(cfg["vps_list"].as_array().unwrap().len(), 3);
    let target = vps_io::select(&cfg, Some("ab-test")).unwrap();
    assert_eq!((target.port, target.username.as_str()), (22, "root"));
    assert!(alias.is_symlink());
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    std::fs::write(&path, "broken").unwrap();
    assert_eq!(create(path.clone(), "D.test").await.unwrap_err(), IO);
    assert_eq!(std::fs::read_to_string(path).unwrap(), "broken");
}

#[tokio::test]
async fn refuses_exposed_config_without_changing_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config");
    std::fs::write(&path, "{}").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        update(
            path.clone(),
            Method::POST,
            json!({"host":"test","label":"test"})
        )
        .await
        .unwrap_err(),
        IO
    );
    assert_eq!(std::fs::read_to_string(path).unwrap(), "{}");
}

#[tokio::test]
#[ignore = "run with scripts/test-secure-store.sh in an isolated fixture"]
async fn prepared_store_write() {
    let path = std::env::var_os("BP_STORE_FIXTURE").unwrap();
    update(
        path.into(),
        Method::POST,
        json!({"host":"fixture.invalid","label":"latest"}),
    )
    .await
    .unwrap();
}
