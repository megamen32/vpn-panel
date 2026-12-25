#![cfg(feature = "subscription-pg-sqlx")]

use axum::{
    body::{to_bytes, Body},
    http::{HeaderMap, HeaderValue, Request},
};
use bez_panel_server::subscription_sqlx::{
    text_subscription_router, ExistingHappMetadataPolicy, ExistingPlainDelivery,
    SubscriptionEffectFailure, SubscriptionHttpEffects,
};
use bez_panel_server::{
    subscription_hysteria2::{hysteria2_link, Hysteria2Endpoint},
    subscription_pg_port::{AccountDetails, ASSIGNED_ENDPOINTS_SQL},
    subscription_sqlx::{
        plain_subscription_router, ExistingScopePolicy, PlainSubscriptionHttpEffects,
        SqlxSubscriptionPorts, SubscriptionDeviceHeaders,
    },
    subscription_token::EndpointScope,
};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    PgPool,
};
use std::{
    os::unix::fs::FileTypeExt,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tower::ServiceExt;

type Trace = Arc<Mutex<Vec<&'static str>>>;

struct Scope {
    expected_fixture_key: &'static str,
    trace: Trace,
}
impl ExistingScopePolicy for Scope {
    type Endpoint = ();
    async fn load_ordered(
        &self,
        pool: &PgPool,
        sql: &'static str,
        client_id: &str,
        scope: EndpointScope,
    ) -> Result<Vec<()>, sqlx::Error> {
        assert_eq!(sql, ASSIGNED_ENDPOINTS_SQL);
        assert!(scope == EndpointScope::Working);
        self.trace.lock().unwrap().push("scope");
        let touched: bool=sqlx::query_scalar("select last_used_at <> '2000-01-01 UTC'::timestamptz from subscription_tokens where token=$1")
            .bind(self.expected_fixture_key).fetch_one(pool).await?;
        assert!(touched, "actual usage touch must finish before scope");
        let _:String=sqlx::query_scalar("select endpoint_scope from fixture_scope where client_id::text=$1 and endpoint_scope=$2")
            .bind(client_id).bind("working").fetch_one(pool).await?;
        Ok(vec![()])
    }
}

struct Effects {
    trace: Trace,
    failure: &'static str,
}

impl PlainSubscriptionHttpEffects<()> for Effects {
    async fn metadata(&self, details: &AccountDetails) -> Result<HeaderMap, ()> {
        self.trace.lock().unwrap().push("metadata");
        assert_eq!(details.login, "fixture");
        if self.failure == "metadata" {
            return Err(());
        }
        let mut headers = HeaderMap::new();
        headers.insert("profile-title", HeaderValue::from_static("BezVPN"));
        headers.insert("cache-control", HeaderValue::from_static("public"));
        headers.insert(
            "x-fixture-unowned",
            HeaderValue::from_static("must-not-copy"),
        );
        Ok(headers)
    }
    async fn capture_hwid(
        &self,
        details: &AccountDetails,
        device: &SubscriptionDeviceHeaders,
    ) -> Result<(), ()> {
        assert_eq!(details.account_id, "1");
        assert_eq!(device.fields().len(), 1);
        assert_eq!(device.fields().get("hwid").unwrap(), "fixture-device");
        self.trace.lock().unwrap().push("capture");
        if self.failure == "capture" {
            Err(())
        } else {
            Ok(())
        }
    }
    fn enabled(&self, _: &()) -> bool {
        true
    }
    fn format_links(&self, details: &AccountDetails, _: &()) -> Vec<String> {
        self.trace.lock().unwrap().push("format");
        hysteria2_link(
            &Hysteria2Endpoint {
                id: "fi-native",
                label: "Fixture",
                address: "native.fixture.invalid",
                port: 7443,
                enabled: true,
                sni: None,
                query_sni: None,
                obfs: None,
                obfs_password: None,
            },
            &details.xray_uuid,
        )
        .into_iter()
        .collect()
    }
}

struct FixtureMetadata(Trace);

impl ExistingHappMetadataPolicy for FixtureMetadata {
    async fn routing_enabled(&self, _: &AccountDetails) -> Result<bool, SubscriptionEffectFailure> {
        self.0.lock().unwrap().push("routing-enabled");
        Ok(true)
    }
    async fn approved_routing_link(
        &self,
        _: &AccountDetails,
    ) -> Result<String, SubscriptionEffectFailure> {
        self.0.lock().unwrap().push("routing-link");
        Ok("happ://routing/onadd/Zml4dHVyZQ==".into())
    }
    fn provider_code(&self) -> HeaderValue {
        self.0.lock().unwrap().push("provider");
        HeaderValue::from_static("fixture-provider")
    }
    async fn announce(&self, _: &AccountDetails) -> Result<HeaderValue, SubscriptionEffectFailure> {
        self.0.lock().unwrap().push("announce");
        Ok(HeaderValue::from_static("fixture-announce"))
    }
}

impl ExistingPlainDelivery<()> for Effects {
    async fn capture_hwid(
        &self,
        account: &AccountDetails,
        device: &SubscriptionDeviceHeaders,
    ) -> Result<(), SubscriptionEffectFailure> {
        PlainSubscriptionHttpEffects::capture_hwid(self, account, device)
            .await
            .map_err(|_| SubscriptionEffectFailure)
    }
    fn enabled(&self, endpoint: &()) -> bool {
        PlainSubscriptionHttpEffects::enabled(self, endpoint)
    }
    fn format_links(&self, account: &AccountDetails, endpoint: &()) -> Vec<String> {
        PlainSubscriptionHttpEffects::format_links(self, account, endpoint)
    }
}

fn options() -> PgConnectOptions {
    let lab =
        PathBuf::from(std::env::var_os("VPN_PANEL_SQLX_TEST_LAB").expect("disposable fixture lab"))
            .canonicalize()
            .unwrap();
    let socket = PathBuf::from(
        std::env::var_os("VPN_PANEL_SQLX_TEST_SOCKET").expect("private fixture socket"),
    )
    .canonicalize()
    .unwrap();
    let port: u16 = std::env::var("VPN_PANEL_SQLX_TEST_PORT")
        .unwrap()
        .parse()
        .unwrap();
    assert!(lab.starts_with("/mnt/seagate-exos-6tb/gptadmin-mcp-qa-20261209/.tmp"));
    assert!(socket.starts_with(&lab));
    assert!(std::fs::metadata(socket.join(format!(".s.PGSQL.{port}")))
        .unwrap()
        .file_type()
        .is_socket());
    assert!(socket.join(".vpn-panel-disposable-fixture").is_file());
    PgConnectOptions::new_without_pgpass()
        .socket(socket)
        .port(port)
        .username("fixture_owner")
        .database("postgres")
        .ssl_mode(PgSslMode::Disable)
        .application_name("vpn-panel-disposable-http-sqlx")
}

#[tokio::test]
#[ignore = "requires freshly seeded disposable PostgreSQL Unix socket"]
async fn full_url_axum_executes_native_sqlx_and_preserves_wire_contract() {
    let opts = options();
    let normal = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .connect_with(opts.clone())
        .await
        .unwrap();
    let restricted = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE fixture_no_select")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(opts)
        .await
        .unwrap();
    let listen: String = sqlx::query_scalar("show listen_addresses")
        .fetch_one(&normal)
        .await
        .unwrap();
    assert!(listen.is_empty());
    for key in ["fixture-metadata-fails", "fixture-capture-fails"] {
        sqlx::query("insert into subscription_tokens(token,client_id,enabled) values($1,10,true)")
            .bind(key)
            .execute(&normal)
            .await
            .unwrap();
    }
    let body="hy2://00000000-0000-4000-8000-000000000001@native.fixture.invalid:7443?sni=native.fixture.invalid&insecure=0#%F0%9F%87%AB%F0%9F%87%AE%20Fixture%20(Hysteria2)\n";
    let missing = "subscription not found";
    let error = r#"{"error":"Internal Server Error"}"#;
    let ok = &["scope", "metadata", "capture", "format"][..];
    for (key, status, expected, touched, effects, failure) in [
        ("fixture-known", 200, body, Some(true), ok, ""),
        ("fixture-missing", 404, missing, None, &[][..], ""),
        (
            "fixture-disabled-token",
            404,
            missing,
            Some(false),
            &[][..],
            "",
        ),
        (
            "fixture-disabled-client",
            404,
            missing,
            Some(false),
            &[][..],
            "",
        ),
        (
            "fixture-disabled-account",
            404,
            missing,
            Some(false),
            &[][..],
            "",
        ),
        ("fixture-lookup-fails", 500, error, Some(false), &[][..], ""),
        ("fixture-touch-fails", 500, error, Some(false), &[][..], ""),
        (
            "fixture-scope-fails",
            500,
            error,
            Some(true),
            &["scope"][..],
            "",
        ),
        (
            "fixture-metadata-fails",
            500,
            error,
            Some(true),
            &["scope", "metadata"][..],
            "metadata",
        ),
        (
            "fixture-capture-fails",
            200,
            body,
            Some(true),
            ok,
            "capture",
        ),
    ] {
        let trace = Trace::default();
        let pool = if key == "fixture-lookup-fails" {
            restricted.clone()
        } else {
            normal.clone()
        };
        let app = plain_subscription_router(SqlxSubscriptionPorts::from_primary(
            pool,
            Scope {
                expected_fixture_key: key,
                trace: trace.clone(),
            },
            Effects {
                trace: trace.clone(),
                failure,
            },
        ));
        let request = Request::builder()
            .uri(format!("/sub/{key}/plain?token=fixture-query-secret"))
            .header("hwid", "fixture-device")
            .header("authorization", "fixture-header-secret")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status().as_u16(), status, "{key}");
        assert_eq!(response.headers()["cache-control"], "no-store", "{key}");
        let content_type = if status == 500 {
            "application/json; charset=utf-8"
        } else {
            "text/plain; charset=utf-8"
        };
        assert_eq!(response.headers()["content-type"], content_type, "{key}");
        assert_eq!(
            response
                .headers()
                .get("profile-title")
                .map(|v| v.to_str().unwrap()),
            (status == 200).then_some("BezVPN"),
            "{key}"
        );
        assert!(!response.headers().contains_key("x-fixture-unowned"));
        let got_body = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_eq!(got_body.as_ref(), expected.as_bytes(), "{key}");
        assert!(!std::str::from_utf8(&got_body).unwrap().contains(key));
        assert_eq!(*trace.lock().unwrap(), effects, "{key}");
        let state:Option<bool>=sqlx::query_scalar("select last_used_at <> '2000-01-01 UTC'::timestamptz from subscription_tokens where token=$1")
            .bind(key).fetch_optional(&normal).await.unwrap();
        assert_eq!(state, touched, "{key}");
        println!("Axum + SQLx + PostgreSQL PASS {key}");
    }
    for (segment, key) in [("v2ray", "fixture-v2ray"), ("happ", "fixture-happ")] {
        sqlx::query("insert into subscription_tokens(token,client_id,enabled) values($1,10,true)")
            .bind(key)
            .execute(&normal)
            .await
            .unwrap();
        let trace = Trace::default();
        let effects = SubscriptionHttpEffects {
            metadata: FixtureMetadata(trace.clone()),
            delivery: Effects {
                trace: trace.clone(),
                failure: "",
            },
        };
        let app = text_subscription_router(SqlxSubscriptionPorts::from_primary(
            normal.clone(),
            Scope {
                expected_fixture_key: key,
                trace: trace.clone(),
            },
            effects,
        ));
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/sub/{key}/{segment}"))
                    .header("hwid", "fixture-device")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(
            response.headers()["content-type"],
            "text/plain; charset=utf-8"
        );
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(response.headers()["profile-title"], "BezVPN");
        assert_eq!(response.headers()["profile-update-interval"], "1");
        assert_eq!(response.headers()["routing-enable"], "1");
        assert_eq!(
            response.headers()["routing"],
            "happ://routing/onadd/Zml4dHVyZQ=="
        );
        assert_eq!(response.headers()["providerid"], "fixture-provider");
        assert_eq!(response.headers()["announce"], "fixture-announce");
        let body_bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let mut order = vec![
            "scope",
            "routing-enabled",
            "routing-link",
            "provider",
            "announce",
            "capture",
        ];
        if segment == "happ" {
            order.extend(["routing-enabled", "routing-link"]);
            assert_eq!(
                body_bytes.as_ref(),
                format!("happ://routing/onadd/Zml4dHVyZQ==\n{body}").as_bytes()
            );
        } else {
            assert_eq!(body_bytes.as_ref(),b"aHkyOi8vMDAwMDAwMDAtMDAwMC00MDAwLTgwMDAtMDAwMDAwMDAwMDAxQG5hdGl2ZS5maXh0dXJlLmludmFsaWQ6NzQ0Mz9zbmk9bmF0aXZlLmZpeHR1cmUuaW52YWxpZCZpbnNlY3VyZT0wIyVGMCU5RiU4NyVBQiVGMCU5RiU4NyVBRSUyMEZpeHR1cmUlMjAoSHlzdGVyaWEyKQo=");
        }
        order.push("format");
        assert_eq!(*trace.lock().unwrap(), order);
    }
    normal.close().await;
    restricted.close().await;
}

#[tokio::test]
async fn shipped_router_still_does_not_mount_native_plain_factory() {
    let app =
        bez_panel_server::router(PathBuf::from("."), "https://panel.fixture.invalid").unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .uri("/sub/fixture-known/plain")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 404);
}

#[path = "subscription_sqlx_http_pg/authoritative.rs"]
mod authoritative;
