use super::*;
#[cfg(target_os = "linux")]
#[path = "account_installed.rs"]
mod installed;
use bez_panel_server::{
    account_composed_source::{
        ApprovedAccountSettings, InstallRequestInputs, SqlxAccountPageSource,
    },
    account_slot_scope::SqlxAccountSlotScope,
    installer_publication::ApprovedInstallerDirectory,
    subscription_sqlx_http::ranking::{
        AccountEndpointRanking, EndpointHealth, RankingEvidence, SubscriptionRankingEvidence,
    },
};

#[derive(Clone)]
struct ApprovedFixtureEvidence;
const NODE_ACCOUNT_DIGEST: &str = "7777343104e9fa4c308b716d26d28632441a4816e219b459a8a3a858d2eba5d1";
const NOW: u64 = 1_797_770_000;

impl SubscriptionRankingEvidence for ApprovedFixtureEvidence {
    async fn load(&self, _: &PgPool) -> Result<RankingEvidence, sqlx::Error> {
        Ok(RankingEvidence {
            now_ms: NOW as i64 * 1000,
            scores: vec![],
            health: ["first", "second"]
                .into_iter()
                .map(|id| EndpointHealth {
                    endpoint_id: id.into(),
                    pass_count: 7,
                    fail_count: 0,
                    checked_at_ms: Some(NOW as i64 * 1000),
                    latency_ms: Some(12.0),
                })
                .collect(),
        })
    }
}

pub(super) async fn qualify(
    owner: &PgPool,
    actor: &PgPool,
    socket: &Path,
    form: &str,
    admin_session: &str,
) {
    for statement in [
        "grant select(role) on accounts to fixture_bundle_reader",
        "grant select(id,account_id,expires_at) on sessions to fixture_bundle_reader",
        "update accounts set display_name='Fixture & Customer' where id=1",
        r#"update endpoints set kind='vless-ws', config='{"public_catalog":true,"query":{"z":"z","type":"ws","zz":"multi","a":"one","12":"numeric","ignore":false}}' where id='first'"#,
    ] {
        sqlx::query(statement).execute(owner).await.unwrap();
    }
    let reader = pool(socket, "fixture_bundle_reader").await;
    let ranking = AccountEndpointRanking::scoped_provider(ApprovedFixtureEvidence, str::cmp).0;
    let artifacts = socket.parent().unwrap().join("fixture-composed-artifacts");
    let version = "1.4.4";
    let version_dir = artifacts.join(version);
    fs::create_dir(&artifacts).unwrap();
    fs::create_dir(&version_dir).unwrap();
    for (platform, extension) in [("macos-x64", "pkg"), ("windows-x64", "exe")] {
        let name = format!("Bez-{version}-{platform}.{extension}");
        let bytes = b"synthetic-composed-installer";
        let receipt = serde_json::json!({
            "schema":"bez.desktop.installer.v1", "platform":platform, "version":version,
            "file":name, "size":bytes.len(), "sourceCommit":"a".repeat(40),
            "sha256":hex::encode(Sha256::digest(bytes)),
        });
        fs::write(version_dir.join(&name), bytes).unwrap();
        fs::write(
            version_dir.join(format!("{name}.json")),
            receipt.to_string(),
        )
        .unwrap();
    }
    let publication = ApprovedInstallerDirectory::new(&artifacts, version)
        .unwrap()
        .read();
    let settings = ApprovedAccountSettings {
        base_url: "https://panel.example.test".into(),
        built_in_order: vec!["second".into(), "missing".into()],
        default_flow: "fixture-flow".into(),
        default_sni: "fixture.example.test".into(),
        default_fingerprint: "firefox".into(),
        default_fragment: None,
        locale_cmp: str::cmp,
        publication,
    };
    let source = SqlxAccountPageSource::new(
        reader.clone(),
        SqlxAccountSlotScope(ranking),
        settings,
        || {
            Ok(InstallRequestInputs {
                now: NOW,
                macos_nonce: [42; 16],
                windows_nonce: [43; 16],
            })
        },
    )
    .unwrap();
    let app = mount_scoped_session_login(Router::new(), actor.clone())
        .await
        .unwrap();
    let app = mount_account_pages(app, SqlxSessionStore::from_pool(reader.clone()), source);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let running = RunningTask(tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap()
    }));
    let denied = send(
        address,
        "GET",
        "/account",
        "application/json",
        Some(&format!("vpn_panel_sid={admin_session}")),
        "",
    )
    .await;
    assert_eq!(denied.status, 401);
    let missing = send(
        address,
        "GET",
        "/account",
        "text/html",
        Some("vpn_panel_sid=account-no-client"),
        "",
    )
    .await;
    assert_eq!(missing.status, 404);
    let login = send(address, "POST", "/api/user/login", "text/html", None, form).await;
    assert_eq!(login.status, 302);
    let cookie = login.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let page = send(
        address,
        "GET",
        "/account?account_id=2",
        "text/html",
        Some(cookie),
        "",
    )
    .await;
    assert_eq!(page.status, 200);
    for expected in [
        "Fixture &amp; Customer",
        "https://panel.example.test/sub/selected-synthetic/plain",
        "https://panel.example.test/sub/selected-synthetic/smart-dns.mobileconfig",
        "smart-dns-synthetic.dns.example.com",
        "12=numeric&amp;a=one&amp;z=z&amp;zz=multi&amp;type=ws&amp;encryption=none",
        "/install/bez-package/macos-x64",
        "/install/bez-package/windows-x64",
        "Authorization: Bearer bezmac1.",
        "Bearer bezwin1.",
        "not configured",
        "not assigned",
    ] {
        assert!(
            page.body.contains(expected),
            "missing fixture element: {expected}"
        );
    }
    for absent in [
        "other-synthetic",
        "other-dns",
        "disabled-synthetic",
        "/install/bez-package/macos-arm64",
        "ignore=false",
    ] {
        assert!(
            !page.body.contains(absent),
            "unexpected fixture element: {absent}"
        );
    }
    // Digest of the full HTML from the existing Node accountPage/page on
    // these exact synthetic inputs (ordinary grant clock/nonce injected in
    // its isolated oracle; no production data or code).
    use sha2::{Digest, Sha256};
    assert_eq!(
        hex::encode(Sha256::digest(page.body.as_bytes())),
        NODE_ACCOUNT_DIGEST,
        "full legacy account HTML differs"
    );
    drop(running);
    reader.close().await;
    #[cfg(target_os = "linux")]
    {
        // The installed process opens its own writer and reader. Do not retain
        // the in-process writer connection while those startup checks run.
        actor.close().await;
        installed::qualify(owner, socket, form, admin_session).await;
    }
}
