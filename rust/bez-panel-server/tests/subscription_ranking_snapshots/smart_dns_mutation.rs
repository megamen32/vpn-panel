#![cfg(feature = "native-login-runtime")]
use super::fixture_connection;
use bez_panel_server::smart_dns_client_mutation::{client_id, FixtureWriter, Mutation, Outcome};

#[test]
fn exact_client_id_is_lower_hex_of_24_bytes() {
    let mut bytes = [0u8; 24];
    bytes[0] = 255;
    bytes[1] = 0x4a;
    assert_eq!(
        client_id(&bytes),
        "ff4a00000000000000000000000000000000000000000000"
    );
}

#[tokio::test]
#[ignore = "requires disposable Unix PostgreSQL fixture"]
async fn actual_scoped_smart_dns_mutations_do_not_read_client_secret() {
    let pool = fixture_connection("rank_fixture_dns_writer", "off").await;
    assert_eq!(
        sqlx::query_scalar::<_, bool>(
            "select has_column_privilege('smart_dns_clients','client_id','SELECT')"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        false
    );
    assert_eq!(
        sqlx::query_scalar::<_, bool>(
            "select has_any_column_privilege('subscription_tokens','SELECT,INSERT,UPDATE')"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        false
    );
    let writer = FixtureWriter::admit(pool.clone()).await.unwrap();
    let observer = fixture_connection("rank_fixture_http", "off").await;
    async fn row(pool: &sqlx::PgPool, id: i64) -> Option<(String, bool, bool, bool)> {
        sqlx::query_as("select client_id,enabled,created_at='2000-01-01 UTC'::timestamptz,updated_at>'2000-01-01 UTC'::timestamptz from smart_dns_clients where account_id=$1")
        .bind(id).fetch_optional(pool).await.unwrap()
    }
    let old = row(&observer, 93001).await.unwrap();
    let disabled = writer.apply(93001, Mutation::Toggle(false)).await.unwrap();
    let toggled = row(&observer, 93001).await.unwrap();
    let missing = writer.apply(93002, Mutation::Toggle(true)).await.unwrap();
    let admin = writer
        .apply(93003, Mutation::Generate([0x41; 24]))
        .await
        .unwrap();
    let no_client = writer
        .apply(93004, Mutation::Generate([0x41; 24]))
        .await
        .unwrap();
    assert!(row(&observer, 93003).await.is_none());
    assert!(row(&observer, 93004).await.is_none());
    assert_eq!(
        writer
            .apply(93001, Mutation::Generate([0x42; 24]))
            .await
            .unwrap(),
        Outcome::Updated
    );
    let rotated = row(&observer, 93001).await.unwrap();
    assert_eq!(
        writer
            .apply(93002, Mutation::Generate([0x43; 24]))
            .await
            .unwrap(),
        Outcome::Updated
    );
    let created = row(&observer, 93002).await.unwrap();
    assert_eq!(
        writer.apply(93002, Mutation::Toggle(false)).await.unwrap(),
        Outcome::Updated
    );
    let paused = row(&observer, 93002).await.unwrap();
    let valid_hex = |value: &str| {
        value.len() == 48
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let observed = serde_json::json!({
        "disabledUserStillEligible":disabled==Outcome::Updated,
        "adminDenied":admin==Outcome::MissingUser,
        "missingVpnClientDenied":no_client==Outcome::MissingUser,
        "togglePreservesId":toggled.0==old.0,
        "toggleDisables":!toggled.1,
        "missingDnsClient":missing==Outcome::MissingClient,
        "rotateChangesId":rotated.0!=old.0,
        "rotatePreservesCreatedAt":rotated.2==old.2,
        "rotateEnables":rotated.1,
        "rotate48LowerHex":valid_hex(&rotated.0),
        "createEnables":created.1,
        "create48LowerHex":valid_hex(&created.0),
        "secondTogglePreservesId":paused.0==created.0,
        "secondToggleDisables":!paused.1,
    });
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../fixtures/subscription-ranking/smart-dns-mutation-legacy.json"
    ))
    .unwrap();
    assert_eq!(observed, expected);
    assert_eq!(toggled, ("fixture-dns-old".into(), false, true, true));
    assert_eq!(rotated, ("42".repeat(24), true, true, true));
    assert_eq!(created, ("43".repeat(24), true, false, true));
    assert_eq!(paused, ("43".repeat(24), false, false, true));
    // A conflicting candidate ID must fail atomically, no change to old row.
    assert!(writer
        .apply(93002, Mutation::Generate([0x42; 24]))
        .await
        .is_err());
    assert_eq!(
        row(&observer, 93002).await,
        Some(("43".repeat(24), false, false, true))
    );
    assert!(FixtureWriter::admit(observer.clone()).await.is_err());
    pool.close().await;
    observer.close().await;
}
