#![cfg(feature = "native-install-grants")]

use bez_panel_server::install_grant::{issue, parse, Platform, TTL_SECONDS};

const NOW: u64 = 1_797_770_000;
const KEY: &str = "synthetic-account-key";

#[test]
fn ordinary_install_grants_match_the_legacy_node_oracle() {
    let fixtures = include_str!("install_grant_node_fixture.txt");
    for (platform, expected) in [Platform::Macos, Platform::Windows]
        .into_iter()
        .zip(fixtures.lines())
    {
        let issued = issue(platform, "42", KEY, NOW, TTL_SECONDS, [42; 16]).unwrap();
        assert_eq!(issued, expected);
        let parsed = parse(platform, &issued, NOW).unwrap();
        assert_eq!(parsed.account_id(), "42");
        assert!(parsed.verify(KEY));
        assert!(parse(platform, &issued, NOW + TTL_SECONDS - 1).is_some());
        assert!(parse(platform, &issued, NOW + TTL_SECONDS).is_none());
    }
    assert!(parse(Platform::Windows, fixtures.lines().next().unwrap(), NOW).is_none());
}

#[test]
fn unsupported_issuer_inputs_preserve_existing_boundaries() {
    for account_id in ["0", "042", "9223372036854775808", "42\n"] {
        assert!(issue(Platform::Macos, account_id, KEY, NOW, 1, [42; 16]).is_none());
    }
    for (key, now, ttl) in [
        ("", NOW, 1),
        (KEY, NOW, 0),
        (KEY, NOW, TTL_SECONDS + 1),
        (KEY, 9_999_999_999, 1),
    ] {
        assert!(issue(Platform::Macos, "42", key, now, ttl, [42; 16]).is_none());
    }
}
