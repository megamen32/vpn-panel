#![cfg(feature = "subscription-pg-sqlx")]
use bez_panel_server::presentation_admin_detail_services::*;
use serde_json::Value;
#[test]
fn node_sections_byte_exact() {
    let root: Value =
        serde_json::from_str(include_str!("fixtures/admin-detail-services-oracle.json")).unwrap();
    let now = root["now"].as_i64().unwrap();
    for case in root["cases"].as_array().unwrap() {
        let f = &case["fixture"];
        let input = &f["input"];
        let name = case["name"].as_str().unwrap();
        let account = input["user"]["account_id"].as_str().unwrap();
        let d = &input["smartDnsClient"];
        let dns = d.is_object().then(|| DnsView {
            client_id: d["client_id"].as_str().unwrap(),
            enabled: d["enabled"].as_bool().unwrap(),
            mobileconfig: input["smartDnsMobileconfigUrl"].as_str(),
        });
        let rows = input["hwids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| HwidView {
                id: r["id"].as_str().unwrap(),
                hwid: r["hwid"].as_str().unwrap(),
                device_name: r["device_name"].as_str(),
                device_model: r["device_model"].as_str(),
                os_version: r["os_version"].as_str(),
                app_version: r["app_version"].as_str(),
                last_seen_ms: r["last_seen_ms"].as_i64(),
            })
            .collect::<Vec<_>>();
        let h = &input["happInstall"];
        let happ = h.is_object().then(|| HappView {
            install_code: h["install_code"].as_str().unwrap(),
            install_deeplink: f["installDeeplink"].as_str().unwrap(),
            subscription_deeplink: f["subDeeplink"].as_str().unwrap(),
            status: h["status"].as_i64().unwrap() as i32,
            limit: h["install_limit"].as_i64().unwrap() as i32,
            hwids: &rows,
            settings: &h["happ_settings"],
            now_ms: now,
        });
        let expected = &case["expected"];
        assert_eq!(
            dns_section(account, dns).unwrap(),
            expected["dns"].as_str().unwrap(),
            "{name} dns"
        );
        assert_eq!(
            happ_section(account, happ).unwrap(),
            expected["happ"].as_str().unwrap(),
            "{name} happ"
        );
        if let Some(settings) = expected["settings"].as_str() {
            assert_eq!(
                settings_html(&h["happ_settings"]).unwrap(),
                settings,
                "{name} settings"
            );
        }
    }
}
#[test]
fn rejects_untrusted_inline_js_and_route_target() {
    let id = "ab".repeat(24);
    assert!(dns_section(
        "7",
        Some(DnsView {
            client_id: &id,
            enabled: true,
            mobileconfig: Some("https://fixture.invalid/'bad")
        })
    )
    .is_err());
    assert!(dns_section("7/8", None).is_err());
    assert!(dns_section(
        "7",
        Some(DnsView {
            client_id: "bad'",
            enabled: true,
            mobileconfig: None
        })
    )
    .is_err());
    let settings = serde_json::json!({});
    let view = HappView {
        install_code: "x'bad",
        install_deeplink: "happ://install/x/y",
        subscription_deeplink: "",
        status: 10,
        limit: 1,
        hwids: &[],
        settings: &settings,
        now_ms: 0,
    };
    assert!(happ_section("7", Some(view)).is_err());
    let row = HwidView {
        id: "8'",
        hwid: "<text>",
        device_name: None,
        device_model: None,
        os_version: None,
        app_version: None,
        last_seen_ms: Some(0),
    };
    let view = HappView {
        install_code: "ok",
        install_deeplink: "happ://install/x/y",
        subscription_deeplink: "",
        status: 10,
        limit: 1,
        hwids: &[row],
        settings: &settings,
        now_ms: 0,
    };
    assert!(happ_section("7", Some(view)).is_err());
}
