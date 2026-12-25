#![cfg(feature = "subscription-pg-sqlx")]
use bez_panel_server::presentation_admin_detail_support::*;
use serde_json::Value;
fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap()
}
fn date_ok(s: &str) -> bool {
    matches!(s, "2026-01-02T03:04:05.000Z" | "2026-01-02T04:00:00.000Z")
}
#[test]
fn exact_node_support_card() {
    let raw: Value =
        serde_json::from_str(include_str!("fixtures/admin-detail-support-oracle.json")).unwrap();
    for case in raw["cases"].as_array().unwrap() {
        let d = &case["data"];
        let account = field(case, "account");
        let expected = field(case, "expected");
        if !d.is_object() {
            assert_eq!(support_card(account, None, date_ok), expected);
            continue;
        }
        let devices = d["devices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| DeviceRow {
                installation: field(r, "installation"),
                state: &r["state"],
                last_seen_iso: field(r, "last_seen"),
                online: r["online"].as_bool().unwrap(),
            })
            .collect::<Vec<_>>();
        let reports = d["reports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| ReportRow {
                installation: field(r, "installation"),
                checked_at_iso: field(r, "checked_at"),
                strategy: field(r, "strategy"),
                samples: &r["samples"],
            })
            .collect::<Vec<_>>();
        let support = d["support"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| SupportRow {
                installation: field(r, "installation"),
                device_id: field(r, "device_id"),
                state: &r["device_state"],
                available: r["available"].as_bool().unwrap(),
                consent_until_iso: r["consent_until"].as_str(),
                last: r["last_request"].is_object().then(|| {
                    let l = &r["last_request"];
                    LastAction {
                        action: field(l, "action"),
                        result: l["result"].as_str(),
                        expired: l["expired"].as_bool().unwrap(),
                        claimed: l["claimed"].as_bool().unwrap(),
                    }
                }),
            })
            .collect::<Vec<_>>();
        let actual = support_card(
            account,
            Some(Reports {
                devices: &devices,
                reports: &reports,
                support: &support,
            }),
            date_ok,
        );
        assert_eq!(actual, expected, "{}", field(case, "name"));
        if field(case, "name") == "mixed" {
            assert!(actual.contains("1.3 ms"));
            assert!(actual.contains("2.5 Mbps"));
            assert!(!actual.contains("g126 / ep"));
        }
        if account == "+7" {
            assert!(!actual.contains("<form"));
        }
    }
}
