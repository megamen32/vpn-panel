use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use bez_panel_server::{
    presentation::{
        smart_dns_page_sections, SmartDnsDraft, SmartDnsNotices, SmartDnsPageSectionsInput,
    },
    smart_dns_geo_catalog::{inspect_geo_catalog, GeoCatalogError},
};
use serde_json::json;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("bez-geo-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const AT: &str = "2026-01-03T22:04:05.001Z";

#[tokio::test]
async fn metadata_feeds_the_existing_native_geo_section() {
    let dir = Fixture::new();
    fs::create_dir(dir.0.join("geosite.dat")).unwrap(); // visible entry but not an asset
    fs::File::create(dir.0.join("geoip.dat"))
        .unwrap()
        .set_len(1280)
        .unwrap();
    fs::write(dir.0.join("README <fixture>"), "no content is needed").unwrap();
    let catalog = inspect_geo_catalog(
        &dir.0,
        &[
            "geoip:Private",
            "geoip:EU",
            "geosite:Z_1",
            "domain:ignored.test",
            "geosite:no spaces",
        ],
        AT,
    )
    .await
    .unwrap();
    let value = catalog.to_json();
    let name = dir.0.to_str().unwrap();
    assert_eq!(
        value,
        json!({
            "directory": name, "generatedAt": AT,
            "availableFiles": ["README <fixture>", "geoip.dat", "geosite.dat"],
            "assets": [
                {"kind":"geoip","file":"geoip.dat","path":format!("{name}/geoip.dat"),"exists":true,"bytes":1280,
                 "size":"1.3 KiB","tags":["eu","private","ru"],"usedTags":["eu","private","ru"]},
                {"kind":"geosite","file":"geosite.dat","path":format!("{name}/geosite.dat"),"exists":false,"bytes":0,
                 "size":"not found","tags":["category-ru","ru-inside","z_1"],"usedTags":["category-ru","ru-inside","z_1"]}
            ]
        })
    );
    let page = smart_dns_page_sections(SmartDnsPageSectionsInput {
        draft: SmartDnsDraft::Absent,
        delivery: None,
        check: None,
        revision: None,
        smart_edge: None,
        restricted: bez_panel_server::presentation::SmartDnsRestricted {
            view: None,
            status_error: None,
            now_ms: 0,
            generated_ms: None,
        },
        rules_editor: None,
        geo_catalog: Some(&value),
        notices: SmartDnsNotices {
            route_error: None,
            edge_message: None,
            edge_error: None,
        },
    })
    .unwrap();
    assert!(page.geo_catalog.contains("1.3 KiB"));
    assert!(page.geo_catalog.contains("README &lt;fixture&gt;"));
    assert!(page.geo_catalog.contains("category-ru"));
    assert!(!page.geo_catalog.contains("no content is needed"));
}

#[tokio::test]
async fn absence_and_unreadable_directory_are_missing_not_empty_present_files() {
    let dir = Fixture::new();
    let absent = dir.0.join("missing");
    fs::write(dir.0.join("regular"), b"not a directory").unwrap();
    for path in [absent, dir.0.join("regular")] {
        let value = inspect_geo_catalog(&path, &[], AT).await.unwrap().to_json();
        assert_eq!(value["availableFiles"], json!([]));
        assert_eq!(value["assets"].as_array().unwrap().len(), 2);
        for asset in value["assets"].as_array().unwrap() {
            assert_eq!(asset["exists"], false);
            assert_eq!(asset["size"], "not found");
        }
    }
    assert!(matches!(
        inspect_geo_catalog(PathBuf::from("relative").as_path(), &[], AT).await,
        Err(GeoCatalogError::InvalidDirectory)
    ));
}
