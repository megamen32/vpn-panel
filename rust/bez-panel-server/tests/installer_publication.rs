#![cfg(feature = "native-install-grants")]

use bez_panel_server::installer_publication::ApprovedInstallerDirectory;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const VERSION: &str = "1.4.4";
const DATA: &[u8] = b"synthetic published installer\n";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let clock = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "bezvpn-installer-test-{}-{clock}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join(VERSION)).unwrap();
        Self(root)
    }

    fn write(&self, platform: &str) -> (PathBuf, Value) {
        let extension = if platform.starts_with("macos") {
            "pkg"
        } else {
            "exe"
        };
        let file = format!("Bez-{VERSION}-{platform}.{extension}");
        let directory = self.0.join(VERSION);
        let receipt = directory.join(format!("{file}.json"));
        let metadata = json!({
            "schema": "bez.desktop.installer.v1",
            "version": VERSION,
            "platform": platform,
            "file": file,
            "size": DATA.len(),
            "sourceCommit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sha256": hex::encode(Sha256::digest(DATA)),
        });
        fs::write(directory.join(file), DATA).unwrap();
        fs::write(&receipt, serde_json::to_vec(&metadata).unwrap()).unwrap();
        (receipt, metadata)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn existing_ordinary_publication_rules_per_platform() {
    let fixture = Fixture::new();
    let adapter = ApprovedInstallerDirectory::new(&fixture.0, VERSION).unwrap();
    let (meta_path, good) = fixture.write("macos-arm64");
    fixture.write("windows-x64");
    let ready = adapter.read();
    assert!(ready.macos_arm64 && ready.windows_x64);
    assert!(!ready.macos_x64 && !ready.windows_arm64);
    for (field, changed) in [
        ("platform", json!("macos-x64")),
        ("schema", json!("different")),
        ("version", json!("1.4.3")),
        ("file", json!("other.pkg")),
        ("size", json!(1)),
        ("sourceCommit", json!("missing")),
        ("sha256", json!("missing")),
    ] {
        let mut broken = good.clone();
        broken[field] = changed;
        fs::write(&meta_path, serde_json::to_vec(&broken).unwrap()).unwrap();
        let states = adapter.read();
        assert!(!states.macos_arm64, "{field}");
        assert!(states.windows_x64, "{field}");
    }
    fs::write(&meta_path, vec![b' '; 8193]).unwrap();
    assert!(!adapter.read().macos_arm64);
    fs::remove_file(meta_path).unwrap();
    assert!(!adapter.read().macos_arm64);
}

#[test]
fn rejects_unapproved_path_shapes_without_reading_files() {
    let fixture = Fixture::new();
    assert!(ApprovedInstallerDirectory::new(&fixture.0, "..").is_none());
    assert!(ApprovedInstallerDirectory::new(&fixture.0, "nested/version").is_none());
    assert!(
        ApprovedInstallerDirectory::new(PathBuf::from("relative").as_path(), VERSION).is_none()
    );
}
