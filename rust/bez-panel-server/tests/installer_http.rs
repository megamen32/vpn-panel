use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    process::{Command, Stdio},
};

#[test]
fn public_package_is_bound_to_its_receipt() {
    let root = std::env::temp_dir().join(format!("bez-http-{}", std::process::id()));
    let dir = root.join("1.4.0");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&dir).unwrap();
    let file = dir.join("Bez-1.4.0-macos-x64.pkg");
    fs::write(&file, b"abc").unwrap();
    fs::write(file.with_extension("pkg.json"), r#"{"schema":"bez.desktop.installer.v1","platform":"macos-x64","version":"1.4.0","file":"Bez-1.4.0-macos-x64.pkg","sourceCommit":"1234567890123456789012345678901234567890","size":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}"#).unwrap();
    let mut server = Command::new(env!("CARGO_BIN_EXE_bez-panel-server"))
        .arg(&root)
        .args(["0", "https://vpn.example"])
        .env("BEZ_DESKTOP_INSTALLERS_DIR", &root)
        .env("BEZ_CLIENT_VERSION", "1.4.0")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let addr = BufReader::new(server.stdout.take().unwrap())
        .lines()
        .next()
        .unwrap()
        .unwrap();
    let get = |path: &str| {
        let mut conn = TcpStream::connect(&addr).unwrap();
        write!(conn, "GET /install/bez-package/{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
        let mut text = String::new();
        conn.read_to_string(&mut text).unwrap();
        text
    };
    let valid = get("macos-x64");
    fs::write(&file, b"bad").unwrap();
    let changed = get("macos-x64");
    let invalid = get("freebsd-x64");
    server.kill().unwrap();
    server.wait().unwrap();
    fs::remove_dir_all(root).unwrap();
    assert!(valid.starts_with("HTTP/1.1 200"), "{valid}");
    assert!(valid.contains("attachment; filename=\"Bez-1.4.0-macos-x64.pkg\""));
    assert!(valid.contains("private, no-store") && valid.ends_with("\r\n\r\nabc"));
    assert!(changed.starts_with("HTTP/1.1 404") && !changed.contains("bad"));
    assert!(invalid.starts_with("HTTP/1.1 404") && invalid.ends_with("Unknown platform"));
}

#[test]
fn public_1_5_package_selects_all_six_platforms() {
    use sha2::{Digest, Sha256};

    // Literal expected release names, independent of the production filename helper.
    let cases = [
        ("macos-arm64", "BezVPN-1.5.0-macos-arm64.pkg"),
        ("macos-x64", "BezVPN-1.5.0-macos-x64.pkg"),
        ("windows-x64", "BezVPN-1.5.0-windows-x64.exe"),
        ("windows-arm64", "BezVPN-1.5.0-windows-arm64.exe"),
        ("linux-x64", "BezVPN-1.5.0-linux-x64.tar.gz"),
        ("linux-arm64", "BezVPN-1.5.0-linux-arm64.tar.gz"),
    ];
    let root = std::env::temp_dir().join(format!(
        "bez-http-1-5-all-platforms-{}",
        std::process::id()
    ));
    let dir = root.join("1.5.0");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&dir).unwrap();
    let receipt = |platform: &str, name: &str, payload: &[u8]| {
        serde_json::json!({
            "schema": "bez.desktop.installer.v1",
            "platform": platform,
            "version": "1.5.0",
            "file": name,
            "sourceCommit": "1234567890123456789012345678901234567890",
            "size": payload.len(),
            "sha256": format!("{:x}", Sha256::digest(payload)),
        })
        .to_string()
    };
    for (platform, name) in cases {
        let payload = platform.as_bytes();
        fs::write(dir.join(name), payload).unwrap();
        fs::write(
            dir.join(format!("{name}.json")),
            receipt(platform, name, payload),
        )
        .unwrap();
    }

    let mut server = Command::new(env!("CARGO_BIN_EXE_bez-panel-server"))
        .arg(&root)
        .args(["0", "https://vpn.example"])
        .env("BEZ_DESKTOP_INSTALLERS_DIR", &root)
        .env("BEZ_CLIENT_VERSION", "1.5.0")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let addr = BufReader::new(server.stdout.take().unwrap())
        .lines()
        .next()
        .unwrap()
        .unwrap();
    let get = |platform: &str| {
        let mut conn = TcpStream::connect(&addr).unwrap();
        write!(
            conn,
            "GET /install/bez-package/{platform} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut text = String::new();
        conn.read_to_string(&mut text).unwrap();
        text
    };

    let mut results = Vec::new();
    for (platform, name) in cases {
        let payload = platform.as_bytes();
        let file = dir.join(name);
        let valid = get(platform);
        // A same-size change must not be accepted by a stale receipt.
        fs::write(&file, vec![b'!'; payload.len()]).unwrap();
        let changed = get(platform);
        fs::write(&file, payload).unwrap();
        // Even when bytes and checksum match, the receipt must name this platform.
        let wrong_platform = if platform == "linux-arm64" {
            "linux-x64"
        } else {
            "linux-arm64"
        };
        fs::write(
            dir.join(format!("{name}.json")),
            receipt(wrong_platform, name, payload),
        )
        .unwrap();
        let mismatched = get(platform);
        results.push((platform, name, valid, changed, mismatched));
    }
    let invalid = get("freebsd-x64");
    server.kill().unwrap();
    server.wait().unwrap();
    fs::remove_dir_all(root).unwrap();

    for (platform, name, valid, changed, mismatched) in results {
        assert!(valid.starts_with("HTTP/1.1 200"), "{platform}: {valid}");
        assert!(valid.contains(&format!("attachment; filename=\"{name}\"")));
        assert!(valid.contains("private, no-store"));
        assert_eq!(valid.split_once("\r\n\r\n").unwrap().1, platform);
        for rejected in [changed, mismatched] {
            assert!(
                rejected.starts_with("HTTP/1.1 404")
                    && rejected.ends_with("Installer not published for this version"),
                "{platform}: {rejected}"
            );
        }
    }
    assert!(invalid.starts_with("HTTP/1.1 404") && invalid.ends_with("Unknown platform"));
}
