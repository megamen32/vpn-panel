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
