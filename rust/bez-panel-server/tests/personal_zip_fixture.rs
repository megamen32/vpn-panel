#![cfg(all(
    target_os = "linux",
    feature = "native-login-runtime",
    feature = "native-install-grants"
))]
use bez_panel_server::{
    install_grant::{issue, Platform},
    personal_zip_fixture::{
        admit_personal_zip, personal_filename, prepare_personal_zip, ZipCapacity, ZipDeny,
        ZipFilenamePort,
    },
    session_admission::{Role, SessionPrincipal},
};
use serde_json::Value;
use std::{
    fs,
    io::{Cursor, Read},
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
const ORIGIN: &str = "https://panel.example.test";
fn caller(id: &str, role: Role) -> SessionPrincipal {
    SessionPrincipal {
        account_id: id.into(),
        role,
    }
}
#[test]
fn exact_node_utf16_filenames_and_authority_order() {
    let cases: Value =
        serde_json::from_str(include_str!("fixtures/personal-zip/legacy-oracle.json")).unwrap();
    for c in cases.as_array().unwrap() {
        assert_eq!(
            personal_filename(
                c["login"].as_str().unwrap(),
                c["platform"].as_str().unwrap()
            )
            .unwrap(),
            c["filename"].as_str().unwrap()
        );
    }
    let user = caller("42", Role::User);
    let admin = caller("99", Role::Admin);
    assert_eq!(
        admit_personal_zip("unknown", None, ORIGIN, None, "self").unwrap_err(),
        ZipDeny::UnknownPlatform
    );
    assert_eq!(
        admit_personal_zip(
            "windows-x64",
            Some("https://evil.test"),
            ORIGIN,
            None,
            "self"
        )
        .unwrap_err(),
        ZipDeny::OriginRejected
    );
    assert_eq!(
        admit_personal_zip("windows-x64", Some(ORIGIN), ORIGIN, None, "self").unwrap_err(),
        ZipDeny::SignInFirst
    );
    for id in ["0", "01", "43", "1e2", "12345678901234567890"] {
        assert_eq!(
            admit_personal_zip("windows-x64", Some(ORIGIN), ORIGIN, Some(&user), id).unwrap_err(),
            ZipDeny::AccessDenied
        );
    }
    assert_eq!(
        admit_personal_zip("windows-x64", Some(ORIGIN), ORIGIN, Some(&user), "self")
            .unwrap()
            .account_id(),
        "42"
    );
    assert_eq!(
        admit_personal_zip("macos-arm64", Some(ORIGIN), ORIGIN, Some(&admin), "42")
            .unwrap()
            .account_id(),
        "42"
    );
}
#[derive(Default)]
struct FixtureNames {
    calls: AtomicUsize,
}
impl ZipFilenamePort for FixtureNames {
    fn eligible_login(&self, id: &str) -> Option<String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        (id == "42").then(|| "fixture😀/login".into())
    }
}
struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "bezvpn-personal-zip-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn real_stored_archive_matches_legacy_entry_bytes_and_cleans_scratch() {
    let lab = Lab::new();
    let scratch = lab.0.join("scratch");
    fs::DirBuilder::new().mode(0o700).create(&scratch).unwrap();
    let names = FixtureNames::default();
    let capacity = ZipCapacity::default();
    let user = caller("42", Role::User);
    let admin = caller("99", Role::Admin);
    let unavailable =
        admit_personal_zip("windows-x64", Some(ORIGIN), ORIGIN, Some(&admin), "43").unwrap();
    assert!(matches!(
        prepare_personal_zip(
            &capacity,
            &names,
            &unavailable,
            "1.4.4",
            "synthetic",
            &scratch,
            [1; 16],
            Cursor::new(b"abc"),
            3
        ),
        Err(ZipDeny::MissingLogin)
    ));
    let one = capacity.try_acquire().unwrap();
    let two = capacity.try_acquire().unwrap();
    assert!(capacity.try_acquire().is_none());
    let calls_before = names.calls.load(Ordering::Relaxed);
    let valid =
        admit_personal_zip("windows-x64", Some(ORIGIN), ORIGIN, Some(&user), "self").unwrap();
    assert!(matches!(
        prepare_personal_zip(
            &capacity,
            &names,
            &valid,
            "1.4.4",
            "synthetic",
            &scratch,
            [2; 16],
            Cursor::new(b"abc"),
            3
        ),
        Err(ZipDeny::Busy)
    ));
    assert_eq!(names.calls.load(Ordering::Relaxed), calls_before);
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    drop(one);
    assert!(capacity.try_acquire().is_some());
    drop(two);
    let installer: Vec<u8> = (0..=255).cycle().take(131_077).map(|v| v as u8).collect();
    for (i, p) in ["macos-arm64", "macos-x64", "windows-x64", "windows-arm64"]
        .into_iter()
        .enumerate()
    {
        let target = admit_personal_zip(p, Some(ORIGIN), ORIGIN, Some(&user), "self").unwrap();
        let grant = issue(
            if p.starts_with("macos") {
                Platform::Macos
            } else {
                Platform::Windows
            },
            "42",
            "synthetic-fixture-token",
            1770000000,
            60,
            [7; 16],
        )
        .unwrap();
        let bytes = installer.clone();
        let mut archive = prepare_personal_zip(
            &capacity,
            &names,
            &target,
            "1.4.4",
            &grant,
            &scratch,
            [i as u8; 16],
            Cursor::new(bytes),
            installer.len() as u64,
        )
        .unwrap();
        assert_eq!(archive.filename(), format!("Bez-fixture___login-{p}.zip"));
        let mut zipped = Vec::new();
        archive.reader().read_to_end(&mut zipped).unwrap();
        let native = lab.0.join(format!("{i}-native.zip"));
        fs::write(&native, zipped).unwrap();
        let generic = lab.0.join("generic.bin");
        fs::write(&generic, &installer).unwrap();
        let code = r#"const fs=require('fs');const path=require('path');const {execFileSync}=require('child_process');
    const [root,platform,grant,index]=process.argv.slice(1);const name='Bez-1.4.4-'+platform+(platform.startsWith('macos')?'.pkg':'.exe');
    const activation=platform.startsWith('macos')?'Activate.bezactivation':'activation.bezactivation';
    fs.copyFileSync(path.join(root,'generic.bin'),path.join(root,name));fs.writeFileSync(path.join(root,activation),JSON.stringify({platform,version:'1.4.4',grant})+'\n',{mode:0o600});
    execFileSync('zip',['-q','-0','-j',path.join(root,index+'-node.zip'),path.join(root,name),path.join(root,activation)]);"#;
        assert!(Command::new("node")
            .args([
                "-e",
                code,
                lab.0.to_str().unwrap(),
                p,
                &grant,
                &i.to_string()
            ])
            .status()
            .unwrap()
            .success());
        let oracle = lab.0.join(format!("{i}-node.zip"));
        let compare = r#"import sys,zipfile
with zipfile.ZipFile(sys.argv[1]) as a, zipfile.ZipFile(sys.argv[2]) as b:
 assert a.namelist()==b.namelist()
 assert a.testzip() is None and b.testzip() is None
 for name in a.namelist():
  assert a.getinfo(name).compress_type==b.getinfo(name).compress_type==zipfile.ZIP_STORED
  assert a.read(name)==b.read(name)
"#;
        assert!(Command::new("python3")
            .arg("-c")
            .arg(compare)
            .arg(&native)
            .arg(&oracle)
            .status()
            .unwrap()
            .success());
        drop(archive);
        assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    }
    let target =
        admit_personal_zip("windows-x64", Some(ORIGIN), ORIGIN, Some(&user), "self").unwrap();
    assert!(matches!(
        prepare_personal_zip(
            &capacity,
            &names,
            &target,
            "1.4.4",
            "synthetic",
            &scratch,
            [9; 16],
            Cursor::new(b"too short"),
            99
        ),
        Err(ZipDeny::ArchiveUnavailable)
    ));
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    assert!(matches!(
        prepare_personal_zip(
            &capacity,
            &names,
            &target,
            "1.4.4",
            "synthetic",
            &scratch,
            [9; 16],
            Cursor::new(b"longer"),
            1
        ),
        Err(ZipDeny::ArchiveUnavailable)
    ));
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    assert!(matches!(
        prepare_personal_zip(
            &capacity,
            &names,
            &target,
            "1.4.4",
            "synthetic",
            &scratch,
            [9; 16],
            Cursor::new(b""),
            u64::MAX
        ),
        Err(ZipDeny::ArchiveUnavailable)
    ));
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    assert!(capacity.try_acquire().is_some());
}
