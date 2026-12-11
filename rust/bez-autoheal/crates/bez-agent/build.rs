use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../../..");
    let version_path = root.join("src/bez-version.ts");
    println!("cargo:rerun-if-changed={}", version_path.display());
    println!("cargo:rerun-if-env-changed=BEZ_RELEASE_VERSION");
    println!("cargo:rerun-if-env-changed=BEZ_SOURCE_COMMIT");
    let version = env::var("BEZ_RELEASE_VERSION").unwrap_or_else(|_| {
        let source = fs::read_to_string(&version_path).expect("canonical Bez version is readable");
        let line = source
            .lines()
            .find(|line| line.contains("BEZ_CLIENT_VERSION"))
            .expect("canonical Bez version exists");
        let value = line.split('=').nth(1).expect("version assignment").trim();
        value
            .trim_matches(|c: char| c == ';' || c == '"' || c == '\'' || c.is_whitespace())
            .to_owned()
    });
    assert!(
        version.split('.').count() == 3
            && version
                .split('.')
                .all(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())),
        "invalid release version"
    );
    let commit = env::var("BEZ_SOURCE_COMMIT").unwrap_or_else(|_| {
        let output = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&root)
            .output()
            .expect("git source receipt");
        assert!(
            output.status.success(),
            "source commit is required for native build"
        );
        String::from_utf8(output.stdout)
            .expect("git source receipt")
            .trim()
            .to_owned()
    });
    assert!(
        commit.len() == 40 && commit.bytes().all(|v| v.is_ascii_hexdigit()),
        "invalid source commit"
    );
    println!("cargo:rustc-env=BEZ_RELEASE_VERSION={version}");
    println!("cargo:rustc-env=BEZ_SOURCE_COMMIT={commit}");
    // Git HEAD changes are not Cargo source changes. Build recipes also pass
    // BEZ_SOURCE_COMMIT, so immutable release builds always refresh this value.
    println!(
        "cargo:rerun-if-changed={}",
        root.join(".git/HEAD").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        root.join(".git/refs/heads/main").display()
    );
}
