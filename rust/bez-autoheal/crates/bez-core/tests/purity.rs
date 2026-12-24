//! The core decides and never touches the machine. This reads its sources and
//! fails when a decision starts to reach for a file, a clock, the network, the
//! environment, a process or hidden state, because then a journal recorded on
//! one system would no longer replay to the same result on another.

use std::path::{Path, PathBuf};

const CORE: &[&str] = &["bez-core", "bez-domain", "bez-import"];

/// `LazyLock` is allowed: it holds a constant that is computed once.
const FORBIDDEN: &[&str] = &[
    "std::fs",
    "std::io",
    "std::env",
    "std::process",
    "std::thread",
    "std::os",
    "std::time::SystemTime",
    "std::time::Instant",
    "SystemTime",
    "Instant::now",
    "UNIX_EPOCH",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "ToSocketAddrs",
    "tokio",
    "async fn",
    "ring::rand",
    "static mut",
    "thread_local!",
    "OnceLock",
    "Mutex",
    "RwLock",
    "sync::atomic",
    "RefCell",
    "println!",
    "eprintln!",
    "cfg(windows)",
    "cfg(unix)",
    "target_os",
    "unsafe ",
];

fn rust_files(directory: &Path) -> Vec<PathBuf> {
    let mut entries = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    entries.sort();
    entries
        .into_iter()
        .flat_map(|path| match path.is_dir() {
            true => rust_files(&path),
            // `x_tests.rs` is compiled only for the tests of `x.rs`.
            false if path.to_string_lossy().ends_with("_tests.rs") => Vec::new(),
            false if path.extension().is_some_and(|value| value == "rs") => vec![path],
            false => Vec::new(),
        })
        .collect()
}

/// The lines that ship, with their numbers. A test item may read fixtures; it
/// ends at the first line that rustfmt puts back at the left edge.
fn shipped(source: &str) -> Vec<(usize, &str)> {
    source
        .lines()
        .enumerate()
        .scan(false, |testing, (index, line)| {
            let starts = line == "#[cfg(test)]";
            let hidden = *testing || starts;
            let ends = line == "}" || (!line.starts_with([' ', '#', '/']) && line.ends_with(';'));
            *testing = hidden && !ends;
            Some((!hidden).then_some((index + 1, line)))
        })
        .flatten()
        .collect()
}

fn violations(name: &str, source: &str) -> Vec<String> {
    shipped(source)
        .into_iter()
        .filter(|(_, line)| !line.trim_start().starts_with("//"))
        .flat_map(|(number, line)| {
            FORBIDDEN
                .iter()
                .filter(|word| line.contains(**word))
                .map(move |word| format!("{name}:{number}: {word}"))
        })
        .collect()
}

#[test]
fn the_core_never_touches_the_machine() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let files = CORE
        .iter()
        .flat_map(|name| rust_files(&crates.join(name).join("src")))
        .collect::<Vec<_>>();
    assert!(files.len() > 30, "the core sources were not found");
    let found = files
        .iter()
        .flat_map(|path| {
            violations(
                &path.display().to_string(),
                &std::fs::read_to_string(path).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// The core may only depend on crates that are just as pure.
#[test]
fn the_core_depends_on_no_crate_that_acts() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let allowed = [
        "bez-core",
        "bez-domain",
        "bez-import",
        "ring",
        "serde",
        "serde_json",
        "thiserror",
        "base64",
        "yaml-rust2",
    ];
    for name in CORE {
        let manifest = std::fs::read_to_string(crates.join(name).join("Cargo.toml")).unwrap();
        let dependencies = manifest
            .split("[dependencies]")
            .nth(1)
            .unwrap_or_default()
            .split("\n[")
            .next()
            .unwrap_or_default();
        for line in dependencies.lines().filter(|line| line.contains('=')) {
            let dependency = line.split(['.', ' ', '=']).next().unwrap_or_default();
            assert!(
                allowed.contains(&dependency),
                "{name} depends on {dependency}"
            );
        }
    }
}

/// Guards the guard: a check that finds nothing in bad code protects nothing.
#[test]
fn the_check_sees_a_clock_and_ignores_comments_and_tests() {
    assert_eq!(
        violations("a.rs", "// SystemTime\nlet now = SystemTime::now();\n"),
        ["a.rs:2: SystemTime"]
    );
    assert_eq!(
        violations(
            "a.rs",
            "#[cfg(test)]\nmod tests {\n    use std::fs;\n}\nuse std::env;\n"
        ),
        ["a.rs:5: std::env"]
    );
}
