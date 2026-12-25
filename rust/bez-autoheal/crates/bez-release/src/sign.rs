//! Makes the signed list of files of a version. The secret key stays in a file
//! that only the person who releases can read; it is never printed.
//!
//!   bez-release-sign key FILE            makes a new key, prints its public half
//!   bez-release-sign public FILE         prints the public half
//!   bez-release-sign pack KEY VERSION COMMIT PLATFORM FOLDER OUT
//!     FOLDER holds the programs, the engine and sing-box under their own names
//!   bez-release-sign check PLATFORM FOLDER
//!     reads a finished folder the way an installed client does
use bez_platform::policy::release::{file_name, parts, Part, Release, PLATFORMS, SCHEMA};
use bez_platform::release_files::{complete, hash, read, trusted_names, LIST, SIGNATURE};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat()
}
/// A new file that nobody else can read, and never one that is there already:
/// losing a key means that no installed client takes an update any more.
fn new_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    Ok(file.sync_all()?)
}
fn key(path: &str) -> Result<Ed25519KeyPair> {
    Ed25519KeyPair::from_pkcs8(&fs::read(path)?)
        .map_err(|_| format!("{path}: это не ключ для подписи").into())
}
fn new_key(path: &str) -> Result<String> {
    let secret = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "нет источника случайных чисел")?;
    new_secret(Path::new(path), secret.as_ref())?;
    public(path)
}
fn public(path: &str) -> Result<String> {
    Ok(hex(key(path)?.public_key().as_ref()))
}
/// Lays the files out as they are published: by their sums, so that a file that
/// has not changed since the last version is the same file.
fn pack(
    secret: &str,
    version: &str,
    commit: &str,
    platform: &str,
    from: &Path,
    out: &Path,
) -> Result<String> {
    let secret = key(secret)?;
    let measured = parts(platform)
        .map(|part| {
            let (bytes, sha256) = hash(&from.join(file_name(platform, part)))?;
            Ok((part.to_owned(), Part { sha256, bytes }))
        })
        .collect::<std::result::Result<_, String>>()?;
    let release = Release {
        schema: SCHEMA.into(),
        version: version.into(),
        commit: commit.into(),
        platform: platform.into(),
        parts: measured,
    };
    let list = serde_json::to_vec_pretty(&release)?;
    Release::read(&list, platform)?;
    let signature = hex(secret.sign(&list).as_ref());
    let own = secret.public_key().as_ref().to_vec();
    read(&list, &signature, &[own], platform)?;
    let files = out.join("files");
    let folder = out.join(platform);
    fs::create_dir_all(&files)?;
    fs::create_dir_all(&folder)?;
    for (name, part) in &release.parts {
        let to = files.join(&part.sha256);
        if !to.is_file() {
            fs::copy(from.join(file_name(platform, name)), &to)?;
        }
    }
    fs::write(folder.join(LIST), &list)?;
    fs::write(folder.join(SIGNATURE), format!("{signature}\n"))?;
    Ok(format!(
        "{platform}: {version}, файлов {}",
        release.parts.len()
    ))
}
fn check(platform: &str, folder: &Path) -> Result<String> {
    let release = bez_platform::release_files::list(folder, platform)?;
    complete(&release, folder)?;
    Ok(format!("{platform}: {} подписана верно", release.version))
}

fn run(words: &[&str]) -> Result<String> {
    match words {
        ["key", file] => new_key(file),
        ["public", file] => public(file),
        ["trusted"] => Ok(trusted_names().join("\n")),
        ["pack", secret, version, commit, platform, from, out] if PLATFORMS.contains(platform) => {
            pack(secret, version, commit, platform, Path::new(from), Path::new(out))
        }
        ["check", platform, folder] => check(platform, Path::new(folder)),
        _ => Err("bez-release-sign key FILE | public FILE | trusted | pack KEY VERSION COMMIT PLATFORM FOLDER OUT | check PLATFORM FOLDER".into()),
    }
}
fn main() -> ExitCode {
    let words = std::env::args().skip(1).collect::<Vec<_>>();
    let words = words.iter().map(String::as_str).collect::<Vec<_>>();
    match run(&words) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
