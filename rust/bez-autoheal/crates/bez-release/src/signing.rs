//! Keys, and the signed list of the files of a version.
use bez_platform::policy::release::{file_name, parts, Part, Release, MAC_PACKAGE, SCHEMA};
use bez_platform::release_files::{complete, hash, published, read, LIST, SIGNATURE, TEST_BUILD};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::fs;
use std::io::Write;
use std::path::Path;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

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
pub fn key(path: &str) -> Result<Ed25519KeyPair> {
    Ed25519KeyPair::from_pkcs8(&fs::read(path)?)
        .map_err(|_| format!("{path}: это не ключ для подписи").into())
}
pub fn new_key(path: &str) -> Result<String> {
    let secret = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "нет источника случайных чисел")?;
    new_secret(Path::new(path), secret.as_ref())?;
    public(path)
}
pub fn public(path: &str) -> Result<String> {
    Ok(hex(key(path)?.public_key().as_ref()))
}
/// The programs that check signatures by themselves.
const CHECKING: [&str; 2] = ["bez", "bez-native-xray"];

fn contains(bytes: &[u8], text: &str) -> bool {
    bytes
        .windows(text.len())
        .any(|part| part == text.as_bytes())
}
/// A client that does not trust the key of its own version never takes another
/// one: every person would have to download it again.
fn for_people(program: &[u8], key: &str) -> std::result::Result<(), &'static str> {
    if contains(program, TEST_BUILD) {
        Err("это сборка для проверки, она доверяет чужому ключу")
    } else if !contains(program, key) {
        Err("она не знает ключа, которым подписана, и больше не обновится")
    } else {
        Ok(())
    }
}
pub fn all_for_people(key: &str, platform: &str, from: &Path) -> Result<()> {
    if !published().iter().any(|known| known == key) {
        return Err("этого ключа нет в assets/release-keys.txt".into());
    }
    CHECKING.into_iter().try_for_each(|name| {
        let file = file_name(platform, name);
        for_people(&fs::read(from.join(&file))?, key)
            .map_err(|reason| format!("{file} не для выпуска: {reason}").into())
    })
}
/// Lays the files out as they are published: by their sums, so that a file that
/// has not changed since the last version is the same file. `package` is the
/// installer that a Mac client before 1.5.0 opens.
pub fn pack(
    secret: &str,
    version: &str,
    commit: &str,
    platform: &str,
    from: &Path,
    out: &Path,
    package: Option<&Path>,
) -> Result<String> {
    let secret = key(secret)?;
    let lying = parts(platform)
        .map(|part| (part, from.join(file_name(platform, part))))
        .chain(package.map(|package| (MAC_PACKAGE, package.to_owned())))
        .collect::<Vec<_>>();
    let measured = lying
        .iter()
        .map(|(part, file)| {
            let (bytes, sha256) = hash(file)?;
            Ok(((*part).to_owned(), Part { sha256, bytes }))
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
    for (name, file) in &lying {
        let to = files.join(&release.parts[*name].sha256);
        if !to.is_file() {
            fs::copy(file, &to)?;
        }
    }
    fs::write(folder.join(LIST), &list)?;
    fs::write(folder.join(SIGNATURE), format!("{signature}\n"))?;
    Ok(format!(
        "{platform}: {version}, файлов {}",
        release.parts.len()
    ))
}
pub fn check(platform: &str, folder: &Path) -> Result<String> {
    let release = bez_platform::release_files::list(folder, platform)?;
    complete(&release, folder)?;
    Ok(format!("{platform}: {} подписана верно", release.version))
}

#[cfg(test)]
mod tests {
    // Protects: no version is published that its own clients cannot replace.
    use super::*;

    #[test]
    fn only_a_build_with_the_right_key_is_for_people() {
        let key = "ab".repeat(32);
        let program = |inside: &str| format!("code {inside} code").into_bytes();
        assert!(for_people(&program(&key), &key).is_ok());
        assert!(for_people(&program("no key"), &key).is_err());
        assert!(for_people(&program(&format!("{key} {TEST_BUILD}")), &key).is_err());
        assert!(all_for_people(&key, "linux-x64", Path::new("/nowhere")).is_err());
    }

    // Protects: a Mac client before 1.5.0 gets the very installer that we signed,
    // and the list stays readable for clients that do not need it.
    #[test]
    fn the_package_of_a_mac_is_signed_with_its_version() {
        let folder = std::env::temp_dir().join(format!("bezvpn-package-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        let (from, out) = (folder.join("from"), folder.join("out"));
        fs::create_dir_all(&from).unwrap();
        for part in parts("macos-arm64") {
            fs::write(from.join(file_name("macos-arm64", part)), part).unwrap();
        }
        let package = folder.join("BezVPN.pkg");
        fs::write(&package, "installer").unwrap();
        let secret = folder.join("key");
        let secret = secret.to_str().unwrap();
        let known = new_key(secret).unwrap();
        let commit = "a".repeat(40);
        let packed = |package| {
            pack(
                secret,
                "1.5.0",
                &commit,
                "macos-arm64",
                &from,
                &out,
                package,
            )
            .unwrap();
            let list = fs::read(out.join("macos-arm64").join(LIST)).unwrap();
            let signature = fs::read_to_string(out.join("macos-arm64").join(SIGNATURE)).unwrap();
            let own = key(secret).unwrap().public_key().as_ref().to_vec();
            assert_eq!(hex(&own), known);
            read(&list, &signature, &[own], "macos-arm64").unwrap();
            serde_json::from_slice::<Release>(&list).unwrap()
        };
        assert!(!packed(None).parts.contains_key(MAC_PACKAGE));
        let listed = &packed(Some(package.as_path())).parts[MAC_PACKAGE].sha256;
        assert_eq!(
            fs::read(out.join("files").join(listed)).unwrap(),
            b"installer"
        );
        fs::remove_dir_all(folder).unwrap();
    }
}
