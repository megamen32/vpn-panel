//! Keys, and the signed list of the files of a version.
use bez_platform::policy::release::{file_name, parts, Part, Release, MAC_PACKAGE, SCHEMA, TUNNEL};
use bez_platform::release_files::{complete, hash, published, read, LIST, SIGNATURE, TEST_BUILD};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
/// Made where the key lies and used where the site is, which never sees the key.
/// Nothing in it is a secret.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Signatures {
    pub version: String,
    pub commit: String,
    /// The public half.
    pub key: String,
    /// Of the list of every system.
    pub lists: BTreeMap<String, String>,
}
/// Who signs a list: the key itself, or somebody who has done it already.
pub enum Seal {
    Key(Ed25519KeyPair),
    Made(Signatures),
}
impl Seal {
    pub fn from_key(path: &str) -> Result<Seal> {
        key(path).map(Seal::Key)
    }
    /// The public half.
    pub fn key(&self) -> String {
        match self {
            Seal::Key(secret) => hex(secret.public_key().as_ref()),
            Seal::Made(made) => made.key.clone(),
        }
    }
    fn sign(&self, platform: &str, list: &[u8]) -> Result<String> {
        match self {
            Seal::Key(secret) => Ok(hex(secret.sign(list).as_ref())),
            Seal::Made(made) => {
                let signature = made.lists.get(platform).cloned();
                signature.ok_or_else(|| format!("{platform}: нет готовой подписи").into())
            }
        }
    }
}
fn bytes(hex: &str) -> Option<Vec<u8>> {
    let pair = |at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok();
    (0..hex.len()).step_by(2).map(pair).collect()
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
/// installer that a Mac client before 1.5.0 opens. Gives the signature back.
pub fn pack(
    seal: &Seal,
    version: &str,
    commit: &str,
    platform: &str,
    from: &Path,
    out: &Path,
    package: Option<&Path>,
) -> Result<String> {
    // A staged bridge still ships the legacy binary for installed Mac validators.
    let legacy = platform.starts_with("macos-") && from.join(TUNNEL).try_exists()?;
    let lying = parts(platform)
        .chain(legacy.then_some(TUNNEL))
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
    let signature = seal.sign(platform, &list)?;
    let known = bytes(&seal.key()).ok_or("ключ подписи нечитаем")?;
    // A signature made elsewhere fits only the very same files.
    read(&list, &signature, &[known], platform)
        .map_err(|reason| format!("{platform}: подпись не от этих файлов: {reason}"))?;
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
    Ok(signature)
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
        let seal = Seal::from_key(secret).unwrap();
        let commit = "a".repeat(40);
        let packed = |package| {
            pack(&seal, "1.5.0", &commit, "macos-arm64", &from, &out, package).unwrap();
            let list = fs::read(out.join("macos-arm64").join(LIST)).unwrap();
            let signature = fs::read_to_string(out.join("macos-arm64").join(SIGNATURE)).unwrap();
            let own = key(secret).unwrap().public_key().as_ref().to_vec();
            assert_eq!(hex(&own), known);
            let keys = [own];
            let verified = read(&list, &signature, &keys, "macos-arm64").unwrap();
            assert!(read(&list, &"00".repeat(64), &keys, "macos-arm64").is_err());
            assert_eq!(
                verified.parts.contains_key(TUNNEL),
                from.join(TUNNEL).exists()
            );
            complete(&verified, &from).unwrap();
            serde_json::from_slice::<Release>(&list).unwrap()
        };
        let tunnel = from.join("sing-box");
        fs::write(&tunnel, "legacy").unwrap();
        let legacy = packed(Some(package.as_path()));
        let previous = folder.join("previous");
        fs::rename(out.join("macos-arm64"), &previous).unwrap();
        fs::remove_file(&tunnel).unwrap();
        assert!(!packed(None).parts.contains_key("sing-box"));
        let restored = read(
            &fs::read(previous.join(LIST)).unwrap(),
            &fs::read_to_string(previous.join(SIGNATURE)).unwrap(),
            &[bytes(&known).unwrap()],
            "macos-arm64",
        )
        .unwrap();
        assert!(complete(&restored, &from).is_err());
        fs::copy(
            out.join("files").join(&legacy.parts[TUNNEL].sha256),
            &tunnel,
        )
        .unwrap();
        complete(&restored, &from).unwrap();
        fs::remove_file(tunnel).unwrap();
        let listed = &packed(Some(package.as_path())).parts[MAC_PACKAGE].sha256;
        assert_eq!(
            fs::read(out.join("files").join(listed)).unwrap(),
            b"installer"
        );
        // Where the site is, there is no key: a ready signature does, but only
        // for the files that were signed.
        let list = fs::read(out.join("macos-arm64").join(LIST)).unwrap();
        let signature = seal.sign("macos-arm64", &list).unwrap();
        let made = Signatures {
            version: "1.5.0".into(),
            commit: commit.clone(),
            key: known,
            lists: [("macos-arm64".to_owned(), signature.clone())].into(),
        };
        let elsewhere = |made: Signatures, platform| {
            let (seal, out) = (Seal::Made(made), folder.join("site"));
            pack(
                &seal,
                "1.5.0",
                &commit,
                platform,
                &from,
                &out,
                Some(&package),
            )
        };
        assert_eq!(elsewhere(made.clone(), "macos-arm64").unwrap(), signature);
        assert_eq!(
            fs::read(folder.join("site/macos-arm64").join(LIST)).unwrap(),
            list
        );
        for part in parts("macos-x64") {
            fs::write(from.join(file_name("macos-x64", part)), part).unwrap();
        }
        assert!(elsewhere(made.clone(), "macos-x64").is_err());
        fs::write(&package, "another installer").unwrap();
        let refused = elsewhere(made, "macos-arm64").unwrap_err().to_string();
        assert!(refused.contains("не от этих файлов"), "{refused}");
        fs::remove_dir_all(folder).unwrap();
    }
}
