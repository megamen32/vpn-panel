//! Checks the signature of a published version and the files it lists.
use crate::runtime_update::{hash_bytes, Artifact, Manifest, SCHEMA};
use bez_core::policy::release::{file_name, offer, Offer, Release, LONGEST_LIST, PROGRAMS};
use ring::digest::{Context, SHA256};
use ring::signature::{UnparsedPublicKey, ED25519};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

type Result<T> = std::result::Result<T, String>;

pub const LIST: &str = "release.json";
pub const SIGNATURE: &str = "release.sig";
/// Whose versions this client takes: one key in a line, `#` starts a remark.
const KEYS: &str = include_str!("../../../assets/release-keys.txt");

fn bytes(hex: &str) -> Option<Vec<u8>> {
    (hex.is_ascii() && hex.len() % 2 == 0)
        .then(|| {
            (0..hex.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).ok())
                .collect()
        })
        .flatten()
}
fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat()
}
fn keys(text: &str) -> Vec<Vec<u8>> {
    text.lines()
        .filter_map(|line| bytes(line.split('#').next()?.trim()))
        .filter(|key| key.len() == 32)
        .collect()
}
/// Lies inside the programs of a test build, so that such a build is never
/// signed for people.
pub const TEST_BUILD: &str = "# this build trusts the key of a test";
/// The keys that programs for people trust.
pub fn published() -> Vec<String> {
    keys(KEYS).iter().map(|key| hex(key)).collect()
}
/// The keys of this build. A test build trusts only the one it was given at
/// compile time, so a version published for people never gets into a test.
pub fn trusted() -> Vec<Vec<u8>> {
    let (text, remark) = match option_env!("BEZ_TEST_RELEASE_KEY") {
        Some(key) => (key, TEST_BUILD),
        None => (KEYS, ""),
    };
    [text, remark].into_iter().flat_map(keys).collect()
}
pub fn trusted_names() -> Vec<String> {
    trusted().iter().map(|key| hex(key)).collect()
}

/// The list of files, but only with a signature of one of the keys.
pub fn read(list: &[u8], signature: &str, keys: &[Vec<u8>], platform: &str) -> Result<Release> {
    let signature = bytes(signature.trim()).ok_or("подпись обновления нечитаема")?;
    let signed = keys.iter().any(|key| {
        UnparsedPublicKey::new(&ED25519, key)
            .verify(list, &signature)
            .is_ok()
    });
    if !signed {
        return Err("обновление не подписано BezVPN, оно не будет установлено".into());
    }
    Release::read(list, platform)
}
/// How a file of an ordinary user is read by the administrator's part: never a
/// link or a pipe, and at most one byte more than allowed.
pub type ReadPlain = fn(&Path, u64) -> Result<Vec<u8>>;

/// What an ordinary user offers to the administrator's part. Nothing is
/// believed but the signature, and an older version is never taken.
pub fn offered(
    folder: &Path,
    (platform, version, commit): (&str, &str, &str),
    keys: &[Vec<u8>],
    read_plain: ReadPlain,
) -> Result<Release> {
    let signature = String::from_utf8(read_plain(&folder.join(SIGNATURE), LONGEST_LIST)?)
        .map_err(|_| "подпись обновления нечитаема")?;
    let list = read_plain(&folder.join(LIST), LONGEST_LIST)?;
    let release = read(&list, &signature, keys, platform)?;
    if offer(&release, version, commit) == Offer::Old {
        return Err("предложена версия старше установленной".into());
    }
    Ok(release)
}
/// A file of the offer. Its bytes are read once and checked in memory, so
/// nobody can exchange it between the check and the use.
pub fn offered_part(
    release: &Release,
    part: &str,
    folder: &Path,
    read_plain: ReadPlain,
) -> Result<Vec<u8>> {
    let wanted = &release.parts[part];
    let bytes = read_plain(
        &folder.join(file_name(&release.platform, part)),
        wanted.bytes,
    )?;
    if bytes.len() as u64 != wanted.bytes || hash_bytes(&bytes) != wanted.sha256 {
        return Err(format!("файл обновления {part} не тот, что подписан"));
    }
    Ok(bytes)
}
/// A regular file of an ordinary user, never a pipe that waits or a link that
/// leads elsewhere. What is longer than `most` is not read to its end.
#[cfg(unix)]
pub fn read_plain(path: &Path, most: u64) -> Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let unreadable = |_| "файл обновления не читается".to_owned();
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err("файл обновления не читается".into());
    }
    let mut bytes = Vec::new();
    file.take(most + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    Ok(bytes)
}
/// The programs of the version as an installed client describes them.
pub fn manifest(release: &Release) -> Manifest {
    let artifact = |name: &str| {
        let part = release.parts.get(name)?;
        let artifact = Artifact {
            sha256: part.sha256.clone(),
            bytes: part.bytes,
        };
        Some((name.to_owned(), artifact))
    };
    Manifest {
        schema: SCHEMA.into(),
        version: release.version.clone(),
        source_commit: release.commit.clone(),
        platform: release.platform.clone(),
        artifacts: PROGRAMS.iter().filter_map(|name| artifact(name)).collect(),
    }
}
fn small(path: &Path) -> Result<Vec<u8>> {
    let mut text = Vec::new();
    File::open(path)
        .and_then(|file| file.take(LONGEST_LIST + 1).read_to_end(&mut text))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    if text.len() as u64 > LONGEST_LIST {
        return Err(format!("{}: слишком длинный", path.display()));
    }
    Ok(text)
}
/// The signed list in a folder. Its files are not looked at yet.
pub fn list(folder: &Path, platform: &str) -> Result<Release> {
    let signature = String::from_utf8(small(&folder.join(SIGNATURE))?)
        .map_err(|_| "подпись обновления нечитаема")?;
    read(
        &small(&folder.join(LIST))?,
        &signature,
        &trusted(),
        platform,
    )
}
pub fn hash(path: &Path) -> Result<(u64, String)> {
    let mut file = File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut sum = Context::new(&SHA256);
    let mut buffer = vec![0; 1 << 16];
    let mut length = 0;
    loop {
        let count = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if count == 0 {
            return Ok((length, hex(sum.finish().as_ref())));
        }
        length += count as u64;
        sum.update(&buffer[..count]);
    }
}
/// Whether the file is exactly the named part of the version.
pub fn is_part(release: &Release, part: &str, path: &Path) -> bool {
    release.parts.get(part).is_some_and(|wanted| {
        fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() == wanted.bytes)
            && hash(path).is_ok_and(|found| found == (wanted.bytes, wanted.sha256.clone()))
    })
}
/// Every file of the version lies in the folder and is the right one.
pub fn complete(release: &Release, folder: &Path) -> Result<()> {
    release
        .parts
        .keys()
        .find(|part| {
            !is_part(
                release,
                part,
                &folder.join(file_name(&release.platform, part)),
            )
        })
        .map_or(Ok(()), |part| {
            Err(format!("файл обновления {part} повреждён или не докачан"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bez_core::policy::release::{parts, Part, PLATFORMS, SCHEMA, SING_BOX};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn signed(seed: u8, platform: &str) -> (Vec<u8>, String, Vec<u8>) {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let part = Part {
            sha256: "0".repeat(64),
            bytes: 1,
        };
        let list = serde_json::to_vec(&Release {
            schema: SCHEMA.into(),
            version: "1.5.0".into(),
            commit: "a".repeat(40),
            platform: platform.into(),
            parts: parts(platform)
                .map(|name| (name.to_owned(), part.clone()))
                .collect(),
        })
        .unwrap();
        let signature = hex(pair.sign(&list).as_ref());
        (list, signature, pair.public_key().as_ref().to_vec())
    }

    // Protects: only a version signed by us is ever installed.
    #[test]
    fn another_key_or_a_changed_byte_is_refused() {
        let (list, signature, key) = signed(1, "linux-x64");
        let (_, _, stranger) = signed(2, "linux-x64");
        let read = |list: &[u8], signature: &str, keys: &[Vec<u8>]| {
            read(list, signature, keys, "linux-x64").is_ok()
        };
        assert!(read(
            &list,
            &format!("{signature}\n"),
            &[stranger.clone(), key.clone()]
        ));
        assert!(!read(&list, &signature, &[stranger]));
        assert!(!read(&list, &signature, &[]));
        assert!(!read(
            &[list.as_slice(), b" "].concat(),
            &signature,
            &[key.clone()]
        ));
        for broken in ["", "zz", &signature[2..], "яяяя"] {
            assert!(!read(&list, broken, &[key.clone()]), "{broken}");
        }
    }
    #[test]
    fn remarks_are_no_keys() {
        let key = "ab".repeat(32);
        let text = format!("# {key}\n{key} # first\n{}\nshort\n\n", &key[2..]);
        assert_eq!(keys(&text), [vec![0xab; 32]]);
    }
    // Protects: a system that does not take the file kept for clients of 1.5 is
    // whole without it, and is not asked for the same update for ever.
    #[test]
    fn a_version_is_whole_without_the_file_of_earlier_clients() {
        let folder = std::env::temp_dir().join(format!("bezvpn-whole-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        for platform in PLATFORMS {
            let mut published: Release = serde_json::from_slice(&signed(1, platform).0).unwrap();
            for (name, part) in &mut published.parts {
                let file = folder.join(file_name(platform, name));
                fs::write(&file, name).unwrap();
                let (bytes, sha256) = hash(&file).unwrap();
                *part = Part { sha256, bytes };
            }
            let part = published.parts["xray"].clone();
            published.parts.insert(SING_BOX.into(), part);
            let list = serde_json::to_vec(&published).unwrap();
            complete(&Release::read(&list, platform).unwrap(), &folder).unwrap();
        }
        fs::remove_dir_all(folder).unwrap();
    }
    #[test]
    fn a_damaged_file_is_noticed() {
        let folder = std::env::temp_dir().join(format!("bezvpn-parts-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let (list, _, _) = signed(1, "linux-x64");
        let mut release = Release::read(&list, "linux-x64").unwrap();
        for (name, part) in &mut release.parts {
            let file = folder.join(file_name("linux-x64", name));
            fs::write(&file, name).unwrap();
            let (bytes, sha256) = hash(&file).unwrap();
            *part = Part { sha256, bytes };
        }
        assert!(complete(&release, &folder).is_ok());
        fs::write(folder.join("xray"), "xrax").unwrap();
        assert!(complete(&release, &folder).unwrap_err().contains("xray"));
        fs::remove_file(folder.join("xray")).unwrap();
        assert!(complete(&release, &folder).is_err());
        fs::remove_dir_all(folder).unwrap();
    }
}
