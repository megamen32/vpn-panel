//! Checks the signature of a published version and the files it lists.
use bez_core::policy::release::{file_name, Release, LONGEST_LIST};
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
/// The keys of this build. A test build adds its own one at compile time; the
/// check before a release refuses such a build.
pub fn trusted() -> Vec<Vec<u8>> {
    [
        KEYS,
        option_env!("BEZ_TEST_RELEASE_KEY").unwrap_or_default(),
    ]
    .into_iter()
    .flat_map(keys)
    .collect()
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
    use bez_core::policy::release::{parts, Part, SCHEMA};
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
    #[test]
    fn a_damaged_file_is_noticed() {
        let folder = std::env::temp_dir().join(format!("bezvpn-parts-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let (list, _, _) = signed(1, "linux-x64");
        let mut release = Release::read(&list, "linux-x64").unwrap();
        for (name, part) in &mut release.parts {
            fs::write(folder.join(name), name).unwrap();
            let (bytes, sha256) = hash(&folder.join(name)).unwrap();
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
