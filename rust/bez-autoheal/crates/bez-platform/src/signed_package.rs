//! The installer of a later version for a Mac. Versions from 1.5.0 on publish a
//! list of their files signed by BezVPN; of it only the installer is taken here.
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;
use std::collections::BTreeMap;

type Result<T> = std::result::Result<T, String>;

const SCHEMA: &str = "bez.release.v1";
const PACKAGE: &str = "package";
const LARGEST: u64 = 512 * 1024 * 1024;
/// Whose versions this client takes: one key in a line, `#` starts a remark.
const KEYS: &str = include_str!("../../../assets/release-keys.txt");

/// What the later version adds to its list is left for that version.
#[derive(Deserialize)]
struct List {
    schema: String,
    version: String,
    platform: String,
    parts: BTreeMap<String, Part>,
}
#[derive(Clone, Deserialize)]
struct Part {
    sha256: String,
    bytes: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub version: String,
    pub sha256: String,
    pub bytes: u64,
}

fn bytes(hex: &str) -> Option<Vec<u8>> {
    let pairs = hex.is_ascii() && hex.len() % 2 == 0;
    let pair = |at| u8::from_str_radix(&hex[at..at + 2], 16).ok();
    pairs.then(|| (0..hex.len()).step_by(2).map(pair).collect())?
}
fn keys(text: &str) -> Vec<Vec<u8>> {
    text.lines()
        .filter_map(|line| bytes(line.split('#').next()?.trim()))
        .filter(|key| key.len() == 32)
        .collect()
}
pub fn trusted() -> Vec<Vec<u8>> {
    keys(KEYS)
}
fn numbers(version: &str) -> Option<[u64; 3]> {
    let plain = |part: &str| {
        (1..=9).contains(&part.len()) && part.bytes().all(|sign| sign.is_ascii_digit())
    };
    let parts = version
        .split('.')
        .map(|part| plain(part).then(|| part.parse().ok())?)
        .collect::<Option<Vec<u64>>>()?;
    parts.try_into().ok()
}

/// The installer in the list, but only one that BezVPN has signed for this
/// system, and never a version that `installed` already is or has left behind.
pub fn read(
    list: &[u8],
    signature: &str,
    keys: &[Vec<u8>],
    platform: &str,
    installed: &str,
) -> Result<Package> {
    let signature = bytes(signature.trim()).ok_or("подпись обновления нечитаема")?;
    let signed = |key: &Vec<u8>| {
        let key = UnparsedPublicKey::new(&ED25519, key);
        key.verify(list, &signature).is_ok()
    };
    if !keys.iter().any(signed) {
        return Err("обновление не подписано BezVPN, оно не будет установлено".into());
    }
    let list = serde_json::from_slice::<List>(list)
        .map_err(|error| format!("непонятный список файлов обновления: {error}"))?;
    if list.schema != SCHEMA || list.platform != platform {
        return Err("обновление не для этой системы".into());
    }
    if numbers(&list.version).ok_or("непонятная версия обновления")?
        <= numbers(installed).unwrap_or_default()
    {
        return Err(format!("версия {} не новее установленной", list.version));
    }
    let part = list.parts.get(PACKAGE).filter(|part| {
        let sum = part.sha256.as_bytes();
        let plain = |sign: &u8| matches!(sign, b'0'..=b'9' | b'a'..=b'f');
        sum.len() == 64 && sum.iter().all(plain) && (1..=LARGEST).contains(&part.bytes)
    });
    let part = part.ok_or("в обновлении нет установщика для Mac")?;
    Ok(Package {
        version: list.version,
        sha256: part.sha256.clone(),
        bytes: part.bytes,
    })
}

/// A word that the shell takes as it is.
fn word(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}
/// What root does after the password: takes the bytes away from the person's
/// folder, checks them where nobody else can write, and installs those. What
/// another program puts into that folder after the check is never installed.
pub fn root_script(downloaded: &str, package: &Package) -> String {
    let (from, most, sum) = (word(downloaded), package.bytes + 1, &package.sha256);
    format!(
        "set -eu
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
own=$(mktemp -d /private/tmp/bezvpn-package.XXXXXXXX)
trap 'rm -rf \"$own\"' EXIT
head -c {most} < {from} > \"$own/BezVPN.pkg\"
if [ \"$(shasum -a 256 < \"$own/BezVPN.pkg\" | cut -c 1-64)\" != {sum} ]; then
  echo 'установщик подменили после проверки, он не установлен' >&2
  exit 3
fi
/usr/sbin/installer -pkg \"$own/BezVPN.pkg\" -target /
"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::digest::{digest, SHA256};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::{json, Value};
    use std::fs;
    use std::process::Command;

    fn hex(bytes: &[u8]) -> String {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .concat()
    }
    fn list(version: &str) -> Value {
        json!({"schema":SCHEMA,"version":version,"platform":"macos-arm64","commit":"a".repeat(40),
            "parts":{"bez":{"sha256":"b".repeat(64),"bytes":1},
                PACKAGE:{"sha256":"c".repeat(64),"bytes":7}},"later":true})
    }
    /// What 1.4.5 says to a list signed by the key number `seed`.
    fn told(list: &Value, seed: u8) -> Result<Package> {
        let pair = |seed| Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let list = serde_json::to_vec(list).unwrap();
        let signature = format!("{}\n", hex(pair(seed).sign(&list).as_ref()));
        let own = pair(1).public_key().as_ref().to_vec();
        read(&list, &signature, &[own], "macos-arm64", "1.4.5")
    }

    // Protects: a Mac asks for its password only for our own installer.
    #[test]
    fn only_a_signed_installer_for_this_mac_is_taken() {
        let package = told(&list("1.5.0"), 1).unwrap();
        assert_eq!((package.version.as_str(), package.bytes), ("1.5.0", 7));
        assert!(told(&list("1.5.0"), 2)
            .unwrap_err()
            .contains("не подписано"));
        for (place, wrong) in [
            ("/platform", json!("macos-x64")),
            ("/schema", json!("bez.release.v9")),
            ("/version", json!("latest")),
            ("/parts/package/sha256", json!("$(id)")),
            ("/parts/package/bytes", json!(0)),
        ] {
            let mut list = list("1.5.0");
            *list.pointer_mut(place).unwrap() = wrong;
            assert!(told(&list, 1).is_err(), "{place}");
        }
        let mut without = list("1.5.0");
        without["parts"].as_object_mut().unwrap().remove(PACKAGE);
        assert!(told(&without, 1).unwrap_err().contains("нет установщика"));
        let bytes = serde_json::to_vec(&list("1.5.0")).unwrap();
        for signature in ["", "zz", "яя"] {
            assert!(read(&bytes, signature, &trusted(), "macos-arm64", "1.4.5").is_err());
        }
    }
    // Protects: an earlier version with a real signature of ours, offered again,
    // does not bring its faults back.
    #[test]
    fn a_signed_version_never_goes_back() {
        for old in ["1.4.4", "1.4.5", "1.3.10", "0.9.0"] {
            let answer = told(&list(old), 1).unwrap_err();
            assert!(answer.contains("не новее"), "{old}: {answer}");
        }
        for new in ["1.4.6", "1.4.10", "2.0.0"] {
            assert!(told(&list(new), 1).is_ok(), "{new}");
        }
    }

    // Protects: the bytes that root installs are the signed ones, whatever
    // another program does with the downloaded file after the check.
    #[cfg(unix)]
    #[test]
    fn a_file_exchanged_after_the_check_is_not_installed() {
        let folder = std::env::temp_dir().join(format!("bezvpn-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(folder.join("private")).unwrap();
        let downloaded = folder.join("it's new.pkg");
        let (seen, installer) = (folder.join("installed"), folder.join("installer"));
        fs::write(
            &installer,
            format!(
                "[ \"$1 $3 $4\" = '-pkg -target /' ] && cp \"$2\" '{}'\n",
                seen.display()
            ),
        )
        .unwrap();
        let package = Package {
            version: "1.5.0".into(),
            sha256: hex(digest(&SHA256, b"signed!").as_ref()),
            bytes: 7,
        };
        let install = |bytes: &[u8]| {
            fs::write(&downloaded, bytes).unwrap();
            let script = root_script(downloaded.to_str().unwrap(), &package)
                .replace(
                    "/usr/sbin/installer",
                    &format!("sh '{}'", installer.display()),
                )
                .replace("/private/tmp", folder.join("private").to_str().unwrap());
            Command::new("/bin/sh")
                .args(["-c", &script])
                .output()
                .unwrap()
        };
        for exchanged in [&b"changed"[..], b"signed! and more", b""] {
            let done = install(exchanged);
            assert_eq!(done.status.code(), Some(3));
            assert!(String::from_utf8_lossy(&done.stderr).contains("подменили"));
            assert!(!seen.exists());
        }
        let done = install(b"signed!");
        assert!(
            done.status.success(),
            "{}",
            String::from_utf8_lossy(&done.stderr)
        );
        assert_eq!(fs::read(&seen).unwrap(), b"signed!");
        // Nothing is left behind, after a refusal either.
        assert_eq!(fs::read_dir(folder.join("private")).unwrap().count(), 0);
        fs::remove_dir_all(folder).unwrap();
    }
    // Protects: the keys are inside the program, so a client that went out without
    // one never takes an update again.
    #[test]
    fn this_client_knows_whose_versions_to_take() {
        assert!(!trusted().is_empty(), "no key in assets/release-keys.txt");
    }
    #[test]
    fn remarks_are_no_keys() {
        let key = "ab".repeat(32);
        assert_eq!(
            keys(&format!("# {key}\n{key} # M1\nshort\n")),
            [vec![0xab; 32]]
        );
    }
}
