//! A version whose system programs differ needs the package and the password of
//! the Mac. The client downloads that package itself, checks that BezVPN has
//! signed it and installs it, so nobody has to look for an installer.
#[cfg(target_os = "macos")]
use super::*;
use bez_platform::signed_package::Package;
#[cfg(target_os = "macos")]
use bez_platform::signed_package::{self, root_script};

const RELEASES: &str = "https://github.com/megamen32/vpn-panel/releases";
/// Where a version lies: the site of the account, then the public releases.
struct Place {
    list: String,
    signature: String,
    file: fn(&str, &Package) -> String,
    root: String,
}
fn places(site: &str, platform: &str) -> [Place; 2] {
    let site = site.trim_end_matches('/');
    [
        Place {
            list: format!("{site}/install/bezvpn/{platform}/release.json"),
            signature: format!("{site}/install/bezvpn/{platform}/release.sig"),
            file: |site, package| format!("{site}/install/bezvpn/files/{}", package.sha256),
            root: site.to_owned(),
        },
        Place {
            list: format!("{RELEASES}/latest/download/{platform}.json"),
            signature: format!("{RELEASES}/latest/download/{platform}.sig"),
            file: |site, package| {
                format!("{site}/download/v{}/{}", package.version, package.sha256)
            },
            root: RELEASES.to_owned(),
        },
    ]
}
#[cfg(target_os = "macos")]
fn get(address: &str, to: &Path, most: u64, seconds: u64) -> Result<()> {
    let (to, most) = (to.to_string_lossy(), most.to_string());
    let time = seconds.to_string();
    let words = [
        "-q",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--location",
        "--fail",
        "--silent",
        "--show-error",
        "--retry",
        "2",
        "--connect-timeout",
        "8",
        "--max-time",
        &time,
        "--max-filesize",
        &most,
        "--output",
        &to,
        address,
    ];
    checked("/usr/bin/curl", &words, None, seconds * 3 + 30).map(drop)
}
#[cfg(target_os = "macos")]
fn fetch(place: &Place, folder: &Path, platform: &str) -> Result<(Package, PathBuf)> {
    let (list, signature) = (folder.join("release.json"), folder.join("release.sig"));
    get(&place.list, &list, 65536, 30)?;
    get(&place.signature, &signature, 65536, 30)?;
    let package = signed_package::read(
        &fs::read(&list)?,
        &String::from_utf8_lossy(&fs::read(&signature)?),
        &signed_package::trusted(),
        platform,
        env!("BEZ_RELEASE_VERSION"),
    )?;
    let file = folder.join("BezVPN.pkg");
    get(
        &(place.file)(&place.root, &package),
        &file,
        package.bytes,
        900,
    )?;
    let bytes = fs::read(&file)?;
    if bytes.len() as u64 != package.bytes || runtime_update::hash_bytes(&bytes) != package.sha256 {
        return Err("установщик повреждён или не докачан".into());
    }
    Ok((package, file))
}
/// A person who closes the window of macOS has not made an error.
fn closed_by_the_person(complaint: &str) -> bool {
    complaint.contains("(-128)")
}
#[cfg(target_os = "macos")]
/// The version that is there now, or nothing when the person said no.
pub(super) fn install(platform: &str) -> Result<Option<String>> {
    let folder = native_cli::state_dir()?.join("next-package");
    if folder.exists() {
        fs::remove_dir_all(&folder)?;
    }
    fs::create_dir(&folder)?;
    let done = fetch_and_install(&folder, platform);
    let _ = fs::remove_dir_all(&folder);
    done
}
#[cfg(target_os = "macos")]
fn fetch_and_install(folder: &Path, platform: &str) -> Result<Option<String>> {
    let site = native_cli::client_configuration()?.base_url;
    let [own, public] = places(&site, platform);
    let (package, file) = fetch(&own, folder, platform).or_else(|first| {
        fetch(&public, folder, platform).map_err(|second| format!("{first}; GitHub: {second}"))
    })?;
    let script = root_script(&file.to_string_lossy(), &package);
    let prompt = format!(
        "BezVPN {} готов к установке. Нужен пароль от этого Mac.",
        package.version
    );
    let words = [
        "-e",
        "on run {commands, question}",
        "-e",
        "do shell script commands with administrator privileges with prompt question",
        "-e",
        "end run",
        &script,
        &prompt,
    ];
    match checked("/usr/bin/osascript", &words, None, 1800) {
        Ok(_) => Ok(Some(package.version)),
        Err(error) if closed_by_the_person(&error.to_string()) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_is_looked_for_where_later_ones_are_published() {
        let [own, public] = places("https://vpn.example/", "macos-x64");
        let package = Package {
            version: "1.5.0".into(),
            sha256: "ab".repeat(32),
            bytes: 1,
        };
        assert_eq!(
            own.list,
            "https://vpn.example/install/bezvpn/macos-x64/release.json"
        );
        assert_eq!(
            own.signature,
            "https://vpn.example/install/bezvpn/macos-x64/release.sig"
        );
        let sum = &package.sha256;
        assert_eq!(
            (own.file)(&own.root, &package),
            format!("https://vpn.example/install/bezvpn/files/{sum}")
        );
        assert!(public
            .list
            .ends_with("/releases/latest/download/macos-x64.json"));
        assert!((public.file)(&public.root, &package)
            .ends_with(&format!("/releases/download/v1.5.0/{sum}")));
    }
    #[test]
    fn saying_no_is_not_an_error() {
        assert!(closed_by_the_person(
            "execution error: User canceled. (-128)"
        ));
        assert!(!closed_by_the_person(
            "execution error: установщик подменили (3)"
        ));
    }
}
