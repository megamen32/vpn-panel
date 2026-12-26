//! Lays a finished version out on the computer of the site, then makes the site
//! give it. The first step changes nothing that anybody takes yet, so it may
//! stop and be repeated; the second one only turns pointers.
use crate::signing::Result;
use crate::{PLATFORMS as OLDER, STEP, STEP_POINTER};
use bez_platform::policy::release::{file_name, PLATFORMS, PROGRAMS};
use bez_platform::release_files::hash;
use serde::Deserialize;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

/// Folders that the panel gives files from.
#[derive(Clone, Debug, Deserialize)]
pub struct Folders {
    /// `VERSION/BezVPN-VERSION-PLATFORM.*` with receipts (`BEZ_DESKTOP_INSTALLERS_DIR`).
    pub installers: PathBuf,
    /// Programs for clients before 1.5.0 (`BEZ_NATIVE_RUNTIMES_DIR`).
    pub channels: PathBuf,
    /// Signed versions (`BEZ_RELEASES_DIR`).
    pub releases: PathBuf,
    /// One line `BEZ_CLIENT_VERSION=…`, read by the service of the panel.
    pub version_file: PathBuf,
}
/// What the checks built, one folder for a system, and what was signed.
pub struct Ready<'a> {
    pub version: &'a str,
    pub commit: &'a str,
    /// `PLATFORM/parts/*` and `PLATFORM/installer/*`
    pub built: &'a Path,
    /// `files/SUM` and `PLATFORM/release.*`
    pub signed: &'a Path,
}
const MANIFEST: &str = "runtime-manifest.json";

fn beside(path: &Path) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    path.with_file_name(format!(".{name}.{}", std::process::id()))
}
/// Nobody ever sees half a file, and a file that is already given to people
/// never changes under its name.
fn put(from: &Path, to: &Path) -> Result<()> {
    if to.symlink_metadata().is_ok() {
        return if hash(from)? == hash(to)? {
            Ok(())
        } else {
            Err(format!("{} уже есть, и он другой", to.display()).into())
        };
    }
    fs::create_dir_all(to.parent().ok_or("нет папки")?)?;
    let half = beside(to);
    fs::copy(from, &half)?;
    fs::File::open(&half)?.sync_all()?;
    Ok(fs::rename(half, to)?)
}
fn replace(to: &Path, bytes: &[u8]) -> Result<()> {
    let half = beside(to);
    fs::write(&half, bytes)?;
    fs::File::open(&half)?.sync_all()?;
    Ok(fs::rename(half, to)?)
}
fn files(folder: &Path) -> Result<Vec<PathBuf>> {
    let mut found = fs::read_dir(folder)
        .map_err(|error| format!("{}: {error}", folder.display()))?
        .map(|entry| Ok(entry?.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    found.retain(|path| path.is_file());
    found.sort();
    Ok(found)
}
fn put_all(from: &Path, to: &Path) -> Result<()> {
    files(from)?
        .iter()
        .try_for_each(|file| put(file, &to.join(file.file_name().unwrap_or_default())))
}

/// What the site gives now; `None` before the first release of this kind.
pub fn given(folders: &Folders) -> Option<String> {
    let line = fs::read_to_string(&folders.version_file).ok()?;
    let version = line.trim().strip_prefix("BEZ_CLIENT_VERSION=")?;
    crate::version(version).map(str::to_owned)
}
/// The name by which a client of 1.4 asks for a program.
fn older_name(platform: &str, program: &str) -> String {
    let ending = if platform.starts_with("windows-") {
        ".exe"
    } else {
        ""
    };
    format!("{program}{ending}")
}
/// Macs with 1.4.4 need 1.4.5 before anything newer, so the site goes on giving
/// it to them. Refuses when it was never given: they would be left behind.
/// REMOVE_AFTER(2027-06-30)
pub fn keep_the_step(folders: &Folders) -> Result<()> {
    let is_the_step = |manifest: &[u8]| {
        serde_json::from_slice::<Value>(manifest).is_ok_and(|known| known["version"] == STEP)
    };
    let kept = OLDER
        .iter()
        .filter(|(platform, _)| platform.starts_with("macos-"))
        .map(|(platform, name)| (folders.channels.join(platform), name))
        .map(|(channel, name)| {
            let pointer = channel.join(STEP_POINTER);
            // One that lies there already is kept, but only when it is the step.
            let given = match fs::read(&pointer) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::read(channel.join("current.json")).unwrap_or_default()
                }
                found => found?,
            };
            if is_the_step(&given) {
                Ok((pointer, given))
            } else {
                Err(format!(
                    "сначала выпустите {STEP} для {name}: без неё такие компьютеры с 1.4.4 останутся на старой версии"
                )
                .into())
            }
        })
        .collect::<Result<Vec<_>>>()?;
    kept.iter()
        .try_for_each(|(pointer, manifest)| replace(pointer, manifest))
}
/// Everything lies on the site, nothing is given yet.
pub fn lay_out(folders: &Folders, ready: &Ready) -> Result<()> {
    let version = folders.releases.join("versions").join(ready.version);
    put_all(&ready.signed.join("files"), &folders.releases.join("files"))?;
    for platform in PLATFORMS {
        put_all(
            &ready.built.join(platform).join("installer"),
            &folders.installers.join(ready.version),
        )?;
        put_all(&ready.signed.join(platform), &version.join(platform))?;
    }
    for (platform, _) in OLDER {
        let parts = ready.built.join(platform).join("parts");
        let to = folders.channels.join(platform).join(ready.commit);
        for program in PROGRAMS {
            put(
                &parts.join(file_name(platform, program)),
                &to.join(older_name(platform, program)),
            )?;
        }
        put(&parts.join(MANIFEST), &to.join(MANIFEST))?;
    }
    Ok(())
}
/// From here on people and clients are given this version. The panel shows it
/// as the newest one after its restart.
pub fn give(folders: &Folders, ready: &Ready) -> Result<()> {
    for platform in PLATFORMS {
        let pointer = folders.releases.join(platform);
        if pointer.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
            return Err(format!("{} должна быть ссылкой", pointer.display()).into());
        }
        let half = beside(&pointer);
        link(
            &Path::new("versions").join(ready.version).join(platform),
            &half,
        )?;
        fs::rename(half, pointer)?;
    }
    for (platform, _) in OLDER {
        let channel = folders.channels.join(platform);
        let manifest = fs::read(channel.join(ready.commit).join(MANIFEST))?;
        replace(&channel.join("current.json"), &manifest)?;
    }
    let line = format!("BEZ_CLIENT_VERSION={}\n", ready.version);
    replace(&folders.version_file, line.as_bytes())
}
#[cfg(unix)]
fn link(to: &Path, at: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(to, at)
}
#[cfg(not(unix))]
fn link(_: &Path, _: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(all(test, unix))]
mod tests {
    // Protects: the site changes whole or not at all, a published file never
    // changes, and a release that stopped halfway can simply be repeated.
    use super::*;

    fn write(path: PathBuf, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    fn version(root: &Path, version: &str) -> (PathBuf, PathBuf) {
        let (built, signed) = (
            root.join(version).join("built"),
            root.join(version).join("signed"),
        );
        for platform in PLATFORMS {
            let parts = built.join(platform).join("parts");
            for program in PROGRAMS {
                write(parts.join(file_name(platform, program)), version);
            }
            write(parts.join(MANIFEST), &format!("manifest {version}"));
            let installer = built.join(platform).join("installer");
            write(
                installer.join(format!("BezVPN-{version}-{platform}")),
                version,
            );
            write(signed.join(platform).join("release.json"), version);
            write(signed.join(platform).join("release.sig"), version);
        }
        write(signed.join("files/same"), "same");
        write(signed.join("files").join(version), version);
        (built, signed)
    }

    #[test]
    fn macs_with_1_4_4_are_not_left_without_the_version_they_need_first() {
        let root = std::env::temp_dir().join(format!("bez-step-{}", std::process::id()));
        let folders = Folders {
            installers: root.join("installers"),
            channels: root.join("channels"),
            releases: root.join("releases"),
            version_file: root.join("version.env"),
        };
        let file = |mac: &str, name: &str| folders.channels.join(mac).join(name);
        let given = |version: &str| format!("{{\"version\":\"{version}\"}}");
        let kept = |mac| fs::read_to_string(file(mac, STEP_POINTER)).ok();
        // Never released, and released for one kind of Mac only.
        for ready in ["macos-arm64", "macos-x64"] {
            assert!(keep_the_step(&folders).is_err());
            assert_eq!(kept("macos-arm64"), None);
            write(file(ready, "current.json"), &given(STEP));
        }
        keep_the_step(&folders).unwrap();
        // The next versions take the usual place, the step stays.
        for next in ["1.5.0", "1.5.1"] {
            for mac in ["macos-arm64", "macos-x64"] {
                write(file(mac, "current.json"), &given(next));
            }
            keep_the_step(&folders).unwrap();
            assert_eq!(kept("macos-arm64"), Some(given(STEP)));
            assert_eq!(kept("macos-x64"), Some(given(STEP)));
        }
        // Another version in its place would strand them just the same.
        write(file("macos-x64", STEP_POINTER), &given("1.4.4"));
        assert!(keep_the_step(&folders).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_version_is_given_only_when_all_of_it_lies_there() {
        let root = std::env::temp_dir().join(format!("bez-site-{}", std::process::id()));
        let site = root.join("site");
        let folders = Folders {
            installers: site.join("installers"),
            channels: site.join("channels"),
            releases: site.join("releases"),
            version_file: site.join("version.env"),
        };
        let given = || {
            fs::read_to_string(folders.releases.join("linux-x64/release.json"))
                .ok()
                .map(|text| {
                    let line = fs::read_to_string(&folders.version_file).unwrap();
                    let older = folders.channels.join("windows-x64/current.json");
                    assert_eq!(line, format!("BEZ_CLIENT_VERSION={text}\n"));
                    assert_eq!(
                        fs::read_to_string(older).unwrap(),
                        format!("manifest {text}")
                    );
                    text
                })
        };
        for number in ["1.5.0", "1.5.1"] {
            let before = given();
            let (built, signed) = version(&root, number);
            let ready = Ready {
                version: number,
                commit: number,
                built: &built,
                signed: &signed,
            };
            // The last file is missing: nobody notices.
            let missing = built.join("windows-x64/parts").join(MANIFEST);
            let kept = fs::read(&missing).unwrap();
            fs::remove_file(&missing).unwrap();
            assert!(lay_out(&folders, &ready).is_err());
            assert_eq!(given(), before);
            fs::write(&missing, kept).unwrap();
            lay_out(&folders, &ready).unwrap();
            assert_eq!(given(), before);
            give(&folders, &ready).unwrap();
            assert_eq!(given().as_deref(), Some(number));
            assert_eq!(super::given(&folders).as_deref(), Some(number));
            // Once more changes nothing.
            lay_out(&folders, &ready).unwrap();
            give(&folders, &ready).unwrap();
        }
        // Another file under the name of a published one.
        let (built, signed) = version(&root, "1.5.1");
        let installer = built.join("linux-x64/installer/BezVPN-1.5.1-linux-x64");
        fs::write(&installer, "another").unwrap();
        let ready = Ready {
            version: "1.5.1",
            commit: "1.5.1",
            built: &built,
            signed: &signed,
        };
        assert!(lay_out(&folders, &ready)
            .unwrap_err()
            .to_string()
            .contains("другой"));
        fs::remove_dir_all(root).unwrap();
    }
}
