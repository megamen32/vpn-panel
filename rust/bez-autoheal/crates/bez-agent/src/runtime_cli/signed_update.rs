//! Takes a new version of the whole client: finds a signed list of its files,
//! downloads what is not here yet and hands a checked folder to the installer.
//! It does not matter who gives the files, only who signed the list.
use super::*;
#[cfg(any(target_os = "linux", windows))]
use bez_platform::policy::release::TUNNEL_PROGRAM;
use bez_platform::policy::release::{
    file_name, offer, Offer, Place, Release, ENGINE, PROGRAMS, TUNNEL,
};
use bez_platform::release_files::{is_part, read, trusted};
#[cfg(any(target_os = "linux", windows))]
use bez_platform::release_files::{LIST, SIGNATURE};

const PUBLIC_RELEASES: &str = "megamen32/vpn-panel";
const DOWNLOADS: &str = "downloads";
pub(super) const NEW_ENGINE: &str = "engine";

/// `None` goes directly, a port goes through BezVPN itself: the network may
/// close both places.
type Way = Option<u16>;

pub(super) struct Found {
    place: Place,
    way: Way,
    pub(super) release: Release,
    /// The list as it was signed, and its signature.
    signed: (String, String),
}
impl Found {
    /// The administrator's part takes this version too. The client already has
    /// all the files of it.
    #[cfg(any(target_os = "linux", windows))]
    pub(super) fn give_to_administrator(&self) -> Result<()> {
        native_cli::full_tunnel::renew(&self.release, |folder| {
            let _ = fs::remove_dir_all(folder);
            fs::create_dir_all(folder)?;
            fs::write(folder.join(LIST), &self.signed.0)?;
            fs::write(folder.join(SIGNATURE), &self.signed.1)?;
            for part in [TUNNEL_PROGRAM, TUNNEL] {
                let from = installed(&self.release, part).ok_or("клиент не установлен")?;
                fs::copy(from, folder.join(file_name(&self.release.platform, part)))?;
            }
            Ok(())
        })
        .map_err(|error| format!("системная часть BezVPN не обновилась: {error}").into())
    }
    /// The Mac has no such part yet, its helpers come with the package.
    #[cfg(not(any(target_os = "linux", windows)))]
    pub(super) fn give_to_administrator(&self) -> Result<()> {
        Ok(())
    }

    /// The programs, as the installed client describes them.
    pub(super) fn manifest(&self) -> Manifest {
        let artifacts = PROGRAMS
            .iter()
            .filter_map(|name| {
                let part = self.release.parts.get(*name)?;
                let artifact = runtime_update::Artifact {
                    sha256: part.sha256.clone(),
                    bytes: part.bytes,
                };
                Some(((*name).to_owned(), artifact))
            })
            .collect();
        Manifest {
            schema: runtime_update::SCHEMA.into(),
            version: self.release.version.clone(),
            source_commit: self.release.commit.clone(),
            platform: self.release.platform.clone(),
            artifacts,
        }
    }
}

fn places() -> Vec<Place> {
    let site = native_cli::client_configuration()
        .ok()
        .map(|client| Place::Site(client.base_url.trim_end_matches('/').to_owned()));
    site.into_iter()
        .chain([Place::GitHub(PUBLIC_RELEASES.into())])
        .collect()
}
fn ways() -> Vec<Way> {
    [None]
        .into_iter()
        .chain(native_cli::listening_http_port().map(Some))
        .collect()
}
fn curl(way: Way, words: &[&str], url: &str, seconds: u64) -> Result<String> {
    let proxy = way.map(|port| format!("http://127.0.0.1:{port}"));
    let mut arguments = vec![
        "-q",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--location",
        "--fail",
        "--silent",
        "--show-error",
        "--connect-timeout",
        "8",
    ];
    if let Some(proxy) = &proxy {
        arguments.extend(["--proxy", proxy]);
    }
    arguments.extend(words);
    arguments.push(url);
    let answer = native_cli::run(Path::new("/usr/bin/curl"), &arguments, None, seconds)?;
    if answer.status == 0 {
        return Ok(answer.stdout);
    }
    let reason = answer.stderr.trim().chars().take(200).collect::<String>();
    Err(reason.into())
}
fn signed_list(place: &Place, way: Way, platform: &str) -> Result<Found> {
    let small = ["--max-time", "20", "--max-filesize", "65536"];
    let list = curl(way, &small, &place.list(platform), 25)?;
    let signature = curl(way, &small, &place.signature(platform), 25)?;
    Ok(Found {
        place: place.clone(),
        way,
        release: read(list.as_bytes(), &signature, &trusted(), platform)?,
        signed: (list, signature),
    })
}
/// What is installed now: versions this client must not go below, and its build.
pub(super) struct Here<'a> {
    pub(super) versions: Vec<&'a str>,
    pub(super) commit: &'a str,
}
fn judge(release: &Release, here: &Here) -> Offer {
    here.versions
        .iter()
        .map(|version| offer(release, version, here.commit))
        .fold(Offer::New, |worst, next| match (worst, next) {
            (Offer::Old, _) | (_, Offer::Old) => Offer::Old,
            (_, last) => last,
        })
}
/// The version to have: the first place that answers with a signed list and is
/// not behind. `None`: every place that answers is behind this client.
pub(super) fn find(here: &Here) -> Result<Option<Found>> {
    if trusted().is_empty() {
        return Err("в этой сборке нет ключа обновлений, она не обновляется сама".into());
    }
    let platform = runtime_update::host_platform()?;
    let mut answered = false;
    let mut reasons = Vec::new();
    for place in places() {
        for way in ways() {
            match signed_list(&place, way, platform) {
                Ok(found) if judge(&found.release, here) != Offer::Old => return Ok(Some(found)),
                Ok(_) => {
                    answered = true;
                    break;
                }
                Err(error) => reasons.push(error.to_string()),
            }
        }
    }
    if answered {
        return Ok(None);
    }
    reasons.dedup();
    Err(format!("не удалось узнать о новой версии: {}", reasons.join("; ")).into())
}

/// The engine is the one of this version. Its lists change on their own, with
/// the settings of the account, so they only have to be there.
pub(super) fn engine_is(release: &Release, bin: &Path) -> bool {
    engine_parts(release).all(|part| {
        let path = bin.join(file_name(&release.platform, part));
        path.is_file() && (part.ends_with(".dat") || is_part(release, part, &path))
    })
}
fn engine_parts(release: &Release) -> impl Iterator<Item = &'static str> + '_ {
    ENGINE
        .into_iter()
        .chain([TUNNEL])
        .filter(|part| release.parts.contains_key(*part))
}
fn installed(release: &Release, part: &str) -> Option<PathBuf> {
    let name = file_name(&release.platform, part);
    if PROGRAMS.contains(&part) {
        let programs = runtime_update::current_directory(&runtime_root().ok()?).ok()??;
        return Some(programs.join(name));
    }
    Some(native_cli::state_dir().ok()?.join("bin").join(name))
}
/// A broken connection goes on from where it stopped, also hours later.
fn download(found: &Found, part: &str, to: &Path) -> Result<()> {
    let wanted = &found.release.parts[part];
    let begun = || fs::metadata(to).map_or(0, |meta| meta.len());
    if begun() >= wanted.bytes && begun() > 0 {
        fs::remove_file(to)?;
    }
    let url = found.place.part(&found.release, wanted);
    let output = to.to_string_lossy();
    let limit = wanted.bytes.to_string();
    let patient = [
        "--speed-limit",
        "1000",
        "--speed-time",
        "30",
        "--max-time",
        "1800",
        "--max-filesize",
        &limit,
        "--output",
        &output,
    ];
    let whole = || curl(found.way, &patient, &url, 1810);
    if begun() > 0 {
        let rest = [&patient[..], &["--continue-at", "-"]].concat();
        if curl(found.way, &rest, &url, 1810).is_err() {
            fs::remove_file(to)?;
            whole()?;
        }
    } else {
        whole()?;
    }
    if !is_part(&found.release, part, to) {
        let _ = fs::remove_file(to);
        return Err("он не тот, что подписан".into());
    }
    Ok(())
}
fn same_file(from: &Path, to: &Path) -> Result<()> {
    if fs::hard_link(from, to).is_err() {
        fs::copy(from, to)?;
    }
    Ok(())
}
/// Gathers the version in `stage`: the programs with their manifest, and the
/// engine in a folder of its own. Files that did not change are not downloaded.
pub(super) fn gather(found: &Found, stage: &Path) -> Result<Vec<String>> {
    let release = &found.release;
    let downloads = runtime_root()?.join(DOWNLOADS);
    fs::create_dir_all(&downloads)?;
    for entry in fs::read_dir(&downloads)?.flatten() {
        let name = entry.file_name();
        if !release.parts.values().any(|part| *part.sha256 == *name) {
            fs::remove_file(entry.path())?;
        }
    }
    for (name, part) in &release.parts {
        let ready = downloads.join(&part.sha256);
        if is_part(release, name, &ready) {
            continue;
        }
        match installed(release, name).filter(|path| is_part(release, name, path)) {
            Some(path) => {
                fs::copy(path, &ready)?;
            }
            None => download(found, name, &ready)
                .map_err(|error| format!("файл обновления {name} не скачался: {error}"))?,
        }
    }
    let engine = stage.join(NEW_ENGINE);
    fs::create_dir_all(&engine)?;
    for (name, part) in &release.parts {
        let program = PROGRAMS.contains(&name.as_str());
        let folder = if program { stage } else { &engine };
        let to = folder.join(file_name(&release.platform, name));
        same_file(&downloads.join(&part.sha256), &to)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = match (program, name.ends_with(".dat")) {
                (true, _) => 0o755,
                (false, true) => 0o600,
                (false, false) => 0o700,
            };
            fs::set_permissions(&to, fs::Permissions::from_mode(mode))?;
        }
    }
    let both = |part: &str| {
        let folder = if PROGRAMS.contains(&part) {
            stage
        } else {
            &engine
        };
        is_part(
            release,
            part,
            &folder.join(file_name(&release.platform, part)),
        )
    };
    if let Some(part) = release.parts.keys().find(|part| !both(part)) {
        return Err(format!("файл обновления {part} изменился на диске").into());
    }
    write_private(
        &stage.join(runtime_update::MANIFEST),
        &serde_json::to_vec(&found.manifest())?,
    )?;
    // A program for another system or a damaged one says so before anything
    // is replaced.
    for part in engine_parts(release).filter(|part| !part.ends_with(".dat")) {
        let program = engine.join(file_name(&release.platform, part));
        checked(&program.to_string_lossy(), &["version"], None, 20)?;
    }
    Ok(engine_parts(release)
        .map(|part| file_name(&release.platform, part))
        .collect())
}
pub(super) fn forget_downloads() {
    if let Ok(root) = runtime_root() {
        let _ = fs::remove_dir_all(root.join(DOWNLOADS));
    }
}

#[cfg(test)]
mod tests {
    // Protects: a server cannot take a client back, below the installed version
    // or below the program that asks.
    use super::*;

    #[test]
    fn an_older_version_is_never_taken() {
        let release = |version: &str| Release {
            schema: String::new(),
            version: version.into(),
            commit: "b".repeat(40),
            platform: "linux-x64".into(),
            parts: Default::default(),
        };
        let here = |versions| Here {
            versions,
            commit: "a",
        };
        let judged = |version, here| judge(&release(version), &here);
        assert_eq!(judged("1.4.0", here(vec!["1.4.0", "1.4.1"])), Offer::Old);
        assert_eq!(judged("1.4.0", here(vec!["1.4.1", "1.4.0"])), Offer::Old);
        assert_eq!(judged("1.4.1", here(vec!["1.4.0", "1.4.1"])), Offer::New);
        let same = Here {
            versions: vec!["1.4.0"],
            commit: &"b".repeat(40),
        };
        assert_eq!(judge(&release("1.4.0"), &same), Offer::Same);
    }
}
