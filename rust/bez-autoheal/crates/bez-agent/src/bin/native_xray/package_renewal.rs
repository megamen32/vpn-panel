//! The installed package of the Mac takes a new version of itself, without a
//! password. Whoever asks is an ordinary user, so nothing is believed but the
//! signature of BezVPN: every file is read once and checked in memory, and only
//! these bytes are written down.
//!
//! The new folder is made ready next to the old one, both change places in one
//! step, and the old one returns when the new one does not settle in. It also
//! returns when the client of the new version does not work: the client asks for
//! that right after the update, later the old version is not to be had.
use super::Result;
use bez_core::policy::release::{disk_name, parts, Release};
use bez_platform::release_files::{self, read_plain};
use bez_platform::runtime_update::{self, host_platform};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const CURRENT: &str = "runtime";
const NEXT: &str = "runtime-next";
/// Lies here from the exchange until everything is in order: a computer that
/// was switched off in between does it again.
pub(super) const UNFINISHED: &str = "renewal-unfinished";
/// The package before the last renewal, until the client confirms the new one.
const BEFORE: &str = "runtime-before";
/// An old version is a hole for whoever knows its mistakes, so the way back is
/// open only as long as an update of the client may take.
const WAY_BACK: Duration = Duration::from_secs(20 * 60);

/// What is installed: this very program belongs to the package.
pub(super) struct Here<'a> {
    pub(super) support: &'a Path,
    pub(super) version: &'a str,
    pub(super) commit: &'a str,
    pub(super) keys: &'a [Vec<u8>],
}

/// `starts` looks at the new programs before anything changes, `arrange` lets
/// the package in the folder bring the rest of the system in order.
pub(super) fn renew(
    here: &Here,
    folder: &Path,
    starts: impl Fn(&Path, &Release) -> Result<()>,
    arrange: impl Fn(&Path) -> Result<()>,
) -> Result<()> {
    let _alone = lock(here.support)?;
    forget(here.support)?;
    let installed = (host_platform()?, here.version, here.commit);
    let release = release_files::offered(folder, installed, here.keys, read_plain)?;
    let [current, next] = [CURRENT, NEXT].map(|name| here.support.join(name));
    let ready = lay(&release, folder, &current, &next).and_then(|()| {
        starts(&next, &release).map_err(|reason| format!("новая версия не запускается: {reason}"))
    });
    if let Err(reason) = ready {
        let _ = fs::remove_dir_all(&next);
        return Err(reason);
    }
    let unfinished = here.support.join(UNFINISHED);
    File::create(&unfinished)
        .and_then(|mark| mark.sync_all())
        .map_err(told(&unfinished))?;
    exchange(&current, &next)?;
    if let Err(reason) = arrange(&current) {
        exchange(&current, &next)?;
        let back = arrange(&current);
        if back.is_ok() {
            let _ = fs::remove_file(&unfinished);
            let _ = fs::remove_dir_all(&next);
        }
        return Err(match back {
            Ok(()) => format!("новая версия не заработала, прежняя возвращена: {reason}"),
            Err(second) => format!("{reason}; прежняя версия тоже не заработала: {second}"),
        });
    }
    fs::remove_file(&unfinished).map_err(told(&unfinished))?;
    let before = here.support.join(BEFORE);
    fs::rename(&next, &before).map_err(told(&next))?;
    // The folder is as old as its own version, its new age is that of the renewal.
    File::open(&before)
        .and_then(|folder| folder.set_modified(SystemTime::now()))
        .map_err(told(&before))
}

/// The client of the new version did not work: the package goes back with it.
pub(super) fn back(support: &Path, arrange: impl Fn(&Path) -> Result<()>) -> Result<()> {
    let _alone = lock(support)?;
    let [current, before] = [CURRENT, BEFORE].map(|name| support.join(name));
    let age = fs::symlink_metadata(&before)
        .and_then(|folder| folder.modified())
        .map_err(|_| "прежней версии системной части уже нет")?
        .elapsed();
    // A clock that went back tells nothing about the age.
    if !age.is_ok_and(|age| age <= WAY_BACK) {
        forget(support)?;
        return Err("прежняя версия системной части уже не возвращается".into());
    }
    exchange(&current, &before)?;
    if let Err(reason) = arrange(&current) {
        exchange(&current, &before)?;
        return Err(match arrange(&current) {
            Ok(()) => format!("прежняя системная часть не заработала, осталась новая: {reason}"),
            Err(second) => format!("{reason}; новая системная часть тоже не заработала: {second}"),
        });
    }
    forget(support)
}
/// The client of the new version works: there is no way back any more.
pub(super) fn done(support: &Path) -> Result<()> {
    let _alone = lock(support)?;
    forget(support)
}
fn forget(support: &Path) -> Result<()> {
    let before = support.join(BEFORE);
    match fs::remove_dir_all(&before) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(told(&before)(error)),
        _ => Ok(()),
    }
}

fn told(path: &Path) -> impl Fn(std::io::Error) -> String + '_ {
    move |error| format!("{}: {error}", path.display())
}

/// Two updates at once would mix their files. A program that is just being
/// started holds a copy of the lock for a moment, so one refusal means nothing.
fn lock(support: &Path) -> Result<File> {
    let path = support.join("renewal.lock");
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(told(&path))?;
    let until = Instant::now() + Duration::from_secs(3);
    // SAFETY: the file is open; the lock goes away with it.
    while unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        if Instant::now() >= until {
            return Err("системная часть уже обновляется".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(file)
}

/// Puts the whole package into `next`. Only what no version replaces comes from
/// the old folder: the address of the site and the licences.
fn lay(release: &Release, folder: &Path, current: &Path, next: &Path) -> Result<()> {
    if fs::symlink_metadata(next).is_ok() {
        fs::remove_dir_all(next).map_err(told(next))?;
    }
    fs::create_dir(next).map_err(told(next))?;
    belongs_to_system(next, 0o755)?;
    for entry in fs::read_dir(current).map_err(told(current))? {
        let entry = entry.map_err(told(current))?;
        let name = entry.file_name();
        let kept = name == "site" || name.to_string_lossy().starts_with("LICENSE");
        if kept && entry.file_type().is_ok_and(|kind| kind.is_file()) {
            let bytes = fs::read(entry.path()).map_err(told(current))?;
            write(&next.join(name), &bytes, 0o644)?;
        }
    }
    for part in parts(&release.platform) {
        let bytes = release_files::offered_part(release, part, folder, read_plain)?;
        let mode = if part.ends_with(".dat") { 0o644 } else { 0o755 };
        write(&next.join(disk_name(part)), &bytes, mode)?;
    }
    let manifest = serde_json::to_vec_pretty(&release_files::manifest(release))
        .map_err(|error| error.to_string())?;
    write(&next.join(runtime_update::MANIFEST), &manifest, 0o644)?;
    File::open(next)
        .and_then(|folder| folder.sync_all())
        .map_err(told(next))
}
fn write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(told(path))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(told(path))?;
    belongs_to_system(path, mode)
}
fn belongs_to_system(path: &Path, mode: u32) -> Result<()> {
    // SAFETY: asks who runs this program, touches nothing.
    if unsafe { libc::geteuid() } == 0 {
        std::os::unix::fs::chown(path, Some(0), Some(0)).map_err(told(path))?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(told(path))
}

/// Both folders change places in one step: at no moment is one of them missing.
fn exchange(left: &Path, right: &Path) -> Result<()> {
    let name = |path: &Path| CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string());
    let (from, to) = (name(left)?, name(right)?);
    // SAFETY: both names end with a zero and outlive the call.
    #[cfg(target_os = "macos")]
    let code = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_SWAP) };
    // SAFETY: as above.
    #[cfg(target_os = "linux")]
    let code = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if code == 0 {
        return Ok(());
    }
    Err(told(left)(std::io::Error::last_os_error()))
}

/// Runs a program of the package and gives what it says.
pub(super) fn answer(program: &Path, words: &[&str]) -> Result<String> {
    let done = Command::new(program)
        .args(words)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::null())
        .output()
        .map_err(told(program))?;
    if done.status.success() {
        return Ok(String::from_utf8_lossy(&done.stdout).into_owned());
    }
    let reason = String::from_utf8_lossy(&done.stderr);
    let name = program.file_name().unwrap_or_default().to_string_lossy();
    Err(format!(
        "{name}: {}",
        reason.trim().chars().take(300).collect::<String>()
    ))
}

#[cfg(test)]
mod tests {
    // Protects: the package is always whole. Nothing that is not signed gets in,
    // and a version that does not settle in leaves the old one as it was.
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::cell::RefCell;
    use std::path::PathBuf;

    struct World {
        root: PathBuf,
        key: Ed25519KeyPair,
    }
    impl World {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("bezvpn-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let runtime = root.join("support").join(CURRENT);
            fs::create_dir_all(&runtime).unwrap();
            for (name, text) in [("bezvpn", "old"), ("site", "https://site"), ("gone", "old")] {
                fs::write(runtime.join(name), text).unwrap();
            }
            let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
            Self { root, key }
        }
        fn offer(&self, version: &str) -> PathBuf {
            let folder = self.root.join("offer");
            let _ = fs::remove_dir_all(&folder);
            fs::create_dir_all(&folder).unwrap();
            let platform = host_platform().unwrap();
            let parts = parts(platform)
                .map(|part| {
                    let text = format!("{part} {version}");
                    fs::write(folder.join(disk_name(part)), &text).unwrap();
                    let sha256 = runtime_update::hash_bytes(text.as_bytes());
                    let bytes = text.len() as u64;
                    let part_of = bez_core::policy::release::Part { sha256, bytes };
                    (part.to_owned(), part_of)
                })
                .collect();
            let release = Release {
                schema: bez_core::policy::release::SCHEMA.into(),
                version: version.into(),
                commit: "2".repeat(40),
                platform: platform.into(),
                parts,
            };
            let list = serde_json::to_vec(&release).unwrap();
            let signature = self.key.sign(&list);
            let hex = signature.as_ref().iter().map(|byte| format!("{byte:02x}"));
            fs::write(folder.join(release_files::LIST), &list).unwrap();
            fs::write(
                folder.join(release_files::SIGNATURE),
                hex.collect::<String>(),
            )
            .unwrap();
            folder
        }
        fn renew(
            &self,
            offer: &Path,
            starts: impl Fn(&Path, &Release) -> Result<()>,
            arrange: impl Fn(&Path) -> Result<()>,
        ) -> Result<()> {
            let (support, commit) = (self.root.join("support"), "1".repeat(40));
            let here = Here {
                support: &support,
                version: "1.5.0",
                commit: &commit,
                keys: &[self.key.public_key().as_ref().to_vec()],
            };
            renew(&here, offer, starts, arrange)
        }
        fn holds(&self, name: &str) -> Option<String> {
            fs::read_to_string(self.root.join("support").join(CURRENT).join(name)).ok()
        }
        fn is_clean(&self) -> bool {
            [NEXT, UNFINISHED, BEFORE]
                .iter()
                .all(|name| !self.root.join("support").join(name).exists())
        }
    }
    impl Drop for World {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    fn fine(_: &Path) -> Result<()> {
        Ok(())
    }
    fn starts(_: &Path, _: &Release) -> Result<()> {
        Ok(())
    }

    #[test]
    fn a_signed_version_takes_the_place_whole() {
        let world = World::new("package");
        world.renew(&world.offer("1.5.1"), starts, fine).unwrap();
        assert_eq!(world.holds("bezvpn").as_deref(), Some("bez 1.5.1"));
        assert_eq!(world.holds("site").as_deref(), Some("https://site"));
        assert_eq!(world.holds("gone"), None);
        let runtime = world.root.join("support").join(CURRENT);
        assert_eq!(
            runtime_update::verify_bundle(&runtime).unwrap().version,
            "1.5.1"
        );
        done(&world.root.join("support")).unwrap();
        assert!(world.is_clean());
    }

    #[test]
    fn the_package_goes_back_with_its_client_but_only_right_away() {
        let world = World::new("package-return");
        let support = world.root.join("support");
        let renewed = || world.renew(&world.offer("1.5.1"), starts, fine).unwrap();
        renewed();
        back(&support, fine).unwrap();
        assert_eq!(world.holds("bezvpn").as_deref(), Some("old"));
        assert!(world.is_clean());
        assert!(back(&support, fine).unwrap_err().contains("уже нет"));

        renewed();
        let error = back(&support, |runtime| {
            let inside = fs::read_to_string(runtime.join("bezvpn")).unwrap();
            (inside != "old").then_some(()).ok_or("не хочу".into())
        });
        assert!(error.unwrap_err().contains("осталась новая: не хочу"));
        assert_eq!(world.holds("bezvpn").as_deref(), Some("bez 1.5.1"));

        let long_ago = SystemTime::now() - WAY_BACK - Duration::from_secs(5);
        let before = File::open(support.join(BEFORE)).unwrap();
        before.set_modified(long_ago).unwrap();
        let error = back(&support, |_| panic!("too late")).unwrap_err();
        assert!(error.contains("уже не возвращается"), "{error}");
        assert_eq!(world.holds("bezvpn").as_deref(), Some("bez 1.5.1"));
        assert!(world.is_clean());
    }

    #[test]
    fn a_version_that_does_not_work_goes_away_again() {
        let world = World::new("package-back");
        let seen = RefCell::new(Vec::new());
        let error = world
            .renew(&world.offer("1.5.1"), starts, |runtime| {
                let inside = fs::read_to_string(runtime.join("bezvpn")).unwrap();
                let new = inside != "old";
                seen.borrow_mut().push(inside);
                if new {
                    Err("не хочу".into())
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert!(error.contains("прежняя возвращена: не хочу"), "{error}");
        assert_eq!(*seen.borrow(), ["bez 1.5.1", "old"]);
        assert_eq!(world.holds("bezvpn").as_deref(), Some("old"));
        assert!(world.is_clean());
        let lame = |_: &Path, _: &Release| Err("сломано".into());
        let nothing = |_: &Path| -> Result<()> { panic!("nothing has changed yet") };
        assert!(world.renew(&world.offer("1.5.1"), lame, nothing).is_err());
        assert_eq!(world.holds("bezvpn").as_deref(), Some("old"));
        assert!(world.is_clean());
    }

    #[test]
    fn a_program_tells_why_it_does_not_start() {
        let shell = Path::new("/bin/sh");
        assert_eq!(answer(shell, &["-c", "echo $PATH$HOME"]).unwrap(), {
            "/usr/bin:/bin:/usr/sbin:/sbin\n"
        });
        let error = answer(shell, &["-c", "echo нет сети >&2; exit 3"]).unwrap_err();
        assert_eq!(error, "sh: нет сети");
        assert!(answer(Path::new("/no/such/program"), &[]).is_err());
    }

    #[test]
    fn nothing_else_gets_in() {
        let world = World::new("package-wrong");
        let never = |_: &Path| -> Result<()> { panic!("taken") };
        let refused = |offer: &Path| world.renew(offer, starts, never).unwrap_err();
        assert!(refused(&world.offer("1.4.9")).contains("старше"));
        let offer = world.offer("1.5.1");
        fs::write(offer.join("bezvpn-tray"), "bez-tray 6.6.6").unwrap();
        assert!(refused(&offer).contains("не тот, что подписан"));
        let offer = world.offer("1.5.1");
        fs::remove_file(offer.join("bezvpn")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", offer.join("bezvpn")).unwrap();
        assert!(refused(&offer).contains("не читается"));
        let offer = world.offer("1.5.1");
        let list = offer.join(release_files::LIST);
        let changed = fs::read_to_string(&list).unwrap().replace("1.5.1", "1.5.2");
        fs::write(&list, changed).unwrap();
        assert!(refused(&offer).contains("не подписано"));
        assert_eq!(world.holds("bezvpn").as_deref(), Some("old"));
        assert!(world.is_clean());
    }
}
