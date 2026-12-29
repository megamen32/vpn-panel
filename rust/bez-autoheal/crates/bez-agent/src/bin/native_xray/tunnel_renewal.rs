//! The administrator's part takes a new version of itself. Whoever asks is an
//! ordinary user, so nothing is believed but the signature of BezVPN: the files
//! are read once, checked in memory, and only these bytes are written down.
use super::{system, Result};
use bez_core::policy::release::{carrier, TUNNEL_PROGRAM};
use bez_platform::release_files;
use bez_platform::runtime_update::host_platform;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

/// This very program is the installed version, so it knows what is too old.
const VERSION: &str = env!("BEZ_RELEASE_VERSION");
const COMMIT: &str = env!("BEZ_SOURCE_COMMIT");
const NEXT: &str = "next-";
const BEFORE: &str = "before-";

/// A file of the administrator's part: its installed name, how to see that it
/// starts, and what is inside.
type Part = (&'static str, &'static [&'static str], Vec<u8>);

fn read(folder: &Path) -> Result<Vec<Part>> {
    let keys = release_files::trusted();
    let here = (host_platform()?, VERSION, COMMIT);
    let release = release_files::offered(folder, here, &keys, system::read_plain)?;
    let part = |name: &str| release_files::offered_part(&release, name, folder, system::read_plain);
    Ok(vec![
        (
            system::PROGRAM_NAME,
            &["tunnel", "ready"],
            part(TUNNEL_PROGRAM)?,
        ),
        (
            system::ENGINE_NAME,
            &["version"],
            part(carrier(&release.platform))?,
        ),
    ])
}
fn starts(program: &Path, words: &[&str]) -> Result<()> {
    let mut command = Command::new(program);
    command.args(words).stdin(Stdio::null());
    system::hide(&mut command);
    let done = command.output().map_err(|error| error.to_string())?;
    if done.status.success() {
        return Ok(());
    }
    let reason = String::from_utf8_lossy(&done.stderr);
    let reason = reason.trim().trim_start_matches("BezVPN: ");
    Err(reason.chars().take(300).collect())
}
fn drop_old(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{}: {error}", path.display()))
        }
        _ => Ok(()),
    }
}
/// `from` takes the place of `name`, which goes on under the name of `to`.
/// Windows moves a program that runs, but does not write over it.
fn exchange(programs: &Path, name: &str, from: &str, to: &str) -> Result<()> {
    let [now, from, to] = ["", from, to].map(|word| programs.join(format!("{word}{name}")));
    drop_old(&to)?;
    if fs::hard_link(&now, &to).is_ok() && fs::rename(&from, &now).is_ok() {
        return Ok(());
    }
    let _ = fs::remove_file(&to);
    fs::rename(&now, &to)
        .and_then(|()| {
            fs::rename(&from, &now).inspect_err(|_| {
                let _ = fs::rename(&to, &now);
            })
        })
        .map_err(|error| format!("{}: {error}", now.display()))
}
/// `exchange` for a program that an earlier version did not have: there is
/// nothing to put aside, and going back means that it is gone again.
fn exchange_or_add(programs: &Path, name: &str, from: &str, to: &str) -> Result<()> {
    let [now, from_path] = ["", from].map(|word| programs.join(format!("{word}{name}")));
    match (now.exists(), from_path.exists()) {
        (false, true) => {
            fs::rename(&from_path, &now).map_err(|error| format!("{}: {error}", now.display()))
        }
        (true, false) if from == BEFORE => drop_old(&now),
        _ => exchange(programs, name, from, to),
    }
}
/// The new program itself brings the rest in order: the service, the rights.
fn settle_in(programs: &Path, worked: &system::Work) -> Result<()> {
    starts(&programs.join(system::PROGRAM_NAME), &["tunnel", "arrange"])?;
    system::resume(worked)
}
/// Replaces both programs. What worked before has to work again, else the old
/// ones come back.
pub(super) fn renew(folder: &Path) -> Result<()> {
    let programs = system::programs()?;
    let parts = read(folder)?;
    for (name, words, bytes) in &parts {
        let next = programs.join(format!("{NEXT}{name}"));
        system::place(&next, bytes, 0o755)?;
        starts(&next, words)
            .map_err(|reason| format!("новая программа {name} не запускается: {reason}"))?;
    }
    let worked = system::pause()?;
    let mut moved = Vec::new();
    let result = parts
        .iter()
        .try_for_each(|(name, ..)| {
            exchange_or_add(&programs, name, NEXT, BEFORE)?;
            moved.push(*name);
            Ok(())
        })
        .and_then(|()| settle_in(&programs, &worked));
    if let Err(reason) = result {
        let back = moved
            .iter()
            .try_for_each(|name| exchange_or_add(&programs, name, BEFORE, NEXT))
            .and_then(|()| settle_in(&programs, &worked));
        forget(&programs);
        return Err(match back {
            Ok(()) => format!("новая версия не заработала, прежняя возвращена: {reason}"),
            Err(second) => format!("{reason}; прежняя версия тоже не заработала: {second}"),
        });
    }
    forget(&programs);
    system::forget_earlier()
}
/// On Windows the program that does this still runs from the old file, so that
/// one goes away the next time.
fn forget(programs: &Path) {
    for name in [system::PROGRAM_NAME, system::ENGINE_NAME] {
        for word in [NEXT, BEFORE] {
            let _ = fs::remove_file(programs.join(format!("{word}{name}")));
        }
    }
}

#[cfg(test)]
mod tests {
    // Protects: the old program is never lost while the new one takes its place.
    use super::*;

    #[test]
    fn a_program_goes_aside_and_comes_back() {
        let folder = std::env::temp_dir().join(format!("bezvpn-renewal-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let holds = |name: &str| fs::read_to_string(folder.join(name)).ok();
        fs::write(folder.join("tunnel"), "old").unwrap();
        fs::write(folder.join("before-tunnel"), "left from earlier").unwrap();
        assert!(exchange(&folder, "tunnel", NEXT, BEFORE).is_err());
        assert_eq!(holds("tunnel").as_deref(), Some("old"));
        fs::write(folder.join("next-tunnel"), "new").unwrap();
        exchange(&folder, "tunnel", NEXT, BEFORE).unwrap();
        assert_eq!(holds("tunnel").as_deref(), Some("new"));
        assert_eq!(holds("before-tunnel").as_deref(), Some("old"));
        exchange(&folder, "tunnel", BEFORE, NEXT).unwrap();
        assert_eq!(holds("tunnel").as_deref(), Some("old"));
        fs::remove_dir_all(folder).unwrap();
    }
    // Protects: an update that brings a new program can be taken back whole.
    #[test]
    fn a_program_that_was_not_there_comes_and_goes() {
        let folder = std::env::temp_dir().join(format!("bezvpn-added-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        assert!(exchange_or_add(&folder, "xray", NEXT, BEFORE).is_err());
        fs::write(folder.join("next-xray"), "new").unwrap();
        exchange_or_add(&folder, "xray", NEXT, BEFORE).unwrap();
        assert_eq!(fs::read_to_string(folder.join("xray")).unwrap(), "new");
        exchange_or_add(&folder, "xray", BEFORE, NEXT).unwrap();
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
        fs::remove_dir_all(folder).unwrap();
    }
}
