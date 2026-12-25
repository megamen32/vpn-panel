//! Mac and Linux: the command that people type leads to the installed program.
use super::*;

/// The name people type.
pub(super) const LAUNCHER: &str = "bezvpn";
// REMOVE_AFTER(2027-03-25): the command `bez` of 1.4; `bezvpn` replaces it.
const OLD_LAUNCHER: &str = "bez";
/// Those who typed `bez` before go on typing it.
#[cfg(any(target_os = "macos", test))]
pub(super) fn keep_old_too() -> Result<()> {
    lead(&home()?.join(".local/bin"), OLD_LAUNCHER, LAUNCHER.as_ref())
}
/// An update replaces only the programs, so the new version gives an older
/// installation its new command itself.
pub(crate) fn keep_command() -> Result<()> {
    new_name(&home()?.join(".local/bin"), &stable_binary("bez")?)
}
/// `program` is where the installed version is now, under either of its names.
fn new_name(folder: &Path, program: &Path) -> Result<()> {
    let leads = |command: &str| fs::read_link(folder.join(command)).ok();
    let ours = |to: PathBuf| to.with_file_name("") == program.with_file_name("");
    let (new, old) = (leads(LAUNCHER), leads(OLD_LAUNCHER));
    let taken = fs::symlink_metadata(folder.join(LAUNCHER)).is_ok();
    let done = new.as_deref() == Some(program);
    let old_is_ours = old.is_some_and(ours);
    if done
        || !(if taken {
            new.is_some_and(ours)
        } else {
            old_is_ours
        })
    {
        return Ok(());
    }
    lead(folder, LAUNCHER, program)?;
    if old_is_ours {
        lead(folder, OLD_LAUNCHER, LAUNCHER.as_ref())?;
    }
    Ok(())
}
/// Makes the command lead to the program in one step.
fn lead(folder: &Path, command: &str, program: &Path) -> Result<()> {
    let staged = folder.join(format!(".bezvpn-{command}-{}", std::process::id()));
    std::os::unix::fs::symlink(program, &staged)?;
    fs::rename(&staged, folder.join(command))
        .inspect_err(|_| drop(fs::remove_file(&staged)))
        .map_err(|error| format!("~/.local/bin/{command}: {error}").into())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: after an update the new command works, the old one still does,
    // and a program of the person under either name stays.
    #[test]
    fn an_older_installation_gets_the_new_command() {
        let folder = std::env::temp_dir().join(format!("bezvpn-command-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        let earlier = Path::new("/fixture/current/bez");
        let program = Path::new("/fixture/current/bezvpn");
        let leads = |name: &str| fs::read_link(folder.join(name)).ok();
        new_name(&folder, program).unwrap();
        assert_eq!(leads(LAUNCHER), None);
        lead(&folder, OLD_LAUNCHER, Path::new("/their/own")).unwrap();
        new_name(&folder, program).unwrap();
        assert_eq!(leads(LAUNCHER), None);
        lead(&folder, OLD_LAUNCHER, earlier).unwrap();
        new_name(&folder, earlier).unwrap();
        assert_eq!(leads(LAUNCHER).as_deref(), Some(earlier));
        // The next version has its programs under the new name.
        new_name(&folder, program).unwrap();
        assert_eq!(leads(LAUNCHER).as_deref(), Some(program));
        assert_eq!(leads(OLD_LAUNCHER).as_deref(), Some(Path::new(LAUNCHER)));
        // On Linux there was never another command.
        fs::remove_file(folder.join(OLD_LAUNCHER)).unwrap();
        lead(&folder, LAUNCHER, earlier).unwrap();
        new_name(&folder, program).unwrap();
        assert_eq!(leads(LAUNCHER).as_deref(), Some(program));
        assert_eq!(leads(OLD_LAUNCHER), None);
        lead(&folder, LAUNCHER, Path::new("/their/own")).unwrap();
        new_name(&folder, program).unwrap();
        assert_eq!(leads(LAUNCHER).as_deref(), Some(Path::new("/their/own")));
        fs::remove_dir_all(folder).unwrap();
    }
}
