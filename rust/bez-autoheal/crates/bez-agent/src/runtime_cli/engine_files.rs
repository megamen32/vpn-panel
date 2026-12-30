//! Replaces the engine next to the settings together with the programs. The old
//! files lie aside until the new version has proved itself, also when the
//! computer goes down in between.
use super::*;

const ASIDE: &str = "before-update";
/// While this list is there, the new version has not proved itself.
const UNFINISHED: &str = "unfinished";
/// Clients before 1.6 kept a second engine here. The Mac keeps its own choice.
// REMOVE_AFTER(2027-06-30): nobody updates from 1.5 any more.
const SECOND_ENGINE: Option<&str> = if cfg!(target_os = "macos") {
    None
} else if cfg!(windows) {
    Some("sing-box.exe")
} else {
    Some("sing-box")
};

fn missing(path: &Path) -> bool {
    path.symlink_metadata().is_err()
}
/// The folders may lie on different disks; the file appears whole anyway.
fn put(from: &Path, to: &Path) -> Result<()> {
    if fs::rename(from, to).is_ok() {
        return Ok(());
    }
    put_copy(from, to)
}
fn put_copy(from: &Path, to: &Path) -> Result<()> {
    let near = to.with_extension("new");
    if !missing(&near) {
        fs::remove_file(&near)?;
    }
    // Windows flushes only a file that is open for writing.
    let (mut source, mut copy) = (File::open(from)?, File::create(&near)?);
    std::io::copy(&mut source, &mut copy)?;
    copy.set_permissions(source.metadata()?.permissions())?;
    copy.sync_all()?;
    drop(copy);
    fs::rename(&near, to)?;
    Ok(())
}
/// Takes the named files from `new`. A program that runs keeps its own file.
pub(super) fn replace(bin: &Path, new: &Path, names: &[String]) -> Result<()> {
    replace_by(put, bin, new, names)
}
/// The same, but `new` keeps its files: it is a package that a person holds.
pub(super) fn copy(bin: &Path, new: &Path, names: &[String]) -> Result<()> {
    replace_by(put_copy, bin, new, names)
}
fn replace_by(
    put: fn(&Path, &Path) -> Result<()>,
    bin: &Path,
    new: &Path,
    names: &[String],
) -> Result<()> {
    undo(bin)?;
    let aside = bin.join(ASIDE);
    fs::create_dir_all(&aside)?;
    write_private(&aside.join(UNFINISHED), names.join("\n").as_bytes())?;
    for name in names {
        if !missing(&bin.join(name)) {
            fs::rename(bin.join(name), aside.join(name))?;
        }
        put(&new.join(name), &bin.join(name))?;
    }
    Ok(())
}
/// Returns the old files of an unfinished update, if there is one.
pub(super) fn undo(bin: &Path) -> Result<bool> {
    let aside = bin.join(ASIDE);
    if missing(&aside.join(UNFINISHED)) {
        let _ = fs::remove_dir_all(aside);
        return Ok(false);
    }
    let names = String::from_utf8(read_small(&aside.join(UNFINISHED), 4096)?)?;
    for name in names.lines().filter(|name| !missing(&aside.join(name))) {
        // Windows does not replace the file of a program that runs.
        if !missing(&bin.join(name)) {
            let rejected = aside.join(format!("{name}.rejected"));
            let _ = fs::remove_file(&rejected);
            fs::rename(bin.join(name), rejected)?;
        }
        fs::rename(aside.join(name), bin.join(name))?;
    }
    settle(bin)?;
    Ok(true)
}
/// The new files stay, and what only the old version ran goes.
pub(super) fn finish(bin: &Path) -> Result<()> {
    settle(bin)?;
    if let Some(name) = SECOND_ENGINE {
        // One that still runs from here is removed the next time.
        let _ = fs::remove_file(bin.join(name));
    }
    Ok(())
}
fn settle(bin: &Path) -> Result<()> {
    let aside = bin.join(ASIDE);
    if !missing(&aside.join(UNFINISHED)) {
        fs::remove_file(aside.join(UNFINISHED))?;
    }
    // A program that still runs from here is removed the next time.
    let _ = fs::remove_dir_all(aside);
    Ok(())
}

#[cfg(test)]
mod tests {
    // Protects: a failed or interrupted update leaves exactly the old engine.
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("bez-engine-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("new")).unwrap();
        for name in ["xray", "geoip.dat"] {
            fs::write(root.join("bin").join(name), "old").unwrap();
        }
        for name in ["xray", "geoip.dat", "geosite.dat"] {
            fs::write(root.join("new").join(name), "new").unwrap();
        }
        root
    }
    fn names() -> Vec<String> {
        ["xray", "geoip.dat", "geosite.dat"]
            .map(String::from)
            .to_vec()
    }
    fn holds(root: &Path, text: &str) -> bool {
        ["xray", "geoip.dat"]
            .iter()
            .all(|name| fs::read_to_string(root.join("bin").join(name)).unwrap() == text)
    }

    #[test]
    fn a_proved_engine_stays_and_a_rejected_one_goes() {
        let root = folder("both");
        let bin = root.join("bin");
        replace(&bin, &root.join("new"), &names()).unwrap();
        assert!(holds(&root, "new"));
        assert!(undo(&bin).unwrap());
        assert!(holds(&root, "old"));
        fs::write(root.join("new/xray"), "new").unwrap();
        replace(&bin, &root.join("new"), &["xray".into()]).unwrap();
        finish(&bin).unwrap();
        assert!(!undo(&bin).unwrap());
        assert_eq!(fs::read_to_string(bin.join("xray")).unwrap(), "new");
        assert!(missing(&bin.join(ASIDE)));
        fs::remove_dir_all(root).unwrap();
    }
    // Protects: version 1.5 that comes back finds the second engine it needs,
    // and version 1.6 that stays does not keep it.
    #[test]
    fn the_second_engine_goes_only_with_the_version_that_ran_it() {
        let Some(second) = SECOND_ENGINE else { return };
        let root = folder("second");
        let bin = root.join("bin");
        fs::write(bin.join(second), "of 1.5").unwrap();
        replace(&bin, &root.join("new"), &["xray".into()]).unwrap();
        assert!(undo(&bin).unwrap());
        assert!(!missing(&bin.join(second)));
        finish(&bin).unwrap();
        assert!(missing(&bin.join(second)));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn an_update_interrupted_between_two_files_is_undone() {
        let root = folder("half");
        fs::remove_file(root.join("new/geoip.dat")).unwrap();
        let bin = root.join("bin");
        assert!(replace(&bin, &root.join("new"), &names()).is_err());
        assert!(undo(&bin).unwrap());
        assert!(holds(&root, "old"));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn a_package_keeps_its_files_and_their_permissions() {
        let root = folder("package");
        let (bin, new) = (root.join("bin"), root.join("new"));
        let mut only_read = fs::metadata(new.join("xray")).unwrap().permissions();
        only_read.set_readonly(true);
        fs::set_permissions(new.join("xray"), only_read).unwrap();
        fs::write(bin.join("xray.new"), "a copy that was cut off").unwrap();
        copy(&bin, &new, &names()).unwrap();
        assert!(holds(&root, "new"));
        assert_eq!(fs::read_to_string(new.join("xray")).unwrap(), "new");
        assert!(fs::metadata(bin.join("xray"))
            .unwrap()
            .permissions()
            .readonly());
        finish(&bin).unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
