//! The launchd service of the engine. A connection that 1.4 has started keeps
//! its earlier name while it runs; whoever writes its description next gives it
//! the new one, and the file takes the name of its service before the next start.
use super::*;
use bez_platform::adapters::macos_xray::ENGINE_SERVICES;

const OLD_LABEL: &str = ENGINE_SERVICES[1];
pub(crate) const LABEL: &str = ENGINE_SERVICES[0];

pub(crate) fn is_engine_label(label: &Value) -> bool {
    label == LABEL || label == OLD_LABEL
}
fn label_in(folder: &Path) -> &'static str {
    let there = |label: &str| file_of(folder, label).symlink_metadata().is_ok();
    if there(OLD_LABEL) && !there(LABEL) {
        OLD_LABEL
    } else {
        LABEL
    }
}
fn file_of(folder: &Path, label: &str) -> PathBuf {
    folder.join(format!("{label}.plist"))
}
fn folder() -> Result<PathBuf> {
    Ok(home()?.join("Library/LaunchAgents"))
}
/// The name that the service has now.
pub(crate) fn engine_label() -> &'static str {
    folder().map_or(LABEL, |folder| label_in(&folder))
}
pub(crate) fn xray_job() -> Result<PathBuf> {
    let folder = folder()?;
    Ok(file_of(&folder, label_in(&folder)))
}
/// Only while the service is stopped: launchd knows it by the earlier name.
pub(crate) fn name_by_label() -> Result<PathBuf> {
    let folder = folder()?;
    let path = file_of(&folder, label_in(&folder));
    let written = checked(
        Path::new("/usr/bin/plutil"),
        &[
            "-extract",
            "Label",
            "raw",
            "-o",
            "-",
            path.to_str().ok_or("invalid launchd path")?,
        ],
        None,
        4,
    )?;
    follow_label(&folder, written.trim())
}
fn follow_label(folder: &Path, written: &str) -> Result<PathBuf> {
    let written = [LABEL, OLD_LABEL]
        .into_iter()
        .find(|label| *label == written)
        .ok_or("unexpected Xray launchd label")?;
    let (from, to) = (label_in(folder), file_of(folder, written));
    if from != written {
        fs::rename(file_of(folder, from), &to)?;
    }
    Ok(to)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: the file is always where launchd is told to look for it, also
    // when a version that does not work gives the service of 1.4 back.
    #[test]
    fn the_file_takes_the_name_of_its_service_and_returns() {
        let folder = std::env::temp_dir().join(format!("bezvpn-engine-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        assert_eq!(label_in(&folder), LABEL);
        fs::write(file_of(&folder, OLD_LABEL), b"job").unwrap();
        assert_eq!(label_in(&folder), OLD_LABEL);
        assert_eq!(
            follow_label(&folder, OLD_LABEL).unwrap(),
            file_of(&folder, OLD_LABEL)
        );
        for (written, gone) in [(LABEL, OLD_LABEL), (OLD_LABEL, LABEL)] {
            assert_eq!(
                follow_label(&folder, written).unwrap(),
                file_of(&folder, written)
            );
            assert_eq!(label_in(&folder), written);
            assert!(!file_of(&folder, gone).exists());
        }
        assert!(follow_label(&folder, "com.example.other").is_err());
        fs::remove_dir_all(folder).unwrap();
    }
}
