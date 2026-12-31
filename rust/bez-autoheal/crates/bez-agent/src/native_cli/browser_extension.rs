//! The Chrome extension that the client carries, keeps in a folder of its own
//! and hears from. What it means is decided in `bez_core::policy::browser_extension`.
use super::*;
use bez_platform::policy::browser_extension::{extension_status, ExtensionStatus, Report};

const FOLDER: &str = "BezVPN-Chrome";
const REPORT: &str = "browser-extension-report.json";

macro_rules! files {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_bytes!(concat!("../../../../../../browser/bez-recovery/", $name)))),*]
    };
}
const FILES: &[(&str, &[u8])] = files![
    "background.js",
    "controller.js",
    "core.js",
    "icon-128.png",
    "icon-16.png",
    "icon-32.png",
    "identity.json",
    "manifest.json",
    "native-transport.js",
    "offer-card.js",
    "page-hosts-core.js",
    "page-hosts-panel.js",
    "page-hosts.js",
    "popup-core.js",
    "popup.css",
    "popup.html",
    "popup.js",
    "presence.js",
    "proxy-controller.js",
    "proxy-core.js",
    "site-controller.js",
    "site-core.js",
    "stall-core.js",
    "stall-watch.js",
    "voice-content.js",
    "voice.js",
];

pub(super) fn folder(root: &Path) -> PathBuf {
    root.join(FOLDER)
}
/// The version that this client carries.
pub(crate) fn carried_version() -> String {
    FILES
        .iter()
        .find(|(name, _)| *name == "manifest.json")
        .and_then(|(_, bytes)| serde_json::from_slice::<Value>(bytes).ok())
        .and_then(|manifest| manifest["version"].as_str().map(str::to_owned))
        .unwrap_or_default()
}
fn same(path: &Path, expected: &[u8]) -> bool {
    read_file(path, MAX_FILE, false).is_ok_and(|bytes| bytes == expected)
}
pub(super) fn laid_out(root: &Path) -> bool {
    FILES
        .iter()
        .all(|(name, bytes)| same(&folder(root).join(name), bytes))
}
/// Chrome loads the folder itself, so it must stay in one place. The manifest
/// goes last: its version is what tells the extension to load itself again.
pub(super) fn lay_out(root: &Path) -> Result<()> {
    let folder = folder(root);
    match fs::symlink_metadata(&folder) {
        Ok(meta) if !meta.is_dir() || meta.file_type().is_symlink() => {
            return Err("the extension folder is not an ordinary folder".into());
        }
        Ok(_) => {}
        Err(_) => fs::create_dir(&folder)?,
    }
    let (manifest, rest): (Vec<_>, Vec<_>) =
        FILES.iter().partition(|(name, _)| *name == "manifest.json");
    for (name, bytes) in rest.into_iter().chain(manifest) {
        let path = folder.join(name);
        if !same(&path, bytes) {
            atomic_write(&path, bytes)?;
        }
    }
    Ok(())
}
/// A new client brings a new extension to those who already use it.
pub(crate) fn refresh() -> Result<()> {
    browser::keep_registration()?;
    let root = state_dir()?;
    if folder(&root).is_dir() {
        lay_out(&root)?;
    }
    Ok(())
}
pub(super) fn heard(root: &Path, version: &str, site_access: bool, now_ms: u64) -> Result<()> {
    let report = Report {
        version: version.into(),
        site_access,
        at_unix_ms: now_ms,
    };
    atomic_write(&root.join(REPORT), &serde_json::to_vec(&report)?)
}
/// Chrome was disconnected: whatever was heard before no longer counts.
pub(super) fn forget(root: &Path) -> Result<()> {
    match fs::remove_file(root.join(REPORT)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}
pub(super) fn status(root: &Path, registered: bool, now_ms: u64) -> ExtensionStatus {
    let report = read_file(&root.join(REPORT), 65_536, false)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Report>(&bytes).ok());
    extension_status(registered && laid_out(root), report.as_ref(), now_ms)
}
/// Opens the file manager with the folder selected, ready to be dragged.
pub(super) fn reveal(root: &Path) -> Result<()> {
    let folder = folder(root);
    if !folder.is_dir() {
        return Err("Сначала подготовьте расширение".into());
    }
    let folder = folder.to_str().ok_or("extension path is not UTF-8")?;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let system = bez_platform::adapters::windows_native::system_executable("cmd.exe")?;
        let windows = system.ancestors().nth(2).ok_or("no folder of Windows")?;
        // The Explorer answers with a failure also when it has opened the window.
        std::process::Command::new(windows.join("explorer.exe"))
            .raw_arg(format!("/select,\"{folder}\""))
            .spawn()?;
        return Ok(());
    }
    #[cfg(not(windows))]
    let (program, arguments): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("/usr/bin/open", &["-R", folder])
    } else {
        ("/usr/bin/xdg-open", &[folder])
    };
    #[cfg(not(windows))]
    checked(Path::new(program), arguments, None, 5).map(|_| ())
}

#[cfg(test)]
mod tests {
    // Protects: every file of the extension reaches the person and an updated
    // client replaces an older copy.
    use super::*;
    use bez_platform::policy::browser_extension::State;

    fn directory(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("bez-ext-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn the_client_carries_every_file_of_the_extension() {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../browser/bez-recovery");
        let mut present = fs::read_dir(source)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != "README.md")
            .collect::<Vec<_>>();
        present.sort();
        assert_eq!(
            present,
            FILES.iter().map(|(name, _)| *name).collect::<Vec<_>>()
        );
        assert!(!carried_version().is_empty());
    }

    #[test]
    fn an_older_copy_is_replaced_and_the_state_follows_what_chrome_said() {
        let root = directory("copy");
        let state = |now| status(&root, true, now).state;
        assert_eq!(state(5), State::NotPrepared);
        lay_out(&root).unwrap();
        assert_eq!(state(5), State::NotInstalled);
        heard(&root, &carried_version(), false, 5).unwrap();
        assert_eq!(state(6), State::NoAccess);
        heard(&root, &carried_version(), true, 7).unwrap();
        assert_eq!(state(8), State::Works);
        fs::write(folder(&root).join("core.js"), b"old").unwrap();
        assert!(!laid_out(&root));
        lay_out(&root).unwrap();
        assert!(laid_out(&root));
        forget(&root).unwrap();
        forget(&root).unwrap();
        assert_eq!(state(9), State::NotInstalled);
        fs::remove_dir_all(root).unwrap();
    }
}
