//! Files that only the administrator changes, read and written whole.
use super::*;

pub(super) fn trusted(path: &Path, directory: bool) -> Result<()> {
    let metadata =
        fs::symlink_metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.file_type().is_symlink()
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        }
    {
        return Err(format!("Untrusted privileged DNS path: {}", path.display()));
    }
    Ok(())
}
pub(super) fn user_home(uid: u32) -> Result<PathBuf> {
    let entry = unsafe { libc::getpwuid(uid) };
    if entry.is_null() {
        return Err("Installing account is unavailable".into());
    }
    let entry = unsafe { &*entry };
    if entry.pw_uid != uid || entry.pw_dir.is_null() {
        return Err("Installing account is invalid".into());
    }
    let home = PathBuf::from(OsString::from_vec(
        unsafe { CStr::from_ptr(entry.pw_dir) }.to_bytes().to_vec(),
    ));
    if !home.is_absolute() {
        return Err("Installing account home is invalid".into());
    }
    Ok(home)
}
pub(super) fn acquire_lock(background: bool) -> Result<Option<File>> {
    let path = support("smart-dns.lock");
    if exists(&path) {
        trusted(&path, false)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|e| e.to_string())?;
    if file.metadata().map_err(|e| e.to_string())?.uid() != 0 {
        return Err("Untrusted DNS lock".into());
    }
    let until = Instant::now() + Duration::from_secs(12);
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(file));
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EWOULDBLOCK) {
            return Err(error.to_string());
        }
        if background {
            return Ok(None);
        }
        if Instant::now() >= until || SIGNAL.load(Ordering::Relaxed) != 0 {
            return Err("Another Smart DNS action is running; retry".into());
        }
        thread::sleep(Duration::from_millis(50));
    }
}
pub(super) fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    trusted(path, false)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| e.to_string())?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err("Untrusted privileged DNS file".into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > limit {
        return Err("Privileged DNS file exceeds size limit".into());
    }
    Ok(bytes)
}
pub(super) fn read_text(path: &Path) -> Result<String> {
    String::from_utf8(read_bounded(path, MAX_BYTES)?)
        .map_err(|_| "Invalid UTF-8 in privileged DNS state".into())
}
pub(super) fn read_json(path: &Path) -> Result<Value> {
    serde_json::from_slice(&read_bounded(path, MAX_BYTES)?)
        .map_err(|_| "Invalid privileged DNS JSON".into())
}
pub(super) fn read_plist(path: &Path) -> Result<Value> {
    trusted(path, false)?;
    let output = run(
        "/usr/bin/plutil",
        &[
            "-convert",
            "json",
            "-o",
            "-",
            path.to_str().ok_or("Invalid plist path")?,
        ],
        None,
        Duration::from_secs(5),
    )?;
    serde_json::from_slice(&output).map_err(|_| "Invalid saved DNS property list".into())
}
pub(super) fn save(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().ok_or("Invalid privileged DNS path")?;
    trusted(parent, true)?;
    if exists(path) {
        trusted(path, false)?;
    }
    let temporary = parent.join(format!(
        ".bez-native-dns-{}-{}",
        std::process::id(),
        TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)
            .map_err(|e| e.to_string())?;
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| e.to_string())?;
        file.write_all(data).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        if exists(path) {
            trusted(path, false)?;
        }
        fs::rename(&temporary, path).map_err(|e| e.to_string())?;
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|e| e.to_string())?;
        Ok(())
    })();
    let _ = fs::remove_file(&temporary);
    result
}
pub(super) fn remove(path: &Path) -> Result<()> {
    if !exists(path) {
        return Ok(());
    }
    trusted(path, false)?;
    fs::remove_file(path).map_err(|e| e.to_string())
}
pub(super) fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
pub(super) fn plist_xml(value: &Value) -> Result<String> {
    match value {
        Value::String(value) => Ok(format!("<string>{}</string>", xml_escape(value))),
        Value::Bool(value) => Ok(if *value { "<true/>" } else { "<false/>" }.into()),
        Value::Number(value) if value.as_u64().is_some() => {
            Ok(format!("<integer>{value}</integer>"))
        }
        Value::Array(values) => Ok(format!(
            "<array>{}</array>",
            values
                .iter()
                .map(plist_xml)
                .collect::<Result<Vec<_>>>()?
                .join("")
        )),
        Value::Object(values) => {
            let mut output = String::from("<dict>");
            for (key, value) in values {
                output.push_str(&format!(
                    "<key>{}</key>{}",
                    xml_escape(key),
                    plist_xml(value)?
                ));
            }
            output.push_str("</dict>");
            Ok(output)
        }
        _ => Err("Invalid launchd property list value".into()),
    }
}
pub(super) fn save_plist(path: &Path, value: &Value) -> Result<()> {
    save(path, format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\">{}</plist>\n", plist_xml(value)?).as_bytes(), 0o644)
}
