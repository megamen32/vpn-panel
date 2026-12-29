//! Sibling flock and private atomic replacement for canonical JSON paths.
use serde_json::Value;
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
};

pub fn atomic(path: &Path, doc: &Value) -> io::Result<()> {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}.tmp", rand::random::<u64>()));
    let temp = PathBuf::from(name);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        serde_json::to_writer(&mut file, doc)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
    }
    result
}

pub async fn lock(path: PathBuf) -> io::Result<File> {
    tokio::task::spawn_blocking(move || -> io::Result<File> {
        let mut name = path.into_os_string();
        name.push(".lock");
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(name)?;
        // The parent keeps the same open file description until the save completes.
        if !Command::new("flock")
            .args(["-x", "-w", "10", "0"])
            .stdin(file.try_clone()?)
            .status()?
            .success()
        {
            return Err(io::Error::other("policy lock unavailable"));
        }
        Ok(file)
    })
    .await
    .map_err(io::Error::other)?
}
