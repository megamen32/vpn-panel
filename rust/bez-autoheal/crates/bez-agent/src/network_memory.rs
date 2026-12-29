//! Keeps the experience of `bez_core::network_memory` in one private file.
//!
//! It is only a hint about what to measure, so a missing or broken file means
//! "nothing is known yet" and a failed write never stops a check.
use bez_core::network_memory::{self as memory, NetworkMemory};
use serde_json::Value;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;

const FILE: &str = "network-memory.json";
const LIMIT: u64 = 4 * 1024 * 1024;

pub(crate) fn read(root: &Path) -> NetworkMemory {
    let mut bytes = Vec::new();
    std::fs::File::open(root.join(FILE))
        .and_then(|file| file.take(LIMIT).read_to_end(&mut bytes))
        .ok()
        .and_then(|_| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Adds one saved run. Manual and background checks may finish together.
pub(crate) fn learn(
    root: &Path,
    run: &Value,
    write: impl FnOnce(&Path, &Value) -> Result<(), String>,
) -> Result<(), String> {
    static WRITER: Mutex<()> = Mutex::new(());
    let _guard = WRITER.lock().unwrap_or_else(|error| error.into_inner());
    let before = read(root);
    let after = memory::learn(&before, run);
    if after == before {
        return Ok(());
    }
    let value = serde_json::to_value(&after).map_err(|error| error.to_string())?;
    write(&root.join(FILE), &value)
}
