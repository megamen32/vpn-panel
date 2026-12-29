//! Notes sites that do not answer directly, for the program of the person at
//! this computer. Only an administrator may read the network card. This part
//! changes no route: the reader checks each site and decides.
use super::super::*;
use bez_core::policy::direct_watch::report;
use bez_platform::adapters::macos_bpf;
use std::os::unix::fs::chown;

/// Names of opened sites are private: only their owner reads the note.
fn publish(note: &Value) -> Result<()> {
    let text = |error: std::io::Error| error.to_string();
    let owner = fs::metadata("/dev/console").map_err(text)?.uid();
    let path = support(report::FILE);
    let temporary = support(".direct-stalls.new");
    remove(&temporary)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(text)?;
    file.write_all(note.to_string().as_bytes()).map_err(text)?;
    chown(&temporary, Some(owner), None).map_err(text)?;
    fs::rename(&temporary, &path).map_err(text)
}

/// Runs as long as the Smart mode; a failure is tried again later.
pub(super) fn note() {
    let mut note = report::start(now());
    let _ = publish(&note);
    while SIGNAL.load(Ordering::Relaxed) == 0 {
        let _ = macos_bpf::watch(
            || SIGNAL.load(Ordering::Relaxed) == 0,
            |stalled| {
                note = report::with(&note, &stalled);
                let _ = publish(&note);
            },
        );
        thread::sleep(Duration::from_secs(5));
    }
}
