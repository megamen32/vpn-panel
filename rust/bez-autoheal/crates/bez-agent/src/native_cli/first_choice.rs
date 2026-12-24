//! Moves an installation that nobody has configured from the speed mode to
//! "Авто", once.
use super::*;
use bez_platform::policy::first_choice::{never_chosen, AUTO};

/// After it is there the mode belongs to the person alone.
const DONE: &str = "auto-by-default";

fn written(path: &Path) -> Option<std::time::SystemTime> {
    fs::metadata(path).and_then(|meta| meta.modified()).ok()
}
fn apart(root: &Path) -> Option<Duration> {
    let mode = written(&root.join("endpoint"))?;
    let installation = written(&root.join("ports"))?;
    Some(
        mode.duration_since(installation)
            .unwrap_or_else(|earlier| earlier.duration()),
    )
}
pub(super) fn settle(root: &Path) -> Result<()> {
    let endpoint = root.join("endpoint");
    if root.join(DONE).exists() || !endpoint.exists() {
        return Ok(());
    }
    if never_chosen(text(&endpoint)?.trim(), apart(root)) {
        atomic_write(&endpoint, format!("{AUTO}\n").as_bytes())?;
    }
    atomic_write(&root.join(DONE), b"1\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: the change happens once, and a later choice of the speed mode
    // is respected.
    #[test]
    fn an_untouched_installation_changes_once() {
        let root = std::env::temp_dir().join(format!("bez-first-choice-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let mode = || text(&root.join("endpoint")).unwrap().trim().to_owned();
        settle(&root).unwrap();
        assert!(!root.join(DONE).exists());
        fs::write(root.join("ports"), "socks=10808\nhttp=10809\n").unwrap();
        fs::write(root.join("endpoint"), "auto-maxspeed\n").unwrap();
        settle(&root).unwrap();
        assert_eq!(mode(), "auto-balanced");
        fs::write(root.join("endpoint"), "auto-maxspeed\n").unwrap();
        settle(&root).unwrap();
        assert_eq!(mode(), "auto-maxspeed");
        fs::remove_dir_all(root).unwrap();
    }
}
