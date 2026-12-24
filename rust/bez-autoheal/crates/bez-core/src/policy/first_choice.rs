//! "Авто" is what a new installation starts with. Earlier ones started with
//! the speed mode, and most people never chose it.
use std::time::Duration;

pub const AUTO: &str = "auto-balanced";
const FORMER: &str = "auto-maxspeed";
/// An installation writes all its first settings at once, long before anybody
/// could switch the mode away and back on the page.
const INSTALLATION: Duration = Duration::from_secs(10);

/// Whether the mode is still the one that the installation wrote. `apart` is
/// the time between the files of the installation and of the mode; a choice of
/// the person rewrites the latter.
pub fn never_chosen(selected: &str, apart: Option<Duration>) -> bool {
    selected == FORMER && apart.is_some_and(|apart| apart <= INSTALLATION)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: somebody's own choice of a server or a mode stays.
    #[test]
    fn only_the_untouched_first_mode_changes() {
        let together = Some(Duration::from_secs(1));
        assert!(never_chosen("auto-maxspeed", together));
        assert!(!never_chosen(
            "auto-maxspeed",
            Some(Duration::from_secs(60))
        ));
        assert!(!never_chosen("auto-maxspeed", None));
        for chosen in ["auto", "auto-balanced", "de-hysteria2"] {
            assert!(!never_chosen(chosen, together), "{chosen}");
        }
    }
}
