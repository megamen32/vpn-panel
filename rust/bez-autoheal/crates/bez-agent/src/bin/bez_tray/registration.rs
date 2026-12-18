//! Pure choice of notification-area operation; the Win32 adapter supplies observations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Add,
    Modify,
}

pub fn command(registered: bool, force_add: bool) -> Command {
    if force_add || !registered {
        Command::Add
    } else {
        Command::Modify
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt(registered: &mut bool, force_add: bool, accepted: bool) -> Command {
        let operation = command(*registered, force_add);
        // Only a successful current shell operation attests registration.
        *registered = accepted;
        operation
    }

    #[test]
    fn a_rejected_initial_icon_is_added_again_on_the_existing_refresh() {
        let mut registered = false;
        assert_eq!(attempt(&mut registered, true, false), Command::Add);
        assert!(!registered);
        assert_eq!(attempt(&mut registered, false, true), Command::Add);
        assert!(registered);
        assert_eq!(attempt(&mut registered, false, true), Command::Modify);
    }

    #[test]
    fn a_lost_icon_stops_claiming_registration_and_is_added_again() {
        let mut registered = true;
        assert_eq!(attempt(&mut registered, false, false), Command::Modify);
        assert!(
            !registered,
            "a rejected shell mutation cannot attest a live icon"
        );
        assert_eq!(attempt(&mut registered, false, true), Command::Add);
        assert!(registered);
    }

    #[test]
    fn healthy_refreshes_modify_and_a_recreated_shell_readds() {
        let mut registered = true;
        for _ in 0..3 {
            assert_eq!(attempt(&mut registered, false, true), Command::Modify);
        }
        assert_eq!(attempt(&mut registered, true, true), Command::Add);
        assert!(registered);
    }
}
