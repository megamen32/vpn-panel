#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Evidence {
    NoOwnedProcess,
    CurrentOwnedProcess,
    DifferentOwnedProcess,
    Unverified,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Migration {
    pub(super) state: &'static str,
    pub(super) operator_commands: &'static [&'static str],
    pub(super) requires_consent: bool,
}

pub(super) fn migration(evidence: Evidence) -> Migration {
    let (state, operator_commands, requires_consent) = match evidence {
        Evidence::DifferentOwnedProcess => (
            "legacy-migration-required",
            &["bez runtime stop", "bez runtime start"][..],
            true,
        ),
        Evidence::NoOwnedProcess => ("not-running", &[][..], false),
        Evidence::CurrentOwnedProcess => ("current", &[][..], false),
        Evidence::Unverified => ("ownership-unverified", &[][..], false),
    };
    Migration {
        state,
        operator_commands,
        requires_consent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_proven_different_managed_process_gets_manual_migration_instructions() {
        let migration_needed = migration(Evidence::DifferentOwnedProcess);
        assert!(migration_needed.requires_consent);
        assert_eq!(migration_needed.state, "legacy-migration-required");
        assert_eq!(
            migration_needed.operator_commands,
            ["bez runtime stop", "bez runtime start"]
        );
        for (observation, expected) in [
            (Evidence::NoOwnedProcess, "not-running"),
            (Evidence::CurrentOwnedProcess, "current"),
            (Evidence::Unverified, "ownership-unverified"),
        ] {
            let result = migration(observation);
            assert_eq!(result.state, expected);
            assert!(!result.requires_consent);
            assert!(result.operator_commands.is_empty());
        }
    }
}
