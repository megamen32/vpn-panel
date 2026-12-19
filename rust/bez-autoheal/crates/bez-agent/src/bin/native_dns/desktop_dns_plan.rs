//! Cold standalone Go Smart DNS plan for the existing macOS helper.
//!
//! No input parser, new journal, process launcher or CLI action is defined here.
//! Admission/Review variants are internal evidence from future trusted verifiers,
//! not anything a launch request can deserialize. The current runtime does not
//! admit the Go binary and does not execute this plan.

use super::PendingActivation;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Inputs<'a> {
    source_commit: &'a str,
    executable_sha256: &'a str,
    policy_revision: &'a str,
    profile_sha256: &'a str,
}

#[derive(Clone, Copy)]
enum Admission<'a> {
    Missing,
    Rejected,
    // Source and bytes observed on installed file from an authenticated release.
    // A standalone staging receipt is not evidence for this variant.
    Verified {
        source_commit: &'a str,
        executable_sha256: &'a str,
    },
}

#[derive(Clone, Copy)]
struct ReviewedPolicy<'a> {
    // Approved, current desktop revision and digest of exact runtime profile.
    // A parseable revision string alone is not evidence for this value.
    policy_revision: &'a str,
    profile_sha256: &'a str,
}

#[derive(Clone, Copy)]
enum Baseline {
    // No existing ownership, daemon, or un-recovered journal. Checked
    // under the helper's existing flock, not inferred from a missing file.
    ColdVerified,
    UnknownOrActive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    SavePendingAndArmGuardian,
    ConfigureAndStartLoopbackGo,
    VerifyGoTcpAndUdp,
    PreflightAndStartTun,
    // Verify owned synthetic routes and the DNS path through the staged
    // transport separately (no implicit success from sing-box startup).
    VerifyOwnedRoutesAndDns,
    ApplySystemDns,
    VerifySystemDnsAndRecordOwnership,
    CommitUsingExistingWatch,
}

struct Prepared<'a> {
    inputs: Inputs<'a>,
    steps: [Step; 5],
}

#[derive(Clone, Copy)]
struct PreflightEvidence<'a> {
    // Collected for this activation under the same helper lock, never
    // loaded from user input or a previous activation's receipt.
    inputs: Inputs<'a>,
    guardian_armed: bool,
    go_udp: bool,
    go_tcp: bool,
    tun_owned: bool,
    dns_path_verified: bool,
}

fn sha(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

/// The existing helper owns effects and must stop executing this ordered plan
/// on an error/cancellation. Its durable pending receipt and guardian precede
/// worker launch, and are not cleared until DNS ownership readback succeeds.
fn activation_plan<'a>(
    requested: Inputs<'a>,
    install: Admission<'_>,
    reviewed: Option<ReviewedPolicy<'_>>,
    baseline: Baseline,
    pending: &PendingActivation,
) -> Result<Prepared<'a>, &'static str> {
    if !matches!(
        install,
        Admission::Verified { source_commit, executable_sha256 }
            if sha(source_commit, 40)
                && sha(executable_sha256, 64)
                && source_commit == requested.source_commit
                && executable_sha256 == requested.executable_sha256
    ) {
        return Err("authenticated installed Go resolver not verified");
    }
    if !matches!(
        reviewed,
        Some(ReviewedPolicy { policy_revision, profile_sha256 })
            if sha(policy_revision, 64)
                && sha(profile_sha256, 64)
                && policy_revision == requested.policy_revision
                && profile_sha256 == requested.profile_sha256
    ) {
        return Err("exact reviewed desktop DNS profile not verified");
    }
    pending
        .validate()
        .map_err(|_| "invalid DNS activation journal")?;
    if !matches!(baseline, Baseline::ColdVerified) || pending.before_active || pending.global_before
    {
        return Err("existing Smart DNS state must be recovered or disabled first");
    }
    Ok(Prepared {
        inputs: requested,
        steps: [
            Step::SavePendingAndArmGuardian,
            Step::ConfigureAndStartLoopbackGo,
            Step::VerifyGoTcpAndUdp,
            Step::PreflightAndStartTun,
            Step::VerifyOwnedRoutesAndDns,
        ],
    })
}

fn apply_plan(
    prepared: &Prepared<'_>,
    proof: PreflightEvidence<'_>,
) -> Result<[Step; 3], &'static str> {
    if prepared.inputs != proof.inputs
        || !proof.guardian_armed
        || !proof.go_udp
        || !proof.go_tcp
        || !proof.tun_owned
        || !proof.dns_path_verified
    {
        return Err("preflight unverified: system DNS must remain unchanged");
    }
    Ok([
        Step::ApplySystemDns,
        Step::VerifySystemDnsAndRecordOwnership,
        Step::CommitUsingExistingWatch,
    ])
}

#[derive(Clone, Copy)]
enum SavedOwnership {
    None,
    Remaining,
    Unknown,
}

#[derive(Clone, Copy)]
enum Readback {
    // Independently observed all applicable scopes after the helper restores
    // preferences. A missing snapshot, no primary loopback resolver, or a
    // successful subprocess exit alone is not this evidence.
    VerifiedNoDependents,
    StillPointsAtGo,
    Unknown,
}

#[derive(Debug, Eq, PartialEq)]
enum Recovery {
    PreservePreviousResolver,
    KeepWorkersAndRetry,
    StopTunThenGoUsingExistingGuardian,
}

/// After the existing preference restoration: the same pending journal and
/// guardian retry recover_pending on incomplete/uncertain restoration.
fn recover(
    pending: &PendingActivation,
    saved: SavedOwnership,
    readback: Readback,
) -> Result<Recovery, &'static str> {
    pending
        .validate()
        .map_err(|_| "invalid DNS activation journal")?;
    Ok(if pending.before_active {
        Recovery::PreservePreviousResolver
    } else if matches!(
        (saved, readback),
        (SavedOwnership::None, Readback::VerifiedNoDependents)
    ) {
        Recovery::StopTunThenGoUsingExistingGuardian
    } else {
        Recovery::KeepWorkersAndRetry
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn startup_requires_bound_install_and_policy_proofs_before_network_actions() {
        let source = "a".repeat(40);
        let digest = "b".repeat(64);
        let revision = "c".repeat(64);
        let profile = "d".repeat(64);
        let inputs = Inputs {
            source_commit: &source,
            executable_sha256: &digest,
            policy_revision: &revision,
            profile_sha256: &profile,
        };
        let pending = PendingActivation::new(false, vec![], false);
        let verified = Admission::Verified {
            source_commit: &source,
            executable_sha256: &digest,
        };
        for (artifact, policy) in [
            (Admission::Missing, reviewed(inputs)),
            (verified, None),
            (Admission::Rejected, reviewed(inputs)),
            (
                Admission::Verified {
                    source_commit: &source,
                    executable_sha256: &profile,
                },
                reviewed(inputs),
            ),
            (
                Admission::Verified {
                    source_commit: "not-current",
                    executable_sha256: &digest,
                },
                reviewed(inputs),
            ),
            (
                verified,
                Some(ReviewedPolicy {
                    profile_sha256: &digest,
                    policy_revision: &revision,
                }),
            ),
            (
                verified,
                Some(ReviewedPolicy {
                    policy_revision: &digest,
                    profile_sha256: &profile,
                }),
            ),
        ] {
            assert!(
                activation_plan(inputs, artifact, policy, Baseline::ColdVerified, &pending)
                    .is_err()
            );
        }
        assert!(activation_plan(
            inputs,
            verified,
            reviewed(inputs),
            Baseline::UnknownOrActive,
            &pending
        )
        .is_err());
        let invalid = PendingActivation::new(false, vec!["not-a-service".into()], false);
        assert!(activation_plan(
            inputs,
            verified,
            reviewed(inputs),
            Baseline::ColdVerified,
            &invalid
        )
        .is_err());
        let active = PendingActivation::new(true, vec![], false);
        assert!(activation_plan(
            inputs,
            verified,
            reviewed(inputs),
            Baseline::ColdVerified,
            &active
        )
        .is_err());
        assert_eq!(
            activation_plan(
                inputs,
                verified,
                reviewed(inputs),
                Baseline::ColdVerified,
                &pending
            )
            .unwrap()
            .steps,
            [
                Step::SavePendingAndArmGuardian,
                Step::ConfigureAndStartLoopbackGo,
                Step::VerifyGoTcpAndUdp,
                Step::PreflightAndStartTun,
                Step::VerifyOwnedRoutesAndDns,
            ]
        );
    }

    #[test]
    fn uncertain_or_still_pointing_network_keeps_both_workers_and_pending_recovery() {
        let pending = PendingActivation::new(false, vec![], false);
        for readback in [Readback::Unknown, Readback::StillPointsAtGo] {
            assert_eq!(
                recover(&pending, SavedOwnership::None, readback).unwrap(),
                Recovery::KeepWorkersAndRetry
            );
        }
        for saved in [SavedOwnership::Unknown, SavedOwnership::Remaining] {
            assert_eq!(
                recover(&pending, saved, Readback::VerifiedNoDependents).unwrap(),
                Recovery::KeepWorkersAndRetry
            );
        }
        assert_eq!(
            recover(
                &pending,
                SavedOwnership::None,
                Readback::VerifiedNoDependents
            )
            .unwrap(),
            Recovery::StopTunThenGoUsingExistingGuardian
        );
        let previously_active = PendingActivation::new(true, vec![], false);
        assert_eq!(
            recover(
                &previously_active,
                SavedOwnership::None,
                Readback::VerifiedNoDependents
            )
            .unwrap(),
            Recovery::PreservePreviousResolver
        );
    }

    #[test]
    fn applying_system_dns_requires_fresh_positive_evidence_for_every_preflight() {
        let source = "a".repeat(40);
        let digest = "b".repeat(64);
        let revision = "c".repeat(64);
        let profile = "d".repeat(64);
        let inputs = Inputs {
            source_commit: &source,
            executable_sha256: &digest,
            policy_revision: &revision,
            profile_sha256: &profile,
        };
        let prepared = activation_plan(
            inputs,
            Admission::Verified {
                source_commit: &source,
                executable_sha256: &digest,
            },
            reviewed(inputs),
            Baseline::ColdVerified,
            &PendingActivation::new(false, vec![], false),
        )
        .unwrap();
        let proof = PreflightEvidence {
            inputs,
            guardian_armed: true,
            go_udp: true,
            go_tcp: true,
            tun_owned: true,
            dns_path_verified: true,
        };
        for lost in [
            PreflightEvidence {
                guardian_armed: false,
                ..proof
            },
            PreflightEvidence {
                go_udp: false,
                ..proof
            },
            PreflightEvidence {
                go_tcp: false,
                ..proof
            },
            PreflightEvidence {
                tun_owned: false,
                ..proof
            },
            PreflightEvidence {
                dns_path_verified: false,
                ..proof
            },
            PreflightEvidence {
                inputs: Inputs {
                    profile_sha256: &digest,
                    ..inputs
                },
                ..proof
            },
        ] {
            assert!(apply_plan(&prepared, lost).is_err());
        }
        assert_eq!(
            apply_plan(&prepared, proof).unwrap(),
            [
                Step::ApplySystemDns,
                Step::VerifySystemDnsAndRecordOwnership,
                Step::CommitUsingExistingWatch,
            ]
        );
    }

    fn reviewed(inputs: Inputs<'_>) -> Option<ReviewedPolicy<'_>> {
        Some(ReviewedPolicy {
            policy_revision: inputs.policy_revision,
            profile_sha256: inputs.profile_sha256,
        })
    }
}
