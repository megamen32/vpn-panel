//! Publish separate updater proof only for a newly managed spawn.
pub(crate) fn publish_new<E>(
    publish_job: impl FnOnce() -> Result<(), E>,
    publish_receipt: impl FnOnce() -> Result<(), E>,
    unpublish_job: impl FnOnce(),
) -> Result<(), E> {
    publish_job()?;
    if let Err(error) = publish_receipt() {
        unpublish_job();
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn only_a_durable_receipt_can_admit_the_new_watcher() {
        let calls = RefCell::new(Vec::new());
        assert_eq!(
            publish_new(
                || {
                    calls.borrow_mut().push("job");
                    Ok::<(), &str>(())
                },
                || {
                    calls.borrow_mut().push("receipt");
                    Err("receipt IO")
                },
                || calls.borrow_mut().push("remove exact new job"),
            ),
            Err("receipt IO")
        );
        assert_eq!(*calls.borrow(), ["job", "receipt", "remove exact new job"]);
        calls.borrow_mut().clear();
        assert_eq!(
            publish_new(
                || Err("job IO"),
                || panic!("must not publish"),
                || panic!("no write to reverse")
            ),
            Err("job IO")
        );
        assert_eq!(
            publish_new(
                || {
                    calls.borrow_mut().push("job");
                    Ok::<(), &str>(())
                },
                || {
                    calls.borrow_mut().push("receipt");
                    Ok::<(), &str>(())
                },
                || panic!("both writes succeeded"),
            ),
            Ok(())
        );
        assert_eq!(*calls.borrow(), ["job", "receipt"]);
    }
}

pub(crate) fn launch_directory(root: &std::path::Path) -> std::path::PathBuf {
    root.join("runtime-updater-launches")
}

pub(crate) fn validate_launch_directory(
    directory: bool,
    reparse: bool,
) -> Result<(), &'static str> {
    if !directory || reparse {
        Err("unsafe updater launch proof directory")
    } else {
        Ok(())
    }
}

#[test]
fn launch_receipts_cannot_pollute_strict_v1_job_inventory() {
    use std::{fs, path::Path};
    let root = std::env::temp_dir().join(format!("bez-receipt-glob-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let result = std::panic::catch_unwind(|| {
        let jobs = root.join("runtime-jobs");
        fs::create_dir_all(&jobs).unwrap();
        fs::write(jobs.join("updater.json"), br#"{"pid":1,"created":2}"#).unwrap();
        let proofs = launch_directory(&root);
        fs::create_dir_all(&proofs).unwrap();
        fs::write(
            proofs.join("2.updater-launch.json"),
            br#"{"role":"updater"}"#,
        )
        .unwrap();
        let names = fs::read_dir(jobs)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(names, [Path::new("updater.json").as_os_str()]);
        assert!(validate_launch_directory(true, false).is_ok());
        assert!(validate_launch_directory(false, false).is_err());
        assert!(validate_launch_directory(true, true).is_err());
    });
    fs::remove_dir_all(&root).unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

pub(crate) struct SuccessorEvidence {
    pub actor_matches: bool,
    pub receipt_scope_matches: bool,
    pub transaction_prior_matches: bool,
    pub launched_worker_matches_prior: bool,
    pub current_verified: bool,
    pub generation: u64,
}

pub(crate) fn successor_generation(floor: u64, evidence: SuccessorEvidence) -> Option<u64> {
    (evidence.actor_matches
        && evidence.receipt_scope_matches
        && evidence.transaction_prior_matches
        && evidence.launched_worker_matches_prior
        && evidence.current_verified
        && evidence.generation > floor)
        .then_some(evidence.generation)
}

#[test]
fn successor_proof_never_advances_on_bad_owner_scope_transaction_or_replay() {
    fn valid() -> SuccessorEvidence {
        SuccessorEvidence {
            actor_matches: true,
            receipt_scope_matches: true,
            transaction_prior_matches: true,
            launched_worker_matches_prior: true,
            current_verified: true,
            generation: 3,
        }
    }
    assert_eq!(successor_generation(2, valid()), Some(3));
    assert_eq!(successor_generation(3, valid()), None);
    assert_eq!(successor_generation(4, valid()), None);
    for invalid in [
        SuccessorEvidence {
            actor_matches: false,
            ..valid()
        },
        SuccessorEvidence {
            receipt_scope_matches: false,
            ..valid()
        },
        SuccessorEvidence {
            transaction_prior_matches: false,
            ..valid()
        },
        SuccessorEvidence {
            launched_worker_matches_prior: false,
            ..valid()
        },
        SuccessorEvidence {
            current_verified: false,
            ..valid()
        },
    ] {
        assert_eq!(successor_generation(2, invalid), None);
    }
}
