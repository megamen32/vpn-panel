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
