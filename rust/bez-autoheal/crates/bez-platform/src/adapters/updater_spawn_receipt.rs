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
