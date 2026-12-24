//! A service transaction for systems whose jobs have no hidden state: what ran
//! before the change is started again from its fixed description.
use super::*;

#[derive(Clone)]
pub(super) struct Backup {
    pub(super) label: &'static str,
    pub(super) bytes: Option<Vec<u8>>,
    pub(super) loaded: bool,
}

pub(super) fn capture() -> Result<Vec<Backup>> {
    [WEB_LABEL, TRAY_LABEL]
        .into_iter()
        .map(|label| {
            Ok(Backup {
                label,
                bytes: None,
                loaded: system::loaded(label)?,
            })
        })
        .collect()
}
pub(super) fn restore(backups: &[Backup]) -> Result<()> {
    for old in backups {
        stop_service(old.label)?;
        if old.loaded {
            ensure_service(old.label, true)?;
        }
    }
    Ok(())
}
pub(super) fn reload(_backups: &mut [Backup], label: &'static str) -> Result<()> {
    reload_service(label)
}
