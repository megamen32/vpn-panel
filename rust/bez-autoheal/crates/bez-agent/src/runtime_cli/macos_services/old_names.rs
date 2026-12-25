//! REMOVE_AFTER(2027-12-31): the services of 1.4 had the names of Bez. They go
//! in the same transaction that starts the new ones, and come back with it.
use super::*;

/// The page and the tray, now and in 1.4.
const NAMES: [(&str, &str); 2] = [
    (WEB_LABEL, "com.bezrabotnyi.bez-web"),
    (TRAY_LABEL, "com.bezrabotnyi.bez-tray"),
];

pub(super) fn name_now(label: &str) -> &str {
    NAMES
        .iter()
        .find(|(_, old)| *old == label)
        .map_or(label, |(now, _)| now)
}
/// New ones first: undone in this order, they free the port of the page before
/// the old one takes it again.
pub(super) fn capture(control: &mut impl Control) -> Result<Vec<Backup>> {
    let mut backups = NAMES
        .iter()
        .map(|(now, _)| *now)
        .chain(NAMES.iter().map(|(_, old)| *old))
        .map(|label| Ok(Backup::new(label, control.observe(label)?)))
        .collect::<Result<Vec<_>>>()?;
    // What ran under the old name is to run under the new one.
    let (now, old) = backups.split_at_mut(NAMES.len());
    for (now, old) in now.iter_mut().zip(old) {
        now.loaded |= old.loaded;
    }
    Ok(backups)
}
/// Stops the service that `label` replaces and takes its description away.
pub(super) fn retire(
    control: &mut impl Control,
    backups: &mut [Backup],
    label: &str,
) -> Result<()> {
    let old = backups
        .iter_mut()
        .find(|backup| backup.label != label && name_now(backup.label) == label);
    let Some(old) = old else { return Ok(()) };
    if old.owned.loaded {
        step(control, old, Effect::Stop, true)?;
    }
    if old.owned.file.is_some() {
        step(control, old, Effect::Write(None), true)?;
    }
    Ok(())
}
