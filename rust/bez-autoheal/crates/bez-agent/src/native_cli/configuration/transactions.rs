//! Changes that either happen whole or leave everything as it was.
use super::*;

pub(in crate::native_cli) struct SavedFiles {
    root: PathBuf,
    pub(super) backup: PathBuf,
    files: BTreeMap<String, Option<Vec<u8>>>,
    was_loaded: bool,
}
impl SavedFiles {
    pub(in crate::native_cli) fn is_running(&self) -> bool {
        self.was_loaded
    }
    pub(in crate::native_cli) fn take(root: &Path, names: &[&str]) -> Result<Self> {
        Self::capture(root, names, loaded(root)?)
    }
    pub(in crate::native_cli) fn capture(
        root: &Path,
        names: &[&str],
        was_loaded: bool,
    ) -> Result<Self> {
        let backup = root.join(format!(".native-rollback-{}", secure_token()?));
        fs::create_dir(&backup)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&backup, fs::Permissions::from_mode(0o700))?;
        }
        let mut files = BTreeMap::new();
        for name in names {
            let path = root.join(name);
            let data = if path.exists() {
                Some(read_file(&path, saved_file_limit(name), false)?)
            } else {
                None
            };
            if let Some(bytes) = &data {
                let copy = backup.join(name);
                fs::create_dir_all(copy.parent().ok_or("backup parent missing")?)?;
                atomic_write(&copy, bytes)?;
            }
            files.insert(name.to_string(), data);
        }
        Ok(Self {
            root: root.into(),
            backup,
            files,
            was_loaded,
        })
    }
    pub(in crate::native_cli) fn finish(self, result: Result<String>) -> Result<String> {
        self.finish_with(result, || Ok(()))
    }
    pub(super) fn finish_with(
        self,
        result: Result<String>,
        after_restore: impl FnOnce() -> Result<()>,
    ) -> Result<String> {
        match result {
            Ok(v) => {
                fs::remove_dir_all(self.backup)?;
                Ok(v)
            }
            Err(error) => {
                let restore = (|| -> Result<()> {
                    let config_changed = self.files.get("config.json").is_some_and(|before| {
                        let current =
                            read_file(&self.root.join("config.json"), MAX_FILE, false).ok();
                        *before != current
                    });
                    for (name, data) in &self.files {
                        if let Some(bytes) = data {
                            atomic_write(&self.root.join(name), bytes)?;
                        } else {
                            remove_if_exists(&self.root.join(name))?;
                        }
                    }
                    if self.was_loaded && config_changed {
                        restart_daemon(&self.root)?;
                    }
                    after_restore()?;
                    Ok(())
                })();
                if let Err(restore) = restore {
                    return Err(format!(
                        "{error}; rollback failed: {restore}; backup retained at {}",
                        self.backup.display()
                    )
                    .into());
                }
                fs::remove_dir_all(self.backup)?;
                Err(format!("{error}; previous state restored").into())
            }
        }
    }
}

pub(super) const HEAL_TRANSACTION: &str = "heal-transaction.json";
pub(super) const HEAL_FILES: [&str; 2] = ["config.json", "heal-rules.json"];

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HealFileRecord {
    present: bool,
    versions: usize,
}
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct HealJournal {
    schema: String,
    backup: String,
    restored: bool,
    files: BTreeMap<String, HealFileRecord>,
}

/// Durable owner of the narrow config/receipt transaction. Only values recorded
/// before our own write are eligible for restoration after an interrupted host.
pub(in crate::native_cli) struct HealTransaction {
    root: PathBuf,
    backup: PathBuf,
    journal: HealJournal,
}
impl HealTransaction {
    pub(in crate::native_cli) fn begin(root: &Path) -> Result<Self> {
        Self::publish(SavedFiles::take(root, &HEAL_FILES)?)
    }
    fn publish(saved: SavedFiles) -> Result<Self> {
        if fs::symlink_metadata(saved.root.join(HEAL_TRANSACTION)).is_ok() {
            return Err("an interrupted heal transaction must be recovered first".into());
        }
        let journal = HealJournal {
            schema: "bez.heal.transaction.v1".into(),
            backup: saved
                .backup
                .file_name()
                .and_then(|v| v.to_str())
                .ok_or("invalid heal backup name")?
                .into(),
            restored: false,
            files: saved
                .files
                .iter()
                .map(|(name, data)| {
                    (
                        name.clone(),
                        HealFileRecord {
                            present: data.is_some(),
                            versions: 0,
                        },
                    )
                })
                .collect(),
        };
        let transaction = Self {
            root: saved.root,
            backup: saved.backup,
            journal,
        };
        transaction.save()?;
        Ok(transaction)
    }
    fn save(&self) -> Result<()> {
        atomic_write(
            &self.root.join(HEAL_TRANSACTION),
            &serde_json::to_vec(&self.journal)?,
        )
    }
    fn load(root: &Path) -> Result<Option<Self>> {
        let path = root.join(HEAL_TRANSACTION);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let journal: HealJournal = serde_json::from_slice(&read_file(&path, 65_536, true)?)?;
        let suffix = journal
            .backup
            .strip_prefix(".native-rollback-")
            .ok_or("invalid heal journal backup")?;
        if journal.schema != "bez.heal.transaction.v1"
            || suffix.is_empty()
            || suffix.len() > 128
            || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
            || journal.files.len() != HEAL_FILES.len()
            || HEAL_FILES
                .iter()
                .any(|name| !journal.files.contains_key(*name))
            || journal.files.values().any(|record| record.versions > 4)
        {
            return Err("invalid heal transaction journal".into());
        }
        let backup = root.join(&journal.backup);
        let meta = fs::symlink_metadata(&backup)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err("unsafe heal transaction backup".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != uid() || meta.mode() & 0o077 != 0 {
                return Err("unsafe heal transaction backup permissions".into());
            }
        }
        Ok(Some(Self {
            root: root.into(),
            backup,
            journal,
        }))
    }
    fn before(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let record = self
            .journal
            .files
            .get(name)
            .ok_or("untracked heal transaction file")?;
        if record.present {
            Ok(Some(read_file(&self.backup.join(name), MAX_FILE, true)?))
        } else {
            Ok(None)
        }
    }
    fn current(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let path = self.root.join(name);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
            Ok(_) => read_file(&path, MAX_FILE, false).map(Some),
        }
    }
    fn candidate(&self, name: &str, index: usize) -> PathBuf {
        self.backup.join(format!("{name}.candidate-{index}"))
    }
    fn owns(&self, name: &str, value: &Option<Vec<u8>>) -> Result<bool> {
        if *value == self.before(name)? {
            return Ok(true);
        }
        let Some(bytes) = value else {
            return Ok(false);
        };
        let record = self
            .journal
            .files
            .get(name)
            .ok_or("untracked heal transaction file")?;
        for index in 0..record.versions {
            if *bytes == read_file(&self.candidate(name, index), MAX_FILE, true)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(in crate::native_cli) fn write_file(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        self.verify_owner()?;
        if bytes.len() as u64 > MAX_FILE || !HEAL_FILES.contains(&name) {
            return Err("invalid heal transaction write".into());
        }
        let current = self.current(name)?;
        if !self.owns(name, &current)? {
            return Err("heal transaction state changed; newer state preserved".into());
        }
        if !self.owns(name, &Some(bytes.to_vec()))? {
            let index = self
                .journal
                .files
                .get(name)
                .ok_or("untracked heal file")?
                .versions;
            if index >= 4 {
                return Err("heal transaction version limit exceeded".into());
            }
            atomic_write(&self.candidate(name, index), bytes)?;
            self.journal
                .files
                .get_mut(name)
                .ok_or("untracked heal file")?
                .versions += 1;
            // Publish expected bytes before the target write. A crash at either
            // side leaves the current value in the known ownership set.
            self.save()?;
        }
        atomic_write(&self.root.join(name), bytes)
    }
    fn restore_files(&mut self) -> Result<()> {
        self.verify_owner()?;
        let mut previous = BTreeMap::new();
        // Compare every file before changing any; divergent newer data survives.
        for name in HEAL_FILES {
            if !self.owns(name, &self.current(name)?)? {
                return Err("heal rollback state changed; newer state preserved".into());
            }
            previous.insert(name, self.before(name)?);
        }
        for (name, data) in previous {
            if self.current(name)? == data {
                continue;
            }
            if let Some(bytes) = data {
                atomic_write(&self.root.join(name), &bytes)?;
            } else {
                remove_if_exists(&self.root.join(name))?;
            }
        }
        for name in HEAL_FILES {
            if self.current(name)? != self.before(name)? {
                return Err("heal rollback readback mismatch".into());
            }
        }
        self.journal.restored = true;
        self.save()
    }
    fn verify_owner(&self) -> Result<()> {
        let observed: HealJournal =
            serde_json::from_slice(&read_file(&self.root.join(HEAL_TRANSACTION), 65_536, true)?)?;
        if observed != self.journal {
            return Err("heal transaction owner changed; newer journal preserved".into());
        }
        Ok(())
    }
    fn commit_with(&mut self, retire: impl FnOnce(&Path) -> Result<bool>) -> Result<()> {
        self.verify_owner()?;
        for name in HEAL_FILES {
            if !self.owns(name, &self.current(name)?)? {
                return Err("heal commit state changed; newer state preserved".into());
            }
        }
        // Unlink is the commit point. Failed retirement retains both the live
        // handle and journal for rollback; cleanup after it cannot undo success.
        let durable = retire(&self.root.join(HEAL_TRANSACTION))?;
        if durable {
            let _ = fs::remove_dir_all(&self.backup);
        }
        Ok(())
    }
    pub(in crate::native_cli) fn commit(&mut self) -> Result<()> {
        let root = self.root.clone();
        self.commit_with(|journal| {
            fs::remove_file(journal)?;
            // If directory sync is unavailable, keep the backup: an old journal
            // could reappear after a crash and must still be recoverable.
            Ok(File::open(&root).and_then(|file| file.sync_all()).is_ok())
        })
    }
    fn restore_with(
        mut self,
        stopped: bool,
        reconcile: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        self.restore_files()?;
        if stopped {
            // Keep the journal for later reconciliation. STOP cleanup restores
            // only owned files and never calls any network-start/restart effect.
            return Ok(());
        }
        reconcile(&mut self)?;
        self.commit()
    }
    pub(in crate::native_cli) fn rollback(self) -> Result<()> {
        self.restore_with(check_stop().is_err(), |transaction| {
            let root = transaction.root.clone();
            refresh_routes_inner(&root, Some(transaction)).map(|_| ())
        })
    }
}

pub(in crate::native_cli) fn heal_transaction_pending(root: &Path) -> bool {
    fs::symlink_metadata(root.join(HEAL_TRANSACTION)).is_ok()
}
pub(in crate::native_cli) fn recover_heal_transaction(
    root: &Path,
    allow_network: bool,
) -> Result<()> {
    let Some(transaction) = HealTransaction::load(root)? else {
        return Ok(());
    };
    let stopped = !allow_network || check_stop().is_err();
    if stopped && transaction.journal.restored {
        return Ok(());
    }
    transaction.restore_with(stopped, |transaction| {
        let root = transaction.root.clone();
        refresh_routes_inner(&root, Some(transaction)).map(|_| ())
    })
}

pub(in crate::native_cli) fn write_heal_policy_transaction(
    root: &Path,
    next: &Value,
    transaction: &mut HealTransaction,
) -> Result<String> {
    transaction.write_file("heal-rules.json", &serde_json::to_vec(next)?)?;
    refresh_routes_inner(root, Some(transaction))?;
    if optional_json(&root.join("heal-rules.json"), Value::Null)? != *next {
        return Err("repair policy readback mismatch".into());
    }
    Ok("BezVPN: правила восстановления сохранены\n".into())
}

pub(in crate::native_cli) fn write_heal_policy(root: &Path, next: &Value) -> Result<String> {
    let saved = SavedFiles::take(root, &["heal-rules.json", "config.json"])?;
    let action = (|| -> Result<String> {
        atomic_write(&root.join("heal-rules.json"), &serde_json::to_vec(next)?)?;
        refresh_routes(root)?;
        let observed = optional_json(&root.join("heal-rules.json"), Value::Null)?;
        if observed != *next {
            return Err("repair policy readback mismatch".into());
        }
        Ok("BezVPN: правила восстановления сохранены\n".into())
    })();
    saved.finish(action)
}

#[cfg(test)]
mod tests;
