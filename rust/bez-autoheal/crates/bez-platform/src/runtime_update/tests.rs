#[cfg(unix)]
#[test]
fn committed_consumer_fence_covers_interrupted_recovery_callback() {
    let f = Fixture::new();
    let root = f.0.join("runtime");
    let a = f.bundle('a');
    let b = f.bundle('b');
    let old = "a".repeat(40);
    let next = "b".repeat(40);
    install_bundle(&root, &a, None, |_| Ok(())).unwrap();
    let previous = pointer(&root).unwrap();
    install_bundle(&root, &b, Some(&old), |_| Ok(())).unwrap();
    let journal = Journal {
        phase: "activating".into(),
        next: pointer(&root).unwrap().unwrap(),
        previous,
    };
    atomic_json(&root.join("update-journal.json"), &journal).unwrap();
    assert!(recover_interrupted_with(&root, || {
        assert_eq!(current_manifest(&root)?.unwrap().source_commit, old);
        assert!(install_bundle(&root, &b, Some(&old), |_| Ok(())).is_err());
        Ok(())
    })
    .unwrap());
    assert_eq!(current_manifest(&root).unwrap().unwrap().source_commit, old);
    assert!(
        !recover_interrupted_with(&root, || Err("must not run without recovery".into())).unwrap()
    );
    assert!(with_committed_current(&root, &next, |_| Ok(()))
        .unwrap()
        .is_none());
}

#[cfg(unix)]
#[test]
fn committed_consumer_fence_defers_active_writer_and_late_rollback() {
    let f = Fixture::new();
    let root = f.0.join("runtime");
    let a = f.bundle('a');
    let b = f.bundle('b');
    let old = "a".repeat(40);
    let next = "b".repeat(40);
    install_bundle(&root, &a, None, |_| Ok(())).unwrap();
    let failed = install_bundle(&root, &b, Some(&old), |_| {
        let accepted = with_committed_current(&root, &next, |_| -> Result<(), String> {
            panic!("an active old updater must fence out background adoption")
        })?;
        assert!(accepted.is_none());
        Err("late legacy tray failure".into())
    });
    assert!(failed.is_err());
    assert_eq!(current_manifest(&root).unwrap().unwrap().source_commit, old);
    assert!(
        with_committed_current(&root, &next, |_| -> Result<(), String> {
            panic!("a rolled-back candidate must never adopt consumers")
        })
        .unwrap()
        .is_none()
    );
    install_bundle(&root, &b, Some(&old), |_| Ok(())).unwrap();
    let accepted = with_committed_current(&root, &next, |directory| {
        assert_eq!(verify_bundle(directory)?.source_commit, next);
        let concurrent = install_bundle(&root, &a, Some(&next), |_| Ok(()));
        assert!(
            concurrent.is_err(),
            "consumer adoption must hold the real writer fence"
        );
        Ok(directory.to_owned())
    })
    .unwrap()
    .unwrap();
    assert_eq!(Some(accepted), current_directory(&root).unwrap());
}
#[cfg(unix)]
#[test]
fn committed_consumer_fence_rejects_uncommitted_or_mismatched_journal() {
    let f = Fixture::new();
    let root = f.0.join("runtime");
    let a = f.bundle('a');
    let source = "a".repeat(40);
    install_bundle(&root, &a, None, |_| Ok(())).unwrap();
    let mut journal: Journal =
        serde_json::from_slice(&bounded(&root.join("update-journal.json"), 4096).unwrap()).unwrap();
    assert!(last_activation_stands(&root));
    for phase in ["activating", "rolledBack", "unknown"] {
        journal.phase = phase.into();
        atomic_json(&root.join("update-journal.json"), &journal).unwrap();
        assert!(!last_activation_stands(&root), "{phase}");
        assert!(
            with_committed_current(&root, &source, |_| -> Result<(), String> {
                panic!("not committed")
            })
            .unwrap()
            .is_none()
        );
    }
    journal.phase = "committed".into();
    journal.next = PathBuf::from(format!(
        "releases/{}-{}",
        "b".repeat(40),
        host_platform().unwrap()
    ));
    atomic_json(&root.join("update-journal.json"), &journal).unwrap();
    assert!(
        with_committed_current(&root, &source, |_| -> Result<(), String> {
            panic!("foreign journal target")
        })
        .unwrap()
        .is_none()
    );
}
use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "bez-runtime-update-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn bundle(&self, id: char) -> PathBuf {
        self.build(id, "")
    }
    /// Another build of revision `id`: same commit, different files.
    fn build(&self, id: char, build: &str) -> PathBuf {
        let dir = self.0.join(format!("candidate-{id}{build}"));
        fs::create_dir(&dir).unwrap();
        let mut artifacts = BTreeMap::new();
        for name in REQUIRED_FILES {
            let bytes = format!("native-{id}{build}-{name}\n").into_bytes();
            fs::write(artifact_path(&dir, name), &bytes).unwrap();
            #[cfg(unix)]
            fs::set_permissions(artifact_path(&dir, name), fs::Permissions::from_mode(0o755))
                .unwrap();
            artifacts.insert(
                name.to_string(),
                Artifact {
                    sha256: hash_bytes(&bytes),
                    bytes: bytes.len() as u64,
                },
            );
        }
        let manifest = Manifest {
            schema: SCHEMA.to_owned(),
            version: "1.3.3".to_owned(),
            source_commit: id.to_string().repeat(40),
            platform: host_platform().unwrap().to_owned(),
            artifacts,
        };
        fs::write(dir.join(MANIFEST), serde_json::to_vec(&manifest).unwrap()).unwrap();
        #[cfg(unix)]
        fs::set_permissions(dir.join(MANIFEST), fs::Permissions::from_mode(0o600)).unwrap();
        dir
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn all_components_activate_together_and_failed_acceptance_rolls_back() {
    let f = Fixture::new();
    let root = f.0.join("runtime");
    let a = f.bundle('a');
    let b = f.bundle('b');
    let receipt = install_bundle(&root, &a, None, |path| {
        for name in REQUIRED_FILES {
            assert!(artifact_path(path, name).is_file());
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(receipt.current_commit, "a".repeat(40));
    let error = install_bundle(&root, &b, Some(&"a".repeat(40)), |_| {
        Err("real consumer refused".to_owned())
    })
    .unwrap_err();
    assert!(error.contains("rolled back"), "{error}");
    assert_eq!(
        current_manifest(&root).unwrap().unwrap().source_commit,
        "a".repeat(40)
    );
    let current = current_directory(&root).unwrap().unwrap();
    for name in REQUIRED_FILES {
        assert_eq!(
            fs::read(artifact_path(&current, name)).unwrap(),
            fs::read(artifact_path(&a, name)).unwrap()
        );
    }
}
#[test]
fn stale_revision_and_corrupt_tray_never_replace_current() {
    let f = Fixture::new();
    let root = f.0.join("runtime");
    let a = f.bundle('a');
    let b = f.bundle('b');
    install_bundle(&root, &a, None, |_| Ok(())).unwrap();
    assert!(install_bundle(&root, &b, None, |_| Ok(()))
        .unwrap_err()
        .contains("revision changed"));
    fs::write(artifact_path(&b, "bez-tray"), b"corrupt").unwrap();
    assert!(install_bundle(&root, &b, Some(&"a".repeat(40)), |_| Ok(()))
        .unwrap_err()
        .contains("artifact"));
    assert_eq!(
        current_manifest(&root).unwrap().unwrap().source_commit,
        "a".repeat(40)
    );
}
// Protects: whoever comes from 1.4 has its programs under their earlier names,
// goes on from them and gets the new names with the next version.
#[test]
fn a_version_stored_by_1_4_works_and_gives_way_to_the_new_names() {
    let f = Fixture::new();
    let root = f.0.join("runtime");
    let ending = if cfg!(windows) { ".exe" } else { "" };
    let (a, b) = (f.bundle('a'), f.bundle('b'));
    let commit = |letter: &str| letter.repeat(40);
    install_bundle(&root, &a, None, |_| Ok(())).unwrap();
    let stored = current_directory(&root).unwrap().unwrap();
    for name in REQUIRED_FILES {
        let earlier = stored.join(format!("{name}{ending}"));
        fs::rename(artifact_path(&stored, name), &earlier).unwrap();
        assert_eq!(artifact_path(&stored, name), earlier);
    }
    assert_eq!(
        current_manifest(&root).unwrap().unwrap().source_commit,
        commit("a")
    );
    install_bundle(&root, &b, Some(&commit("a")), |_| Ok(())).unwrap();
    let tray = current_program(&root, "bez-tray").unwrap();
    assert!(tray.is_file() && tray.ends_with(format!("bezvpn-tray{ending}")));
}
#[test]
#[cfg(unix)]
fn symlink_artifact_and_escape_pointer_are_rejected() {
    let f = Fixture::new();
    let root = f.0.join("runtime");
    let a = f.bundle('a');
    fs::remove_file(a.join("bezvpn-tray")).unwrap();
    std::os::unix::fs::symlink("bezvpn", a.join("bezvpn-tray")).unwrap();
    assert!(verify_bundle(&a).unwrap_err().contains("regular file"));
    fs::create_dir(&root).unwrap();
    std::os::unix::fs::symlink("../candidate-a", root.join("current")).unwrap();
    assert!(current_manifest(&root).unwrap_err().contains("pointer"));
}
#[test]
fn windows_keeps_different_slot_bytes_even_when_the_pointer_moved() {
    for platform in ["windows-x64", "windows-arm64"] {
        assert!(occupied_slot_plan(false, false, platform).is_err());
        assert!(occupied_slot_plan(false, true, platform).is_err());
        assert_eq!(
            occupied_slot_plan(true, false, platform).unwrap(),
            Slot::Reuse
        );
    }
}

#[test]
#[cfg(not(windows))]
fn an_idle_build_of_the_same_revision_is_replaced_and_the_current_one_kept() {
    let f = Fixture::new();
    let root = f.0.join("runtime");
    let b = f.bundle('b');
    let user = f.build('a', "u");
    let package = f.build('a', "p");
    let other = f.build('a', "x");
    let (a_commit, b_commit) = ("a".repeat(40), "b".repeat(40));
    install_bundle(&root, &b, None, |_| Ok(())).unwrap();
    // A rolled-back build keeps its slot; it must not block the next build.
    assert!(
        install_bundle(&root, &user, Some(&b_commit), |_| Err("refused".into()))
            .unwrap_err()
            .contains("rolled back")
    );
    install_bundle(&root, &package, Some(&b_commit), |_| Ok(())).unwrap();
    let slot = root
        .join("releases")
        .join(format!("{a_commit}-{}", host_platform().unwrap()));
    assert_eq!(current_directory(&root).unwrap().unwrap(), slot);
    let same_files = |dir: &Path, bundle: &Path| {
        REQUIRED_FILES.into_iter().all(|name| {
            fs::read(artifact_path(dir, name)).unwrap()
                == fs::read(artifact_path(bundle, name)).unwrap()
        })
    };
    assert!(same_files(&slot, &package));
    // No slot with another name and no leftover of the replaced build.
    assert_eq!(fs::read_dir(root.join("releases")).unwrap().count(), 2);
    // The current release is never replaced by another build of it.
    assert!(install_bundle(&root, &other, Some(&a_commit), |_| Ok(()))
        .unwrap_err()
        .contains("differs"));
    assert!(same_files(&slot, &package));
    // A repeat of the current build reuses its slot.
    install_bundle(&root, &package, Some(&a_commit), |_| Ok(())).unwrap();
    assert!(same_files(&slot, &package));
}
#[test]
fn existing_release_is_reverified_before_reuse() {
    let f = Fixture::new();
    let root = f.0.join("runtime");
    let a = f.bundle('a');
    install_bundle(&root, &a, None, |_| Ok(())).unwrap();
    let current = current_directory(&root).unwrap().unwrap();
    fs::write(artifact_path(&current, "bez-tray"), b"tamper").unwrap();
    assert!(install_bundle(&root, &a, Some(&"a".repeat(40)), |_| Ok(())).is_err());
}
#[test]
fn runtime_lock_is_exclusive_and_released_by_drop() {
    let f = Fixture::new();
    let first = StoreLock::acquire(&f.0).unwrap();
    assert!(StoreLock::acquire(&f.0).is_err());
    drop(first);
    assert!(StoreLock::acquire(&f.0).is_ok());
}
#[test]
fn pointer_requires_one_immutable_release_and_artifact_uses_native_suffix() {
    let f = Fixture::new();
    for invalid in [
        "../escape",
        "releases/../escape",
        "releases/a/extra",
        "/releases/a",
    ] {
        assert!(
            set_pointer(&f.0, Some(Path::new(invalid))).is_err(),
            "{invalid}"
        );
    }
    let filename = artifact_path(&f.0, "bez");
    assert_eq!(
        filename.file_name().unwrap(),
        if cfg!(windows) {
            "bezvpn.exe"
        } else {
            "bezvpn"
        }
    );
}
#[test]
#[cfg(windows)]
fn windows_pointer_is_regular_and_rejects_escape_json() {
    let f = Fixture::new();
    let root = f.0.join("runtime");
    let a = f.bundle('a');
    install_bundle(&root, &a, None, |_| Ok(())).unwrap();
    assert!(fs::symlink_metadata(root.join("current.json"))
        .unwrap()
        .is_file());
    fs::write(
        root.join("current.json"),
        br#"{"schema":"bez.runtime.pointer.v1","target":"../escape"}"#,
    )
    .unwrap();
    assert!(current_directory(&root).unwrap_err().contains("pointer"));
}

#[test]
fn interrupted_activation_recovers_exact_previous_pair() {
    let f = Fixture::new();
    let root = f.0.join("runtime");
    let a = f.bundle('a');
    let b = f.bundle('b');
    install_bundle(&root, &a, None, |_| Ok(())).unwrap();
    let previous = pointer(&root).unwrap();
    install_bundle(&root, &b, Some(&"a".repeat(40)), |_| Ok(())).unwrap();
    let next = pointer(&root).unwrap().unwrap();
    atomic_json(
        &root.join("update-journal.json"),
        &Journal {
            phase: "activating".to_owned(),
            next,
            previous,
        },
    )
    .unwrap();
    assert!(recover_interrupted_with(&root, || Ok(())).unwrap());
    assert_eq!(
        current_manifest(&root).unwrap().unwrap().source_commit,
        "a".repeat(40)
    );
    assert!(!recover_interrupted_with(&root, || Ok(())).unwrap());
}

#[test]
fn rejected_first_activation_preserves_user_state_and_has_no_current_release() {
    let f = Fixture::new();
    let root = f.0.join("runtime");
    let settings = f.0.join("settings.json");
    fs::write(&settings, b"personal settings").unwrap();
    let a = f.bundle('a');
    assert!(
        install_bundle(&root, &a, None, |_| Err("startup refused".to_owned()))
            .unwrap_err()
            .contains("rolled back")
    );
    assert_eq!(current_directory(&root).unwrap(), None);
    assert_eq!(fs::read(&settings).unwrap(), b"personal settings");
    assert!(!recover_interrupted_with(&root, || Ok(())).unwrap());
}
