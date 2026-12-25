use super::*;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "bez-history-store-{}-{}-{}",
            std::process::id(),
            super::super::utc_stamp().replace(':', ""),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }
    fn dir(&self) -> Directory {
        Directory::open(&self.0).unwrap()
    }
    fn write(&self, bytes: &[u8]) {
        self.dir().install(ACTIVE, bytes, false).unwrap();
    }
    fn json(&self, value: &Value) {
        self.write(&serde_json::to_vec(value).unwrap());
    }
    fn archive(&self) -> Directory {
        self.dir().child(ARCHIVE, false).unwrap()
    }
    fn files(&self) -> usize {
        fs::read_dir(self.0.join(ARCHIVE))
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .is_ok_and(|entry| entry.file_name().to_str().is_some_and(valid_hash))
            })
            .count()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(id: usize) -> Value {
    json!({"id":format!("run-{id}"),"source":"maxspeed","startedAt":"2026-12-09T10:00:00Z",
            "finishedAt":"2026-12-09T10:00:01Z","network":{"key":"net-a","label":"saved"},
            "configRevision":"revision-a","error":null,
            "results":[{"group":"configured-group","endpoint":"route-a","reachable":true,"latencyMs":12,"speedMbps":25.0}]})
}
fn day() -> Value {
    json!({"runs":42,"failedRuns":2,"routes":{},"networks":{"net-old":{"runs":42,"failedRuns":2,
            "network":{"key":"net-old","label":"Original network"},"routes":{"old-group":{"old-route":{
                "samples":40,"succeeded":39,"latencyMs":[480.0,40],"speedMbps":[1000.0,40]}}}}}})
}

#[test]
fn actual_eight_mib_boundary_recovers_exact_bytes_and_selected_day_after_restart() {
    let fixture = Fixture::new();
    let mut old_day = day();
    old_day["unknownLegacyData"] = json!("");
    let mut data = json!({"runs":[run(1)],"daily":{"2026-11-30":old_day}});
    let overhead = serde_json::to_vec(&data).unwrap().len();
    data["daily"]["2026-11-30"]["unknownLegacyData"] =
        json!("x".repeat(super::super::FILE_LIMIT as usize + 1 - overhead));
    let original = serde_json::to_vec(&data).unwrap();
    assert_eq!(original.len(), super::super::FILE_LIMIT as usize + 1);
    fixture.write(&original);
    append(&fixture.0, run(2)).unwrap();
    let current = fixture.dir().read(ACTIVE, ACTIVE_LIMIT).unwrap().unwrap();
    assert!(current.len() < ACTIVE_LIMIT);
    assert_eq!(recent(&fixture.0).unwrap()["runs"], json!([run(2), run(1)]));

    // Reopen everything from disk, including the full original byte backup.
    let state = recent(&fixture.0).unwrap();
    let archive = fixture.archive();
    let (entry, _) = manifest(&archive, state["archiveHead"].as_str().unwrap()).unwrap();
    assert_eq!(entry.source_sha256, Some(hash_bytes(&original)));
    assert_eq!(archive.load_chunks(&entry.original).unwrap(), original);
    assert!(entry.original.iter().all(|chunk| chunk.bytes <= BLOB_LIMIT));
    assert_eq!(
        diagnostics(&fixture.0, "day:2026-11-30", "all").unwrap()["daily"]["2026-11-30"],
        data["daily"]["2026-11-30"]
    );
    let catalogue = diagnostics(&fixture.0, "", "all").unwrap();
    assert_eq!(
        catalogue["daily"]["2026-11-30"]["networks"]["net-old"]["network"]["label"],
        "Original network"
    );
    assert!(serde_json::to_vec(&catalogue).unwrap().len() < 4096);
    let count = fixture.files();
    append(&fixture.0, run(2)).unwrap();
    assert_eq!(
        fixture.dir().read(ACTIVE, ACTIVE_LIMIT).unwrap().unwrap(),
        current
    );
    assert_eq!(fixture.files(), count);
}

#[test]
fn raw_run_rotation_preserves_order_identity_metrics_and_archive_access() {
    let fixture = Fixture::new();
    let runs = (0..330).rev().map(run).collect::<Vec<_>>();
    // The historical bare array is still supported.
    fixture.json(&json!(runs));
    append(&fixture.0, run(330)).unwrap();
    let recent = recent(&fixture.0).unwrap();
    assert_eq!(recent["runs"].as_array().unwrap().len(), RETAIN_RUNS);
    assert_eq!(recent["runs"][0], run(330));
    let all = since(&fixture.0, 0).unwrap();
    assert_eq!(
        all["runs"],
        json!((0..331).rev().map(run).collect::<Vec<_>>())
    );
    let selected = diagnostics(&fixture.0, "run-0", "all").unwrap();
    assert_eq!(
        selected["runs"].as_array().unwrap().last().unwrap(),
        &run(0)
    );
    let summary = diagnostics(&fixture.0, "day:2026-12-09", "all").unwrap();
    let archived = 331 - RETAIN_RUNS;
    assert_eq!(summary["archivedRuns"].as_array().unwrap().len(), archived);
    assert!(diagnostics(&fixture.0, "", "all").unwrap()["archivedRuns"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(summary["daily"]["2026-12-09"]["runs"], archived);
    assert_eq!(
        summary["daily"]["2026-12-09"]["networks"]["net-a"]["routes"]["configured-group"]
            ["route-a"]["speedMbps"],
        json!([25.0 * archived as f64, archived])
    );
    assert!(
        since(&fixture.0, 1_798_000_000).unwrap()["runs"]
            .as_array()
            .unwrap()
            .len()
            <= MAX_RUNS
    );
    let bytes = fixture.dir().read(ACTIVE, ACTIVE_LIMIT).unwrap().unwrap();
    append(&fixture.0, run(0)).unwrap();
    assert_eq!(
        fixture.dir().read(ACTIVE, ACTIVE_LIMIT).unwrap().unwrap(),
        bytes
    );
    let mut changed = run(0);
    changed["error"] = json!("different result");
    assert!(append(&fixture.0, changed)
        .unwrap_err()
        .contains("different content"));
}

#[test]
fn archived_latest_speed_keeps_selected_network_and_completion_filters() {
    let fixture = Fixture::new();
    let runs = (0..330)
        .rev()
        .map(|id| {
            let mut value = run(id);
            if id > 1 {
                value["network"]["key"] = json!("net-b");
            }
            if id == 1 {
                value["contextChanged"] = json!(true);
            }
            value
        })
        .collect::<Vec<_>>();
    fixture.json(&json!(runs));
    let mut next = run(330);
    next["network"]["key"] = json!("net-b");
    append(&fixture.0, next).unwrap();
    let selected = diagnostics(&fixture.0, "latest-speed", "net-a").unwrap();
    assert_eq!(
        selected["runs"].as_array().unwrap().last().unwrap(),
        &run(0)
    );
    assert_eq!(selected["runs"].as_array().unwrap().len(), RETAIN_RUNS + 1);
    let unknown = diagnostics(&fixture.0, "latest-speed", "unknown").unwrap();
    assert_eq!(unknown["runs"].as_array().unwrap().len(), RETAIN_RUNS);
}

#[test]
fn byte_budget_rotates_before_count_limit_and_keeps_more_than_thirty_days() {
    let fixture = Fixture::new();
    let days = (1..=31)
        .map(|day_number| (format!("2026-10-{day_number:02}"), day()))
        .chain((1..=9).map(|day_number| (format!("2026-11-{day_number:02}"), day())))
        .collect::<Map<_, _>>();
    let mut previous = run(1);
    previous["opaque"] = json!("a".repeat(3 * 1024 * 1024));
    let mut next = run(2);
    next["opaque"] = json!("b".repeat(3 * 1024 * 1024));
    fixture.json(&json!({"runs":[previous],"daily":days}));
    append(&fixture.0, next.clone()).unwrap();
    assert_eq!(recent(&fixture.0).unwrap()["runs"], json!([next]));
    assert!(fs::metadata(fixture.0.join(ACTIVE)).unwrap().len() <= ACTIVE_LIMIT as u64);
    let catalogue = diagnostics(&fixture.0, "", "all").unwrap();
    assert_eq!(catalogue["daily"].as_object().unwrap().len(), 41);
    assert_eq!(
        diagnostics(&fixture.0, "day:2026-10-01", "all").unwrap()["daily"]["2026-10-01"],
        day()
    );
    assert_eq!(
        diagnostics(&fixture.0, "run-1", "all").unwrap()["runs"][1],
        previous
    );
}

#[test]
fn interrupted_staging_is_idempotent_and_stale_cas_preserves_concurrent_data() {
    let fixture = Fixture::new();
    let data = json!({"runs":[run(1)],"daily":{"2026-11-30":day()}});
    let original = serde_json::to_vec(&data).unwrap();
    fixture.write(&original);
    let archive = fixture.dir().child(ARCHIVE, true).unwrap();
    let cold = json!({"runs":[],"daily":data["daily"]});
    let staged = archive_batch(&archive, None, &cold, Some(&original), None).unwrap();
    let (staged_manifest, _) = manifest(&archive, &staged).unwrap();
    fs::hard_link(
        archive.path.join(&staged),
        archive.path.join(".history-crash-manifest"),
    )
    .unwrap();
    fs::hard_link(
        archive.path.join(&staged_manifest.payload[0].sha256),
        archive.path.join(".history-crash-payload"),
    )
    .unwrap();
    let count = fixture.files();
    // Simulate process death here: the active file still references no stage.
    assert_eq!(
        fixture.dir().read(ACTIVE, LEGACY_LIMIT).unwrap().unwrap(),
        original
    );
    append(&fixture.0, run(2)).unwrap();
    assert_eq!(recent(&fixture.0).unwrap()["archiveHead"], staged);
    assert_eq!(fixture.files(), count);
    let committed = fixture.dir().read(ACTIVE, ACTIVE_LIMIT).unwrap().unwrap();
    assert!(compare_and_swap(&fixture.dir(), Some(&original), b"{}")
        .unwrap_err()
        .contains("changed"));
    assert_eq!(
        fixture.dir().read(ACTIVE, ACTIVE_LIMIT).unwrap().unwrap(),
        committed
    );
}

#[test]
fn new_appends_and_duplicate_lookup_do_not_scan_the_old_catalogue() {
    let fixture = Fixture::new();
    fixture.json(&json!((0..330).rev().map(run).collect::<Vec<_>>()));
    append(&fixture.0, run(330)).unwrap();
    let mut state = recent(&fixture.0).unwrap();
    let archive = fixture.archive();
    let (mut head, _) = manifest(&archive, state["archiveHead"].as_str().unwrap()).unwrap();
    // An older catalogue is deliberately unreadable. New writes and direct
    // duplicate lookup must not visit it (nor a valid catalogue over the
    // browse limit); browsing still reports the archive failure honestly.
    head.previous = Some("f".repeat(64));
    state["archiveHead"] = json!(
        archive
            .put(&serde_json::to_vec(&head).unwrap())
            .unwrap()
            .sha256
    );
    state["archiveCommitSet"] = json!([]);
    fixture.json(&state);
    assert!(diagnostics(&fixture.0, "", "all").is_err());
    append(&fixture.0, run(331)).unwrap();
    append(&fixture.0, run(0)).unwrap();
    let current = recent(&fixture.0).unwrap();
    assert_eq!(current["runs"][0], run(331));
    assert_eq!(current["runs"].as_array().unwrap().len(), RETAIN_RUNS + 1);
    assert_eq!(archived_run(&archive, "run-0").unwrap(), Some(run(0)));
}

#[test]
fn restart_commits_every_batch_and_replaces_only_uncommitted_index_pointers() {
    let fixture = Fixture::new();
    let archive = fixture.dir().child(ARCHIVE, true).unwrap();
    let source = serde_json::to_vec(&json!({"schema":"bez.history.daily.v1",
            "sourceSha256":"a".repeat(64),"days":{"2026-11-29":day()}}))
    .unwrap();
    let source_hash = hash_bytes(&source);
    let imported = archive_batch(
        &archive,
        None,
        &json!({"runs":[],"daily":{"2026-11-29":day()}}),
        Some(&source),
        Some(&source_hash),
    )
    .unwrap();
    let rotated = archive_batch(
        &archive,
        Some(&imported),
        &json!({"runs":[run(1)],"daily":{}}),
        None,
        None,
    )
    .unwrap();
    fixture.json(&json!({"runs":[run(2)],"daily":{},"archiveFormat":1,
            "archiveHead":rotated,"archiveCommitSet":[imported,rotated]}));
    assert!(!is_committed(&archive, &imported).unwrap());
    assert!(!is_committed(&archive, &rotated).unwrap());
    // The active CAS succeeded but the process died before either marker.
    append(&fixture.0, run(1)).unwrap();
    assert!(is_committed(&archive, &imported).unwrap());
    assert!(is_committed(&archive, &rotated).unwrap());
    assert_eq!(recent(&fixture.0).unwrap()["runs"], json!([run(2)]));
    let imported_reference = reference(&archive, "import-index", &source_hash)
        .unwrap()
        .unwrap();
    assert_eq!(imported_reference.manifest, imported);
    assert!(is_committed(&archive, &imported_reference.manifest).unwrap());
    assert_eq!(
        diagnostics(&fixture.0, "day:2026-11-29", "all").unwrap()["daily"]["2026-11-29"],
        day()
    );

    let retry = Fixture::new();
    let archive = retry.dir().child(ARCHIVE, true).unwrap();
    let abandoned = archive_batch(
        &archive,
        None,
        &json!({"runs":[run(7)],"daily":{}}),
        None,
        None,
    )
    .unwrap();
    assert!(!is_committed(&archive, &abandoned).unwrap());
    let mut replacement = run(7);
    replacement["replacement"] = json!(true);
    append(&retry.0, replacement.clone()).unwrap();
    assert_eq!(recent(&retry.0).unwrap()["runs"], json!([replacement]));
    // A later rotation may replace the stale pointer from the failed CAS.
    let mut active = recent(&retry.0).unwrap();
    active["runs"] = json!((100..421)
        .rev()
        .map(run)
        .chain([replacement.clone()])
        .collect::<Vec<_>>());
    retry.json(&active);
    append(&retry.0, run(421)).unwrap();
    let committed = reference(&archive, "run-index", "run-7").unwrap().unwrap();
    assert_ne!(committed.manifest, abandoned);
    assert!(is_committed(&archive, &committed.manifest).unwrap());
    assert_eq!(archived_run(&archive, "run-7").unwrap(), Some(replacement));
}

#[test]
fn independent_writers_do_not_overwrite_each_other() {
    let fixture = Fixture::new();
    let workers = (0..12)
        .map(|id| {
            let path = fixture.0.clone();
            std::thread::spawn(move || append(&path, run(id)))
        })
        .collect::<Vec<_>>();
    for worker in workers {
        worker.join().unwrap().unwrap();
    }
    let state = recent(&fixture.0).unwrap();
    assert_eq!(state["runs"].as_array().unwrap().len(), 12);
    let ids = state["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|run| run["id"].as_str().unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), 12);
    #[cfg(unix)]
    {
        let root = fixture.dir();
        let guard = lock(&root).unwrap();
        assert!(append(&fixture.0, run(99))
            .unwrap_err()
            .contains("another writer"));
        drop(guard);
        append(&fixture.0, run(99)).unwrap();
    }
}

#[test]
fn explicit_daily_import_checks_hash_and_is_lossless_idempotent_and_opt_in() {
    let fixture = Fixture::new();
    let backup = fixture
        .dir()
        .child("backups", true)
        .unwrap()
        .child("known-recovery", true)
        .unwrap();
    let source = serde_json::to_vec(&json!({"schema":"bez.history.daily.v1","sourceSha256":"a".repeat(64),"days":{"2026-11-29":day()}})).unwrap();
    backup.install("daily.json", &source, true).unwrap();
    append(&fixture.0, run(1)).unwrap();
    assert!(diagnostics(&fixture.0, "", "all").unwrap()["daily"]
        .as_object()
        .unwrap()
        .is_empty());
    let mut request = json!({"schema":"bez.history.import.v1","path":"backups/known-recovery/daily.json","sha256":"b".repeat(64)});
    fixture
        .dir()
        .install(IMPORT, &serde_json::to_vec(&request).unwrap(), false)
        .unwrap();
    append(&fixture.0, run(2)).unwrap();
    let failed = recent(&fixture.0).unwrap();
    assert_eq!(failed["runs"][0], run(2));
    assert_eq!(failed["historyImport"]["status"], "error");
    assert!(failed["historyImport"]["error"]
        .as_str()
        .unwrap()
        .contains("checksum"));
    request["sha256"] = json!(hash_bytes(&source));
    fixture
        .dir()
        .install(IMPORT, &serde_json::to_vec(&request).unwrap(), false)
        .unwrap();
    append(&fixture.0, run(2)).unwrap();
    assert_eq!(
        diagnostics(&fixture.0, "day:2026-11-29", "all").unwrap()["daily"]["2026-11-29"],
        day()
    );
    let current = recent(&fixture.0).unwrap();
    assert_eq!(current["historyImport"]["status"], "imported");
    assert_eq!(current["historyImport"]["sha256"], request["sha256"]);
    assert_eq!(current["historyImport"]["days"], json!(["2026-11-29"]));
    let (entry, _) =
        manifest(&fixture.archive(), current["archiveHead"].as_str().unwrap()).unwrap();
    assert_eq!(entry.import_sha256, Some(hash_bytes(&source)));
    assert_eq!(
        fixture.archive().load_chunks(&entry.original).unwrap(),
        source
    );
    let count = fixture.files();
    append(&fixture.0, run(3)).unwrap();
    assert_eq!(fixture.files(), count);
    assert_eq!(
        diagnostics(&fixture.0, "day:2026-11-29", "all").unwrap()["daily"]["2026-11-29"]["runs"],
        42
    );
    request["path"] = json!("backups/../endpoint-diagnostics-history.json");
    fixture
        .dir()
        .install(IMPORT, &serde_json::to_vec(&request).unwrap(), false)
        .unwrap();
    append(&fixture.0, run(4)).unwrap();
    assert!(recent(&fixture.0).unwrap()["historyImport"]["error"]
        .as_str()
        .unwrap()
        .contains("unsafe import path"));
    fixture
        .dir()
        .install(IMPORT, b"{bad request", false)
        .unwrap();
    append(&fixture.0, run(5)).unwrap();
    let malformed = recent(&fixture.0).unwrap();
    assert_eq!(malformed["runs"][0], run(5));
    assert_eq!(malformed["historyImport"]["status"], "error");
    let conflict = serde_json::to_vec(&json!({"schema":"bez.history.daily.v1","sourceSha256":"c".repeat(64),"days":{"2026-11-29":day()}})).unwrap();
    backup.install("conflict.json", &conflict, true).unwrap();
    request["path"] = json!("backups/known-recovery/conflict.json");
    request["sha256"] = json!(hash_bytes(&conflict));
    fixture
        .dir()
        .install(IMPORT, &serde_json::to_vec(&request).unwrap(), false)
        .unwrap();
    for id in [6, 7] {
        append(&fixture.0, run(id)).unwrap();
    }
    let overlap = recent(&fixture.0).unwrap();
    assert_eq!(overlap["runs"][0], run(7));
    assert_eq!(overlap["runs"].as_array().unwrap().len(), 7);
    assert!(overlap["historyImport"]["error"]
        .as_str()
        .unwrap()
        .contains("overlaps"));
    assert_eq!(
        diagnostics(&fixture.0, "day:2026-11-29", "all").unwrap()["daily"]["2026-11-29"]["runs"],
        42
    );

    let active_day = serde_json::to_vec(&json!({"schema":"bez.history.daily.v1",
            "sourceSha256":"d".repeat(64),"days":{"2026-12-09":day()}}))
    .unwrap();
    backup
        .install("active-day.json", &active_day, true)
        .unwrap();
    request["path"] = json!("backups/known-recovery/active-day.json");
    request["sha256"] = json!(hash_bytes(&active_day));
    fixture
        .dir()
        .install(IMPORT, &serde_json::to_vec(&request).unwrap(), false)
        .unwrap();
    append(&fixture.0, run(8)).unwrap();
    let rejected = recent(&fixture.0).unwrap();
    assert_eq!(rejected["runs"][0], run(8));
    assert_eq!(rejected["historyImport"]["status"], "error");
    assert!(rejected["historyImport"]["error"]
        .as_str()
        .unwrap()
        .contains("represented by active runs"));
}

#[test]
fn corrupt_archive_and_invalid_or_too_large_legacy_are_explicit_errors() {
    let fixture = Fixture::new();
    for bytes in [
        b"null".as_slice(),
        b"{bad",
        b"{\"runs\":false}",
        b"{\"runs\":[],\"archiveFormat\":2}",
    ] {
        fixture.write(bytes);
        assert!(recent(&fixture.0).is_err());
        assert!(append(&fixture.0, run(1)).is_err());
        assert_eq!(fs::read(fixture.0.join(ACTIVE)).unwrap(), bytes);
    }
    fixture.json(&json!({"runs":[run(1)],"daily":{"2026-11-30":day()}}));
    append(&fixture.0, run(2)).unwrap();
    let state = recent(&fixture.0).unwrap();
    let archive = fixture.archive();
    let (entry, _) = manifest(&archive, state["archiveHead"].as_str().unwrap()).unwrap();
    let mut malformed = entry.clone();
    malformed.payload[0].bytes = usize::MAX;
    let bad_hash = archive
        .put(&serde_json::to_vec(&malformed).unwrap())
        .unwrap()
        .sha256;
    let mut bad_state = state.clone();
    bad_state["archiveHead"] = json!(bad_hash);
    fixture.json(&bad_state);
    assert!(diagnostics(&fixture.0, "", "all")
        .unwrap_err()
        .contains("chunk bounds"));
    fixture.json(&state);
    archive
        .install(&entry.payload[0].sha256, b"corrupt", false)
        .unwrap();
    assert!(diagnostics(&fixture.0, "day:2026-11-30", "all")
        .unwrap_err()
        .contains("integrity"));
    assert_eq!(recent(&fixture.0).unwrap()["runs"][0], run(2));
    let mut large = File::create(fixture.0.join(ACTIVE)).unwrap();
    large.write_all(b"[").unwrap();
    large.set_len(LEGACY_LIMIT as u64 + 1).unwrap();
    assert!(recent(&fixture.0)
        .unwrap_err()
        .contains("bounded read limit"));
    assert_eq!(
        fs::metadata(fixture.0.join(ACTIVE)).unwrap().len(),
        LEGACY_LIMIT as u64 + 1
    );
}

#[cfg(unix)]
#[test]
fn symlinks_hardlinks_fifos_and_writable_files_cannot_redirect_history() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let fixture = Fixture::new();
    let outside = Fixture::new();
    outside.json(&json!({"runs":[],"daily":{}}));
    let expected = fs::read(outside.0.join(ACTIVE)).unwrap();
    for name in [ACTIVE, "endpoint-diagnostics-history.lock"] {
        let _ = fs::remove_file(fixture.0.join(name));
        symlink(outside.0.join(ACTIVE), fixture.0.join(name)).unwrap();
        assert!(append(&fixture.0, run(1)).is_err());
        assert_eq!(fs::read(outside.0.join(ACTIVE)).unwrap(), expected);
        fs::remove_file(fixture.0.join(name)).unwrap();
    }
    symlink(&outside.0, fixture.0.join(ARCHIVE)).unwrap();
    assert!(append(&fixture.0, run(1)).is_err());
    fs::remove_file(fixture.0.join(ARCHIVE)).unwrap();
    let alias = fixture.0.join("alias");
    symlink(&outside.0, &alias).unwrap();
    assert!(append(&alias, run(1)).is_err());
    fs::hard_link(outside.0.join(ACTIVE), fixture.0.join(ACTIVE)).unwrap();
    assert!(append(&fixture.0, run(1)).is_err());
    fs::remove_file(fixture.0.join(ACTIVE)).unwrap();
    let fifo =
        std::ffi::CString::new(fixture.0.join(ACTIVE).as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert!(append(&fixture.0, run(1)).is_err());
    fs::remove_file(fixture.0.join(ACTIVE)).unwrap();
    fixture.json(&json!({"runs":[],"daily":{}}));
    fs::set_permissions(fixture.0.join(ACTIVE), fs::Permissions::from_mode(0o666)).unwrap();
    assert!(append(&fixture.0, run(1)).is_err());
    assert_eq!(fs::read(outside.0.join(ACTIVE)).unwrap(), expected);
}
