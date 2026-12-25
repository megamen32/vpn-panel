use bez_panel_server::probe_runner_owner::*;

fn identity(pid: u32, start: u64) -> ProcessIdentity {
    ProcessIdentity::new(pid, start, "fixture-boot").unwrap()
}
fn request() -> ProbeRequest {
    ProbeRequest::from_query(None, None).unwrap()
}

#[test]
fn legacy_query_defaults_and_exact_enum_validation() {
    assert_eq!(
        request().arguments(),
        ["--node=server-100", "--engine=xray"]
    );
    assert_eq!(
        ProbeRequest::from_query(Some(""), Some("")).unwrap(),
        request()
    );
    assert_eq!(
        ProbeRequest::from_query(Some("mac"), Some("both"))
            .unwrap()
            .arguments(),
        ["--node=mac", "--engine=both"]
    );
    assert_eq!(
        ProbeRequest::from_query(Some("other"), None),
        Err(ProbeError::InvalidNode)
    );
    assert_eq!(
        ProbeRequest::from_query(None, Some("xray; bad")),
        Err(ProbeError::InvalidEngine)
    );
}

#[test]
fn durable_prepare_prevents_replay_before_pid_receipt() {
    let initial = LeaseState::Idle;
    let prepared = prepare(&initial, 1, request()).unwrap();
    assert_eq!(
        can_start(Some(&prepared)),
        Err(ProbeError::ReconcileRequired)
    );
    assert_eq!(
        prepare(&prepared, 2, request()),
        Err(ProbeError::ReconcileRequired)
    );
    assert_eq!(can_start(None), Err(ProbeError::ReconcileRequired));
    assert_eq!(
        record_spawn(&prepared, 2, identity(42, 1)),
        Err(ProbeError::StaleReceipt)
    );
    let running = record_spawn(&prepared, 1, identity(42, 1)).unwrap();
    assert_eq!(can_start(Some(&running)), Err(ProbeError::AlreadyRunning));
    assert_eq!(
        observe(&running, Some(&identity(42, 1))),
        Observation::Running
    );
    assert_eq!(
        observe(&running, Some(&identity(42, 2))),
        Observation::ReconcileRequired
    );
    assert_eq!(observe(&running, None), Observation::ReconcileRequired);
}

#[test]
fn completion_requires_same_lease_and_process_incarnation() {
    let running = record_spawn(
        &prepare(&LeaseState::Idle, 10, request()).unwrap(),
        10,
        identity(42, 1),
    )
    .unwrap();
    assert_eq!(
        record_exit(&running, 10, &identity(42, 2), 0),
        Err(ProbeError::StaleReceipt)
    );
    assert_eq!(
        record_exit(&running, 9, &identity(42, 1), 0),
        Err(ProbeError::StaleReceipt)
    );
    let completed = record_exit(&running, 10, &identity(42, 1), 3).unwrap();
    assert_eq!(observe(&completed, None), Observation::Idle);
    assert_eq!(
        prepare(&completed, 10, request()),
        Err(ProbeError::StaleReceipt)
    );
    assert!(prepare(&completed, 11, request()).is_ok());
}

#[test]
fn monotonic_log_cursor_remains_correct_after_legacy_500_line_cap() {
    let mut logs = LogRing::default();
    for i in 0..700 {
        logs.push(format!("line-{i}")).unwrap();
    }
    assert_eq!(logs.len(), 500);
    let slice = logs.since(0);
    assert_eq!(slice.dropped, 200);
    assert_eq!(slice.next_cursor, 700);
    assert_eq!(slice.lines.first().unwrap().text, "line-200");
    assert_eq!(slice.lines.last().unwrap().text, "line-699");
    logs.push("tail".into()).unwrap();
    let slice = logs.since(700);
    assert_eq!(slice.dropped, 0);
    assert_eq!(slice.lines.len(), 1);
    assert_eq!(slice.lines[0].text, "tail");
    assert_eq!(slice.next_cursor, 701);
}

#[test]
fn logs_are_bounded_on_utf8_character_boundary() {
    let mut logs = LogRing::default();
    logs.push("а".repeat(4097)).unwrap();
    let slice = logs.since(0);
    assert!(slice.lines[0].text.len() <= 4096);
    assert!(slice.lines[0].truncated);
    assert_eq!(slice.lines[0].text.len() % 2, 0);
}

#[test]
fn durable_codec_is_strict_and_roundtrips_without_guessing_idle() {
    let prepared = prepare(&LeaseState::Idle, 9, request()).unwrap();
    let running = record_spawn(&prepared, 9, identity(42, 1)).unwrap();
    let completed = record_exit(&running, 9, &identity(42, 1), -1).unwrap();
    for state in [LeaseState::Idle, prepared, running, completed] {
        assert_eq!(LeaseState::decode(&state.encode()), Ok(state));
    }
    for value in [
        "",
        "1|idle|ignored",
        "2|idle",
        "1|prepared|0|server-100|xray",
        "1|running|9|server-100|xray|42|0|fixture-boot",
        "1|complete|9|42|1|fixture-boot|bad",
        "1|prepared|9|unknown|xray",
        "1|idle\n",
        "1|running|9|server-100|xray|42|1|boot|extra",
    ] {
        assert_eq!(
            LeaseState::decode(value),
            Err(ProbeError::ReconcileRequired),
            "input {value:?}"
        );
    }
}

#[test]
fn proc_stat_parser_handles_comm_spaces_and_parentheses() {
    // fields 3..22, last is starttime
    let stat = format!(
        "42 (a command ) with spaces) S {} 12345",
        vec!["0"; 18].join(" ")
    );
    assert_eq!(
        ProcessIdentity::from_proc_stat(42, &stat, "fixture-boot"),
        Ok(identity(42, 12345))
    );
    assert_eq!(
        ProcessIdentity::from_proc_stat(43, &stat, "fixture-boot"),
        Err(ProbeError::InvalidIdentity)
    );
    assert_eq!(
        ProcessIdentity::from_proc_stat(42, "42 (broken) S", "fixture-boot"),
        Err(ProbeError::InvalidIdentity)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn local_child_identity_and_exit_reconcile_actual_process() {
    use std::{fs, process::Command};
    // A wholly local, fixed, short-lived test process. No network or probe.sh.
    let mut child = Command::new("/bin/sleep").arg("1").spawn().unwrap();
    let pid = child.id();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let actual = ProcessIdentity::from_proc_stat(pid, &stat, boot.trim()).unwrap();
    let prepared = prepare(&LeaseState::Idle, 20, request()).unwrap();
    let running = record_spawn(&prepared, 20, actual.clone()).unwrap();
    assert_eq!(observe(&running, Some(&actual)), Observation::Running);
    let status = child.wait().unwrap();
    assert!(status.success());
    // A merely missing process is not proof of completion; only the child
    // owner's wait receipt authorizes leaving running state.
    assert_eq!(observe(&running, None), Observation::ReconcileRequired);
    let completed = record_exit(&running, 20, &actual, status.code().unwrap()).unwrap();
    assert_eq!(observe(&completed, None), Observation::Idle);
}
