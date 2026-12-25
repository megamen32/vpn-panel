#![cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
use bez_panel_server::{
    probe_runner_fixture::{Error, Fixture, FixtureScenario},
    probe_runner_owner::{LeaseState, ProbeError, ProbeRequest},
};

#[test]
fn actual_owned_command_captures_output_and_records_exit() {
    let owner = Fixture::new().unwrap();
    let request = ProbeRequest::from_query(Some("mac"), Some("both")).unwrap();
    let receipt = owner.execute(1, request, FixtureScenario::Mixed).unwrap();
    assert_eq!(receipt.exit_code, 7);
    assert_eq!(owner.state().unwrap(), receipt.state);
    assert!(matches!(
        receipt.state,
        LeaseState::Completed {
            lease: 1,
            exit_code: 7,
            ..
        }
    ));
    let slice = receipt.logs.since(0);
    assert!(slice
        .lines
        .iter()
        .any(|line| line.text == "[OUT] --node=mac --engine=both"));
    assert!(slice.lines.iter().any(|line| line.text == "fixture stderr"));
    assert_eq!(
        slice.lines.last().unwrap().text,
        "[DONE] Probe process exited with code 7"
    );
    assert!(owner.prepare(2, request).is_ok());
}

#[test]
fn actual_flood_drains_both_pipes_and_preserves_cursor_tail() {
    let owner = Fixture::new().unwrap();
    let request = ProbeRequest::from_query(None, None).unwrap();
    let receipt = owner.execute(1, request, FixtureScenario::Flood).unwrap();
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(receipt.logs.len(), 500);
    let slice = receipt.logs.since(0);
    assert_eq!(slice.next_cursor, 1401);
    assert_eq!(slice.dropped, 901);
    assert_eq!(
        slice.lines.last().unwrap().text,
        "[DONE] Probe process exited with code 0"
    );
    assert_eq!(receipt.logs.since(1400).lines.len(), 1);
}

#[test]
fn oversized_stream_line_is_bounded_before_accumulation() {
    let owner = Fixture::new().unwrap();
    let receipt = owner
        .execute(
            1,
            ProbeRequest::from_query(None, None).unwrap(),
            FixtureScenario::LongLine,
        )
        .unwrap();
    let slice = receipt.logs.since(0);
    assert_eq!(slice.lines.len(), 2);
    assert!(slice.lines[0].truncated);
    assert!(slice.lines[0].text.len() <= 4096);
    assert!(slice.lines[0].text.starts_with("[OUT] "));
    assert_eq!(
        slice.lines.last().unwrap().text,
        "[DONE] Probe process exited with code 0"
    );
}

#[test]
fn failed_spawn_leaves_durable_prepare_and_refuses_replay() {
    let owner = Fixture::new().unwrap();
    let request = ProbeRequest::from_query(None, None).unwrap();
    assert!(matches!(
        owner.execute(1, request, FixtureScenario::SpawnFailure),
        Err(Error::Transport)
    ));
    assert!(matches!(
        owner.state().unwrap(),
        LeaseState::Prepared { lease: 1, .. }
    ));
    assert!(matches!(
        owner.execute(2, request, FixtureScenario::Mixed),
        Err(Error::Decision(ProbeError::ReconcileRequired))
    ));
}
