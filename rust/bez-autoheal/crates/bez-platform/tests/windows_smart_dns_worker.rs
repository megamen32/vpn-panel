use bez_platform::policy::windows_smart_dns_worker::*;
use serde_json::{json, Value};

const ID: &str = "0123456789abcdef0123456789abcdef";
const OTHER: &str = "0123456789abcdef0123456789abcdee";
const RUNTIME: &str = "123456789012345678901234";
const WORKER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const COMPILER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn install() -> Value {
    json!({"schema":"bez.smartdns.install.v1","runtimeId":RUNTIME,"workerSha256":WORKER,
        "compilerSha256":COMPILER, "singBox":"1.13.14","python":"3.14.10"})
}

fn verify(value: Value, observation: WorkerObservation) -> Result<VerifiedWorker, BridgeError> {
    let receipt: InstallReceipt = serde_json::from_value(value).unwrap();
    verify_worker(
        ExpectedWorker {
            runtime_id: RUNTIME,
            worker_sha256: WORKER,
            compiler_sha256: COMPILER,
        },
        &receipt,
        observation,
    )
}

fn verified_observation() -> WorkerObservation {
    WorkerObservation {
        protected_paths: true,
        owner_matches: true,
        fixed_tasks_match: true,
        runtime_files_match: true,
    }
}

fn verified_worker() -> VerifiedWorker {
    verify(install(), verified_observation()).unwrap()
}

fn activation_status(request: &str) -> WorkerStatus {
    serde_json::from_value(json!({"schema":"bez.smartdns.status.v1","state":"active",
        "running":true,"request":request,"publicHealth":null,"updatedAt":"2026-12-19T00:00:00Z"}))
    .unwrap()
}

#[test]
fn protected_worker_must_be_verified_not_merely_installed() {
    assert!(verify(install(), verified_observation()).is_ok());
    let mut bad = install();
    bad["workerSha256"] = json!(COMPILER);
    assert_eq!(
        verify(bad, verified_observation()).err(),
        Some(BridgeError::InstallIdentityMismatch)
    );
    for observation in [
        WorkerObservation {
            protected_paths: false,
            ..verified_observation()
        },
        WorkerObservation {
            owner_matches: false,
            ..verified_observation()
        },
        WorkerObservation {
            fixed_tasks_match: false,
            ..verified_observation()
        },
        WorkerObservation {
            runtime_files_match: false,
            ..verified_observation()
        },
    ] {
        assert_eq!(
            verify(install(), observation).err(),
            Some(BridgeError::WorkerNotVerified)
        );
    }
}

#[test]
fn emits_the_worker_wire_contract_no_paths_or_arbitrary_commands() {
    let worker = verified_worker();
    let rules = vec![Rule(RuleAction::Proxy, vec!["example.com".into()], vec![])];
    let request = start_request(&worker, ID, 10808, HealthMode::Warn, rules).unwrap();
    assert_eq!(
        serde_json::to_value(request).unwrap(),
        json!({
            "schema":"bez.smartdns.request.v1","id":ID,"enabled":true,
            "socksPort":10808,"healthMode":"warn","rules":[["proxy",["example.com"],[]]]
        })
    );
    assert_eq!(
        serde_json::to_value(stop_request(&worker, OTHER).unwrap()).unwrap(),
        json!({
            "schema":"bez.smartdns.request.v1","id":OTHER,"enabled":false
        })
    );
}

#[test]
fn validates_request_id_port_domains_and_size_before_effects() {
    let worker = verified_worker();
    assert!(start_request(&worker, "not-a-nonce", 10808, HealthMode::Warn, vec![]).is_err());
    assert!(start_request(&worker, ID, 53, HealthMode::Warn, vec![]).is_err());
    assert!(start_request(
        &worker,
        ID,
        10808,
        HealthMode::Warn,
        vec![Rule(RuleAction::Proxy, vec!["x y".into()], vec![])]
    )
    .is_err());
    assert!(start_request(
        &worker,
        ID,
        10808,
        HealthMode::Warn,
        vec![Rule(
            RuleAction::Proxy,
            vec![],
            vec!["a".repeat(253); 17_000]
        )]
    )
    .is_err());
}

#[test]
fn requires_current_request_and_independent_effective_dns_before_activating() {
    let current = activation_status(ID);
    let stale = activation_status(OTHER);
    let base = ActivationReadback {
        status: Some(&current),
        age_seconds: Some(5),
        task_running: true,
        effective_dns_verified: true,
        deadline_elapsed: false,
    };
    assert_eq!(
        activation_decision(ID, HealthMode::Warn, base),
        ActivationDecision::Active
    );
    for changed in [
        ActivationReadback {
            status: Some(&stale),
            ..base
        },
        ActivationReadback {
            age_seconds: Some(25),
            ..base
        },
        ActivationReadback {
            age_seconds: None,
            ..base
        },
        ActivationReadback {
            effective_dns_verified: false,
            ..base
        },
        ActivationReadback {
            task_running: false,
            ..base
        },
    ] {
        assert_eq!(
            activation_decision(ID, HealthMode::Warn, changed),
            ActivationDecision::Await
        );
        assert_eq!(
            activation_decision(
                ID,
                HealthMode::Warn,
                ActivationReadback {
                    deadline_elapsed: true,
                    ..changed
                }
            ),
            ActivationDecision::RollbackRequired
        );
    }
}

#[test]
fn warning_is_not_success_in_strict_health_mode_and_recovery_blocks() {
    let status: WorkerStatus = serde_json::from_value(json!({"schema":"bez.smartdns.status.v1",
        "state":"warning","running":true,"request":ID,"updatedAt":"2026-12-19T00:00:00Z"}))
    .unwrap();
    let readback = ActivationReadback {
        status: Some(&status),
        age_seconds: Some(5),
        task_running: true,
        effective_dns_verified: true,
        deadline_elapsed: false,
    };
    assert_eq!(
        activation_decision(ID, HealthMode::Warn, readback),
        ActivationDecision::ActiveWithWarning
    );
    assert_eq!(
        activation_decision(ID, HealthMode::Strict, readback),
        ActivationDecision::RollbackRequired
    );
    let pending: WorkerStatus = serde_json::from_value(json!({"schema":"bez.smartdns.status.v1",
        "state":"recovery-pending","running":false,"detail":"DNS restoration is pending",
        "restoration":{"pending":1,"failed":1,"conflicts":[]},"updatedAt":"2026-12-19T00:00:00Z"}))
    .unwrap();
    assert_eq!(
        activation_decision(
            ID,
            HealthMode::Warn,
            ActivationReadback {
                status: Some(&pending),
                ..readback
            }
        ),
        ActivationDecision::RecoveryPending
    );
}

#[test]
fn stop_waits_for_exact_disable_readback_and_actual_network_restoration() {
    let initial = StopReadback {
        disabled_request_matches: true,
        tasks_stopped: true,
        unresolved_journal_entries: Some(0),
        network_restored_or_not_owned: true,
    };
    assert_eq!(stop_decision(initial), StopDecision::Restored);
    for changed in [
        StopReadback {
            disabled_request_matches: false,
            ..initial
        },
        StopReadback {
            tasks_stopped: false,
            ..initial
        },
        StopReadback {
            unresolved_journal_entries: Some(1),
            ..initial
        },
        StopReadback {
            unresolved_journal_entries: None,
            ..initial
        },
        StopReadback {
            network_restored_or_not_owned: false,
            ..initial
        },
    ] {
        assert_eq!(stop_decision(changed), StopDecision::RecoveryPending);
    }
}
