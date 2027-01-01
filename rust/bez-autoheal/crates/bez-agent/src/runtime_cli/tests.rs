#[cfg(windows)]
use std::io::Write;

#[cfg(not(windows))]
#[test]
fn gui_mutation_lock_covers_direct_writers_without_nested_install_lock() {
    for parts in [
        vec!["runtime", "start"],
        vec!["runtime", "stop"],
        vec!["web"],
        vec!["tray"],
        vec!["tray", "start"],
        vec!["tray", "stop"],
    ] {
        assert!(gui_service_mutation(&parts), "{parts:?}");
    }
    for parts in [
        vec!["runtime", "install", "/bundle", "--expected", "old"],
        vec!["runtime", "bootstrap", "/bundle"],
        vec!["runtime", "recover"],
        vec!["runtime", "verify"],
        vec!["tray", "status"],
        vec!["auto-update", "run"],
    ] {
        assert!(!gui_service_mutation(&parts), "{parts:?}");
    }
}
#[cfg(unix)]
#[test]
fn legacy_updated_status_completion_preserves_a_newer_update_attempt() {
    let observed =
        json!({"state":"updating","workerPid":42,"latestSourceCommit":"h","checkedAt":"old"});
    assert!(consumer_completion_matches(&observed, &observed, "h"));
    for current in [
        json!({"state":"error","workerPid":null,"latestSourceCommit":"i","error":"newer update failed"}),
        json!({"state":"updating","workerPid":43,"latestSourceCommit":"i","checkedAt":"new"}),
        json!({"state":"updated","workerPid":null,"latestSourceCommit":"h"}),
    ] {
        assert!(!consumer_completion_matches(&current, &observed, "h"));
    }
    assert!(!consumer_completion_matches(&observed, &observed, "other"));
}

#[test]
fn legacy_updated_status_cannot_mask_pending_or_failed_native_consumers() {
    let base = json!({"sourceCommit":"accepted", "state":"updated", "error":null});
    let mut status = base.clone();
    merge_runtime_consumer_status(&mut status, &json!({"schema":"bez.runtime.consumers.v1","sourceCommit":"accepted","state":"pending","error":null})).unwrap();
    assert_eq!(status["state"], "updating");
    assert_eq!(status["consumerState"], "pending");
    for state in ["error", "paused"] {
        let mut status = base.clone();
        merge_runtime_consumer_status(&mut status, &json!({"schema":"bez.runtime.consumers.v1","sourceCommit":"accepted","state":state,"error":"old consumer restored"})).unwrap();
        assert_eq!(status["state"], "error");
        assert_eq!(status["error"], "old consumer restored");
    }
    let mut status = base.clone();
    merge_runtime_consumer_status(&mut status, &json!({"schema":"bez.runtime.consumers.v1","sourceCommit":"rolled-back-candidate","state":"error","error":"obsolete"})).unwrap();
    assert_eq!(status, base);
    let mut failed = json!({"sourceCommit":"accepted","state":"error","error":"tray rejected"});
    merge_runtime_consumer_status(&mut failed, &json!({"schema":"bez.runtime.consumers.v1","sourceCommit":"accepted","state":"pending","error":null})).unwrap();
    assert_eq!(failed["error"], "tray rejected");
    assert_eq!(failed["state"], "error");
}
use super::*;

#[test]
fn scheduled_update_defers_only_lock_contention_and_keeps_the_request() {
    let dir = std::env::temp_dir().join(format!("bez-update-lock-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let request = dir.join("auto-update-request");
    fs::write(&request, "requested").unwrap();
    let result = complete_scheduled_update(&request, Err(native_cli::RuntimeBusy.into()));
    assert!(result.unwrap().contains("отложено"));
    assert!(request.is_file());
    assert!(complete_scheduled_update(&request, Err("invalid runtime".into())).is_err());
    assert!(request.is_file());
    assert_eq!(
        complete_scheduled_update(&request, Ok("updated".into())).unwrap(),
        "updated"
    );
    assert!(!request.exists());
    fs::remove_dir_all(dir).unwrap();
}

fn delayed_api_response(delay: Duration) -> (String, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until =>
                {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(error) => panic!("HTTP fixture accept failed: {error}"),
            }
        };
        // On macOS a connection does not wait when its listener does not.
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut request = Vec::new();
        while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let mut bytes = [0; 1024];
            let count = stream.read(&mut bytes).unwrap();
            assert!(count > 0 && request.len() + count <= 8192);
            request.extend_from_slice(&bytes[..count]);
        }
        let body = json!({"schema":"bez.desktop.state.v1","runtimeEngine":"rust",
                "sourceCommit":"a".repeat(40)})
        .to_string();
        write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
        let split = body.len() / 2;
        stream.write_all(&body.as_bytes()[..split]).unwrap();
        stream.flush().unwrap();
        std::thread::sleep(delay);
        let _ = stream.write_all(&body.as_bytes()[split..]);
    });
    (format!("http://{address}/api/v1/state"), server)
}
#[test]
fn native_web_readiness_accepts_complete_body_slower_than_two_seconds() {
    let (url, server) = delayed_api_response(Duration::from_millis(2200));
    let result = api_state_at(&url, Duration::from_secs(4));
    assert!(
        server.join().is_ok(),
        "HTTP fixture failed; request result: {result:?}"
    );
    let state = result.unwrap();
    assert_eq!(state["schema"], "bez.desktop.state.v1");
    assert_eq!(state["sourceCommit"], "a".repeat(40));
}
#[test]
fn native_web_readiness_honors_the_remaining_request_budget() {
    let (url, server) = delayed_api_response(Duration::from_millis(160));
    let result = api_state_at(&url, Duration::from_millis(40));
    assert!(
        server.join().is_ok(),
        "HTTP fixture failed; request result: {result:?}"
    );
    assert!(
        result.is_err(),
        "a partial body beyond the request budget must not be accepted"
    );
}

fn ready_web_state(commit: &str) -> Value {
    json!({"schema":"bez.desktop.state.v1","runtimeEngine":"rust","sourceCommit":commit})
}
#[test]
fn native_web_readiness_keeps_exact_identity_checks_while_retrying() {
    let expected = "a".repeat(40);
    let mut polls = 0;
    wait_web_with(
        Some(&expected),
        Duration::from_secs(1),
        Duration::ZERO,
        |remaining| {
            assert!(remaining > Duration::ZERO && remaining <= Duration::from_secs(1));
            polls += 1;
            let mut state = ready_web_state(&expected);
            match polls {
                1 => return Err("startup listener not ready".into()),
                2 => state["schema"] = json!("legacy"),
                3 => state["runtimeEngine"] = json!("python"),
                4 => state["sourceCommit"] = json!("b".repeat(40)),
                _ => {}
            }
            Ok(state)
        },
    )
    .unwrap();
    assert_eq!(polls, 5);
}
#[test]
fn native_web_readiness_never_accepts_a_valid_response_after_global_deadline() {
    let expected = "a".repeat(40);
    let error = wait_web_with(
        Some(&expected),
        Duration::from_millis(10),
        Duration::ZERO,
        |remaining| {
            std::thread::sleep(remaining + Duration::from_millis(2));
            Ok(ready_web_state(&expected))
        },
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("after the readiness deadline"), "{error}");
}

fn ready_tray_receipt(observed: u64) -> Value {
    json!({"statusItemVisible":true,"buttonWindowVisible":true,
            "observedAtMs":observed,"renderer":tray_renderer(),"nativeIconRegistered":true,"apiConnected":true})
}
#[test]
fn native_tray_readiness_retries_inspect_and_parse_errors_before_fresh_receipt() {
    let mut hidden = ready_tray_receipt(1001);
    hidden[if cfg!(windows) {
        "nativeIconRegistered"
    } else {
        "buttonWindowVisible"
    }] = json!(false);
    let mut polls = 0;
    wait_native_tray(1000, Duration::from_secs(1), Duration::ZERO, || {
        polls += 1;
        match polls {
            1 => Err("native UI receipt is stale".into()),
            2 => Ok("{".into()),
            3 => Ok(ready_tray_receipt(999).to_string()),
            4 => Ok(hidden.to_string()),
            _ => Ok(ready_tray_receipt(1001).to_string()),
        }
    })
    .unwrap();
    assert_eq!(polls, 5);
}
#[test]
fn native_tray_readiness_requires_a_usable_api_snapshot() {
    let mut disconnected = ready_tray_receipt(1001);
    disconnected["apiConnected"] = json!(false);
    assert!(validate_tray_receipt(&disconnected.to_string(), 1000).is_err());
    let mut missing = ready_tray_receipt(1001);
    missing.as_object_mut().unwrap().remove("apiConnected");
    assert!(validate_tray_receipt(&missing.to_string(), 1000).is_err());
    let mut polls = 0;
    wait_native_tray(1000, Duration::from_secs(1), Duration::ZERO, || {
        polls += 1;
        Ok(if polls == 1 {
            disconnected.clone()
        } else {
            ready_tray_receipt(1001)
        }
        .to_string())
    })
    .unwrap();
    assert_eq!(
        polls, 2,
        "visible disconnected tray must not complete acceptance"
    );
}
#[test]
fn native_tray_readiness_times_out_with_last_inspection_reason() {
    let timeout = Duration::from_millis(5);
    let before = Instant::now();
    let error = wait_native_tray(1000, timeout, Duration::from_millis(1), || {
        Err("fixture inspect failure".into())
    })
    .unwrap_err()
    .to_string();
    assert!(
        before.elapsed() >= timeout,
        "transient errors must be retried until the deadline"
    );
    assert!(
        error.contains("native tray did not become visible"),
        "{error}"
    );
    assert!(error.contains("fixture inspect failure"), "{error}");
}
#[test]
fn native_tray_readiness_never_accepts_stale_invisible_or_foreign_renderer() {
    let mut cases = Vec::new();
    cases.push(ready_tray_receipt(999));
    let mut hidden = ready_tray_receipt(1001);
    hidden["statusItemVisible"] = json!(false);
    cases.push(hidden);
    let mut hidden = ready_tray_receipt(1001);
    hidden[if cfg!(windows) {
        "nativeIconRegistered"
    } else {
        "buttonWindowVisible"
    }] = json!(false);
    cases.push(hidden);
    let mut foreign = ready_tray_receipt(1001);
    foreign["renderer"] = json!("legacy");
    cases.push(foreign);
    for receipt in cases {
        assert!(
            wait_native_tray(1000, Duration::ZERO, Duration::ZERO, || Ok(
                receipt.to_string()
            ))
            .is_err(),
            "{receipt}"
        );
    }
}

#[test]
fn user_updates_cannot_claim_changed_privileged_components() {
    let artifact = json!({"sha256":"a".repeat(64),"bytes":10});
    let mut value = json!({"schema":"bez.runtime.v1","sourceCommit":"a".repeat(40),
            "version":"1.3.3","platform":"macos-arm64","artifacts":{
                "bez":artifact.clone(),"bez-tray":artifact.clone(),
                "bez-native-xray":artifact.clone(),"bez-native-dns":artifact}});
    let installed: Manifest = serde_json::from_value(value.clone()).unwrap();
    value["sourceCommit"] = json!("b".repeat(40));
    value["artifacts"]["bez"]["sha256"] = json!("b".repeat(64));
    value["artifacts"]["bez-tray"]["sha256"] = json!("b".repeat(64));
    let client_only: Manifest = serde_json::from_value(value.clone()).unwrap();
    assert!(changed_root_components(&client_only, &installed)
        .unwrap()
        .is_empty());
    value["artifacts"]["bez-native-dns"]["sha256"] = json!("c".repeat(64));
    let root_changed: Manifest = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(
        changed_root_components(&root_changed, &installed).unwrap(),
        vec!["bez-native-dns"]
    );
    value["platform"] = json!("macos-x64");
    let other_platform: Manifest = serde_json::from_value(value).unwrap();
    assert!(changed_root_components(&other_platform, &installed).is_err());
}

#[test]
fn a_release_already_refused_for_its_root_programs_is_not_downloaded_again() {
    let artifact = json!({"sha256":"a".repeat(64),"bytes":10});
    let manifest: Manifest = serde_json::from_value(json!({"schema":"bez.runtime.v1",
            "sourceCommit":"b".repeat(40),"version":"1.4.2","platform":"macos-arm64",
            "artifacts":{"bez":artifact.clone(),"bez-tray":artifact.clone(),
                "bez-native-xray":artifact.clone(),"bez-native-dns":artifact}}))
    .unwrap();
    let package = |commit: char| -> Manifest {
        let mut value = serde_json::to_value(&manifest).unwrap();
        value["sourceCommit"] = json!(commit.to_string().repeat(40));
        serde_json::from_value(value).unwrap()
    };
    let (old, new) = (package('d'), package('e'));
    // The record names the package of the failed comparison, carried by the
    // refusal itself, even if another package is installed by then.
    let refusal = package_refusal(&old);
    let compared = refusal.downcast_ref::<PackageRefusal>().unwrap();
    assert!(refusal.to_string().contains(PACKAGE_REQUIRED));
    let refused = refusal_record(&manifest, &compared.receipt);
    assert!(package_requirement_known(&refused, &manifest, &old));
    assert!(!package_requirement_known(&refused, &manifest, &new));
    let other_release = refusal_record(&package('c'), &receipt_digest(&old));
    assert!(!package_requirement_known(&other_release, &manifest, &old));
    // Another build of the same package revision, or of the same release
    // revision, is compared again rather than matched by its commit.
    let rebuilt = |of: &Manifest| -> Manifest {
        let mut value = serde_json::to_value(of).unwrap();
        value["artifacts"]["bez-native-xray"]["sha256"] = json!("f".repeat(64));
        serde_json::from_value(value).unwrap()
    };
    assert!(!package_requirement_known(
        &refused,
        &manifest,
        &rebuilt(&old)
    ));
    assert!(!package_requirement_known(
        &refused,
        &rebuilt(&manifest),
        &old
    ));
    // A record written by an earlier client, keyed by commits only, is ignored.
    let legacy = json!({"release":manifest.source_commit,"package":old.source_commit});
    assert!(!package_requirement_known(&legacy, &manifest, &old));
    // A check or a failed fetch writes the update status, never this record.
    assert!(!package_requirement_known(&Value::Null, &manifest, &old));
}

#[test]
fn a_slot_a_native_job_still_runs_from_is_not_replaced() {
    let build = |sha: char| -> Manifest {
        let artifact = json!({"sha256":sha.to_string().repeat(64),"bytes":10});
        serde_json::from_value(json!({"schema":"bez.runtime.v1",
                "sourceCommit":"e".repeat(40),"version":"1.4.2",
                "platform":"macos-arm64","artifacts":{"bez":artifact.clone(),
                "bez-tray":artifact.clone(),"bez-native-xray":artifact.clone(),
                "bez-native-dns":artifact}}))
        .unwrap()
    };
    let (package, other) = (build('p'), build('u'));
    let slot = Path::new("/store/releases/eee-macos-arm64");
    let inside = slot.join("bez-native-xray");
    let elsewhere = Path::new("/store/releases/ddd-macos-arm64/bez-native-xray");
    assert!(slot_held_by_other_build(
        Some(&inside),
        slot,
        Some(&other),
        &package
    ));
    assert!(!slot_held_by_other_build(
        Some(&inside),
        slot,
        Some(&package),
        &package
    ));
    assert!(!slot_held_by_other_build(
        Some(elsewhere),
        slot,
        Some(&other),
        &package
    ));
    assert!(!slot_held_by_other_build(
        None,
        slot,
        Some(&other),
        &package
    ));
    assert!(!slot_held_by_other_build(
        Some(&inside),
        slot,
        None,
        &package
    ));
}
#[test]
fn a_current_build_of_the_same_revision_is_kept_only_when_it_passes() {
    let build = |commit: char, sha: char| -> Manifest {
        let artifact = json!({"sha256":sha.to_string().repeat(64),"bytes":10});
        serde_json::from_value(json!({"schema":"bez.runtime.v1",
                "sourceCommit":commit.to_string().repeat(40),"version":"1.4.2",
                "platform":"macos-arm64","artifacts":{"bez":artifact.clone(),
                "bez-tray":artifact.clone(),"bez-native-xray":artifact.clone(),
                "bez-native-dns":artifact}}))
        .unwrap()
    };
    let package = build('e', 'p');
    let dir = PathBuf::from("/store/releases/current");
    let current = |m: Manifest| Some((dir.clone(), m));
    let yes = |_: &Path, _: &Manifest| true;
    let no = |_: &Path, _: &Manifest| false;
    assert_eq!(
        same_revision_release(&package, current(build('e', 'u')), yes),
        Some(dir.clone())
    );
    // A build that fails the checks, the same build, another revision or no
    // release at all leaves the package to install as usual.
    assert_eq!(
        same_revision_release(&package, current(build('e', 'u')), no),
        None
    );
    assert_eq!(
        same_revision_release(&package, current(build('e', 'p')), yes),
        None
    );
    assert_eq!(
        same_revision_release(&package, current(build('d', 'u')), yes),
        None
    );
    assert_eq!(same_revision_release(&package, None, yes), None);
    // Non-macOS installers must never report success for a different build.
    for platform in ["windows-x64", "windows-arm64"] {
        let windows = |commit, sha| Manifest {
            platform: platform.into(),
            ..build(commit, sha)
        };
        assert_eq!(
            same_revision_release(&windows('e', 'p'), current(windows('e', 'u')), yes),
            None
        );
    }
}

#[test]
fn root_programs_from_two_packages_never_add_up_to_one_approval() {
    let artifact = json!({"sha256":"a".repeat(64),"bytes":10});
    let compared: Manifest = serde_json::from_value(json!({"schema":"bez.runtime.v1",
            "sourceCommit":"d".repeat(40),"version":"1.4.1","platform":"macos-arm64",
            "artifacts":{"bez":artifact.clone(),"bez-tray":artifact.clone(),
                "bez-native-xray":artifact.clone(),"bez-native-dns":artifact}}))
    .unwrap();
    assert!(same_package(&compared, &compared.clone()).is_ok());
    let mut value = serde_json::to_value(&compared).unwrap();
    value["artifacts"]["bez-native-dns"]["sha256"] = json!("f".repeat(64));
    let replaced: Manifest = serde_json::from_value(value).unwrap();
    assert!(same_package(&compared, &replaced).is_err());
}

#[test]
fn update_receipt_compares_latest_to_the_installed_runtime_not_the_old_worker() {
    let artifact = json!({"sha256":"a".repeat(64),"bytes":10});
    let latest: Manifest = serde_json::from_value(json!({"schema":"bez.runtime.v1",
            "sourceCommit":"b".repeat(40),"version":"1.4.1","platform":"windows-x64",
            "artifacts":{"bez":artifact.clone(),"bez-tray":artifact.clone(),
                "bez-native-xray":artifact.clone(),"bez-native-dns":artifact}}))
    .unwrap();
    let mut receipt = json!({"currentVersion":"1.4.1","sourceCommit":"a".repeat(40)});
    set_release_status(&mut receipt, Some(&latest));
    assert_eq!(receipt["updateAvailable"], true);
    receipt["sourceCommit"] = json!(latest.source_commit);
    set_release_status(&mut receipt, Some(&latest));
    assert_eq!(receipt["updateAvailable"], false);
    assert_eq!(receipt["latestVersion"], "1.4.1");
}

#[test]
fn stale_update_metadata_never_offers_an_older_version() {
    let mut status = json!({
        "currentVersion":"1.4.1", "sourceCommit":"c".repeat(40),
        "latestVersion":"1.4.0", "latestSourceCommit":"b".repeat(40),
        "updateAvailable":true,
    });
    refresh_update_available(&mut status);
    assert_eq!(status["updateAvailable"], false);
    assert_eq!(status["latestVersion"], "1.4.0");
    status["latestVersion"] = json!("invalid");
    refresh_update_available(&mut status);
    assert_eq!(status["updateAvailable"], false);
}

#[test]
fn equal_version_source_changes_remain_update_candidates() {
    let mut status = json!({
        "currentVersion":"1.4.1", "sourceCommit":"b".repeat(40),
        "latestVersion":"1.4.1", "latestSourceCommit":"d".repeat(40),
    });
    refresh_update_available(&mut status);
    assert_eq!(status["updateAvailable"], true);
    status["sourceCommit"] = json!("d".repeat(40));
    refresh_update_available(&mut status);
    assert_eq!(status["updateAvailable"], false);
    status["latestVersion"] = json!("1.4.2");
    refresh_update_available(&mut status);
    assert_eq!(status["updateAvailable"], false);
    status["latestSourceCommit"] = json!("e".repeat(40));
    refresh_update_available(&mut status);
    assert_eq!(status["updateAvailable"], true);
}

#[test]
fn runtime_identity_reports_compiled_release() {
    let output = execute(&["runtime".to_owned(), "identity".to_owned()]).unwrap();
    let value: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(value["sourceCommit"], env!("BEZ_SOURCE_COMMIT"));
    assert_ne!(value["version"], "0.1.0");
}
#[test]
fn update_receipts_use_the_same_utc_clock_on_every_platform() {
    assert_eq!(utc_timestamp(0), "1970-01-01T00:00:00Z");
    assert_eq!(utc_timestamp(951782400), "2000-02-29T00:00:00Z");
    assert_eq!(utc_timestamp(1796819814), "2026-12-09T12:36:54Z");
}

#[test]
fn the_application_opens_unless_it_brings_a_newer_version() {
    assert!(setup::only_opens(Some("1.6.0"), "1.6.0"));
    assert!(setup::only_opens(Some("1.6.1"), "1.6.0"));
    assert!(!setup::only_opens(Some("1.5.2"), "1.6.0"));
    assert!(!setup::only_opens(None, "1.6.0"));
}
