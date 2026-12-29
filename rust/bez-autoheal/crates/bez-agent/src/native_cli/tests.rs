#[test]
fn connected_vpn_programs_are_named_without_the_private_network() {
    let list = "Available network connection services in the current set (*=enabled):\n\
            * (Connected)      0F VPN (hossin.asaadi.V2Box) \"V2Box\"      [VPN:hossin.asaadi.V2Box]\n\
            * (Connected)      1F VPN (io.tailscale.ipn.macsys) \"Tailscale\"  [VPN:io.tailscale.ipn.macsys]\n\
            * (Disconnected)   2F VPN (org.amnezia) \"Amnezia\"  [VPN:org.amnezia]\n";
    assert_eq!(super::connected_vpns(list), ["V2Box"]);
    assert!(super::connected_vpns("").is_empty());
}

#[test]
fn old_worker_resolves_accepted_native_consumer_and_restored_pointer() {
    use bez_platform::runtime_update as store;
    let root = fixture();
    let runtime = root.join("runtime");
    let bundle = |id: char| {
        let directory = root.join(format!("candidate-{id}"));
        fs::create_dir(&directory).unwrap();
        let artifacts = store::REQUIRED_FILES
            .into_iter()
            .map(|name| {
                let bytes = format!("fixture-{id}-{name}").into_bytes();
                fs::write(store::artifact_path(&directory, name), &bytes).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(
                        store::artifact_path(&directory, name),
                        fs::Permissions::from_mode(0o755),
                    )
                    .unwrap();
                }
                (
                    name.to_owned(),
                    store::Artifact {
                        sha256: store::hash_bytes(&bytes),
                        bytes: bytes.len() as u64,
                    },
                )
            })
            .collect();
        let manifest = store::Manifest {
            schema: store::SCHEMA.into(),
            version: "1.4.1".into(),
            source_commit: id.to_string().repeat(40),
            platform: store::host_platform().unwrap().into(),
            artifacts,
        };
        fs::write(
            directory.join(store::MANIFEST),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                directory.join(store::MANIFEST),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        directory
    };
    let a = bundle('a');
    let b = bundle('b');
    store::install_bundle(&runtime, &a, None, |_| Ok(())).unwrap();
    let previous = store::current_directory(&runtime).unwrap().unwrap();
    let old_worker = store::artifact_path(&previous, "bez");
    let old_runner = store::artifact_path(&previous, "bez-native-xray");
    assert_eq!(
        native_runner_for(&old_worker, &runtime).unwrap(),
        old_runner
    );
    let rejected = store::install_bundle(&runtime, &b, Some(&"a".repeat(40)), |accepted| {
        let current = native_runner_for(&old_worker, &runtime).unwrap();
        assert_eq!(current, store::artifact_path(accepted, "bez-native-xray"));
        assert_ne!(current, old_runner);
        Err("tray rejected after core adoption".into())
    });
    assert!(rejected.is_err());
    assert_eq!(
        native_runner_for(&old_worker, &runtime).unwrap(),
        old_runner
    );
    store::install_bundle(&runtime, &b, Some(&"a".repeat(40)), |_| Ok(())).unwrap();
    assert_ne!(
        native_runner_for(&old_worker, &runtime).unwrap(),
        old_runner
    );
    fs::remove_dir_all(root).unwrap();
}

use super::*;
#[test]
fn typed_vpn_status_keeps_the_human_cli_contract_without_boolean_parsing() {
    for (status, label, running) in [
        (
            VpnStatus::NativeXray {
                interface: "utun12".into(),
            },
            "enabled (native Xray, utun12)",
            Some(true),
        ),
        (VpnStatus::SingBox, "enabled (sing-box)", Some(true)),
        (
            VpnStatus::Configured,
            "configured but not running",
            Some(false),
        ),
        (VpnStatus::Disabled, "disabled", Some(false)),
        (VpnStatus::Unavailable, "unavailable", None),
    ] {
        assert_eq!(
            format!("VPN tunnel: {status}\n"),
            format!("VPN tunnel: {label}\n")
        );
        assert_eq!(status.running(), running);
    }
}
#[cfg(unix)]
#[test]
fn native_runner_uses_the_canonical_runtime_sibling() {
    // The temporary folder of macOS is itself behind a link.
    let root = fixture().canonicalize().unwrap();
    let release = root.join("release");
    fs::create_dir(&release).unwrap();
    fs::write(release.join("bez"), b"fixture cli").unwrap();
    fs::write(release.join("bezvpn-engine"), b"fixture runner").unwrap();
    let public = root.join("public-bez");
    std::os::unix::fs::symlink(release.join("bez"), &public).unwrap();
    let runner = native_runner_at(&public).unwrap();
    assert_eq!(runner, release.join("bezvpn-engine"));
    assert!(runner.is_file());
    fs::remove_file(&runner).unwrap();
    assert!(!native_runner_at(&public).unwrap().is_file());
    fs::remove_dir_all(root).unwrap();
}

fn fixture() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "bez-native-control-{}-{}",
        std::process::id(),
        secure_token().unwrap()
    ));
    fs::create_dir(&path).unwrap();
    path
}
#[test]
fn empty_desktop_state_remains_readable_without_inventing_a_connection() {
    let root = fixture();
    let state = snapshot_at(&root).unwrap();
    assert_eq!(state["connection"], "unknown");
    assert!(state["running"].is_null());
    assert_eq!(state["configuration"]["available"], false);
    assert!(state["endpoint"]["candidates"]
        .as_array()
        .unwrap()
        .is_empty());
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn damaged_config_keeps_read_only_status_available() {
    let root = fixture();
    fs::write(root.join("state"), "mode=smart\n").unwrap();
    fs::write(root.join("endpoint"), "auto\n").unwrap();
    fs::write(root.join("ports"), "socks=28108\nhttp=28109\n").unwrap();
    fs::write(root.join("proxy-mode"), "mode=http\n").unwrap();
    fs::write(root.join("config-base.json"), "bad-json").unwrap();
    let state = snapshot_at(&root).unwrap();
    assert_eq!(state["configuration"]["available"], false);
    assert!(state["configuration"]["error"].is_string());
    assert!(state["endpoint"]["candidates"]
        .as_array()
        .unwrap()
        .is_empty());
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn shutdown_attempts_all_independent_cleanup_after_multiple_failures() {
    let called = std::cell::RefCell::new(Vec::new());
    let error = cleanup_steps(vec![
        (
            "DNS",
            Box::new(|| {
                called.borrow_mut().push("dns");
                Err("DNS restore denied".into())
            }),
        ),
        (
            "VPN",
            Box::new(|| {
                called.borrow_mut().push("vpn");
                Ok(())
            }),
        ),
        (
            "proxy",
            Box::new(|| {
                called.borrow_mut().push("proxy");
                Err("proxy restore failed".into())
            }),
        ),
        (
            "daemon",
            Box::new(|| {
                called.borrow_mut().push("daemon");
                Ok(())
            }),
        ),
    ])
    .unwrap_err()
    .to_string();
    assert_eq!(*called.borrow(), vec!["dns", "vpn", "proxy", "daemon"]);
    assert!(error.contains("DNS restore denied") && error.contains("proxy restore failed"));
}
#[test]
fn selector_readback_prefers_observed_override_without_fallback_invention() {
    assert_eq!(
        effective_route(
            "- Selects:\n  1 de-cdn\n- Selecting Override:\n  1 us-cdn\n",
            Some("fallback".into())
        ),
        Some(("us-cdn".into(), "selected"))
    );
    assert_eq!(
        effective_route("- Selects:\n", Some("fallback".into())),
        None
    );
}
#[test]
fn a_balancer_without_override_or_pick_reports_its_fallback() {
    let config = json!({"routing":{"balancers":[
            {"tag":"bez-de","fallbackTag":"de-hysteria2"},{"tag":"bez-ai-us"}]}});
    let empty = "- Selecting Override:\n  1 \n- Selects:\n  1 \n";
    assert_eq!(
        effective_route(empty, balancer_fallback(&config, "bez-de")),
        Some(("de-hysteria2".into(), "fallback"))
    );
    assert_eq!(
        effective_route(
            "- Selecting Override:\n  1 fi-relay\n- Selects:\n  1 \n",
            balancer_fallback(&config, "bez-de")
        ),
        Some(("fi-relay".into(), "selected"))
    );
    assert_eq!(
        effective_route(empty, balancer_fallback(&config, "bez-ai-us")),
        None
    );
    assert_eq!(
        effective_route(empty, balancer_fallback(&config, "missing")),
        None
    );
}
#[test]
fn malformed_successful_readback_is_not_an_empty_selection() {
    for malformed in [
        "",
        "command succeeded",
        "- Selecting Override:\n  1 \n",
        "- Selects:\n  1 \n",
        "- Selecting Override:\n- Selects:\n",
        "- Selecting Override:\n  1 \n- Selects:\n  2 \n",
        "- Selecting Override:\n  1 \n- Selects:\n  1 \n  1 \n",
    ] {
        assert_eq!(
            effective_route(malformed, Some("de-hysteria2".into())),
            None,
            "malformed response was treated as confirmed empty: {malformed:?}"
        );
    }
}
#[test]
fn all_routes_are_dropped_when_the_engine_changed_during_readback() {
    let routes = vec![
        json!({"group":"a","tag":"de","source":"selected"}),
        json!({"group":"b","tag":"nl","source":"fallback"}),
    ];
    assert_eq!(same_engine_routes(routes.clone(), true).len(), 2);
    let kept = same_engine_routes(routes, false);
    assert_eq!(kept.len(), 2);
    assert!(kept[0]["source"].is_null());
    assert!(kept[0]["tag"].is_null());
    assert_eq!(kept[1]["group"], "b");
    assert!(kept[1]["tag"].is_null());
    assert!(kept[1]["source"].is_null());
    assert_eq!(kept[1]["verified"], false);
}
#[test]
fn engine_generation_changes_with_the_engine_process() {
    let root = fixture();
    assert_eq!(engine_generation(&root), None);
    let write = |started: u64| {
        fs::write(
                root.join("native-xray-proxy-state.json"),
                json!({"backend":"native-proxy","childPid":std::process::id(),"startedAtUnixMs":started,"configRevision":"a"})
                    .to_string(),
            )
            .unwrap()
    };
    write(1);
    let first = engine_generation(&root);
    write(2);
    assert!(first.is_some() && first != engine_generation(&root));
}
#[test]
fn a_record_left_by_a_dead_supervisor_does_not_hide_the_live_engine() {
    let root = fixture();
    let record = |name: &str, child: u32, backend: &str| {
        fs::write(
            root.join(name),
            json!({"backend":backend,"childPid":child,"startedAtUnixMs":1}).to_string(),
        )
        .unwrap()
    };
    record("native-xray-proxy-state.json", 41, "native-proxy");
    record("native-xray-state.json", 42, "xray");
    let alive = |pid: u32| pid == 42;
    let (name, value) = live_engine_state(&root, alive).unwrap();
    assert_eq!(
        (name, value["backend"].as_str()),
        ("native-xray-state.json", Some("xray"))
    );
    assert!(live_engine_state(&root, |_| false).is_none());
}
#[test]
fn a_fallback_is_trusted_only_from_an_engine_started_on_the_current_config() {
    let root = fixture();
    fs::write(root.join("config.json"), b"{\"routing\":{}}").unwrap();
    let state = |revision: &str| {
        fs::write(
                root.join("native-xray-proxy-state.json"),
                json!({"backend":"native-proxy","childPid":std::process::id(),"startedAtUnixMs":1,"configRevision":revision})
                    .to_string(),
            )
            .unwrap()
    };
    let (_, parsed) = revisioned_json(&root.join("config.json"), json!({})).unwrap();
    let parsed = parsed.as_deref();
    assert!(!engine_runs_config(
        engine_state(&root).as_ref().map(|(_, record)| record),
        parsed
    ));
    state("older-config");
    assert!(!engine_runs_config(
        engine_state(&root).as_ref().map(|(_, record)| record),
        parsed
    ));
    state(&bez_platform::runtime_update::hash_bytes(
        b"{\"routing\":{}}",
    ));
    assert!(engine_runs_config(
        engine_state(&root).as_ref().map(|(_, record)| record),
        parsed
    ));
    // A newer config.json written after the snapshot parsed its copy does
    // not make the engine's fallback valid for the parsed copy.
    assert!(!engine_runs_config(
        engine_state(&root).as_ref().map(|(_, record)| record),
        Some("another-parse")
    ));
    assert!(!engine_runs_config(
        engine_state(&root).as_ref().map(|(_, record)| record),
        None
    ));
}
#[test]
fn health_validation_keeps_the_total_strict_budget() {
    assert!(normalize_health(&json!({"mode":"strict","timeout":25,"attempts":3})).is_err());
    assert!(normalize_health(&json!({"timeout":1})).is_err());
    assert!(normalize_health(&json!({"unexpected":true})).is_err());
    assert_eq!(
        normalize_health(&json!({"mode":"strict","timeout":10,"attempts":2})).unwrap()["mode"],
        "strict"
    );
}
#[cfg(unix)]
#[test]
fn private_state_refuses_symlink_and_public_permissions() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let root = fixture();
    let file = root.join("secret");
    fs::write(&file, b"private").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_file(&file, 20, true).is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(read_file(&file, 20, true).unwrap(), b"private");
    symlink(&file, root.join("link")).unwrap();
    assert!(read_file(&root.join("link"), 20, true).is_err());
    atomic_write(&file, b"new").unwrap();
    assert_eq!(read_file(&file, 20, true).unwrap(), b"new");
    fs::remove_dir_all(root).unwrap();
}
#[cfg(unix)]
#[test]
fn process_deadline_closes_descendant_pipes() {
    let start = Instant::now();
    let result = run(Path::new("/bin/sh"), &["-c", "sleep 20 & wait"], None, 1);
    assert!(result.is_err());
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "a descendant retained the command pipes"
    );
}
#[cfg(unix)]
#[test]
fn traffic_readback_cancellation_kills_and_reaps_the_reader() {
    let calls = std::cell::Cell::new(0);
    let started = Instant::now();
    let result = run_with_timeout_guarded(
        Path::new("/bin/sleep"),
        &["10"],
        None,
        Duration::from_secs(5),
        || {
            let count = calls.get();
            calls.set(count + 1);
            count < 2
        },
    );
    assert!(result
        .err()
        .is_some_and(|error| error.to_string() == "native readback cancelled"));
    assert!(started.elapsed() < Duration::from_secs(2));
}
#[cfg(unix)]
#[test]
fn process_output_bound_is_preserved_through_the_default_guard() {
    let count = (MAX_FILE + 1).to_string();
    let result = run(
        Path::new("/usr/bin/head"),
        &["-c", &count, "/dev/zero"],
        None,
        5,
    );
    assert!(result
        .err()
        .is_some_and(|error| error.to_string() == "native component exceeded output limit"));
}

#[test]
fn mac152_smart_dns_allows_only_the_private_tailscale_provider() {
    let private = r#"* (Connected) 1F VPN (io.tailscale.ipn.macsys) "Tailscale" [VPN:io.tailscale.ipn.macsys]"#;
    assert!(!super::blocks_smart_dns(private));
    let other = r#"* (Connected) 2F VPN (org.other) "Tailscale" [VPN:org.other]"#;
    assert!(super::blocks_smart_dns(&format!("{private}\n{other}")));
    assert!(super::blocks_smart_dns("* (Connected) VPN"));
    assert!(!super::blocks_smart_dns("* (Disconnected) VPN"));
}
