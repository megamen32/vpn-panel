use super::*;

fn nrpt_fixture_plan(gateway: &str) -> ClientPlan {
    ClientPlan {
        ready: false,
        blockers: vec![],
        gateway: gateway.into(),
        gateway_id: String::new(),
        connection_type: "isolated-nrpt-regression".into(),
        prefixes: vec![],
        domains: vec!["bez-nrpt-regression.invalid".into()],
        enable_route_acceptance: false,
        resolvers: vec![],
        nrpt_namespaces: vec![
            "bez-nrpt-regression.invalid".into(),
            ".bez-nrpt-regression.invalid".into(),
        ],
        scope: "isolated NRPT regression".into(),
    }
}

fn serialized_ipaddress_rules() -> Value {
    // IPAddress object fields were observed in native Windows F run
    // 48397887559. Rule IDs and namespaces are deterministic fixtures.
    serde_json::from_str(include_str!("../../../tests/fixtures/nrpt-ipaddress.json")).unwrap()
}

#[test]
fn a_rule_of_the_registry_is_ours_only_by_its_comment() {
    let names = [".example.com".to_owned()];
    let rule = nrpt_rule_of("{1}", &[OWNER.into()], &names, "100.64.0.10;fd7a::1").unwrap();
    assert_eq!(
        normalize_nrpt_rules(json!([rule])).unwrap(),
        [
            json!({"name":"{1}","namespace":[".example.com"],"servers":["100.64.0.10","fd7a::1"],"comment":OWNER})
        ]
    );
    for comment in [vec![], vec!["Tailscale".to_owned()]] {
        assert!(nrpt_rule_of("{2}", &comment, &names, "100.64.0.10").is_none());
    }
}

#[test]
fn nrpt_readback_normalizes_real_ipaddress_objects() {
    let rules = normalize_nrpt_rules(serialized_ipaddress_rules()).unwrap();
    assert_eq!(rules.len(), 2);
    for rule in &rules {
        assert_eq!(rule["servers"], json!(["127.0.0.1"]));
    }
    assert!(nrpt_scope_matches(&rules, &nrpt_fixture_plan("127.0.0.1")));
}

#[test]
fn nrpt_readback_canonicalizes_strings_and_legacy_journal_objects() {
    let objects = normalize_nrpt_rules(serialized_ipaddress_rules()).unwrap();
    let mut strings = serialized_ipaddress_rules();
    for rule in strings.as_array_mut().unwrap() {
        rule["servers"] = json!(["127.0.0.1"]);
    }
    // The same strict conversion runs when loading a saved journal, so
    // representation changes do not weaken whole-rule equality.
    assert_eq!(objects, normalize_nrpt_rules(strings).unwrap());
    let mut ipv6 = serialized_ipaddress_rules();
    ipv6[0]["servers"] = json!(["2001:0db8:0:0:0:0:0:1"]);
    ipv6[1]["servers"] = json!([{"IPAddressToString":"2001:db8::1"}]);
    let ipv6 = normalize_nrpt_rules(ipv6).unwrap();
    assert!(ipv6
        .iter()
        .all(|rule| rule["servers"] == json!(["2001:db8::1"])));
    assert!(nrpt_scope_matches(&ipv6, &nrpt_fixture_plan("2001:db8::1")));
}

#[test]
fn nrpt_readback_rejects_malformed_and_mixed_server_entries() {
    for malformed in [
        Value::Null,
        json!(42),
        json!({}),
        json!({"IPAddressToString":false}),
        json!({"IPAddressToString":"not-an-ip"}),
        json!("not-an-ip"),
    ] {
        let mut rules = serialized_ipaddress_rules();
        rules[0]["servers"] = json!(["127.0.0.1", malformed]);
        assert!(normalize_nrpt_rules(rules).is_err());
    }
    for invalid in [Value::Null, json!({}), json!([null])] {
        assert!(normalize_nrpt_rules(invalid).is_err());
    }
    let mut missing = serialized_ipaddress_rules();
    missing[0].as_object_mut().unwrap().remove("servers");
    assert!(normalize_nrpt_rules(missing).is_err());
    for namespace in [
        json!("bez-nrpt-regression.invalid"),
        json!(["bez-nrpt-regression.invalid", null]),
    ] {
        let mut rules = serialized_ipaddress_rules();
        rules[0]["namespace"] = namespace;
        assert!(normalize_nrpt_rules(rules).is_err());
    }
}

#[test]
fn nrpt_normalized_readback_still_rejects_foreign_or_changed_scope() {
    let plan = nrpt_fixture_plan("127.0.0.1");
    for (field, value) in [
        ("comment", json!("another owner")),
        ("namespace", json!(["unrelated.invalid"])),
        (
            "namespace",
            json!(["bez-nrpt-regression.invalid", ".unrelated.invalid"]),
        ),
        ("servers", json!([{"IPAddressToString":"100.64.77.10"}])),
        ("servers", json!(["127.0.0.1", "100.64.77.10"])),
        ("name", json!("")),
    ] {
        let mut rules = serialized_ipaddress_rules();
        rules[0][field] = value;
        assert!(!nrpt_scope_matches(
            &normalize_nrpt_rules(rules).unwrap(),
            &plan
        ));
    }
    let mut incomplete = serialized_ipaddress_rules();
    incomplete.as_array_mut().unwrap().pop();
    assert!(!nrpt_scope_matches(
        &normalize_nrpt_rules(incomplete).unwrap(),
        &plan
    ));
}

#[test]
fn nrpt_normalization_keeps_the_existing_gateway_allowlist() {
    let observation = Observation {
        backend_state: String::new(),
        accept_routes: false,
        peers: vec![],
        self_id: String::new(),
    };
    let mut config = ClientConfig {
        gateway: "100.64.77.10".into(),
        prefixes: vec!["203.0.113.1/32".into()],
        domains: vec!["bez-nrpt-regression.invalid".into()],
    };
    let plan = client_plan(&config, &observation, ClientPlatform::Windows).unwrap();
    assert_eq!(plan.gateway, "100.64.77.10");
    let mut raw = serialized_ipaddress_rules();
    for rule in raw.as_array_mut().unwrap() {
        rule["servers"] = json!([{"IPAddressToString":"100.64.77.10"}]);
    }
    assert!(nrpt_scope_matches(
        &normalize_nrpt_rules(raw).unwrap(),
        &plan
    ));
    for rejected in [
        "fd7a:115c:a1e0::1",
        "127.0.0.1",
        "192.168.1.1",
        "100.064.0.1",
    ] {
        config.gateway = rejected.into();
        assert!(client_plan(&config, &observation, ClientPlatform::Windows).is_err());
    }
}

#[cfg(unix)]
#[test]
fn nrpt_read_capture_deadline_kills_and_reaps_the_child() {
    let program = Path::new("/bin/sleep");
    let child = Command::new(program)
        .arg("5")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id() as libc::pid_t;
    let started = Instant::now();
    let result = capture_child(child, program, &["5"], None, Duration::from_millis(300));
    let elapsed = started.elapsed();
    assert!(result.unwrap_err().contains("command timed out"));
    assert!(
        elapsed < Duration::from_secs(3),
        "read deadline was not bounded: {elapsed:?}"
    );
    assert_eq!(
        unsafe { libc::kill(pid, 0) },
        -1,
        "timed-out child is still alive"
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

#[cfg(windows)]
fn nrpt_stage<T>(stage: &str, operation: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let started = Instant::now();
    let result = operation();
    eprintln!(
        "{}",
        json!({"schema":"bez.windows.nrpt.stage.v1","stage":stage,"elapsedMs":started.elapsed().as_millis(),"ok":result.is_ok(),"mutationDeadlineMs":NRPT_MUTATION_TIMEOUT.as_millis()})
    );
    result
}

#[cfg(windows)]
fn verify_native_legacy_nrpt_journal_load() -> Result<(), String> {
    let mut rules = serialized_ipaddress_rules().as_array().unwrap().clone();
    for rule in &mut rules {
        rule["servers"][0]["IPAddressToString"] = json!("100.64.77.10");
        rule["servers"][0]["Address"] = json!(u32::from_le_bytes([100, 109, 149, 33]));
    }
    let journal = ClientJournal {
        schema: 1,
        phase: "active".into(),
        self_id: "isolated-journal-fixture".into(),
        platform: ClientPlatform::Windows,
        config: ClientConfig {
            gateway: "100.64.77.10".into(),
            prefixes: vec!["203.0.113.1/32".into()],
            domains: vec!["bez-nrpt-regression.invalid".into()],
        },
        previous_accept_routes: false,
        previous_prefs_hash: "fixture-before".into(),
        applied_prefs_hash: Some("fixture-after".into()),
        resolvers: vec![],
        nrpt_rules: rules,
    };
    let path = std::env::temp_dir().join(format!(
        "bez-nrpt-journal-{}-{}.json",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    struct OwnedJournal(PathBuf);
    impl Drop for OwnedJournal {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _cleanup = OwnedJournal(path.clone());
    let original = serde_json::to_vec(&journal).map_err(|e| e.to_string())?;
    file.write_all(&original).map_err(|e| e.to_string())?;
    drop(file);
    let loaded = load_journal(&path)?.ok_or("fixture journal disappeared")?;
    let expected = normalize_nrpt_rules(Value::Array(journal.nrpt_rules.clone()))?;
    if loaded.nrpt_rules != expected || fs::read(&path).map_err(|e| e.to_string())? != original {
        return Err("legacy journal normalization changed its file or rule identity".into());
    }
    for (field, forged) in [
        ("comment", json!("another owner")),
        ("namespace", json!(["unrelated.invalid"])),
        ("servers", json!([{"IPAddressToString":"100.109.149.34"}])),
        ("servers", json!(["100.64.77.10", null])),
    ] {
        let mut invalid = serde_json::to_value(&journal).map_err(|e| e.to_string())?;
        invalid["nrptRules"][0][field] = forged;
        let bytes = serde_json::to_vec(&invalid).map_err(|e| e.to_string())?;
        fs::write(&path, &bytes).map_err(|e| e.to_string())?;
        if load_journal(&path).is_ok() || fs::read(&path).map_err(|e| e.to_string())? != bytes {
            return Err("forged legacy NRPT journal was accepted or changed during read".into());
        }
    }
    Ok(())
}

/// Real Windows NRPT effects only. This deliberately does not fabricate a
/// Tailscale peer, approved route, or claim the full Smart transaction passed.
#[cfg(windows)]
#[test]
#[ignore = "changes DNS policy on an isolated elevated Windows runner"]
fn windows_nrpt_real_apply_readback_and_restore() {
    assert_eq!(
        std::env::var("BEZ_WINDOWS_NRPT_ACCEPTANCE").as_deref(),
        Ok("1"),
        "native NRPT acceptance requires explicit isolated-runner opt-in"
    );
    assert!(
        nrpt_stage("initial-read", nrpt_read)
            .expect("read existing BezVPN NRPT rules")
            .is_empty(),
        "an existing BezVPN Smart deployment must not be used as a fixture"
    );
    let all_rules = || {
        powershell_with_timeout(
                "$ErrorActionPreference='Stop'; $r=@(Get-DnsClientNrptRule | Sort-Object Name | ForEach-Object {[ordered]@{name=$_.Name;namespace=@($_.Namespace);servers=@($_.NameServers);comment=$_.Comment}}); ConvertTo-Json -InputObject $r -Depth 5 -Compress",
                &json!({}),
                NRPT_MUTATION_TIMEOUT,
            )
    };
    nrpt_stage(
        "legacy-journal-load",
        verify_native_legacy_nrpt_journal_load,
    )
    .expect("verify legacy journal read-only normalization and scope rejection");
    let previous =
        nrpt_stage("snapshot-all-rules", all_rules).expect("snapshot existing NRPT policy");
    let unique = format!(
        "bez-nrpt-{}-{}.invalid",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let plan = ClientPlan {
        ready: false, // Only the leaf DNS effect is under test.
        blockers: vec![],
        gateway: "127.0.0.1".into(),
        gateway_id: String::new(),
        connection_type: "isolated-nrpt-effect".into(),
        prefixes: vec![],
        domains: vec![unique.clone()],
        enable_route_acceptance: false,
        resolvers: vec![],
        nrpt_namespaces: vec![unique.clone(), format!(".{unique}")],
        scope: "isolated OS adapter acceptance".into(),
    };
    struct Cleanup(ClientPlan);
    impl Cleanup {
        fn restore(&self) -> Result<(), String> {
            let rules = nrpt_read()?
                .into_iter()
                .filter(|rule| nrpt_rule_allowed(rule, &self.0))
                .collect::<Vec<_>>();
            nrpt_remove(&rules)
        }
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Err(error) = self.restore() {
                eprintln!("native NRPT fixture cleanup requires attention: {error}");
            }
        }
    }
    let cleanup = Cleanup(plan.clone());
    let applied = (|| -> Result<(), String> {
        let created = nrpt_stage("apply-and-readback", || nrpt_apply(&plan))?;
        if created.len() != 2 || !nrpt_scope_matches(&created, &plan) {
            return Err("native NRPT readback omitted the exact or suffix scope".into());
        }
        if nrpt_stage("verify-readback", nrpt_read)? != created {
            return Err("native NRPT readback changed after activation".into());
        }
        Ok(())
    })();
    let restored = nrpt_stage("restore-fixture", || cleanup.restore());
    let current = nrpt_stage("restored-all-rules", all_rules);
    assert!(restored.is_ok(), "native NRPT cleanup failed: {restored:?}");
    assert_eq!(
        current.expect("read restored NRPT policy"),
        previous,
        "native NRPT acceptance changed unrelated DNS policy"
    );
    assert!(
        applied.is_ok(),
        "native NRPT acceptance failed: {applied:?}"
    );
    eprintln!(
        "{}",
        json!({"schema":"bez.windows.nrpt.acceptance.v1","appliedExactAndSuffix":true,"readbackVerified":true,"restored":true,"unrelatedRulesPreserved":true,"tailscaleTransportVerified":false})
    );
}
#[test]
fn windows_readonly_scope_requires_every_exact_and_suffix_namespace() {
    let config = ClientConfig {
        gateway: "100.64.77.10".into(),
        prefixes: vec!["203.0.113.1/32".into()],
        domains: vec!["claude.ai".into()],
    };
    let observation = Observation {
        backend_state: "Unknown".into(),
        accept_routes: false,
        peers: vec![],
        self_id: String::new(),
    };
    let plan = client_plan(&config, &observation, ClientPlatform::Windows).unwrap();
    let rule = |namespace: Vec<&str>, gateway: &str| json!({"namespace":namespace,"servers":[gateway],"comment":OWNER,"name":"owned"});
    assert!(!nrpt_scope_matches(&[], &plan));
    assert!(!nrpt_scope_matches(
        &[rule(vec!["claude.ai"], "100.64.77.10")],
        &plan
    ));
    assert!(nrpt_scope_matches(
        &[rule(vec!["claude.ai", ".claude.ai"], "100.64.77.10")],
        &plan
    ));
    assert!(!nrpt_scope_matches(
        &[rule(vec!["claude.ai", ".claude.ai"], "100.1.1.1")],
        &plan
    ));
    assert!(!nrpt_scope_matches(
        &[rule(
            vec!["claude.ai", ".claude.ai", ".example.org"],
            "100.64.77.10"
        )],
        &plan
    ));
}
#[test]
fn requested_scope_must_match_the_active_journal_after_normalization() {
    let config = ClientConfig {
        gateway: "100.64.77.10".into(),
        prefixes: vec!["203.0.113.1/32".into(), "198.18.0.0/15".into()],
        domains: vec!["claude.ai".into(), "anthropic.com".into()],
    };
    let mut normalized = config.clone();
    normalized.prefixes.reverse();
    normalized.domains = vec!["*.ANTHROPIC.COM.".into(), "domain:claude.ai".into()];
    assert!(same_config(&config, &normalized).unwrap());
    normalized.domains.push("example.org".into());
    assert!(!same_config(&config, &normalized).unwrap());
}

#[test]
fn default_tailscale_exit_interface_does_not_prove_a_smart_subnet_route() {
    let default = "destination: default\nmask: default\ninterface: utun5\n";
    assert!(!macos_route_matches_prefix(default, "203.0.113.1/32"));
    assert!(!macos_route_matches_prefix(default, "198.18.0.0/15"));
    assert!(macos_route_matches_prefix(
        "destination: 203.0.113.1\ninterface: utun5\n",
        "203.0.113.1/32"
    ));
    assert!(macos_route_matches_prefix(
        "destination: 198.18.0.0\nmask: 255.254.0.0\ninterface: utun5\n",
        "198.18.0.0/15"
    ));
    assert!(!macos_route_matches_prefix(
        "destination: 198.18.0.0\nmask: 255.255.0.0\ninterface: utun5\n",
        "198.18.0.0/15"
    ));
}

fn macos_route_plan() -> ClientPlan {
    ClientPlan {
        ready: true,
        blockers: vec![],
        gateway: "100.64.77.10".into(),
        gateway_id: "gateway".into(),
        connection_type: "direct".into(),
        prefixes: vec!["198.18.0.0/15".into(), "203.0.113.1/32".into()],
        domains: vec![],
        enable_route_acceptance: false,
        resolvers: vec![],
        nrpt_namespaces: vec![],
        scope: String::new(),
    }
}

#[test]
fn macos_network_address_lookup_does_not_hide_an_installed_smart_subnet() {
    // Observed on macOS with Tailscale: route get of the network address
    // selects the default route, while a host lookup proves the exact /15.
    let result = macos_routes_owned_by_tailscale(&macos_route_plan(), |address| {
        Ok(match address {
            "100.64.77.10" => "destination: 100.64.0.0\nmask: 255.192.0.0\ninterface: utun5\n",
            "198.18.0.0" => {
                "destination: default\nmask: default\ngateway: 10.77.0.10\ninterface: en0\n"
            }
            "198.18.0.1" => "destination: 198.18.0.0\nmask: 255.254.0.0\ninterface: utun5\n",
            "203.0.113.1" => "destination: 203.0.113.1\nmask: 255.255.255.255\ninterface: utun5\n",
            _ => return Err(format!("unexpected route lookup: {address}")),
        }
        .into())
    });
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn macos_host_probe_keeps_exact_subnet_and_interface_ownership_checks() {
    for rejected in [
        "destination: default\nmask: default\ninterface: utun5\n",
        "destination: 198.18.0.0\nmask: 255.254.0.0\ninterface: utun4\n",
        "destination: 198.18.0.0\nmask: 255.255.0.0\ninterface: utun5\n",
        "destination: 198.18.0.1\ninterface: utun5\n",
    ] {
        let result = macos_routes_owned_by_tailscale(&macos_route_plan(), |address| {
            Ok(match address {
                "100.64.77.10" => "destination: 100.64.0.0\nmask: 255.192.0.0\ninterface: utun5\n",
                "198.18.0.0" | "198.18.0.1" => rejected,
                "203.0.113.1" => "destination: 203.0.113.1\ninterface: utun5\n",
                _ => return Err(format!("unexpected route lookup: {address}")),
            }
            .into())
        });
        assert!(
            result.is_err(),
            "accepted foreign/default route: {rejected}"
        );
    }
}

#[test]
fn external_exit_changes_survive_owned_route_acceptance_restore() {
    let before = json!({"RouteAll":false,"WantRunning":true,"ExitNodeID":"old-exit","ExitNodeIP":"",
            "CorpDNS":true,"ControlURL":"https://controlplane.tailscale.com","ShieldsUp":false});
    let mut applied = before.clone();
    applied["RouteAll"] = json!(true);
    let mut current = applied.clone();
    current["ExitNodeID"] = json!("new-exit");
    current["CorpDNS"] = json!(false);
    current["ShieldsUp"] = json!(true);
    let journal = ClientJournal {
        schema: 1,
        phase: "active".into(),
        self_id: "self".into(),
        platform: ClientPlatform::current(),
        config: ClientConfig {
            gateway: "100.64.77.10".into(),
            prefixes: default_prefixes(),
            domains: vec!["claude.ai".into()],
        },
        previous_accept_routes: false,
        previous_prefs_hash: prefs_hash(&before),
        applied_prefs_hash: Some(prefs_hash(&applied)),
        resolvers: vec![],
        nrpt_rules: vec![],
    };
    let expected = restored_preferences(&journal, &current).unwrap();
    assert_eq!(expected["RouteAll"], false);
    assert_eq!(expected["ExitNodeID"], "new-exit");
    assert_eq!(expected["CorpDNS"], false);
    assert_eq!(expected["ShieldsUp"], true);
    let mut foreign = current;
    foreign["RouteAll"] = json!(false);
    assert!(restored_preferences(&journal, &foreign).is_err());
}

#[test]
fn rejects_forged_resolver_paths_in_a_journal() {
    let journal = ClientJournal {
        schema: 1,
        phase: "active".into(),
        self_id: "self".into(),
        platform: ClientPlatform::current(),
        config: ClientConfig {
            gateway: "100.64.77.10".into(),
            prefixes: default_prefixes(),
            domains: vec!["claude.ai".into()],
        },
        previous_accept_routes: false,
        previous_prefs_hash: String::new(),
        applied_prefs_hash: None,
        nrpt_rules: Vec::new(),
        resolvers: vec![ResolverFile {
            path: "/etc/resolver/bez-tailscale-../../hosts".into(),
            contents: format!("# {OWNER}\n"),
        }],
    };
    assert!(validate_journal(&journal).is_err());
}
#[test]
fn idle_peer_does_not_claim_derp_traffic() {
    let mut peer = Peer {
        id: "p".into(),
        addresses: vec![],
        primary_routes: vec![],
        allowed_ips: vec![],
        online: true,
        active: false,
        current_address: "".into(),
        relay: "fra".into(),
        peer_relay: "".into(),
    };
    assert_eq!(peer.connection_type(), "idle");
    peer.active = true;
    assert_eq!(peer.connection_type(), "derp");
}
