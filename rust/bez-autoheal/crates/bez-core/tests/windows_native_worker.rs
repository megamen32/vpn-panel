use bez_core::policy::smart_dns::native::Action as Dns;
use bez_core::policy::windows_native_worker::*;
use serde_json::{json, Value};
use std::time::Duration;

const SID: &str = "S-1-5-21-1-2-3-1000";
const ID: &str = "0123456789abcdef0123456789abcdef";
const ENGINE: ProcessStamp = ProcessStamp {
    pid: 24,
    creation_time: 203,
};
const XRAY: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn identity() -> Identity {
    Identity {
        platform: Architecture::Arm64,
        source_commit: "a".repeat(40),
        runtime_manifest_sha256: "b".repeat(64),
        worker_sha256: "d".repeat(64),
        xray_sha256: XRAY.into(),
    }
}

fn install() -> Value {
    json!({"schema":"bez.windows.native-worker.install.v1","identity":{
        "platform":"windows-arm64","sourceCommit":"a".repeat(40),
        "runtimeManifestSha256":"b".repeat(64),"workerSha256":"d".repeat(64),"xraySha256":XRAY
    }})
}

fn os() -> InstallReadback<'static> {
    InstallReadback {
        platform: Architecture::Arm64,
        installed_owner_sid: SID,
        protected_paths: true,
        fixed_start_and_recovery: true,
        binary_digests_match: true,
    }
}

fn verify(receipt: Value, facts: InstallReadback<'_>) -> Result<VerifiedWorker, Rejected> {
    verify_worker(&identity(), receipt.to_string().as_bytes(), SID, facts)
}

fn owned() -> OwnedSocks<'static> {
    OwnedSocks {
        port: 28108,
        owner_sid: SID,
        engine: ENGINE,
        listener: ENGINE,
        xray_sha256: XRAY,
    }
}

fn caller() -> Caller<'static> {
    Caller {
        sid: SID,
        protected_channel: true,
    }
}

fn request(command: Value) -> Vec<u8> {
    serde_json::to_vec(
        &json!({"schema":"bez.windows.native-worker.request.v1","id":ID,"command":command}),
    )
    .unwrap()
}

fn chosen() -> Value {
    json!({"operation":"smart-dns","health":"warn","rules":[
        ["direct",[],["safe.selected.example"]],
        ["block",[],["blocked.selected.example"]],
        ["proxy",["selected.example"],["exact.example"]]
    ]})
}

#[test]
fn rejects_self_asserted_install_receipts_and_unrelated_runtime() {
    for facts in [
        InstallReadback {
            platform: Architecture::X64,
            ..os()
        },
        InstallReadback {
            installed_owner_sid: "different",
            ..os()
        },
        InstallReadback {
            protected_paths: false,
            ..os()
        },
        InstallReadback {
            fixed_start_and_recovery: false,
            ..os()
        },
        InstallReadback {
            binary_digests_match: false,
            ..os()
        },
    ] {
        assert!(verify(install(), facts).is_err());
    }
    for key in [
        "sourceCommit",
        "runtimeManifestSha256",
        "workerSha256",
        "xraySha256",
    ] {
        let mut bad = install();
        bad["identity"][key] = json!("f".repeat(64));
        assert!(verify(bad, os()).is_err());
    }
    let mut bad = install();
    bad["identity"]["path"] = json!("worker.exe");
    assert!(verify(bad, os()).is_err());
}

#[test]
fn request_rejects_untrusted_caller_data_and_unowned_loopback() {
    let worker = verify(install(), os()).unwrap();
    let good = request(chosen());
    for caller in [
        Caller {
            sid: "different",
            ..caller()
        },
        Caller {
            protected_channel: false,
            ..caller()
        },
    ] {
        assert!(compile(&worker, caller, &good, Some(owned()), None).is_err());
    }
    for socks in [
        None,
        Some(OwnedSocks {
            port: 53,
            ..owned()
        }),
        Some(OwnedSocks {
            owner_sid: "different",
            ..owned()
        }),
        Some(OwnedSocks {
            xray_sha256: "different",
            ..owned()
        }),
        Some(OwnedSocks {
            listener: ProcessStamp {
                creation_time: 204,
                ..ENGINE
            },
            ..owned()
        }),
    ] {
        assert!(compile(&worker, caller(), &good, socks, None).is_err());
    }
    for forbidden in [
        "path",
        "args",
        "socksPort",
        "xrayConfig",
        "bypass",
        "ownerSid",
    ] {
        let mut body = chosen();
        body[forbidden] = json!("caller-supplied");
        assert!(compile(&worker, caller(), &request(body), Some(owned()), None).is_err());
    }
    for rules in [
        json!([["proxy", ["bad..example"], []]]),
        json!([["proxy", [], ["-bad.example"]]]),
        json!([["proxy", [], ["http://example.test/"]]]),
        json!([]),
    ] {
        let mut body = chosen();
        body["rules"] = rules;
        assert!(compile(&worker, caller(), &request(body), Some(owned()), None).is_err());
    }
    assert!(compile(
        &worker,
        caller(),
        &vec![b' '; MAX_INPUT + 1],
        Some(owned()),
        None
    )
    .is_err());
    let mut inject = String::from_utf8(good).unwrap();
    inject = inject.replace(&format!("\"{ID}\""), &format!("\"{ID}\",\"id\":\"{ID}\""));
    assert!(compile(&worker, caller(), inject.as_bytes(), Some(owned()), None).is_err());
    let stop = request(json!({"operation":"stop"}));
    assert!(matches!(
        compile(&worker, caller(), &stop, None, None)
            .unwrap()
            .action,
        Action::Stop
    ));
}

fn query(name: &str, typ: u16, tcp: bool) -> Vec<u8> {
    let mut q = vec![2, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.push(0);
    q.extend(typ.to_be_bytes());
    q.extend([0, 1]);
    if tcp {
        q.splice(..0, (q.len() as u16).to_be_bytes());
    }
    q
}

#[test]
fn shared_rust_resolver_scopes_synthetic_dns_on_ipv4_and_ipv6_listeners() {
    let worker = verify(install(), os()).unwrap();
    let Action::SmartDns(plan) =
        compile(&worker, caller(), &request(chosen()), Some(owned()), None)
            .unwrap()
            .action
    else {
        panic!("expected scoped DNS");
    };
    assert_eq!(plan.listeners, ["127.0.0.1:53", "[::1]:53"]);
    assert_eq!(plan.synthetic_routes, ["203.0.113.1/32", "198.18.0.0/15"]);
    assert_eq!(plan.socks_port, 28108);
    let resolver = plan.resolver("[]").unwrap();
    for tcp in [false, true] {
        let framing = if tcp { 2 } else { 0 };
        let ask = |name, kind| resolver.query(&query(name, kind, tcp), tcp).unwrap();
        let Dns::Reply(answer) = ask("selected.example", 1) else {
            panic!("expected synthetic A");
        };
        assert_eq!(&answer[answer.len() - 4..], &[203, 0, 113, 1]);
        assert!(resolver.shared_site("exact.example"));
        let Dns::Persist { snapshot, reply } = ask("child.selected.example", 1) else {
            panic!("expected slot");
        };
        assert_eq!(&reply[reply.len() - 4..], &[198, 18, 0, 1]);
        assert_eq!(
            plan.resolver(&snapshot)
                .unwrap()
                .reverse("198.18.0.1".parse().unwrap()),
            Some("child.selected.example")
        );
        for typ in [28, 64, 65] {
            let Dns::Reply(answer) = ask("child.selected.example", typ) else {
                panic!("selected records must not leak");
            };
            assert_eq!(answer[framing + 6..framing + 8], [0, 0]);
        }
        let Dns::Reply(blocked) = ask("blocked.selected.example", 28) else {
            panic!("block must not forward");
        };
        assert_eq!(blocked[framing + 3] & 15, 3);
        for name in [
            "safe.selected.example",
            "example.net",
            "fake-selected.example",
            "sub.exact.example",
        ] {
            for typ in [1, 28, 65] {
                assert!(matches!(ask(name, typ), Dns::Forward(_)), "{name} {typ}");
            }
        }
    }
}

#[test]
fn full_tun_requires_all_fresh_families_and_protocols_on_current_engine() {
    let worker = verify(install(), os()).unwrap();
    let request = request(json!({"operation":"full-tun"}));
    let proof = TransportReadback {
        engine: ENGINE,
        socks_port: 28108,
        age: Duration::ZERO,
        ipv4_tcp: true,
        ipv4_udp: true,
        ipv6_tcp: true,
        ipv6_udp: true,
    };
    let control = [
        "2001:db8::1".parse().unwrap(),
        "192.0.2.12".parse().unwrap(),
    ];
    let facts = |transport| FullTunReadback {
        upstream: control[0],
        control_plane: &control,
        transport,
    };
    for bad in [
        TransportReadback {
            ipv4_tcp: false,
            ..proof
        },
        TransportReadback {
            ipv4_udp: false,
            ..proof
        },
        TransportReadback {
            ipv6_tcp: false,
            ..proof
        },
        TransportReadback {
            ipv6_udp: false,
            ..proof
        },
        TransportReadback {
            age: Duration::from_secs(25),
            ..proof
        },
        TransportReadback {
            engine: ProcessStamp {
                creation_time: 204,
                ..ENGINE
            },
            ..proof
        },
        TransportReadback {
            socks_port: 28109,
            ..proof
        },
    ] {
        assert!(compile(&worker, caller(), &request, Some(owned()), Some(facts(bad))).is_err());
    }
    for address in ["0.0.0.0", "::", "127.0.0.1", "::ffff:192.0.2.1", "fe80::1"] {
        let invalid = FullTunReadback {
            upstream: address.parse().unwrap(),
            ..facts(proof)
        };
        assert!(
            compile(&worker, caller(), &request, Some(owned()), Some(invalid)).is_err(),
            "{address}"
        );
    }
    let Action::FullTun(plan) = compile(
        &worker,
        caller(),
        &request,
        Some(owned()),
        Some(facts(proof)),
    )
    .unwrap()
    .action
    else {
        panic!("expected Full TUN candidate");
    };
    assert_eq!(plan.default_routes, ["0.0.0.0/0", "::/0"]);
    assert_eq!(
        plan.bypass_host_routes,
        ["192.0.2.12/32", "2001:db8::1/128"]
    );
    assert_eq!(plan.xray["outbounds"][0]["protocol"], "blackhole");
    assert_eq!(
        plan.xray["outbounds"][1]["settings"]["servers"][0],
        json!({"address":"127.0.0.1","port":28108})
    );
    assert_eq!(plan.xray["routing"]["rules"][0]["outboundTag"], "deny");
    assert_eq!(plan.xray["routing"]["rules"][1]["network"], "tcp,udp");
}

fn status(id: &str, state: &str) -> Status {
    Status::parse(
        json!({"schema":"bez.windows.native-worker.status.v1","id":id,"state":state})
            .to_string()
            .as_bytes(),
    )
    .unwrap()
}

#[test]
fn active_and_stopped_require_independent_effective_readback() {
    let active = status(ID, "active");
    let good = ActivationReadback {
        status: Some(&active),
        age: Some(Duration::ZERO),
        task_running: true,
        effective_network: true,
        deadline_elapsed: false,
    };
    assert_eq!(activation(ID, HealthMode::Strict, good), Decision::Active);
    for unavailable in [
        ActivationReadback {
            effective_network: false,
            ..good
        },
        ActivationReadback {
            task_running: false,
            ..good
        },
        ActivationReadback {
            age: Some(Duration::from_secs(25)),
            ..good
        },
        ActivationReadback {
            status: Some(&status("wrong", "active")),
            ..good
        },
    ] {
        assert_eq!(
            activation(ID, HealthMode::Strict, unavailable),
            Decision::Await
        );
    }
    let warning = status(ID, "warning");
    let warn = ActivationReadback {
        status: Some(&warning),
        ..good
    };
    assert_eq!(
        activation(ID, HealthMode::Warn, warn),
        Decision::ActiveWithWarning
    );
    assert_eq!(
        activation(ID, HealthMode::Strict, warn),
        Decision::RollbackRequired
    );
    assert_eq!(
        activation(
            ID,
            HealthMode::Warn,
            ActivationReadback {
                deadline_elapsed: true,
                ..good
            }
        ),
        Decision::RollbackRequired
    );
    let pending = status(ID, "recovery-pending");
    assert_eq!(
        activation(
            ID,
            HealthMode::Warn,
            ActivationReadback {
                status: Some(&pending),
                ..good
            }
        ),
        Decision::RecoveryPending
    );

    let off = status(ID, "off");
    let read = StopReadback {
        status: Some(&off),
        tasks_stopped: true,
        unresolved_journal_entries: Some(0),
        network_restored_or_not_owned: true,
    };
    assert_eq!(
        stopped(
            ID,
            StopReadback {
                unresolved_journal_entries: Some(1),
                ..read
            }
        ),
        Decision::RecoveryPending
    );
    assert_eq!(
        stopped(
            ID,
            StopReadback {
                unresolved_journal_entries: None,
                ..read
            }
        ),
        Decision::RecoveryPending
    );
    assert_eq!(
        stopped(
            ID,
            StopReadback {
                network_restored_or_not_owned: false,
                ..read
            }
        ),
        Decision::RecoveryPending
    );
    assert_eq!(stopped(ID, read), Decision::Restored);
}
