use super::*;
use std::io::Cursor;

fn request(value: serde_json::Value) -> Result<Request, InvalidRequest> {
    parse_request(&serde_json::to_vec(&value).unwrap())
}

fn frame(bytes: &[u8]) -> Vec<u8> {
    let mut framed = (bytes.len() as u32).to_ne_bytes().to_vec();
    framed.extend_from_slice(bytes);
    framed
}

#[test]
fn voice_boundary() {
    let accept = |voice: Value| {
        request(serde_json::json!({"version":1,"id":"v","op":"voice","voice":voice})).is_ok()
    };
    assert!(accept(serde_json::json!({"ips":["8.8.8.8"]})));
    assert!(!accept(serde_json::json!({"ips":["127.0.0.1"]})));
    assert!(!accept(serde_json::json!({"ips":["8.8.8.8"],"sdp":"raw"})));
    assert!(!accept(
        serde_json::json!({"ips":["8.8.8.8"],"key":"alone"})
    ));
}

#[test]
fn browser_recovery_only_accepts_host_only_get_and_status() {
    let parsed = request(serde_json::json!({
        "version":1,"id":"tab-7:attempt-2","op":"repair","host":"EXAMPLE.org","method":"GET"
    }))
    .unwrap();
    assert_eq!(
        parsed.action,
        Action::Repair {
            host: "example.org".into(),
            browser_ingress: None,
        }
    );
    assert!(request(serde_json::json!({"version":1,"id":"s","op":"status"})).is_ok());
    assert_eq!(
        request(serde_json::json!({"version":1,"id":"h","op":"hello",
                "extension":{"version":"0.3.0","siteAccess":true}}))
        .unwrap()
        .action,
        Action::Hello {
            version: "0.3.0".into(),
            site_access: true
        }
    );
    for body in [
        serde_json::json!({"version":1,"id":"h","op":"hello"}),
        serde_json::json!({"version":1,"id":"h","op":"hello","extension":{"version":"0.3.0"}}),
        serde_json::json!({"version":1,"id":"h","op":"hello","extension":{"version":"new","siteAccess":true}}),
        serde_json::json!({"version":1,"id":"h","op":"hello","host":"example.org","extension":{"version":"0.3.0","siteAccess":true}}),
        serde_json::json!({"version":1,"id":"h","op":"status","extension":{"version":"0.3.0","siteAccess":true}}),
        serde_json::json!({"version":2,"id":"r","op":"status"}),
        serde_json::json!({"version":1,"id":"r","op":"status","host":"example.org"}),
        serde_json::json!({"version":1,"id":"r","op":"repair","host":"example.org","method":"POST"}),
        serde_json::json!({"version":1,"id":"r","op":"repair","host":"example.org","method":"GET","url":"https://example.org/private?token=secret"}),
        serde_json::json!({"version":1,"id":"r","op":"execute","command":"whoami"}),
        serde_json::json!({"version":1,"id":"","op":"status"}),
    ] {
        assert!(request(body).is_err());
    }
    for host in [
        "https://example.org/",
        "example.org/path",
        "example.org:443",
        "u:p@example.org",
        "localhost",
        "device.local",
        "example.org\n",
        "127.0.0.1",
        "2130706433",
        "0x7f.0.0.1",
        "example.invalid",
        "service.internal",
        "*.example.org",
        "example.org?x=y",
        "example.org.",
    ] {
        assert!(
            request(serde_json::json!({
                "version":1,"id":"r","op":"repair","host":host,"method":"GET"
            }))
            .is_err(),
            "{host}"
        );
    }
}

#[test]
fn browser_recovery_origin_is_exact_for_both_invocations() {
    assert_eq!(native_origin(&[ORIGIN.into()]).unwrap(), ORIGIN);
    assert_eq!(
        native_origin(&[ORIGIN.into(), "--parent-window=66".into()]).unwrap(),
        ORIGIN
    );
    assert!(native_origin(&[ORIGIN.into(), "status".into()]).is_err());
    assert_eq!(
        native_origin(&["browser-host".into(), ORIGIN.into()]).unwrap(),
        ORIGIN
    );
    for args in [
        vec!["browser-host".into()],
        vec![
            "browser-host".into(),
            "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".into(),
        ],
        vec![format!("{ORIGIN}suffix")],
        vec![ORIGIN.into(), "extra".into()],
    ] {
        assert!(native_origin(&args).is_err());
    }
    let identity: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../../browser/bez-recovery/identity.json"
    ))
    .unwrap();
    assert_eq!(identity["host_name"], HOST_NAME);
    assert_eq!(
        format!(
            "chrome-extension://{}/",
            identity["extension_id"].as_str().unwrap()
        ),
        ORIGIN
    );
}

#[test]
fn browser_recovery_frames_are_bounded_and_truncation_is_fatal() {
    assert!(read_frame(&mut Cursor::new(Vec::<u8>::new()))
        .unwrap()
        .is_none());
    assert_eq!(
        read_frame(&mut Cursor::new(frame(b"{}"))).unwrap(),
        Some(b"{}".to_vec())
    );
    for bytes in [
        vec![1, 0],
        0_u32.to_ne_bytes().to_vec(),
        ((MAX_FRAME + 1) as u32).to_ne_bytes().to_vec(),
        {
            let mut b = 4_u32.to_ne_bytes().to_vec();
            b.extend_from_slice(b"{}");
            b
        },
    ] {
        assert!(read_frame(&mut Cursor::new(bytes)).is_err());
    }
}

#[test]
fn browser_recovery_invalid_input_never_reaches_backend_and_stdout_is_only_framed() {
    let mut input =
        frame(br#"{"version":1,"id":"x","op":"repair","host":"example.org","method":"POST"}"#);
    input.extend(frame(br#"{"version":1,"id":"y","op":"status"}"#));
    let mut output = Vec::new();
    let mut calls = 0;
    serve(&mut Cursor::new(input), &mut output, |_| {
        calls += 1;
        Reply::new(Status::Ready).with_readiness(true, true)
    })
    .unwrap();
    assert_eq!(calls, 1);
    let mut reader = Cursor::new(output);
    let first: serde_json::Value =
        serde_json::from_slice(&read_frame(&mut reader).unwrap().unwrap()).unwrap();
    let second: serde_json::Value =
        serde_json::from_slice(&read_frame(&mut reader).unwrap().unwrap()).unwrap();
    assert_eq!(first["status"], "invalid_request");
    assert_eq!(first["ok"], false);
    assert_eq!(second["id"], "y");
    assert_eq!(second["status"], "ready");
    assert_eq!(second["enabled"], true);
    assert!(read_frame(&mut reader).unwrap().is_none());
}

#[test]
fn browser_recovery_stopped_disabled_and_bypassed_ingress_never_ready() {
    let ready = Readiness {
        supported: true,
        enabled: true,
        stopped: false,
        smart: true,
        connected: true,
    };
    assert_eq!(eligibility(ready), Status::Ready);
    assert_eq!(
        eligibility(Readiness {
            stopped: true,
            ..ready
        }),
        Status::Disabled
    );
    assert_eq!(
        eligibility(Readiness {
            enabled: false,
            ..ready
        }),
        Status::Disabled
    );
    assert_eq!(
        eligibility(Readiness {
            smart: false,
            ..ready
        }),
        Status::Disabled
    );
    assert_eq!(
        eligibility(Readiness {
            connected: false,
            ..ready
        }),
        Status::Disconnected
    );
    assert_eq!(
        eligibility(Readiness {
            supported: false,
            ..ready
        }),
        Status::Unsupported
    );
    for mode in ["local", "off", "unknown", ""] {
        assert!(!browser_ingress(true, mode), "{mode}");
    }
    for mode in ["smart-dns", "global", "vpn"] {
        assert!(browser_ingress(true, mode), "{mode}");
        assert!(!browser_ingress(false, mode), "{mode}");
    }
}

#[test]
fn browser_recovery_registration_is_scoped_and_reversible() {
    let binary = std::path::Path::new("/Users/person/.local/lib/bez-rust/current/bez");
    let manifest = expected_manifest(binary).unwrap();
    assert_eq!(manifest["name"], HOST_NAME);
    assert_eq!(manifest["allowed_origins"], serde_json::json!([ORIGIN]));
    assert_eq!(manifest["type"], "stdio");
    assert!(managed_manifest(&manifest));
    let mut foreign = manifest.clone();
    foreign["allowed_origins"] =
        serde_json::json!(["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]);
    assert!(!managed_manifest(&foreign));
    assert!(expected_manifest(std::path::Path::new("relative/bez")).is_err());
}
#[test]
fn browser_recovery_only_authorizes_finite_future_receipts() {
    let valid = serde_json::to_value(Reply::repaired("example.org".into(), 86_500, 100)).unwrap();
    assert_eq!(valid["status"], "repaired");
    assert_eq!(valid["expiresAt"], 86_500);
    for expiry in [0, 99, 100, 86_501, u64::MAX] {
        let invalid =
            serde_json::to_value(Reply::repaired("example.org".into(), expiry, 100)).unwrap();
        assert_eq!(invalid["status"], "error");
        assert!(invalid.get("expiresAt").is_none());
    }
}

fn proxy_config() -> Value {
    serde_json::json!({"inbounds":[{
            "tag":"http-in","protocol":"http","listen":"127.0.0.1","port":28109,
            "sniffing":{"enabled":true,"destOverride":["http","tls"]}
        }],"routing":{"rules":[{"outboundTag":"direct"}]}})
}

#[test]
fn browser_recovery_proxy_revision_survives_healing_without_authorizing_another_listener() {
    let config = proxy_config();
    let original = browser_proxy_descriptor(&config, 28109).unwrap();
    assert_eq!(original.scheme, "http");
    assert_eq!(original.host, "127.0.0.1");
    assert_eq!(original.revision.len(), 64);
    let mut healed = config.clone();
    healed["routing"]["rules"] = serde_json::json!([
        {"domain":["full:example.org"],"outboundTag":"proxy"},
        {"outboundTag":"direct"}
    ]);
    healed["inbounds"][0]["settings"] = serde_json::json!({});
    healed["inbounds"][0]["streamSettings"] =
        serde_json::json!({"network":"tcp","security":"none"});
    assert_eq!(
        browser_proxy_descriptor(&healed, 28109),
        Some(original.clone())
    );
    healed["inbounds"][0]["port"] = serde_json::json!(28111);
    assert!(browser_proxy_descriptor(&healed, 28109).is_none());
    assert_ne!(
        browser_proxy_descriptor(&healed, 28111).unwrap().revision,
        original.revision
    );
    healed["inbounds"][0]["port"] = serde_json::json!(28109);
    healed["inbounds"][0]["tag"] = serde_json::json!("other-http");
    assert_ne!(
        browser_proxy_descriptor(&healed, 28109).unwrap().revision,
        original.revision
    );
}

#[test]
fn browser_recovery_proxy_descriptor_rejects_ambiguous_remote_or_credentialed_inbounds() {
    for (field, value) in [
        ("listen", serde_json::json!("0.0.0.0")),
        ("listen", serde_json::json!("localhost")),
        ("listen", serde_json::json!("192.0.2.1")),
        ("protocol", serde_json::json!("socks")),
        (
            "settings",
            serde_json::json!({"accounts":[{"user":"test","pass":"fixture"}]}),
        ),
        ("settings", Value::Null),
        ("streamSettings", serde_json::json!({"network":"ws"})),
        ("streamSettings", serde_json::json!({"security":"tls"})),
        (
            "streamSettings",
            serde_json::json!({"sockopt":{"tproxy":"redirect"}}),
        ),
        ("allocate", serde_json::json!({"strategy":"random"})),
        ("tag", serde_json::json!("bad\nname")),
    ] {
        let mut config = proxy_config();
        config["inbounds"][0][field] = value;
        assert!(
            browser_proxy_descriptor(&config, 28109).is_none(),
            "{field}"
        );
    }
    let mut duplicate = proxy_config();
    let second = duplicate["inbounds"][0].clone();
    duplicate["inbounds"].as_array_mut().unwrap().push(second);
    assert!(browser_proxy_descriptor(&duplicate, 28109).is_none());
    assert!(browser_proxy_descriptor(&proxy_config(), 80).is_none());
    assert!(browser_proxy_descriptor(&serde_json::json!({}), 28109).is_none());
}

#[test]
fn browser_recovery_local_requires_exact_browser_claim_and_stale_override_never_falls_back() {
    let proxy = browser_proxy_descriptor(&proxy_config(), 28109).unwrap();
    let claim = BrowserIngress {
        port: proxy.port,
        revision: proxy.revision.clone(),
    };
    assert!(!verified_browser_ingress(true, "local", None, Some(&proxy)));
    for connection in ["local", "global", "vpn", "smart-dns"] {
        assert!(verified_browser_ingress(
            true,
            connection,
            Some(&claim),
            Some(&proxy)
        ));
        assert!(!verified_browser_ingress(
            false,
            connection,
            Some(&claim),
            Some(&proxy)
        ));
        assert!(!verified_browser_ingress(
            true,
            connection,
            Some(&claim),
            None
        ));
        let stale = BrowserIngress {
            port: claim.port + 1,
            ..claim.clone()
        };
        assert!(!verified_browser_ingress(
            true,
            connection,
            Some(&stale),
            Some(&proxy)
        ));
        let stale = BrowserIngress {
            revision: "0".repeat(64),
            ..claim.clone()
        };
        assert!(!verified_browser_ingress(
            true,
            connection,
            Some(&stale),
            Some(&proxy)
        ));
    }
    for connection in ["off", "unknown", ""] {
        assert!(!verified_browser_ingress(
            true,
            connection,
            Some(&claim),
            Some(&proxy)
        ));
    }
    assert!(verified_browser_ingress(true, "global", None, None));
}

#[test]
fn browser_recovery_ingress_protocol_is_additive_bounded_and_host_only() {
    let witness = serde_json::json!({"port":28109,"revision":"a".repeat(64)});
    let status = request(serde_json::json!({
        "version":1,"id":"status-2","op":"status","browserIngress":witness
    }))
    .unwrap();
    assert_eq!(
        status.action,
        Action::Status {
            browser_ingress: Some(BrowserIngress {
                port: 28109,
                revision: "a".repeat(64)
            })
        }
    );
    let repair = request(serde_json::json!({
        "version":1,"id":"repair-2","op":"repair","host":"example.org","method":"GET",
        "browserIngress":witness
    }))
    .unwrap();
    assert!(matches!(
        repair.action,
        Action::Repair {
            browser_ingress: Some(_),
            ..
        }
    ));
    for invalid in [
        Value::Null,
        serde_json::json!({"port":80,"revision":"a".repeat(64)}),
        serde_json::json!({"port":65536,"revision":"a".repeat(64)}),
        serde_json::json!({"port":"28109","revision":"a".repeat(64)}),
        serde_json::json!({"port":28109,"revision":"A".repeat(64)}),
        serde_json::json!({"port":28109,"revision":"a".repeat(65)}),
        serde_json::json!({"port":28109,"revision":"a".repeat(64),"host":"remote.example.org"}),
    ] {
        assert!(request(serde_json::json!({
            "version":1,"id":"bad","op":"status","browserIngress":invalid
        }))
        .is_err());
    }
    let proxy = browser_proxy_descriptor(&proxy_config(), 28109).unwrap();
    let reply = serde_json::to_value(
        Reply::new(Status::Disconnected)
            .with_readiness(true, false)
            .with_browser_proxy(Some(proxy)),
    )
    .unwrap();
    assert_eq!(reply["connected"], false);
    assert_eq!(reply["browserProxy"]["port"], 28109);
    assert_eq!(reply["browserProxy"]["host"], "127.0.0.1");
    assert_eq!(reply["browserProxy"].as_object().unwrap().len(), 4);
}

#[test]
fn a_site_choice_is_one_of_the_known_words_and_belongs_to_its_operation() {
    let parse = |value: serde_json::Value| parse_request(&serde_json::to_vec(&value).unwrap());
    let site = |choice: Option<&str>| {
        let mut value = serde_json::json!({"version":1,"id":"s","op":"site","host":"A.org"});
        if let Some(choice) = choice {
            value["choice"] = choice.into();
        }
        parse(value).map(|request| request.action)
    };
    let expected = |choice| Action::Site {
        host: "a.org".into(),
        choice,
    };
    for (word, choice) in [
        (None, None),
        (Some("direct"), Some(SiteChoice::Direct)),
        (Some("direct-unguarded"), Some(SiteChoice::DirectUnguarded)),
        (Some("proxy"), Some(SiteChoice::Proxy)),
        (Some("default"), Some(SiteChoice::Default)),
        (Some("only-us"), Some(SiteChoice::Only(ExitCountry::Us))),
    ] {
        assert_eq!(site(word).unwrap(), expected(choice));
    }
    for word in ["only-auto", "only-ru", "us", "block", ""] {
        assert!(site(Some(word)).is_err(), "{word}");
    }
    for value in [
        serde_json::json!({"version":1,"id":"s","op":"site","host":"localhost"}),
        serde_json::json!({"version":1,"id":"s","op":"site","host":"a.org","method":"GET"}),
        serde_json::json!({"version":1,"id":"s","op":"status","choice":"direct"}),
        serde_json::json!({"version":1,"id":"s","op":"repair","host":"a.org","method":"GET","choice":"direct"}),
    ] {
        assert!(parse(value).is_err());
    }
}

#[test]
fn the_names_of_a_page_are_asked_and_changed_together() {
    let parse = |hosts: serde_json::Value, choice: Option<&str>| {
        let mut value = serde_json::json!({"version":1,"id":"s","op":"sites","hosts":hosts});
        if let Some(choice) = choice {
            value["choice"] = choice.into();
        }
        parse_request(&serde_json::to_vec(&value).unwrap()).map(|request| request.action)
    };
    let hosts = ["a.org", "cdn.a.org"]
        .map(|host| SiteHost::parse(host).unwrap())
        .to_vec();
    let names = serde_json::json!(["A.org", "cdn.a.org"]);
    assert_eq!(
        parse(names.clone(), Some("direct")).unwrap(),
        Action::Sites {
            hosts: hosts.clone(),
            choice: Some(SiteChoice::Direct)
        }
    );
    assert_eq!(
        parse(names.clone(), None).unwrap(),
        Action::Sites {
            hosts,
            choice: None
        }
    );
    for word in ["only-us", "direct-unguarded"] {
        assert!(parse(names.clone(), Some(word)).is_err());
    }
    let one = serde_json::json!(["a.org"]);
    assert!(parse(one, Some("direct-unguarded")).is_ok());
    let many = (0..=MAX_SITES)
        .map(|n| format!("n{n}.org"))
        .collect::<Vec<_>>();
    for bad in [
        serde_json::json!([]),
        serde_json::json!(["localhost"]),
        serde_json::json!(["a.org", 1]),
        serde_json::json!("a.org"),
        serde_json::json!(many),
    ] {
        assert!(parse(bad, None).is_err());
    }
}

#[test]
fn names_that_did_not_answer_come_with_the_time_they_were_waited_for() {
    let parse = |stalled: serde_json::Value| {
        let value = serde_json::json!({"version":1,"id":"s","op":"stalled","stalled":stalled});
        parse_request(&serde_json::to_vec(&value).unwrap()).map(|request| request.action)
    };
    let row = serde_json::json!({"host":"CDN.a.org","agesMs":[6000, 12]});
    assert_eq!(
        parse(serde_json::json!([row])).unwrap(),
        Action::Stalled(vec![StalledName {
            host: SiteHost::parse("cdn.a.org").unwrap(),
            ages_ms: vec![6000, 12],
        }])
    );
    for bad in [
        serde_json::json!([]),
        serde_json::json!(vec![row; MAX_STALLED + 1]),
        serde_json::json!([{"host":"a.org"}]),
        serde_json::json!([{"host":"a.org","agesMs":[]}]),
        serde_json::json!([{"host":"a.org","agesMs":[-1]}]),
        serde_json::json!([{"host":"localhost","agesMs":[1]}]),
        serde_json::json!([{"host":"a.org","agesMs":[1],"url":"https://a.org/x"}]),
    ] {
        assert!(parse(bad.clone()).is_err(), "{bad}");
    }
}
