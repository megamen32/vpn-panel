use super::*;

fn query(name: &str, kind: u8) -> Vec<u8> {
    let mut q = vec![42, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.extend([0, 0, kind, 0, 1]);
    q
}

#[test]
fn direct_and_selected_profiles() {
    let q = query("chatgpt.com", 1);
    for rules in [
        json!([]),
        json!([["direct", [], ["chatgpt.com"]], ["proxy", ["com"], []]]),
    ] {
        let resolver = Resolver::new(&json!({"rules":rules}), "[]").unwrap();
        assert_eq!(
            resolver.query(&frame(q.clone(), true), true).unwrap(),
            Action::Forward(q.clone())
        );
    }
    let mut response = q.clone();
    response[2] |= 128;
    assert_eq!(
        upstream_reply(&q, &response, true).unwrap(),
        frame(response.clone(), true)
    );
    response[0] ^= 1;
    assert!(upstream_reply(&q, &response, false).is_err());
    assert!(Resolver::new(&json!({"rules":[]}), r#"["a.test","a.test"]"#).is_err());
    let stale = Resolver::new(&json!({"rules":[]}), r#"["a.test"]"#).unwrap();
    assert_eq!(stale.reverse([198, 18, 0, 1].into()), None);
}

#[test]
fn profile_queries() {
    for site in ["chatgpt.com", "claude.ai"] {
        let p=Resolver::new(&json!({"rules":[["direct",["private.test"],["skip.test"]],["block",["bad.test"],[]],["proxy",["test"],[site]]]}), "[]").unwrap();
        for name in [
            "skip.test",
            "a.private.test",
            "notatest",
            "printer.local",
            "connectivitycheck.gstatic.com",
        ] {
            let q = query(name, 1);
            assert_eq!(p.query(&q, false).unwrap(), Action::Forward(q));
        }
        let reply = |name, kind| match p.query(&query(name, kind), false).unwrap() {
            Action::Reply(r) => r,
            _ => panic!(),
        };
        for name in [site, "TEST"] {
            assert!(reply(name, 1).ends_with(&[203, 0, 113, 1]));
        }
        for kind in [28, 64, 65] {
            assert_eq!(&reply("a.test", kind)[3..8], &[128, 0, 1, 0, 0]);
        }
        assert_eq!(reply("a.bad.test", 1)[3], 131);
        assert!(reply("bez-smart-dns.invalid", 1).ends_with(&[127, 0, 0, 1]));
        let q = query("A.test", 1);
        let Action::Persist { snapshot, reply } = p.query(&q, false).unwrap() else {
            panic!()
        };
        let restored = Resolver::new(&json!({"rules":[["proxy",["test"],[]]]}), &snapshot).unwrap();
        assert_eq!(restored.reverse([198, 18, 0, 1].into()), Some("a.test"));
        assert_eq!(
            restored.query(&frame(q, true), true).unwrap(),
            Action::Reply(frame(reply, true))
        );
        assert!(p.query(&[0; 12], false).is_err());
    }
}

#[test]
fn accepts_ad_requests_without_claiming_synthetic_answers_are_authenticated() {
    let p = Resolver::new(
        &json!({"rules":[["proxy",["chatgpt.com"],["chatgpt.com"]]]}),
        "[]",
    )
    .unwrap();
    for tcp in [false, true] {
        for (name, answer) in [
            ("bez-smart-dns.invalid", [127, 0, 0, 1]),
            ("chatgpt.com", [203, 0, 113, 1]),
            ("a.chatgpt.com", [198, 18, 0, 1]),
        ] {
            let mut q = query(name, 1);
            q[3] |= 0x20;
            let framed = frame(q.clone(), tcp);
            let action = p.query(&framed, tcp).unwrap();
            match action {
                Action::Forward(_) => panic!("selected Sites query was forwarded: {name}"),
                Action::Reply(reply) => {
                    let reply = unframe(&reply, tcp).unwrap();
                    assert_eq!(reply[3] & 0x20, 0);
                    assert!(reply.ends_with(&answer));
                }
                Action::Persist { reply, .. } => {
                    let reply = unframe(&reply, tcp).unwrap();
                    assert_eq!(reply[3] & 0x20, 0);
                    assert!(reply.ends_with(&answer));
                }
            }
        }
    }
}

#[test]
fn accepts_ad_with_edns_and_cd_but_rejects_other_reserved_flags() {
    let p = Resolver::new(&json!({"rules":[["direct",["test"],[]]]}), "[]").unwrap();
    let mut q = query("outside.test", 1);
    q[3] |= 0x30;
    q[10..12].copy_from_slice(&[0, 1]);
    q.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    let Action::Forward(forwarded) = p.query(&q, false).unwrap() else {
        panic!("upstream query was not forwarded");
    };
    assert_eq!(forwarded, q);
    for flag in [0x40, 0x80] {
        let mut malformed = query("outside.test", 1);
        malformed[3] |= flag;
        assert!(p.query(&malformed, false).is_err());
    }
}
