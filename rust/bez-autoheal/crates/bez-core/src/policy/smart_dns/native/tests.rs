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
