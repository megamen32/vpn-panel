use bez_platform::adapters::macos_xray::{Answer, SmartSlots};
use serde_json::json;

#[test]
fn routes_precede_dns_and_stale_slots_never_rebind() {
    let policy = json!({"rules":[["proxy",["chatgpt.com"],[]]]});
    let mut active = SmartSlots::new(&policy, "[]").unwrap();
    let query = b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0\x04site\x07chatgpt\x03com\0\0\x01\0\x01";
    let ip = [198, 18, 0, 1].into();
    assert!(active
        .decide(query, false, |_, _| Err("disk full".into()))
        .is_err());
    assert!(active.destination(ip).is_err());
    let Answer::Ready(reply) = active
        .decide(query, false, |snapshot, route| {
            assert_eq!(snapshot, r#"["site.chatgpt.com"]"#);
            assert_eq!(route, "198.18.0.1/32");
            Ok(())
        })
        .unwrap()
    else {
        panic!("a chosen site is answered here");
    };
    let framed = [&(query.len() as u16).to_be_bytes()[..], query].concat();
    let cached = active.decide(&framed, true, |_, _| unreachable!()).unwrap();
    assert!(matches!(cached, Answer::Ready(bytes) if bytes[2..] == reply));
    let mut other = *query;
    other[18] = b'b';
    let asked = active.decide(&other, false, |_, _| unreachable!()).unwrap();
    assert_eq!(asked, Answer::Ask(other.to_vec()));
    assert!(reply.ends_with(&ip.octets()));
    assert_eq!(active.destination(ip).unwrap(), "site.chatgpt.com");
    let shared = [203, 0, 113, 1].into();
    assert_eq!(
        active.site(shared, Some("chatgpt.com"), 443).unwrap(),
        "chatgpt.com"
    );
    assert!(active.site(shared, None, 443).is_err());
    assert!(active.site(shared, Some("printer.local"), 80).is_err());
    assert!(active.site(shared, Some("site.chatgpt.com"), 443).is_err());
    assert!(active.site(ip, Some("other.chatgpt.com"), 443).is_err());
    assert!(active.site(ip, None, 3478).is_err());
    assert_eq!(active.site(ip, None, 443).unwrap(), "site.chatgpt.com");
    assert!(active.destination([198, 18, 0, 2].into()).is_err());
    assert!(active.destination([203, 0, 113, 1].into()).is_err());
    let stale = active.refresh(&json!({"rules":[]})).unwrap();
    assert!(stale.destination(ip).is_err());
    assert!(stale.routes().is_empty());
    assert_eq!(stale.refresh(&policy).unwrap().routes(), ["198.18.0.1/32"]);
}
