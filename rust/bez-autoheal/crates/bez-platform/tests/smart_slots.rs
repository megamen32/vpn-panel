use bez_platform::adapters::macos_xray::SmartSlots;
use serde_json::json;

#[test]
fn smart_rejects_secondary_transport_before_startup() {
    let source = json!({
        "inbounds":[{"tag":"socks-in","listen":"127.0.0.1","protocol":"socks","port":12080}],
        "outbounds":[{"tag":"reserve","bezBeyond":{"type":"tuic","server":"example.org"}}],
        "routing":{"rules":[]}
    });
    let error = bez_platform::adapters::macos_xray::prepare_smart_tun(
        &serde_json::to_vec(&source).unwrap(),
        "en0",
        &json!([]),
        &[],
    )
    .unwrap_err();
    assert_eq!(error, "unsupported Xray Smart transport: tuic (reserve)");
}

#[test]
fn local_dns_sockets_share_allocations() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    let slots = SmartSlots::new(&json!({"rules":[["proxy",["chatgpt.com"],[]]]}), "[]").unwrap();
    // The system picks a free UDP port. Its TCP twin can be taken by a neighbour.
    let (udp, listener) = std::iter::repeat_with(|| UdpSocket::bind("127.0.0.1:0").unwrap())
        .take(32)
        .find_map(|udp| Some((TcpListener::bind(udp.local_addr().ok()?).ok()?, udp)))
        .map(|(listener, udp)| (udp, listener))
        .unwrap();
    let addr = udp.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let query = b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0\x04site\x07chatgpt\x03com\0\0\x01\0\x01";
    client.send_to(query, addr).unwrap();
    let mut active = slots;
    active
        .udp_once(&udp, |_, _| Ok(()), |_| unreachable!())
        .unwrap();
    let mut reply = [0; 512];
    let n = client.recv(&mut reply).unwrap();
    let mut tcp = TcpStream::connect(addr).unwrap();
    let mut server = listener.accept().unwrap().0;
    for _ in 0..2 {
        tcp.write_all(&(query.len() as u16).to_be_bytes()).unwrap();
        tcp.write_all(query).unwrap();
        active
            .tcp_once(&mut server, |_, _| unreachable!(), |_| unreachable!())
            .unwrap();
        let mut bytes = vec![0; n + 2];
        tcp.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes[2..], reply[..n]);
    }
}

#[test]
fn routes_precede_dns_and_stale_slots_never_rebind() {
    let policy = json!({"rules":[["proxy",["chatgpt.com"],[]]]});
    let slots = SmartSlots::new(&policy, "[]").unwrap();
    let query = b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0\x04site\x07chatgpt\x03com\0\0\x01\0\x01";
    let ip = [198, 18, 0, 1].into();
    assert!(slots
        .answer(
            query,
            false,
            |_, _| Err("disk full".into()),
            |_| unreachable!()
        )
        .is_err());
    assert!(slots.destination(ip).is_err());
    let (next, reply) = slots
        .answer(
            query,
            false,
            |snapshot, route| {
                assert_eq!(snapshot, r#"["site.chatgpt.com"]"#);
                assert_eq!(route, "198.18.0.1/32");
                Ok(())
            },
            |_| unreachable!(),
        )
        .unwrap();
    let active = next.unwrap();
    let framed = [&(query.len() as u16).to_be_bytes()[..], query].concat();
    let (unchanged, cached) = active
        .answer(&framed, true, |_, _| unreachable!(), |_| unreachable!())
        .unwrap();
    assert!(unchanged.is_none());
    assert_eq!(cached[2..], reply);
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
