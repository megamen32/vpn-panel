use super::super::names::samples::reply;
use super::super::packets::PSH;
use super::super::tls::samples::client_hello;
use super::*;

const SITE: &str = "93.184.215.14:443";
const OTHER: &str = "8.8.4.4:443";

fn packet<'a>(from: &str, to: &str, flags: u8, sequence: u32, payload: &'a [u8]) -> Packet<'a> {
    Packet {
        from: from.parse().unwrap(),
        to: to.parse().unwrap(),
        transport: Transport::Tcp { flags, sequence },
        payload,
    }
}
fn me(port: u16) -> String {
    format!("10.0.0.2:{port}")
}

/// Plays packets and collects what was reported.
struct Play(Watch, Vec<String>);
impl Play {
    fn new() -> Self {
        Self(Watch::default(), Vec::new())
    }
    fn note(mut self, (watch, found): (Watch, Vec<Stalled>)) -> Self {
        self.1.extend(found.into_iter().map(|stalled| stalled.host));
        Self(watch, self.1)
    }
    fn see(mut self, now: u64, packet: Packet) -> Self {
        let next = std::mem::take(&mut self.0).see(now, &packet);
        self.note(next)
    }
    fn tick(mut self, now: u64) -> Self {
        let next = std::mem::take(&mut self.0).tick(now);
        self.note(next)
    }
    fn dns(self, now: u64, host: &str, address: [u8; 4]) -> Self {
        let bytes = reply(host, address);
        self.see(
            now,
            Packet {
                from: "127.0.0.1:28153".parse().unwrap(),
                to: "127.0.0.1:6000".parse().unwrap(),
                transport: Transport::Udp,
                payload: &bytes,
            },
        )
    }
    fn syn(self, now: u64, port: u16, site: &str) -> Self {
        self.see(now, packet(&me(port), site, SYN, 0, b""))
    }
    fn open(self, now: u64, port: u16, site: &str) -> Self {
        self.syn(now, port, site)
            .see(now + 20, packet(site, &me(port), SYN | ACK, 0, b""))
    }
    fn greet(self, now: u64, port: u16, site: &str, host: &str) -> Self {
        let hello = client_hello(Some(host), 40);
        self.open(now, port, site)
            .see(now + 30, packet(&me(port), site, PSH | ACK, 1, &hello))
    }
    /// Another site works.
    fn alive(self, now: u64) -> Self {
        self.greet(now, 9000, OTHER, "works.example.org")
            .see(now + 60, packet(OTHER, &me(9000), ACK, 1, b"\x16server"))
    }
}

#[test]
fn two_silent_greetings_name_the_site_once() {
    let play = Play::new()
        .alive(0)
        .greet(100, 5001, SITE, "Blocked.example.org")
        .greet(200, 5002, SITE, "blocked.example.org")
        .tick(6_000);
    assert_eq!(play.1, Vec::<String>::new(), "too early");
    let play = play.tick(6_500).tick(20_000);
    assert_eq!(play.1, ["blocked.example.org"]);
}

#[test]
fn one_stall_or_a_late_second_one_is_not_enough() {
    let play = Play::new()
        .greet(0, 5001, SITE, "slow.example.org")
        .tick(7_000)
        .greet(700_000, 5002, SITE, "slow.example.org")
        .tick(707_000);
    assert!(play.1.is_empty());
}

#[test]
fn an_answer_in_time_ends_the_attempt() {
    for answer in [&b"\x16server"[..], b"\x15alert"] {
        let mut play = Play::new();
        for port in [5001, 5002] {
            play = play
                .greet(0, port, SITE, "works.example.org")
                .see(5_000, packet(SITE, &me(port), ACK, 1, answer));
        }
        assert!(play.tick(30_000).1.is_empty());
    }
}

#[test]
fn a_silent_address_gets_its_name_from_dns() {
    let play = Play::new()
        .dns(0, "gone.example.org", [93, 184, 215, 14])
        .alive(10)
        .syn(100, 5001, SITE)
        // The system repeats the SYN of the same connection.
        .syn(1_100, 5001, SITE)
        .syn(3_100, 5001, SITE)
        .tick(4_200);
    assert!(play.1.is_empty(), "one connection is one stall");
    let play = play.syn(5_000, 5002, SITE).tick(9_100);
    assert_eq!(play.1, ["gone.example.org"]);
}

#[test]
fn a_silent_address_without_a_name_is_left_alone() {
    let play = Play::new()
        .alive(0)
        .syn(100, 5001, SITE)
        .syn(100, 5002, SITE)
        .tick(9_000);
    assert!(play.1.is_empty());
}

#[test]
fn when_nobody_answers_the_network_is_at_fault() {
    let play = Play::new()
        .dns(0, "one.example.org", [93, 184, 215, 14])
        .syn(100, 5001, SITE)
        .syn(100, 5002, SITE)
        .tick(9_000)
        // The last sign of life was over a minute ago.
        .alive(10_000)
        .syn(80_000, 5003, SITE)
        .syn(80_000, 5004, SITE)
        .tick(90_000);
    assert!(play.1.is_empty());
}

#[test]
fn a_reset_after_the_name_counts_and_an_impatient_client_does_not() {
    let mut reset = Play::new();
    let mut impatient = Play::new();
    let mut patient = Play::new();
    for port in [5001, 5002] {
        let host = "cut.example.org";
        reset = reset
            .greet(0, port, SITE, host)
            .see(90, packet(SITE, &me(port), RST, 1, b""));
        impatient = impatient
            .greet(0, port, SITE, host)
            .see(900, packet(&me(port), SITE, FIN | ACK, 9, b""));
        patient = patient
            .greet(0, port, SITE, host)
            .see(3_000, packet(&me(port), SITE, RST, 9, b""));
    }
    assert_eq!(reset.1, ["cut.example.org"]);
    assert!(impatient.tick(30_000).1.is_empty());
    assert_eq!(patient.1, ["cut.example.org"]);
}

#[test]
fn a_long_greeting_is_put_together_from_its_packets() {
    let hello = client_hello(Some("long.example.org"), 1_700);
    let (first, second) = hello.split_at(1_448);
    let mut play = Play::new();
    for port in [5001, 5002] {
        play = play
            .open(0, port, SITE)
            .see(30, packet(&me(port), SITE, ACK, 1, first))
            // Sent again: it must not break the greeting.
            .see(31, packet(&me(port), SITE, ACK, 1, first))
            .see(32, packet(&me(port), SITE, PSH | ACK, 1_449, second));
    }
    assert_eq!(play.tick(7_000).1, ["long.example.org"]);
}

#[test]
fn home_and_slot_addresses_are_never_watched() {
    for site in [
        "10.77.0.20:443",
        "198.18.0.7:443",
        "203.0.113.1:443",
        "100.64.77.20:443",
    ] {
        let mut play = Play::new().alive(0);
        for port in [5001, 5002] {
            play = play.greet(0, port, site, "inside.example.org");
        }
        assert!(play.tick(9_000).1.is_empty(), "{site}");
    }
}
