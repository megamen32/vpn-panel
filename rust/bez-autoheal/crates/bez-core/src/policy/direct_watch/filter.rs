//! The program that the kernel runs on every packet (classic BPF).
//!
//! It lets through only the beginning and the end of HTTPS connections and
//! the answers of DNS, so a download costs one short run per packet and no
//! copying. Written as steps with names of places instead of tcpdump, whose
//! library is not a part of this program.
use super::{Link, SMART_DNS_PORT};

/// The layout of `struct bpf_insn`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub code: u16,
    pub yes: u8,
    pub no: u8,
    pub value: u32,
}

/// Bytes copied from one packet: a ClientHello with a post-quantum key is
/// about 1800 bytes and the network card may get it in one piece.
pub const SNAP: u32 = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Next,
    Six,
    Transport,
    Outgoing,
    Incoming,
    Data,
    Dns,
    Accept,
    Drop,
}
enum Step {
    Mark(Place),
    Do(u16, u32),
    If(u16, u32, Place, Place),
}

const LOAD_WORD: u16 = 0x20;
const LOAD_HALF: u16 = 0x28;
const LOAD_BYTE: u16 = 0x30;
const LOAD_HALF_X: u16 = 0x48;
const LOAD_BYTE_X: u16 = 0x50;
const LOAD_SAVED: u16 = 0x60;
const X_IS: u16 = 0x01;
const X_IP_HEADER: u16 = 0xb1;
const SAVE: u16 = 0x02;
const AND: u16 = 0x54;
const ADD: u16 = 0x04;
const ADD_X: u16 = 0x0c;
const SUBTRACT_X: u16 = 0x1c;
const SHIFT_RIGHT: u16 = 0x74;
const A_TO_X: u16 = 0x07;
const EQUAL: u16 = 0x15;
const ANY_BIT: u16 = 0x45;
const RETURN: u16 = 0x06;
/// Cells of the little memory of the program.
const TOTAL: u32 = 0;
const PUSHED: u32 = 1;

fn steps(link: Link) -> Vec<Step> {
    use Place::*;
    use Step::*;
    let ip = link.header() as u32;
    let (family, four, six) = match link {
        Link::Ethernet => (Do(LOAD_HALF, 12), 0x0800, 0x86dd),
        // The family is in the order of this computer, the load is not.
        Link::Loopback => (Do(LOAD_WORD, 0), 2 << 24, 30 << 24),
    };
    vec![
        family,
        If(EQUAL, six, Six, Next),
        If(EQUAL, four, Next, Drop),
        Do(LOAD_HALF, ip + 6),
        If(ANY_BIT, 0x1fff, Drop, Next),
        Do(LOAD_HALF, ip + 2),
        Do(SAVE, TOTAL),
        Do(LOAD_BYTE, ip + 9),
        Do(X_IP_HEADER, ip),
        If(EQUAL, 6, Transport, Next),
        If(EQUAL, 17, Dns, Drop),
        Mark(Six),
        Do(LOAD_HALF, ip + 4),
        Do(ADD, 40),
        Do(SAVE, TOTAL),
        Do(X_IS, 40),
        Do(LOAD_BYTE, ip + 6),
        If(EQUAL, 6, Transport, Next),
        If(EQUAL, 17, Dns, Drop),
        Mark(Dns),
        Do(LOAD_HALF_X, ip),
        If(EQUAL, 53, Accept, Next),
        If(EQUAL, u32::from(SMART_DNS_PORT), Accept, Drop),
        Mark(Transport),
        Do(LOAD_HALF_X, ip + 2),
        If(EQUAL, 443, Outgoing, Next),
        Do(LOAD_HALF_X, ip),
        If(EQUAL, 443, Incoming, Drop),
        // The rest of a long ClientHello begins with any byte, but its last
        // packet is pushed; so are short requests, and there are few of them.
        Mark(Outgoing),
        Do(LOAD_BYTE_X, ip + 13),
        Do(AND, 8),
        Do(SAVE, PUSHED),
        Do(LOAD_BYTE_X, ip + 13),
        If(ANY_BIT, 7, Accept, Data),
        Mark(Incoming),
        Do(AND, 0),
        Do(SAVE, PUSHED),
        Do(LOAD_BYTE_X, ip + 13),
        If(ANY_BIT, 7, Accept, Data),
        // From here X is the length of both headers.
        Mark(Data),
        Do(LOAD_BYTE_X, ip + 12),
        Do(AND, 0xf0),
        Do(SHIFT_RIGHT, 2),
        Do(ADD_X, 0),
        Do(A_TO_X, 0),
        Do(LOAD_SAVED, TOTAL),
        Do(SUBTRACT_X, 0),
        If(EQUAL, 0, Drop, Next),
        Do(LOAD_SAVED, PUSHED),
        If(EQUAL, 0, Next, Accept),
        Do(LOAD_BYTE_X, ip),
        If(EQUAL, 0x16, Accept, Next),
        If(EQUAL, 0x15, Accept, Drop),
        Mark(Accept),
        Do(RETURN, SNAP),
        Mark(Drop),
        Do(RETURN, 0),
    ]
}

pub fn program(link: Link) -> Vec<Instruction> {
    let steps = steps(link);
    let number = |end: usize| {
        steps[..end]
            .iter()
            .filter(|step| !matches!(step, Step::Mark(_)))
            .count()
    };
    let far = |place: Place, here: usize| match place {
        Place::Next => 0,
        _ => steps
            .iter()
            .position(|step| matches!(step, Step::Mark(mark) if *mark == place))
            .map_or(0, |mark| (number(mark) - here - 1) as u8),
    };
    steps
        .iter()
        .enumerate()
        .filter_map(|(at, step)| {
            let (code, value, yes, no) = match *step {
                Step::Mark(_) => return None,
                Step::Do(code, value) => (code, value, 0, 0),
                Step::If(code, value, yes, no) => {
                    (code, value, far(yes, number(at)), far(no, number(at)))
                }
            };
            Some(Instruction {
                code,
                yes,
                no,
                value,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::packets::{samples::*, *};
    use super::*;

    /// The kernel, as far as this program needs it.
    fn run(program: &[Instruction], packet: &[u8]) -> u32 {
        let (mut a, mut x, mut saved, mut at) = (0u32, 0u32, [0u32; 16], 0usize);
        let load = |place: u32, size: usize| {
            packet
                .get(place as usize..place as usize + size)
                .map(|bytes| bytes.iter().fold(0u32, |sum, b| sum << 8 | u32::from(*b)))
        };
        loop {
            let Instruction {
                code,
                yes,
                no,
                value,
            } = program[at];
            at += 1;
            let loaded = match code {
                LOAD_WORD => load(value, 4),
                LOAD_HALF => load(value, 2),
                LOAD_BYTE => load(value, 1),
                LOAD_HALF_X => load(x + value, 2),
                LOAD_BYTE_X => load(x + value, 1),
                X_IP_HEADER => load(value, 1),
                _ => Some(0),
            };
            // Reading past the packet rejects it.
            let Some(loaded) = loaded else { return 0 };
            match code {
                LOAD_WORD | LOAD_HALF | LOAD_BYTE | LOAD_HALF_X | LOAD_BYTE_X => a = loaded,
                X_IP_HEADER => x = (loaded & 15) * 4,
                LOAD_SAVED => a = saved[value as usize],
                X_IS => x = value,
                SAVE => saved[value as usize] = a,
                AND => a &= value,
                ADD => a += value,
                ADD_X => a += x,
                SUBTRACT_X => a = a.wrapping_sub(x),
                SHIFT_RIGHT => a >>= value,
                A_TO_X => x = a,
                EQUAL => at += usize::from(if a == value { yes } else { no }),
                ANY_BIT => at += usize::from(if a & value != 0 { yes } else { no }),
                RETURN => return value,
                other => panic!("unknown step {other:#x}"),
            }
        }
    }

    #[test]
    fn only_the_edges_of_https_and_dns_answers_reach_the_program() {
        let (four, six) = (
            ["10.0.0.2:5000", "8.8.8.8:443"],
            ["[fd00::2]:5000", "[2001:db8::1]:443"],
        );
        for link in [Link::Ethernet, Link::Loopback] {
            let program = program(link);
            for [me, site] in [four, six] {
                let passes = |from: &str, to: &str, transport, data: &[u8]| {
                    run(&program, &frame(link, from, to, transport, data)) == SNAP
                };
                for (from, to, flags, data, wanted) in [
                    (me, site, SYN, &b""[..], true),
                    (site, me, SYN | ACK, b"", true),
                    (site, me, RST, b"", true),
                    (me, site, FIN | ACK, b"", true),
                    (me, site, ACK, b"\x16hello", true),
                    (me, site, PSH | ACK, b"rest of hello", true),
                    (site, me, ACK, b"\x16hello", true),
                    (site, me, ACK, b"\x15alert", true),
                    // A download and an upload stay in the kernel.
                    (site, me, PSH | ACK, b"\x17data", false),
                    (me, site, ACK, b"\x17data", false),
                    (me, site, ACK, b"", false),
                    (site, me, ACK, b"", false),
                ] {
                    assert_eq!(
                        passes(from, to, tcp(flags, 1), data),
                        wanted,
                        "{link:?} {from} {flags} {data:?}"
                    );
                }
                let other = site.replace(":443", ":80");
                assert!(!passes(me, &other, tcp(SYN, 1), b""));
                for (port, wanted) in [(":53", true), (":28153", true), (":5353", false)] {
                    let server = site.replace(":443", port);
                    assert_eq!(passes(&server, me, Transport::Udp, b"dns"), wanted);
                    assert!(!passes(me, &server, Transport::Udp, b"dns"));
                }
            }
        }
    }
}
