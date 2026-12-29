//! Which name servers of this network never answer.
//!
//! Networks often name two, and one of them may be dead. The carrier asks them
//! one after another, also when the first has said that a server has no IPv6, so
//! a dead one would cost four seconds at every connection to that server.
use super::system;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

/// How long the first answer may take, and how much later the others.
const PATIENCE: Duration = Duration::from_millis(1000);
const GRACE: Duration = Duration::from_millis(300);
const QUESTION: u16 = 0x6265;

/// Pure: an ordinary question for the IPv4 address of a name.
fn question(name: &str) -> Vec<u8> {
    let words = name
        .split('.')
        .filter(|word| (1..=63).contains(&word.len()));
    QUESTION
        .to_be_bytes()
        .into_iter()
        .chain([1, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .chain(words.flat_map(|word| [&[word.len() as u8], word.as_bytes()].concat()))
        .chain([0, 0, 1, 0, 1])
        .collect()
}
/// Pure: a refusal is an answer as well.
fn is_answer(words: &[u8]) -> bool {
    words.len() >= 12 && words[..2] == QUESTION.to_be_bytes() && words[2] & 0x80 != 0
}
fn ask(resolver: IpAddr, port: u16, question: &[u8]) -> std::io::Result<UdpSocket> {
    let anywhere: IpAddr = match resolver {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((anywhere, 0))?;
    system::lead_past(&socket)?;
    socket.connect((resolver, port))?;
    socket.set_nonblocking(true)?;
    socket.send(question)?;
    Ok(socket)
}
/// Those who say nothing while another one answers. When nobody does, the
/// network itself is still asleep, and that says nothing about anybody.
pub(super) fn silent(resolvers: &BTreeSet<IpAddr>, name: &str) -> BTreeSet<IpAddr> {
    silent_at(resolvers, 53, name)
}
fn silent_at(resolvers: &BTreeSet<IpAddr>, port: u16, name: &str) -> BTreeSet<IpAddr> {
    if resolvers.len() < 2 {
        return BTreeSet::new();
    }
    let question = question(name);
    let mut waiting = resolvers
        .iter()
        .map(|resolver| (*resolver, ask(*resolver, port, &question).ok()))
        .collect::<Vec<_>>();
    let mut deadline = Instant::now() + PATIENCE;
    loop {
        waiting.retain(|(_, socket)| {
            let mut words = [0; 512];
            !socket
                .as_ref()
                .and_then(|socket| socket.recv(&mut words).ok())
                .is_some_and(|length| is_answer(&words[..length]))
        });
        let answered = waiting.len() < resolvers.len();
        if answered {
            deadline = deadline.min(Instant::now() + GRACE);
        }
        if waiting.is_empty() || Instant::now() >= deadline {
            let silent = waiting.into_iter().map(|(resolver, _)| resolver);
            return if answered {
                silent.collect()
            } else {
                BTreeSet::new()
            };
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: a dead name server of the network does not hold every connection.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_silent_one_beside_an_answering_one_is_left_out() {
        let [alive, dead]: [IpAddr; 2] =
            ["127.0.0.1", "127.0.0.2"].map(|address| address.parse().unwrap());
        let server = UdpSocket::bind((alive, 0)).unwrap();
        let port = server.local_addr().unwrap().port();
        assert!(silent_at(&[dead].into(), port, "a.example").is_empty());
        assert!(silent_at(&[dead, "127.0.0.3".parse().unwrap()].into(), port, "a").is_empty());
        let answering = thread::spawn(move || {
            let mut words = [0; 512];
            let (length, from) = server.recv_from(&mut words).unwrap();
            assert_eq!(words[12..length - 4], *b"\x01a\x07example\0");
            words[2] |= 0x80;
            server.send_to(&words[..length], from).unwrap();
        });
        assert_eq!(
            silent_at(&[alive, dead].into(), port, "a.example"),
            [dead].into()
        );
        answering.join().unwrap();
    }
}
