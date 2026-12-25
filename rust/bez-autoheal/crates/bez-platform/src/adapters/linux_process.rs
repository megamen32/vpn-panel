//! Reads processes and their local listeners straight from `/proc`, so the
//! client needs no `ps` or `ss` on the machine.
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub parent: u32,
    pub owner: u32,
    pub name: String,
}

/// `pid (name) state parent …`: the name may itself hold spaces and brackets.
fn parse_stat(text: &str) -> Option<(u32, String, u32)> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let pid = text[..open].trim().parse().ok()?;
    let mut rest = text.get(close + 1..)?.split_whitespace();
    let state = rest.next()?;
    let parent = rest.next()?.parse().ok()?;
    // A zombie has exited: it owns nothing any more.
    (!matches!(state, "Z" | "X")).then(|| (pid, text[open + 1..close].to_owned(), parent))
}

pub fn process(pid: u32) -> Option<Process> {
    use std::os::unix::fs::MetadataExt;
    let folder = PathBuf::from(format!("/proc/{pid}"));
    let (found, name, parent) = parse_stat(&fs::read_to_string(folder.join("stat")).ok()?)?;
    Some(Process {
        pid: (found == pid).then_some(pid)?,
        parent,
        owner: fs::metadata(&folder).ok()?.uid(),
        name,
    })
}

/// The program file a process runs. A file replaced by an update is reported
/// under the name it had.
pub fn executable(pid: u32) -> Option<PathBuf> {
    let path = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let text = path.to_str()?;
    Some(PathBuf::from(
        text.strip_suffix(" (deleted)").unwrap_or(text),
    ))
}

/// Socket numbers listening on this machine's own addresses, by port.
fn listeners(table: &str, port: u16) -> impl Iterator<Item = u64> + '_ {
    const LISTEN: &str = "0A";
    table.lines().skip(1).filter_map(move |line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let (_, local) = fields.get(1)?.rsplit_once(':')?;
        (u16::from_str_radix(local, 16).ok()? == port && *fields.get(3)? == LISTEN)
            .then(|| fields.get(9)?.parse().ok())
            .flatten()
    })
}

fn sockets(pid: u32) -> BTreeSet<u64> {
    fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            fs::read_link(entry.path())
                .ok()?
                .to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')?
                .parse()
                .ok()
        })
        .collect()
}

/// Whether every port is listened on by this very process.
pub fn tcp_listeners_owned(pid: u32, ports: &[u16]) -> bool {
    let tables = ["/proc/net/tcp", "/proc/net/tcp6"]
        .map(|path| fs::read_to_string(Path::new(path)).unwrap_or_default());
    let owned = sockets(pid);
    !ports.is_empty()
        && ports.iter().all(|port| {
            tables
                .iter()
                .any(|table| listeners(table, *port).any(|socket| owned.contains(&socket)))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::net::TcpListener;

    #[test]
    fn a_name_with_brackets_does_not_shift_the_fields() {
        assert_eq!(
            parse_stat("41 (a) b (c) S 40 41 41 0"),
            Some((41, "a) b (c".into(), 40))
        );
        assert_eq!(parse_stat("41 (xray) Z 40 41"), None);
        assert_eq!(parse_stat("garbage"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_process_is_found_with_its_own_listener() {
        let me = std::process::id();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let found = process(me).unwrap();
        assert_eq!(found.pid, me);
        assert!(found.parent > 0);
        assert_eq!(executable(me), std::env::current_exe().ok());
        assert!(tcp_listeners_owned(me, &[port]));
        assert!(!tcp_listeners_owned(found.parent, &[port]));
        assert!(!tcp_listeners_owned(me, &[]));
        drop(listener);
        assert!(!tcp_listeners_owned(me, &[port]));
    }

    #[test]
    fn only_a_listening_socket_on_the_port_counts() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:2A38 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 555 1\n   1: 0100007F:2A38 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 556 1\n";
        assert_eq!(listeners(table, 10808).collect::<Vec<_>>(), [555]);
        assert_eq!(listeners(table, 10809).count(), 0);
    }
}
