//! Unix persistence for an exclusive guarded-start episode.
//! Never truncates or rewrites history; malformed/torn journals block activation.
use bez_domain::guarded_start::{replay, Event, State};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const MAX_BYTES: u64 = 256 * 1024;

pub struct TrialJournal(File);

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl TrialJournal {
    /// Each episode has its own existing owner-private directory. The open file
    /// lock spans replay and activation by the single caller, not only writes.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let uid = unsafe { libc::geteuid() };
        let parent = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir)?;
        let meta = parent.metadata()?;
        if meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return Err(invalid("guarded-start directory must be owner-private"));
        }
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                b"attempts.jsonl\0".as_ptr().cast(),
                libc::O_RDWR
                    | libc::O_APPEND
                    | libc::O_CREAT
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
            return Err(invalid(
                "guarded-start journal must be a private regular file",
            ));
        }
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        parent.sync_all()?;
        Ok(Self(file))
    }

    fn events(&mut self) -> io::Result<(Vec<Event>, usize)> {
        self.0.rewind()?;
        let mut bytes = Vec::new();
        (&mut self.0).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES || (!bytes.is_empty() && !bytes.ends_with(b"\n")) {
            return Err(invalid("oversize or incomplete guarded-start journal"));
        }
        let events = bytes
            .strip_suffix(b"\n")
            .into_iter()
            .flat_map(|rows| rows.split(|b| *b == b'\n'))
            .map(|line| {
                serde_json::from_slice(line).map_err(|_| invalid("invalid guarded-start event"))
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok((events, bytes.len()))
    }

    pub fn state(&mut self) -> io::Result<State> {
        replay(&self.events()?.0).map_err(|_| invalid("invalid guarded-start history"))
    }

    /// Returns only after the record is durable, before the caller may activate.
    pub fn append(&mut self, event: Event) -> io::Result<State> {
        let (mut events, len) = self.events()?;
        let mut row = serde_json::to_vec(&event)?;
        row.push(b'\n');
        if (len + row.len()) as u64 > MAX_BYTES {
            return Err(invalid("guarded-start journal is full"));
        }
        events.push(event);
        let state = replay(&events).map_err(|_| invalid("invalid guarded-start history"))?;
        self.0.write_all(&row)?;
        self.0.sync_data()?;
        Ok(state)
    }
}

// A parallel subprocess fixture can inherit this process's open file
// description during fork. O_CLOEXEC closes the descriptor only at exec, so
// even after dropping our journal, its flock can briefly remain held. Keep
// that unrelated process-launch fixture out of the journal lifecycle tests.
#[cfg(test)]
pub(crate) static TEST_JOURNAL_FORK_GATE: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use bez_domain::guarded_start::{
        decide, Candidate, Connection, Decision, Network, Observation, Routing,
    };
    use bez_domain::NetworkKind;
    use std::fs::{self, DirBuilder};
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn fixture(action: impl FnOnce(&Path)) {
        let _fork_gate = TEST_JOURNAL_FORK_GATE.blocking_lock();
        let dir = std::env::temp_dir().join(format!(
            "bez-guarded-start-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        action(&dir);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn exclusive_append_and_restart_preserve_first_attempt_and_prefix() {
        fixture(|dir| {
            let path = dir.join("attempts.jsonl");
            let mut j = TrialJournal::open(dir).unwrap();
            assert!(TrialJournal::open(dir).is_err());
            j.append(Event::OffVerified { at_ms: 0 }).unwrap();
            let prefix = fs::read(&path).unwrap();
            let net = Network {
                kind: NetworkKind::Wifi,
                fingerprint: "a".repeat(64),
            };
            let a = Candidate {
                routing: Routing::Smart,
                connection: Connection::Vpn,
                tunnel: "xray_tun".into(),
                exit_id: "edge_1".into(),
            };
            j.append(Event::Started {
                at_ms: 3,
                network: net.clone(),
                candidate: a.clone(),
            })
            .unwrap();
            assert!(fs::read(&path).unwrap().starts_with(&prefix));
            drop(j);
            let mut j = TrialJournal::open(dir).unwrap();
            let Decision::ShutDown {
                record: Some(failed),
            } = decide(
                &j.state().unwrap(),
                &[a.clone()],
                Some(&net),
                5,
                Observation::Restarted,
            )
            .unwrap()
            else {
                panic!()
            };
            j.append(failed).unwrap();
            j.append(Event::OffVerified { at_ms: 6 }).unwrap();
            assert_eq!(
                decide(&j.state().unwrap(), &[a], Some(&net), 7, Observation::Tick).unwrap(),
                Decision::Exhausted
            );
        });
    }

    #[test]
    fn torn_tail_is_not_truncated_or_repaired_by_a_new_attempt() {
        fixture(|dir| {
            let path = dir.join("attempts.jsonl");
            let mut j = TrialJournal::open(dir).unwrap();
            j.append(Event::OffVerified { at_ms: 0 }).unwrap();
            drop(j);
            let mut other = OpenOptions::new().append(true).open(&path).unwrap();
            other.write_all(b"{\"event\":").unwrap();
            drop(other);
            let before = fs::read(&path).unwrap();
            let mut j = TrialJournal::open(dir).unwrap();
            assert!(j.state().is_err());
            assert!(j.append(Event::OffVerified { at_ms: 2 }).is_err());
            assert_eq!(fs::read(&path).unwrap(), before);
        });
    }
}
