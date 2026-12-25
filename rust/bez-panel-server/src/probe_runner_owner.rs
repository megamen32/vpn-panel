//! Pure state machine for the eventual native probe runner owner. IO must
//! atomically persist each transition before the corresponding effect.
//!
//! Absent or prepared state is never "idle". This is intentional: a crash
//! between process spawn and receipt must not replay a possibly active job.
use std::collections::VecDeque;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    InvalidNode,
    InvalidEngine,
    InvalidIdentity,
    ReconcileRequired,
    AlreadyRunning,
    StaleReceipt,
    CounterExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Node {
    Server100,
    Mac,
    Server44,
    Server88,
    Auto,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Engine {
    Xray,
    Singbox,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeRequest {
    node: Node,
    engine: Engine,
}

impl ProbeRequest {
    pub fn from_query(node: Option<&str>, engine: Option<&str>) -> Result<Self, ProbeError> {
        let node = match node.unwrap_or_default() {
            "" | "server-100" => Node::Server100,
            "mac" => Node::Mac,
            "server-44" => Node::Server44,
            "server-88" => Node::Server88,
            "auto" => Node::Auto,
            _ => return Err(ProbeError::InvalidNode),
        };
        let engine = match engine.unwrap_or_default() {
            "" | "xray" => Engine::Xray,
            "singbox" => Engine::Singbox,
            "both" => Engine::Both,
            _ => return Err(ProbeError::InvalidEngine),
        };
        Ok(Self { node, engine })
    }
    pub fn arguments(self) -> [&'static str; 2] {
        [
            match self.node {
                Node::Server100 => "--node=server-100",
                Node::Mac => "--node=mac",
                Node::Server44 => "--node=server-44",
                Node::Server88 => "--node=server-88",
                Node::Auto => "--node=auto",
            },
            match self.engine {
                Engine::Xray => "--engine=xray",
                Engine::Singbox => "--engine=singbox",
                Engine::Both => "--engine=both",
            },
        ]
    }
}

/// A PID alone cannot identify the child after reboot or PID reuse. This is
/// evidence supplied by an authenticated process owner, never a kill target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pid: u32,
    start_ticks: u64,
    boot_id: String,
}
impl ProcessIdentity {
    pub fn new(pid: u32, start_ticks: u64, boot_id: &str) -> Result<Self, ProbeError> {
        if pid == 0
            || start_ticks == 0
            || boot_id.is_empty()
            || boot_id.len() > 128
            || !boot_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ProbeError::InvalidIdentity);
        }
        Ok(Self {
            pid,
            start_ticks,
            boot_id: boot_id.into(),
        })
    }
    pub fn pid(&self) -> u32 {
        self.pid
    }
    /// Parse Linux proc stat for an already-known, owner-admitted child.
    /// comm may contain spaces and closing parentheses, so only the last
    /// close parenthesis marks the beginning of fields 3..N.
    pub fn from_proc_stat(
        expected_pid: u32,
        stat: &str,
        boot_id: &str,
    ) -> Result<Self, ProbeError> {
        let (pid, tail) = stat.split_once(" (").ok_or(ProbeError::InvalidIdentity)?;
        if pid.parse::<u32>().ok() != Some(expected_pid) {
            return Err(ProbeError::InvalidIdentity);
        }
        let (_, fields) = tail.rsplit_once(") ").ok_or(ProbeError::InvalidIdentity)?;
        let start = fields
            .split_ascii_whitespace()
            .nth(19)
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or(ProbeError::InvalidIdentity)?;
        Self::new(expected_pid, start, boot_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseState {
    /// Must be initialized by the proven quiescent ownership handoff, never
    /// substituted when the durable state file is missing or malformed.
    Idle,
    Prepared {
        lease: u64,
        request: ProbeRequest,
    },
    Running {
        lease: u64,
        request: ProbeRequest,
        process: ProcessIdentity,
    },
    Completed {
        lease: u64,
        process: ProcessIdentity,
        exit_code: i32,
    },
}

pub fn can_start(state: Option<&LeaseState>) -> Result<(), ProbeError> {
    match state {
        Some(LeaseState::Idle | LeaseState::Completed { .. }) => Ok(()),
        Some(LeaseState::Running { .. }) => Err(ProbeError::AlreadyRunning),
        Some(LeaseState::Prepared { .. }) | None => Err(ProbeError::ReconcileRequired),
    }
}
pub fn prepare(
    state: &LeaseState,
    lease: u64,
    request: ProbeRequest,
) -> Result<LeaseState, ProbeError> {
    can_start(Some(state))?;
    if lease == 0 || matches!(state,LeaseState::Completed{lease:previous,..} if lease<=*previous) {
        return Err(ProbeError::StaleReceipt);
    }
    Ok(LeaseState::Prepared { lease, request })
}
pub fn record_spawn(
    state: &LeaseState,
    lease: u64,
    process: ProcessIdentity,
) -> Result<LeaseState, ProbeError> {
    match state {
        LeaseState::Prepared {
            lease: expected,
            request,
        } if *expected == lease => Ok(LeaseState::Running {
            lease,
            request: *request,
            process,
        }),
        _ => Err(ProbeError::StaleReceipt),
    }
}
pub fn record_exit(
    state: &LeaseState,
    lease: u64,
    process: &ProcessIdentity,
    exit_code: i32,
) -> Result<LeaseState, ProbeError> {
    match state {
        LeaseState::Running {
            lease: expected,
            process: identity,
            ..
        } if *expected == lease && identity == process => Ok(LeaseState::Completed {
            lease,
            process: process.clone(),
            exit_code,
        }),
        _ => Err(ProbeError::StaleReceipt),
    }
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Observation {
    Idle,
    Running,
    ReconcileRequired,
}
pub fn observe(state: &LeaseState, observed: Option<&ProcessIdentity>) -> Observation {
    match state {
        LeaseState::Idle | LeaseState::Completed { .. } if observed.is_none() => Observation::Idle,
        LeaseState::Running { process, .. } if observed == Some(process) => Observation::Running,
        _ => Observation::ReconcileRequired,
    }
}

const MAX_LOGS: usize = 500;
pub(crate) const MAX_LINE_BYTES: usize = 4096;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub sequence: u64,
    pub text: String,
    pub truncated: bool,
}
#[derive(Debug, Default)]
pub struct LogRing {
    next_sequence: u64,
    lines: VecDeque<LogLine>,
}
pub struct LogSlice<'a> {
    pub dropped: u64,
    pub lines: Vec<&'a LogLine>,
    pub next_cursor: u64,
}
impl LogRing {
    pub fn len(&self) -> usize {
        self.lines.len()
    }
    pub fn push(&mut self, text: String) -> Result<(), ProbeError> {
        self.push_bounded(text, false)
    }
    pub(crate) fn push_bounded(
        &mut self,
        mut text: String,
        already_truncated: bool,
    ) -> Result<(), ProbeError> {
        let next = self
            .next_sequence
            .checked_add(1)
            .ok_or(ProbeError::CounterExhausted)?;
        let truncated = already_truncated || text.len() > MAX_LINE_BYTES;
        if text.len() > MAX_LINE_BYTES {
            let mut end = MAX_LINE_BYTES;
            while !text.is_char_boundary(end) {
                end -= 1
            }
            text.truncate(end);
        }
        if self.lines.len() == MAX_LOGS {
            self.lines.pop_front();
        }
        self.lines.push_back(LogLine {
            sequence: self.next_sequence,
            text,
            truncated,
        });
        self.next_sequence = next;
        Ok(())
    }
    pub fn since(&self, cursor: u64) -> LogSlice<'_> {
        let oldest = self
            .lines
            .front()
            .map_or(self.next_sequence, |line| line.sequence);
        LogSlice {
            dropped: oldest.saturating_sub(cursor),
            lines: self
                .lines
                .iter()
                .filter(|line| line.sequence >= cursor)
                .collect(),
            next_cursor: self.next_sequence,
        }
    }
}

impl LeaseState {
    /// Compact versioned durable record. Every field has one canonical
    /// representation; unrecognized, partial or noncanonical bytes require
    /// reconciliation instead of falling back to idle.
    pub fn encode(&self) -> String {
        match self {
            Self::Idle => "1|idle".into(),
            Self::Prepared { lease, request } => {
                let [node, engine] = request.arguments();
                format!("1|prepared|{lease}|{}|{}", &node[7..], &engine[9..])
            }
            Self::Running {
                lease,
                request,
                process,
            } => {
                let [node, engine] = request.arguments();
                format!(
                    "1|running|{lease}|{}|{}|{}|{}|{}",
                    &node[7..],
                    &engine[9..],
                    process.pid,
                    process.start_ticks,
                    process.boot_id
                )
            }
            Self::Completed {
                lease,
                process,
                exit_code,
            } => format!(
                "1|complete|{lease}|{}|{}|{}|{exit_code}",
                process.pid, process.start_ticks, process.boot_id
            ),
        }
    }

    pub fn decode(input: &str) -> Result<Self, ProbeError> {
        fn lease(raw: &str) -> Option<u64> {
            raw.parse::<u64>().ok().filter(|value| *value > 0)
        }
        fn identity(pid: &str, start: &str, boot: &str) -> Option<ProcessIdentity> {
            ProcessIdentity::new(pid.parse().ok()?, start.parse().ok()?, boot).ok()
        }
        let parse = (|| {
            if input.len() > 512 {
                return None;
            }
            let fields = input.split('|').collect::<Vec<_>>();
            Some(match fields.as_slice() {
                ["1", "idle"] => Self::Idle,
                ["1", "prepared", l, node, engine] => Self::Prepared {
                    lease: lease(l)?,
                    request: ProbeRequest::from_query(Some(node), Some(engine)).ok()?,
                },
                ["1", "running", l, node, engine, pid, start, boot] => Self::Running {
                    lease: lease(l)?,
                    request: ProbeRequest::from_query(Some(node), Some(engine)).ok()?,
                    process: identity(pid, start, boot)?,
                },
                ["1", "complete", l, pid, start, boot, code] => Self::Completed {
                    lease: lease(l)?,
                    process: identity(pid, start, boot)?,
                    exit_code: code.parse().ok()?,
                },
                _ => return None,
            })
        })();
        parse
            .filter(|state| state.encode() == input)
            .ok_or(ProbeError::ReconcileRequired)
    }
}
