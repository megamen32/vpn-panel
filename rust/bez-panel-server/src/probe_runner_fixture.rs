//! Native durable lease transaction for freshly-created disposable fixtures.
//! This is not a production runner and it cannot open a caller-selected path,
//! execute a command, or assume a missing ledger is idle.
use crate::{
    pinned_small_state::{digest, FixtureDirectory, StateFile},
    probe_runner_owner::{self, LeaseState, ProbeError, ProbeRequest, ProcessIdentity},
};
use std::{fs::File, path::Path};
const STATE: StateFile = StateFile {
    name: c"probe.lease",
    pending: c".probe.lease.pending",
    limit: 512,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Store,
    Transport,
    Decision(ProbeError),
}
impl From<crate::pinned_small_state::Error> for Error {
    fn from(_: crate::pinned_small_state::Error) -> Self {
        Self::Store
    }
}
impl From<ProbeError> for Error {
    fn from(value: ProbeError) -> Self {
        Self::Decision(value)
    }
}
type Result<T> = std::result::Result<T, Error>;

pub(crate) trait ProbeLeaseStore: Send + Sync {
    fn path(&self) -> &Path;
    fn state(&self) -> Result<LeaseState>;
    fn prepare(&self, lease: u64, request: ProbeRequest) -> Result<LeaseState>;
    fn record_spawn(&self, lease: u64, process: ProcessIdentity) -> Result<LeaseState>;
    fn record_exit(&self, lease: u64, process: &ProcessIdentity, code: i32) -> Result<LeaseState>;
}

pub struct Fixture {
    directory: FixtureDirectory,
}
impl Fixture {
    pub fn new() -> Result<Self> {
        let directory = FixtureDirectory::new(
            b"/tmp/bezvpn-probe-owner-XXXXXX\0",
            &STATE,
            LeaseState::Idle.encode().as_bytes(),
        )?;
        Ok(Self { directory })
    }
    pub fn path(&self) -> &Path {
        self.directory.path()
    }
    fn read_locked(dir: &File) -> Result<(Vec<u8>, LeaseState)> {
        STATE.require_no_pending(dir)?;
        let raw = STATE.read(dir)?;
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::Decision(ProbeError::ReconcileRequired))?;
        let state = LeaseState::decode(text)?;
        Ok((raw, state))
    }
    pub fn state(&self) -> Result<LeaseState> {
        let dir = self.directory.lock()?;
        Self::read_locked(&dir).map(|(_, state)| state)
    }
    fn transition(
        &self,
        decide: impl FnOnce(&LeaseState) -> std::result::Result<LeaseState, ProbeError>,
    ) -> Result<LeaseState> {
        let dir = self.directory.lock()?;
        let (raw, before) = Self::read_locked(&dir)?;
        let after = decide(&before)?;
        STATE.replace(&dir, digest(&raw), after.encode().as_bytes())?;
        Ok(after)
    }
    pub fn prepare(&self, lease: u64, request: ProbeRequest) -> Result<LeaseState> {
        self.transition(|state| probe_runner_owner::prepare(state, lease, request))
    }
    pub fn record_spawn(&self, lease: u64, process: ProcessIdentity) -> Result<LeaseState> {
        self.transition(|state| probe_runner_owner::record_spawn(state, lease, process))
    }
    pub fn record_exit(
        &self,
        lease: u64,
        process: &ProcessIdentity,
        code: i32,
    ) -> Result<LeaseState> {
        self.transition(|state| probe_runner_owner::record_exit(state, lease, process, code))
    }
}

impl ProbeLeaseStore for Fixture {
    fn path(&self) -> &Path {
        Fixture::path(self)
    }
    fn state(&self) -> Result<LeaseState> {
        Fixture::state(self)
    }
    fn prepare(&self, lease: u64, request: ProbeRequest) -> Result<LeaseState> {
        Fixture::prepare(self, lease, request)
    }
    fn record_spawn(&self, lease: u64, process: ProcessIdentity) -> Result<LeaseState> {
        Fixture::record_spawn(self, lease, process)
    }
    fn record_exit(&self, lease: u64, process: &ProcessIdentity, code: i32) -> Result<LeaseState> {
        Fixture::record_exit(self, lease, process, code)
    }
}

#[path = "probe_runner_fixture/transport.rs"]
mod transport;
#[cfg(all(feature="native-login-runtime",feature="native-install-grants"))]
pub(crate) use transport::execute_for_store;
pub use transport::{FixtureScenario, RunReceipt};
