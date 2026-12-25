//! Real local fixture transport. The executor receives only fixed synthetic
//! programs; production probe.sh and arbitrary caller programs are not
//! admitted by this module. The durable reserve precedes spawn, and only
//! the owned child's successful wait receipt can complete it.
use super::{Error, Fixture, ProbeLeaseStore, Result};
use crate::probe_runner_owner::{
    LeaseState, LogRing, ProbeRequest, ProcessIdentity, MAX_LINE_BYTES,
};
use std::{
    fs,
    io::{self, Read},
    os::unix::process::ExitStatusExt,
    process::{Command, Stdio},
    sync::Mutex,
    thread,
};

#[derive(Debug, Clone, Copy)]
pub enum FixtureScenario {
    Mixed,
    Hold,
    Flood,
    LongLine,
    SpawnFailure,
}
pub struct RunReceipt {
    pub state: LeaseState,
    pub exit_code: i32,
    pub logs: LogRing,
}
fn fixture_command(scenario: FixtureScenario, request: ProbeRequest) -> Command {
    let script = match scenario {
        FixtureScenario::Mixed => {
            r#"printf '%s %s\n' "$1" "$2"; printf '\033[31mfixture stderr\033[0m\n' >&2; exit 7"#
        }
        FixtureScenario::Hold => r#"printf '%s %s\n' "$1" "$2"; /bin/sleep 1; printf 'done\n'"#,
        FixtureScenario::Flood => {
            r#"i=0; while [ "$i" -lt 700 ]; do printf 'out-%s\n' "$i"; printf 'err-%s\n' "$i" >&2; i=$((i+1)); done"#
        }
        FixtureScenario::LongLine => {
            r#"i=0; while [ "$i" -lt 2048 ]; do printf '%s' '01234567890123456789012345678901'; i=$((i+1)); done; printf '\n'"#
        }
        FixtureScenario::SpawnFailure => return Command::new("/nonexistent/bezvpn-probe-fixture"),
    };
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", script, "fixture"])
        .args(request.arguments());
    command
}
fn process_identity(pid: u32) -> Result<ProcessIdentity> {
    // Only the child created by this invocation is read.
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| Error::Transport)?;
    let boot =
        fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| Error::Transport)?;
    Ok(ProcessIdentity::from_proc_stat(pid, &stat, boot.trim())?)
}
fn strip_sgr(line: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(line.len());
    let mut i = 0;
    while i < line.len() {
        if line.get(i..i + 2) == Some(b"\x1b[") {
            let mut j = i + 2;
            while line
                .get(j)
                .is_some_and(|byte| byte.is_ascii_digit() || *byte == b';')
            {
                j += 1
            }
            if line.get(j) == Some(&b'm') {
                i = j + 1;
                continue;
            }
        }
        output.push(line[i]);
        i += 1;
    }
    output
}
fn emit(logs: &Mutex<LogRing>, bytes: &[u8], truncated: bool, stdout: bool) -> io::Result<()> {
    let text = if stdout {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        String::from_utf8_lossy(&strip_sgr(bytes)).into_owned()
    };
    if text.trim().is_empty() && !truncated {
        return Ok(());
    }
    let text = if stdout {
        format!("[OUT] {text}")
    } else {
        text
    };
    logs.lock()
        .map_err(|_| io::Error::other("log state unavailable"))?
        .push_bounded(text, truncated)
        .map_err(|_| io::Error::other("log cursor exhausted"))
}
fn drain(mut pipe: impl Read, logs: &Mutex<LogRing>, stdout: bool) -> io::Result<()> {
    let mut buffer = [0u8; 8192];
    let mut line = Vec::with_capacity(MAX_LINE_BYTES);
    let mut truncated = false;
    loop {
        let n = pipe.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        for byte in &buffer[..n] {
            if *byte == b'\n' {
                emit(logs, &line, truncated, stdout)?;
                line.clear();
                truncated = false;
            } else if line.len() < MAX_LINE_BYTES {
                line.push(*byte)
            } else {
                truncated = true
            }
        }
    }
    if !line.is_empty() || truncated {
        emit(logs, &line, truncated, stdout)?
    }
    Ok(())
}
impl Fixture {
    pub fn execute(
        &self,
        lease: u64,
        request: ProbeRequest,
        scenario: FixtureScenario,
    ) -> Result<RunReceipt> {
        self.prepare(lease, request)?;
        let logs = Mutex::new(LogRing::default());
        let (state, exit_code) = self.execute_prepared(lease, request, scenario, &logs, |_| {})?;
        Ok(RunReceipt {
            state,
            exit_code,
            logs: logs.into_inner().map_err(|_| Error::Transport)?,
        })
    }

    pub(crate) fn execute_prepared(
        &self,
        lease: u64,
        request: ProbeRequest,
        scenario: FixtureScenario,
        logs: &Mutex<LogRing>,
        started: impl FnOnce(u32),
    ) -> Result<(LeaseState, i32)> {
        execute_for_store(self, lease, request, scenario, logs, started)
    }
}
pub(crate) fn execute_for_store(
    store: &dyn ProbeLeaseStore,
    lease: u64,
    request: ProbeRequest,
    scenario: FixtureScenario,
    logs: &Mutex<LogRing>,
    started: impl FnOnce(u32),
) -> Result<(LeaseState, i32)> {
    let mut child = fixture_command(scenario, request)
        .current_dir(store.path())
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Error::Transport)?;
    let out = child.stdout.take().ok_or(Error::Transport)?;
    let err = child.stderr.take().ok_or(Error::Transport)?;
    let (identity, admission, wait, streams) = thread::scope(|scope| {
        let stdout = scope.spawn(|| drain(out, logs, true));
        let stderr = scope.spawn(|| drain(err, logs, false));
        let identity = process_identity(child.id());
        let admission = identity
            .as_ref()
            .map_err(|error| *error)
            .and_then(|identity| store.record_spawn(lease, identity.clone()));
        if admission.is_ok() {
            started(child.id());
        }
        // The owned local child is always reaped even if recording its
        // identity failed. Never manufacture a terminal durable receipt.
        let wait = child.wait();
        let streams = (stdout.join(), stderr.join());
        (identity, admission, wait, streams)
    });
    let identity = identity?;
    admission?;
    let wait = wait.map_err(|_| Error::Transport)?;
    if !matches!(streams, (Ok(Ok(())), Ok(Ok(())))) {
        return Err(Error::Transport);
    }
    let code = wait
        .code()
        .or_else(|| wait.signal().map(|signal| -signal))
        .ok_or(Error::Transport)?;
    logs.lock()
        .map_err(|_| Error::Transport)?
        .push(format!("[DONE] Probe process exited with code {code}"))?;
    let state = store.record_exit(lease, &identity, code)?;
    Ok((state, code))
}
