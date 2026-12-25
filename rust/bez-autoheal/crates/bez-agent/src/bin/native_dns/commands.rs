//! Other programs, never for longer than they were given.
use super::*;

pub(super) fn loaded(label: &str) -> Result<bool> {
    Ok(try_run(
        "/bin/launchctl",
        &["print", &service(label)],
        None,
        Duration::from_secs(3),
    )?
    .success)
}
pub(super) fn flush_dns() {
    let _ = try_run(
        "/usr/bin/dscacheutil",
        &["-flushcache"],
        None,
        Duration::from_secs(3),
    );
    let _ = try_run(
        "/usr/bin/killall",
        &["-HUP", "mDNSResponder"],
        None,
        Duration::from_secs(3),
    );
}
pub(super) fn remaining(deadline: Instant, cap: Duration) -> Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("Smart DNS health deadline exceeded".into());
    }
    Ok(left.min(cap))
}
pub(super) struct Output {
    pub(super) code: i32,
    pub(super) success: bool,
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
}
pub(super) fn try_run(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<Output> {
    try_run_guarded(program, args, input, timeout, None)
}
pub(super) fn try_run_guarded(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
    stop: Option<&Path>,
) -> Result<Output> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", "/var/root")
        .env("LC_ALL", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    let stdout = child.stdout.take().ok_or("Missing child stdout")?;
    let stderr = child.stderr.take().ok_or("Missing child stderr")?;
    let stdout_thread = thread::spawn(move || {
        let mut result = Vec::new();
        stdout
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut result)
            .map(|_| result)
    });
    let stderr_thread = thread::spawn(move || {
        let mut result = Vec::new();
        stderr
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut result)
            .map(|_| result)
    });
    if let Some(input) = input {
        let write = child
            .stdin
            .take()
            .ok_or("Missing child stdin")
            .and_then(|mut stdin| {
                stdin
                    .write_all(input)
                    .map_err(|_| "Cannot write child input")
            });
        if let Err(error) = write {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        let cancelled = stop.is_some_and(|path| {
            SIGNAL.load(Ordering::Relaxed) != 0
                || match fs::symlink_metadata(path) {
                    Ok(_) => true,
                    Err(error) => error.kind() != std::io::ErrorKind::NotFound,
                }
        });
        if cancelled {
            let _ = child.kill();
            let _ = child.wait();
            break Err("Smart DNS probe cancelled by STOP or signal".into());
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("{program}: timeout"));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(error.to_string());
            }
        }
    };
    let stdout = stdout_thread
        .join()
        .map_err(|_| "Child stdout reader failed")?
        .map_err(|e| e.to_string())?;
    let stderr = stderr_thread
        .join()
        .map_err(|_| "Child stderr reader failed")?
        .map_err(|e| e.to_string())?;
    let status = status?;
    if stdout.len() > MAX_BYTES || stderr.len() > MAX_BYTES {
        return Err("Privileged subprocess output exceeds size limit".into());
    }
    Ok(Output {
        code: status.code().unwrap_or(-1),
        success: status.success(),
        stdout,
        stderr,
    })
}
pub(super) fn run(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let output = try_run(program, args, input, timeout)?;
    if !output.success {
        return Err(format!(
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr)
                .trim()
                .chars()
                .take(1000)
                .collect::<String>()
        ));
    }
    Ok(output.stdout)
}
