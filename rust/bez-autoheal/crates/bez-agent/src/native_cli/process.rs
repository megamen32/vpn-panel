//! Runs another program with a limit of time and takes what it says.
use super::*;

pub struct ProcessResult {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn run(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    seconds: u64,
) -> Result<ProcessResult> {
    run_with_timeout(program, args, input, Duration::from_secs(seconds))
}
#[cfg(windows)]
pub(super) fn run_with_timeout(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<ProcessResult> {
    process_capture::run(
        &windows::command_path(program)?,
        windows::command_arguments(program, args),
        input,
        timeout,
    )
}
#[cfg(not(windows))]
pub(super) fn run_with_timeout(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<ProcessResult> {
    run_with_timeout_guarded(program, args, input, timeout, || true)
}
#[cfg(not(windows))]
pub(super) fn run_with_timeout_guarded(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
    admitted: impl Fn() -> bool,
) -> Result<ProcessResult> {
    if !admitted() {
        return Err("native readback cancelled".into());
    }
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn()?;
    let capture = |mut stream: Box<dyn Read + Send>| {
        std::thread::spawn(move || -> io::Result<(Vec<u8>, bool)> {
            let mut bytes = Vec::new();
            let mut buf = [0u8; 8192];
            let mut overflow = false;
            loop {
                let n = stream.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let take = n.min((MAX_FILE as usize).saturating_sub(bytes.len()));
                bytes.extend_from_slice(&buf[..take]);
                overflow |= take < n;
            }
            Ok((bytes, overflow))
        })
    };
    let stdout = capture(Box::new(child.stdout.take().ok_or("missing stdout")?));
    let stderr = capture(Box::new(child.stderr.take().ok_or("missing stderr")?));
    let input_thread = if let Some(bytes) = input {
        let data = bytes.to_vec();
        let mut stdin = child.stdin.take().ok_or("missing stdin")?;
        Some(std::thread::spawn(move || stdin.write_all(&data)))
    } else {
        None
    };
    let deadline = Instant::now() + timeout;
    let mut cancelled = false;
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break Some(s);
        }
        cancelled = !admitted();
        if cancelled || Instant::now() >= deadline {
            #[cfg(unix)]
            unsafe {
                kill(-(child.id() as i32), 9);
            }
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // A child must not outlive its direct command and retain stdout pipes.
    #[cfg(unix)]
    unsafe {
        kill(-(child.id() as i32), 9);
    }
    if let Some(t) = input_thread {
        let _ = t.join();
    }
    let (out, out_large) = stdout.join().map_err(|_| "stdout reader failed")??;
    let (err, err_large) = stderr.join().map_err(|_| "stderr reader failed")??;
    let status = status.ok_or(if cancelled {
        "native readback cancelled"
    } else {
        "native operation timed out; inspect helper rollback receipt"
    })?;
    if out_large || err_large {
        return Err("native component exceeded output limit".into());
    }
    Ok(ProcessResult {
        status: status.code().unwrap_or(1),
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
    })
}
pub(super) fn checked(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    seconds: u64,
) -> Result<String> {
    let r = run(program, args, input, seconds)?;
    if r.status != 0 {
        return Err(format!(
            "native operation failed ({}): {}",
            r.status,
            r.stderr.chars().take(500).collect::<String>()
        )
        .into());
    }
    Ok(r.stdout)
}
