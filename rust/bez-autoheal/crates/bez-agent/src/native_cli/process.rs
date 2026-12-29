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
    #[cfg(target_os = "android")]
    let (program, args) = &android::command(program, args)?;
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
    said(run(program, args, input, seconds)?)
}
/// What a site answers to `curl`, or why it does not.
pub(super) fn asked(args: &[&str], input: Option<&[u8]>, seconds: u64) -> Result<String> {
    said(curl(args, input, seconds, lost_on_the_way)?)
}
pub(super) fn said(r: ProcessResult) -> Result<String> {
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
/// curl's answers for a connection that was not made or broke before the end.
/// On some networks, above all between countries, this happens to every third
/// one, and the next one works.
pub(crate) fn lost_on_the_way(status: i32) -> bool {
    never_arrived(status) || matches!(status, 16 | 18 | 28 | 52 | 55 | 56 | 92)
}
/// The part of them where the site has certainly not seen the question.
pub(super) fn never_arrived(status: i32) -> bool {
    matches!(status, 6 | 7 | 35)
}
pub(crate) const TRIES: u32 = 3;
pub(crate) const BREATH: Duration = Duration::from_millis(500);
/// Less is not enough for one more connection.
const LEAST: Duration = Duration::from_secs(4);

/// Asks a site with curl. A lost connection is made again, but within the same
/// limit: a person never waits longer than for one long answer.
pub(crate) fn curl(
    args: &[&str],
    input: Option<&[u8]>,
    seconds: u64,
    again: impl Fn(i32) -> bool,
) -> Result<ProcessResult> {
    let until = Instant::now() + Duration::from_secs(seconds);
    let mut tries = 1;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        // curl takes the last limit it is given, and explains itself better
        // than a program that was stopped.
        let limit = left.as_secs().saturating_sub(1).max(1).to_string();
        let shorter: &[&str] = if tries > 1 {
            &["--max-time", &limit]
        } else {
            &[]
        };
        let answer = run_with_timeout(
            Path::new("/usr/bin/curl"),
            &[args, shorter].concat(),
            input,
            left,
        )?;
        let left = until.saturating_duration_since(Instant::now());
        if tries == TRIES || !again(answer.status) || left < LEAST {
            return Ok(answer);
        }
        std::thread::sleep(BREATH);
        tries += 1;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A site that drops the first connections after it has read the question.
    /// Gives its address and, at the end, how many connections there were.
    fn site(dropped: usize, until: usize) -> (String, std::thread::JoinHandle<usize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}/", listener.local_addr().unwrap());
        let served = std::thread::spawn(move || {
            for number in 0..until {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0; 4096]).unwrap();
                if number >= dropped {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nhere")
                        .unwrap();
                }
            }
            until
        });
        (address, served)
    }
    fn words(address: &str) -> Vec<&str> {
        vec![
            "-q",
            "--silent",
            "--show-error",
            "--noproxy",
            "*",
            "--max-time",
            "5",
            address,
        ]
    }

    #[test]
    fn a_lost_connection_is_made_again() {
        let (address, served) = site(2, 3);
        assert_eq!(asked(&words(&address), None, 10).unwrap(), "here");
        assert_eq!(served.join().unwrap(), 3);
    }

    #[test]
    fn it_stops_after_the_last_try() {
        let (address, served) = site(TRIES as usize, TRIES as usize);
        let error = asked(&words(&address), None, 10).unwrap_err().to_string();
        assert!(error.contains("native operation failed (5"), "{error}");
        assert_eq!(served.join().unwrap(), TRIES as usize);
    }

    #[test]
    fn what_the_site_may_have_seen_is_not_sent_again() {
        let (address, served) = site(1, 1);
        let answer = curl(&words(&address), None, 10, never_arrived).unwrap();
        assert!(lost_on_the_way(answer.status) && !never_arrived(answer.status));
        assert_eq!(served.join().unwrap(), 1);
    }

    #[test]
    fn an_answer_is_an_answer() {
        // A refusal, a wrong certificate, too large, no rest of the file.
        for status in [0, 22, 60, 63, 33] {
            assert!(!lost_on_the_way(status), "{status}");
        }
    }
}
