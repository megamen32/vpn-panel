//! Windows process I/O with one deadline, including inherited pipe handles.
//! Detached desktop jobs remain alive; cancellation targets only our own I/O.
use super::{ProcessResult, Result, MAX_FILE};
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CancelIoEx(handle: *mut std::ffi::c_void, overlapped: *mut std::ffi::c_void) -> i32;
    fn CancelSynchronousIo(thread: *mut std::ffi::c_void) -> i32;
}

// The mutex fences cancellation against CloseHandle, including a writer which
// finishes before the child. Keeping a duplicate stdin handle open would delay
// EOF, while a naked handle could be recycled before the cancellation call.
#[derive(Clone)]
struct Cancellation(Arc<Mutex<Option<usize>>>);
impl Cancellation {
    fn cancel<T>(&self, worker: &JoinHandle<T>) {
        let handle = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(raw) = *handle {
            // Rust's parent pipe may use overlapped I/O. CancelIoEx covers it;
            // CancelSynchronousIo also covers synchronous implementations.
            unsafe {
                CancelIoEx(raw as *mut _, std::ptr::null_mut());
            }
        }
        unsafe {
            CancelSynchronousIo(worker.as_raw_handle());
        }
    }
}

struct CancelPipe<T> {
    inner: Option<T>,
    cancellation: Cancellation,
}
impl<T: AsRawHandle> CancelPipe<T> {
    fn new(inner: T) -> (Self, Cancellation) {
        let cancellation = Cancellation(Arc::new(Mutex::new(Some(inner.as_raw_handle() as usize))));
        (
            Self {
                inner: Some(inner),
                cancellation: cancellation.clone(),
            },
            cancellation,
        )
    }
}
impl<T> Drop for CancelPipe<T> {
    fn drop(&mut self) {
        let mut handle = self
            .cancellation
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *handle = None;
        drop(self.inner.take());
    }
}
impl<T: Read> Read for CancelPipe<T> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.inner.as_mut().expect("owned pipe").read(data)
    }
}
impl<T: Write> Write for CancelPipe<T> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.inner.as_mut().expect("owned pipe").write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.as_mut().expect("owned pipe").flush()
    }
}

// Never orphan the direct operation on an early setup/read failure. Windows
// Child::kill acts on the retained process handle, not a possibly reused PID.
struct DirectChild(Child);
impl Drop for DirectChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

#[derive(Default)]
struct Captured {
    bytes: Vec<u8>,
    overflow: bool,
    error: Option<io::Error>,
}
fn capture<T: Read + Send + 'static>(mut pipe: T, stop: Arc<AtomicBool>) -> JoinHandle<Captured> {
    thread::spawn(move || {
        let mut out = Captured::default();
        let mut buffer = [0u8; 8192];
        while !stop.load(Ordering::Acquire) {
            match pipe.read(&mut buffer) {
                Ok(0) => break,
                Ok(size) => {
                    let take = size.min((MAX_FILE as usize).saturating_sub(out.bytes.len()));
                    out.bytes.extend_from_slice(&buffer[..take]);
                    out.overflow |= take < size;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    out.error = Some(error);
                    break;
                }
            }
        }
        out
    })
}
fn take_finished<T>(worker: JoinHandle<T>) -> Result<Option<T>> {
    if worker.is_finished() {
        worker
            .join()
            .map(Some)
            .map_err(|_| "native capture thread failed".into())
    } else {
        // Never join an unfinished reader after the finite cancellation grace.
        // It still owns its buffer and handle, so cancellation cannot create a
        // use-after-free if a platform I/O operation completes unusually late.
        Ok(None)
    }
}

pub(super) fn run<I, S>(
    program: &Path,
    args: I,
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<ProcessResult>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or("invalid native operation timeout")?;
    let mut command = Command::new(program);
    command
        .creation_flags(0x0800_0000)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = DirectChild(command.spawn()?);
    let (stdout_pipe, stdout_cancel) =
        CancelPipe::new(child.0.stdout.take().ok_or("missing stdout")?);
    let (stderr_pipe, stderr_cancel) =
        CancelPipe::new(child.0.stderr.take().ok_or("missing stderr")?);
    let stop = Arc::new(AtomicBool::new(false));
    let stdout = capture(stdout_pipe, stop.clone());
    let stderr = capture(stderr_pipe, stop.clone());
    let input_worker = if let Some(bytes) = input {
        let (mut pipe, cancellation) =
            CancelPipe::new(child.0.stdin.take().ok_or("missing stdin")?);
        let data = bytes.to_vec();
        let stop = stop.clone();
        let worker = thread::spawn(move || -> io::Result<()> {
            let mut remaining = data.as_slice();
            while !remaining.is_empty() {
                if stop.load(Ordering::Acquire) {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                let chunk = remaining.len().min(8192);
                match pipe.write(&remaining[..chunk]) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(count) => remaining = &remaining[count..],
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        });
        Some((worker, cancellation))
    } else {
        None
    };
    let inputs_finished = || {
        input_worker
            .as_ref()
            .is_none_or(|(worker, _)| worker.is_finished())
    };
    let mut status = None;
    let mut operation_error = None;
    let mut timed_out = false;
    loop {
        if status.is_none() {
            match child.0.try_wait() {
                Ok(found) => status = found,
                Err(error) => {
                    operation_error = Some(error);
                    break;
                }
            }
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        if status.is_some() && stdout.is_finished() && stderr.is_finished() && inputs_finished() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    if timed_out || operation_error.is_some() {
        stop.store(true, Ordering::Release);
        if status.is_none() {
            let _ = child.0.kill();
        }
        let cleanup_deadline = Instant::now() + Duration::from_secs(1);
        loop {
            stdout_cancel.cancel(&stdout);
            stderr_cancel.cancel(&stderr);
            if let Some((worker, cancellation)) = &input_worker {
                cancellation.cancel(worker);
            }
            if status.is_none() {
                if let Ok(found) = child.0.try_wait() {
                    status = found;
                }
            }
            if status.is_some() && stdout.is_finished() && stderr.is_finished() && inputs_finished()
            {
                break;
            }
            if Instant::now() >= cleanup_deadline {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    let out = take_finished(stdout)?;
    let err = take_finished(stderr)?;
    let (input_finished, input_error) = match input_worker {
        Some((worker, _)) => match take_finished(worker)? {
            Some(Ok(())) => (true, None),
            Some(Err(error)) => (true, Some(error)),
            None => (false, None),
        },
        None => (true, None),
    };
    let cleanup_finished = out.is_some() && err.is_some() && input_finished && status.is_some();
    let out = out.unwrap_or_default();
    let err = err.unwrap_or_default();
    if timed_out || !cleanup_finished {
        let code = status
            .and_then(|value| value.code())
            .map_or_else(|| "pending".to_owned(), |value| value.to_string());
        let detail = String::from_utf8_lossy(&err.bytes)
            .chars()
            .take(500)
            .collect::<String>();
        return Err(format!("native operation timed out; inspect helper rollback receipt (child_status={code}; capture_cleanup={cleanup_finished}); {detail}").into());
    }
    if let Some(error) = operation_error {
        return Err(error.into());
    }
    if let Some(error) = out.error.or(err.error) {
        return Err(error.into());
    }
    if out.overflow || err.overflow {
        return Err("native component exceeded output limit".into());
    }
    let status = status.expect("completed child").code().unwrap_or(1);
    if status == 0 {
        if let Some(error) = input_error {
            return Err(format!("native operation input incomplete: {error}").into());
        }
    }
    Ok(ProcessResult {
        status,
        stdout: String::from_utf8_lossy(&out.bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err.bytes).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    fn powershell() -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").expect("Windows system root"))
            .join("System32/WindowsPowerShell/v1.0/powershell.exe")
    }
    fn execute(script: &str, input: Option<&[u8]>, timeout: Duration) -> Result<ProcessResult> {
        run(
            &powershell(),
            [
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ],
            input,
            timeout,
        )
    }
    struct OwnedDescendant(PathBuf);
    impl Drop for OwnedDescendant {
        fn drop(&mut self) {
            if let Ok(value) = fs::read_to_string(&self.0) {
                if let Some((pid, started)) = value.split_once(':') {
                    if let (Ok(pid), Ok(started)) = (pid.parse::<u32>(), started.parse::<u64>()) {
                        let executable = powershell().to_string_lossy().replace('\'', "''");
                        let script = format!("$p=Get-Process -Id {pid} -ErrorAction SilentlyContinue; if($p){{try{{$null=$p.Handle; if($p.StartTime.ToUniversalTime().Ticks -eq {started} -and $p.Path -ieq '{executable}'){{$p.Kill(); $null=$p.WaitForExit(2000)}}}}finally{{$p.Dispose()}}}}");
                        let _ = execute(&script, None, Duration::from_secs(3));
                    }
                }
            }
            let _ = fs::remove_file(&self.0);
        }
    }
    #[test]
    fn captures_complete_output_and_closes_input_for_eof() {
        let result = execute("$s=[Console]::In.ReadToEnd(); [Console]::Out.Write($s); [Console]::Error.Write('bounded-stderr')",
            Some(b"{\"probe\":true}"), Duration::from_secs(5)).unwrap();
        assert_eq!(result.status, 0);
        assert_eq!(result.stdout, "{\"probe\":true}");
        assert_eq!(result.stderr, "bounded-stderr");
    }
    #[test]
    fn inherited_output_cannot_extend_the_operation_deadline() {
        let name = format!(
            "bez-owned-pipe-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let owned = OwnedDescendant(std::env::temp_dir().join(name));
        let path = owned.0.to_string_lossy().replace('\'', "''");
        let executable = powershell().to_string_lossy().replace('\'', "''");
        let script = format!("$s=New-Object Diagnostics.ProcessStartInfo; $s.FileName='{executable}'; $s.Arguments='-NoLogo -NoProfile -NonInteractive -Command Start-Sleep -Seconds 15'; $s.UseShellExecute=$false; $s.CreateNoWindow=$true; $p=[Diagnostics.Process]::Start($s); [IO.File]::WriteAllText('{path}',([string]$p.Id+':'+[string]$p.StartTime.ToUniversalTime().Ticks)); [Console]::Error.Write('owned-descendant-retains-output'); exit 7");
        let start = Instant::now();
        let result = execute(&script, None, Duration::from_secs(3));
        let elapsed = start.elapsed();
        let error = result
            .err()
            .expect("inherited pipes must not return success")
            .to_string();
        assert!(
            elapsed < Duration::from_secs(5),
            "capture exceeded bounded cleanup: {elapsed:?}"
        );
        assert!(error.contains("native operation timed out"), "{error}");
        assert!(error.contains("child_status=7"), "{error}");
        assert!(error.contains("capture_cleanup=true"), "{error}");
        assert!(error.contains("owned-descendant-retains-output"), "{error}");
    }
    #[test]
    fn blocked_input_is_cancelled_with_the_same_deadline() {
        let input = vec![b'x'; 1024 * 1024];
        let start = Instant::now();
        let result = execute(
            "Start-Sleep -Seconds 15",
            Some(&input),
            Duration::from_secs(1),
        );
        let error = result
            .err()
            .expect("blocked input must time out")
            .to_string();
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "blocked input exceeded cleanup bound"
        );
        assert!(error.contains("native operation timed out"), "{error}");
        assert!(error.contains("capture_cleanup=true"), "{error}");
    }
    #[test]
    #[ignore = "native subprocess fixture, exercised by the partial-input regression"]
    fn native_stdin_close_fixture() {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetStdHandle(which: u32) -> *mut std::ffi::c_void;
            fn GetFileType(handle: *mut std::ffi::c_void) -> u32;
            fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
            fn SetStdHandle(which: u32, handle: *mut std::ffi::c_void) -> i32;
        }
        const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
        const FILE_TYPE_PIPE: u32 = 3;
        // Never read stdin: a shell can drain redirected input before it exits.
        // Close the actual inherited OS handle, not a buffered stream wrapper.
        unsafe {
            let handle = GetStdHandle(STD_INPUT_HANDLE);
            assert_eq!(GetFileType(handle), FILE_TYPE_PIPE);
            assert_ne!(CloseHandle(handle), 0);
            assert_ne!(SetStdHandle(STD_INPUT_HANDLE, std::ptr::null_mut()), 0);
        }
        let mut output = io::stdout();
        output.write_all(b"native-stdin-handle-closed\n").unwrap();
        output.flush().unwrap();
        std::process::exit(0);
    }
    #[test]
    fn early_input_close_cannot_report_successful_partial_input() {
        let command = std::env::current_exe().expect("native test executable");
        let args = [
            "--exact",
            "native_cli::process_capture::tests::native_stdin_close_fixture",
            "--ignored",
            "--nocapture",
        ];
        // Prove the exact child fixture ran, closed a real pipe and exited zero.
        // An unmatched test filter also exits zero, so status alone is not proof.
        let proof = run(&command, args, Some(b""), Duration::from_secs(3))
            .expect("native stdin-close fixture must complete");
        assert_eq!(proof.status, 0, "fixture stderr: {}", proof.stderr);
        assert!(
            proof.stdout.contains("native-stdin-handle-closed"),
            "native fixture did not acknowledge closure: {}",
            proof.stdout
        );
        let input = vec![b'x'; 1024 * 1024];
        let start = Instant::now();
        let error = match run(&command, args, Some(&input), Duration::from_secs(3)) {
            Err(error) => error.to_string(),
            Ok(result) => panic!(
                "partial stdin cannot report success: status={}, stdout={:?}, stderr={:?}",
                result.status, result.stdout, result.stderr
            ),
        };
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "early input close exceeded deadline"
        );
        assert!(
            error.contains("native operation input incomplete"),
            "{error}"
        );
    }
}
