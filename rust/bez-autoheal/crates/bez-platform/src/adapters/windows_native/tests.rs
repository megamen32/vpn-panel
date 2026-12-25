use super::*;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CAPTURE_FIXTURE: &str = "adapters::windows_native::tests::managed_job_child_fixture";
const CAPTURE_JOB: &str = "owned-captured-launcher-fixture";
const QUOTED_ARGUMENT: &str = "not-this-fixture: пробел \"quoted\" trailing\\";

fn fixture_arguments() -> Vec<String> {
    [
        "--exact",
        CAPTURE_FIXTURE,
        "--ignored",
        "--nocapture",
        "--test-threads=1",
        "--skip",
        QUOTED_ARGUMENT,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

#[test]
#[ignore = "owned subprocess entrypoint, executed by the managed-job regression"]
fn managed_job_child_fixture() {
    let root = PathBuf::from(std::env::var_os("BEZ_TEST_JOB_ROOT").unwrap());
    match std::env::var("BEZ_TEST_JOB_MODE").unwrap().as_str() {
        "worker" => {
            assert_eq!(std::env::current_dir().unwrap(), root);
            assert_eq!(PathBuf::from(std::env::var_os("BEZ_HOME").unwrap()), root);
            assert_eq!(
                PathBuf::from(std::env::var_os("BEZ_DESKTOP_STATE_DIR").unwrap()),
                root
            );
            assert_eq!(std::env::var("BEZ_TEST_CASE").unwrap(), QUOTED_ARGUMENT);
            assert_eq!(
                std::env::vars_os()
                    .filter(|(key, _)| key.to_string_lossy().eq_ignore_ascii_case("BEZ_TEST_CASE"))
                    .count(),
                1
            );
            assert!(std::env::args().any(|arg| arg == QUOTED_ARGUMENT));
            assert_eq!(std::io::stdin().read(&mut [0u8; 1]).unwrap(), 0);
            println!("managed-worker-log");
            eprintln!("managed-worker-error-log");
            fs::write(root.join("worker-ready"), b"exact worker fixture").unwrap();
            // The parent normally stops the identity-bound job immediately;
            // this fallback also bounds a failed test's lifetime.
            thread::sleep(Duration::from_secs(20));
        }
        "echo" => {
            println!("explicit-inherited-stdout");
            eprintln!("explicit-inherited-stderr");
        }
        mode @ ("launcher" | "launcher-extra-aliases") => {
            let handles = [-10i32, -11, -12].map(|kind| unsafe {
                let handle = GetStdHandle(kind as u32);
                assert!(!handle.is_null() && handle as isize != -1);
                // Model the inheritable standard handles supplied by the
                // real PowerShell installer without changing our parent.
                assert_ne!(SetHandleInformation(handle, 1, 1), 0);
                handle
            });
            // Nested capture can leave additional inheritable aliases to
            // the outer installer's pipes. They are intentionally NOT any
            // GetStdHandle value and must remain usable by this launcher.
            let aliases = if mode == "launcher-extra-aliases" {
                handles[1..]
                    .iter()
                    .map(|&handle| inheritable_duplicate(handle).unwrap())
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            for alias in &aliases {
                assert!(!handles.contains(&alias.0));
            }
            start_job(
                &root,
                CAPTURE_JOB,
                &std::env::current_exe().unwrap(),
                &fixture_arguments(),
                &[
                    ("BEZ_TEST_JOB_MODE".into(), "worker".into()),
                    ("Bez_Test_Case".into(), "superseded".into()),
                    ("BEZ_TEST_CASE".into(), QUOTED_ARGUMENT.into()),
                ],
            )
            .unwrap();
            for (kind, expected) in [-10i32, -11, -12].into_iter().zip(handles) {
                let actual = unsafe { GetStdHandle(kind as u32) };
                assert_eq!(actual, expected, "standard handle value changed");
                let mut flags = 0;
                assert_ne!(unsafe { GetHandleInformation(actual, &mut flags) }, 0);
                assert_eq!(flags & 1, 0, "installer handle remained inheritable");
            }
            for alias in &aliases {
                let mut flags = 0;
                assert_ne!(unsafe { GetHandleInformation(alias.0, &mut flags) }, 0);
                assert_eq!(flags & 1, 1, "unrelated launcher handle was changed");
            }
            let echo = Command::new(std::env::current_exe().unwrap())
                .args(fixture_arguments())
                .env("BEZ_TEST_JOB_MODE", "echo")
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status()
                .unwrap();
            assert!(echo.success(), "explicit Stdio inheritance stopped working");
            println!("managed-launcher-complete");
        }
        other => panic!("unexpected owned fixture mode: {other}"),
    }
}

#[test]
fn managed_job_outlives_launcher_without_retaining_captured_pipes() {
    assert_managed_job_releases_capture("launcher");
}

#[test]
fn managed_job_outlives_launcher_without_retaining_unrelated_pipe_aliases() {
    assert_managed_job_releases_capture("launcher-extra-aliases");
}

fn assert_managed_job_releases_capture(mode: &str) {
    let root = std::env::temp_dir().join(format!(
        "bez managed capture Юникод-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let mut launcher = Command::new(std::env::current_exe().unwrap())
        .args(fixture_arguments())
        .env("BEZ_TEST_JOB_ROOT", &root)
        .env("BEZ_TEST_JOB_MODE", mode)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (sender, receiver) = mpsc::channel();
    let stdout = launcher.stdout.take().unwrap();
    let stderr = launcher.stderr.take().unwrap();
    let readers = [
        ("stdout", Box::new(stdout) as Box<dyn Read + Send>),
        ("stderr", Box::new(stderr) as Box<dyn Read + Send>),
    ]
    .into_iter()
    .map(|(name, stream)| {
        let sender = sender.clone();
        thread::spawn(move || {
            let mut bytes = vec![];
            let result = stream.take(65_537).read_to_end(&mut bytes);
            let _ = sender.send((name, result, bytes));
        })
    })
    .collect::<Vec<_>>();
    drop(sender);
    let result = (|| -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(7);
        loop {
            if let Some(status) = launcher.try_wait().map_err(|e| e.to_string())? {
                if !status.success() {
                    return Err(format!("owned launcher failed: {status}"));
                }
                break;
            }
            if Instant::now() >= deadline {
                return Err("owned launcher exceeded its deadline".into());
            }
            thread::sleep(Duration::from_millis(20));
        }
        let mut stdout = String::new();
        let mut stderr = String::new();
        for _ in 0..2 {
            let (name, read, bytes) = receiver
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|_| "live managed job retained a launcher output pipe".to_owned())?;
            read.map_err(|e| e.to_string())?;
            if bytes.len() > 65_536 {
                return Err("owned fixture output exceeded its bound".into());
            }
            let text = String::from_utf8(bytes).map_err(|e| e.to_string())?;
            if name == "stdout" {
                stdout = text;
            } else {
                stderr = text;
            }
        }
        if !stdout.contains("managed-launcher-complete")
            || !stdout.contains("explicit-inherited-stdout")
            || !stderr.contains("explicit-inherited-stderr")
        {
            return Err(format!(
                "fixture entrypoint or explicit I/O failed: {stdout}; {stderr}"
            ));
        }
        loop {
            if job_running(&root, CAPTURE_JOB)?.is_none() {
                return Err("managed worker did not survive successful launcher exit".into());
            }
            if fs::read(root.join("worker-ready")).ok().as_deref() == Some(b"exact worker fixture")
            {
                let job = job_path(&root, CAPTURE_JOB)?;
                if !fs::read_to_string(job.with_extension("stdout.log"))
                    .map_err(|error| error.to_string())?
                    .contains("managed-worker-log")
                    || !fs::read_to_string(job.with_extension("stderr.log"))
                        .map_err(|error| error.to_string())?
                        .contains("managed-worker-error-log")
                {
                    return Err("managed worker lost its explicitly allowed log handles".into());
                }
                break;
            }
            if Instant::now() >= deadline {
                return Err("exact managed worker did not execute".into());
            }
            thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    })();
    // Clean up before reporting a regression, using the existing creation-
    // time/executable admission instead of terminating a process by PID.
    let cleanup = stop_job(&root, CAPTURE_JOB);
    if launcher.try_wait().unwrap().is_none() {
        let _ = launcher.kill();
    }
    let until = Instant::now() + Duration::from_secs(5);
    while (launcher.try_wait().unwrap().is_none() || readers.iter().any(|r| !r.is_finished()))
        && Instant::now() < until
    {
        thread::sleep(Duration::from_millis(20));
    }
    let drained = readers.iter().all(|r| r.is_finished());
    for reader in readers {
        if reader.is_finished() {
            reader.join().unwrap();
        }
    }
    cleanup.unwrap();
    fs::remove_dir_all(root).unwrap();
    assert!(drained, "owned fixture pipes did not close after cleanup");
    result.unwrap();
}

#[test]
fn process_identity_requires_time_and_executable_not_only_pid() {
    assert!(same_path(
        Path::new(r"\\?\C:\Users\Me\Bez.exe"),
        Path::new(r"c:\users\me\bez.exe")
    ));
    assert!(!same_path(
        Path::new(r"C:\Bez\bez.exe"),
        Path::new(r"C:\Other\bez.exe")
    ));
    assert!(job_path(Path::new(r"C:\BezVPN"), "../other").is_err());
}
#[test]
fn secure_random_is_not_constant() {
    let mut first = [0; 32];
    let mut second = [0; 32];
    random_bytes(&mut first).unwrap();
    random_bytes(&mut second).unwrap();
    assert_ne!(first, second);
    assert_ne!(first, [0; 32]);
}
