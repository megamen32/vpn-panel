//! Passive external traffic readback for the owned macOS Xray process.
//! No route changes, active download probes, or whole-device counters.
use serde_json::{json, Value};

fn unavailable() -> Value {
    json!({"status":"unavailable","scope":"client-process","source":null,
        "downloadBytesPerSecond":null,"uploadBytesPerSecond":null,"measuredAtUnixMs":null,"sampleSeconds":null})
}

/// Snapshot is cache-only. HTTP polling and menu construction cannot start I/O.
pub(super) fn snapshot() -> Value {
    #[cfg(target_os = "macos")]
    return live::snapshot();
    #[cfg(not(target_os = "macos"))]
    unavailable()
}
#[cfg(target_os = "macos")]
pub(super) fn tick() {
    live::tick();
}

/// Verify only the owned local HTTP listener. This does not start traffic
/// sampling, make a connection, or change routes and returns no process token.
pub(super) fn verified_browser_proxy_listener(root: &std::path::Path, http_port: u16) -> bool {
    if http_port < 1024 {
        return false;
    }
    #[cfg(target_os = "macos")]
    return live::verified_browser_proxy_listener(root, http_port).unwrap_or(false);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = root;
        false
    }
}

/// Bounded machine output from child-scoped `lsof -nP -a -p PID
/// -iTCP@127.0.0.1:PORT -sTCP:LISTEN -FpnT`. One process, one descriptor,
/// one literal loopback address, and positive LISTEN state are all required.
#[cfg(any(target_os = "macos", test))]
fn owned_http_listener(output: &str, pid: u32, port: u16) -> bool {
    if pid == 0 || port < 1024 || output.len() > 4096 {
        return false;
    }
    let rows = output.lines().collect::<Vec<_>>();
    if !(4..=6).contains(&rows.len()) || rows[0] != format!("p{pid}") {
        return false;
    }
    let Some(fd) = rows[1].strip_prefix('f') else {
        return false;
    };
    if fd.is_empty() || !fd.bytes().all(|byte| byte.is_ascii_digit()) || fd.parse::<u32>().is_err()
    {
        return false;
    }
    let mut address = None;
    let mut state = None;
    let mut read_queue = None;
    let mut write_queue = None;
    for row in &rows[2..] {
        if let Some(value) = row.strip_prefix('n') {
            if address.replace(value).is_some() {
                return false;
            }
        } else if let Some(value) = row.strip_prefix("TST=") {
            if state.replace(value).is_some() {
                return false;
            }
        } else if let Some(value) = row.strip_prefix("TQR=") {
            if read_queue.replace(value).is_some() {
                return false;
            }
        } else if let Some(value) = row.strip_prefix("TQS=") {
            if write_queue.replace(value).is_some() {
                return false;
            }
        } else {
            return false;
        }
    }
    address == Some(format!("127.0.0.1:{port}").as_str())
        && state == Some("LISTEN")
        && [read_queue, write_queue]
            .into_iter()
            .flatten()
            .all(|value| {
                !value.is_empty()
                    && value.bytes().all(|byte| byte.is_ascii_digit())
                    && value.parse::<u64>().is_ok()
            })
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, Eq, PartialEq)]
struct Delta {
    download: u64,
    upload: u64,
}

/// `nettop -P -L 2 -s 1 -d -n -x -J bytes_in,bytes_out -p PID -t external`.
/// Delta mode's FIRST row is the baseline; the SECOND is the interval delta.
/// Cross-invocation totals are deliberately never subtracted: closed flows can
/// disappear from nettop totals without a process restart.
#[cfg(any(target_os = "macos", test))]
fn nettop_delta(csv: &str, pid: u32) -> Option<Delta> {
    if pid == 0 || csv.len() > 4096 {
        return None;
    }
    let rows = csv
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    if rows.len() != 4 || rows[0] != ",bytes_in,bytes_out," || rows[2] != rows[0] {
        return None;
    }
    let expected = format!("xray.{pid}");
    let parse = |row: &str| {
        let fields = row.split(',').collect::<Vec<_>>();
        if fields.len() != 4
            || fields[0] != expected
            || !fields[3].is_empty()
            || [fields[1], fields[2]]
                .iter()
                .any(|field| field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
        Some(Delta {
            download: fields[1].parse().ok()?,
            upload: fields[2].parse().ok()?,
        })
    };
    parse(rows[1])?;
    parse(rows[3])
}

#[cfg(any(target_os = "macos", test))]
fn delta_view(delta: &Delta, sample_seconds: f64, at_ms: u64) -> Value {
    if !sample_seconds.is_finite() || !(0.25..=3.0).contains(&sample_seconds) || at_ms == 0 {
        return unavailable();
    }
    json!({"status":"measured","scope":"client-process","source":"macos-nettop",
        "downloadBytesPerSecond":delta.download as f64/sample_seconds,
        "uploadBytesPerSecond":delta.upload as f64/sample_seconds,
        "measuredAtUnixMs":at_ms,"sampleSeconds":sample_seconds})
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, Eq, PartialEq)]
struct ProcessIdentity {
    pid: u32,
    parent_pid: u32,
    uid: u32,
    real_uid: u32,
    started_seconds: u64,
    started_micros: u64,
    executable: String,
}
#[cfg(any(target_os = "macos", test))]
struct ExpectedProcesses<'a> {
    uid: u32,
    parent_pid: u32,
    child_pid: u32,
    parent_executable: &'a str,
    child_executable: &'a str,
}
#[cfg(any(target_os = "macos", test))]
fn owned_processes(
    parent: &ProcessIdentity,
    child: &ProcessIdentity,
    expected: &ExpectedProcesses<'_>,
) -> bool {
    expected.uid != 0
        && expected.parent_pid != 0
        && expected.child_pid != 0
        && expected.parent_pid != expected.child_pid
        && parent.pid == expected.parent_pid
        && child.pid == expected.child_pid
        && child.parent_pid == parent.pid
        && [parent, child].iter().all(|process| {
            process.uid == expected.uid
                && process.real_uid == expected.uid
                && process.started_seconds > 0
                && process.started_micros < 1_000_000
        })
        && parent.executable == expected.parent_executable
        && child.executable == expected.child_executable
        && (child.started_seconds, child.started_micros)
            >= (parent.started_seconds, parent.started_micros)
}

#[cfg(target_os = "macos")]
mod live {
    use super::super::{
        check_stop, engine_binary, read_file, run_with_timeout_guarded, state_dir, uid, Error,
        LABEL,
    };
    use super::*;
    use std::{
        fs,
        path::Path,
        sync::{Mutex, OnceLock},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
    const COLLECTION_TIMEOUT: Duration = Duration::from_secs(3);

    struct Cache {
        last_attempt: Option<Instant>,
        in_flight: bool,
        value: Value,
    }
    fn cache() -> &'static Mutex<Cache> {
        static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
        CACHE.get_or_init(|| {
            Mutex::new(Cache {
                last_attempt: None,
                in_flight: false,
                value: unavailable(),
            })
        })
    }
    pub(super) fn snapshot() -> Value {
        cache()
            .lock()
            .map(|cache| cache.value.clone())
            .unwrap_or_else(|_| unavailable())
    }
    struct InFlight;
    impl Drop for InFlight {
        fn drop(&mut self) {
            if let Ok(mut cache) = cache().lock() {
                cache.in_flight = false;
            }
        }
    }

    /// Called by the existing maintenance clock; it only schedules one bounded
    /// reader and never holds RuntimeLock or blocks journal reconciliation.
    pub(super) fn tick() {
        let Ok(mut current) = cache().try_lock() else {
            return;
        };
        if current.in_flight
            || current
                .last_attempt
                .is_some_and(|at| at.elapsed() < SAMPLE_INTERVAL)
        {
            return;
        }
        current.in_flight = true;
        current.last_attempt = Some(Instant::now());
        if current.value["status"] != "measured" {
            current.value =
                json!({"status":"warming","scope":"client-process","source":"macos-nettop"});
        }
        drop(current);
        let result = std::thread::Builder::new()
            .name("bez-traffic-readback".into())
            .spawn(|| {
                let _permit = InFlight;
                let value = collect().unwrap_or_else(|_| unavailable());
                if let Ok(mut current) = cache().lock() {
                    current.value = value;
                }
            });
        if result.is_err() {
            if let Ok(mut current) = cache().lock() {
                current.in_flight = false;
                current.value = unavailable();
            }
        }
    }

    fn now_ms() -> Result<u64, Error> {
        Ok(u64::try_from(
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
        )?)
    }
    fn read_command(program: &Path, args: &[&str], deadline: Instant) -> Result<String, Error> {
        check_stop()?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or("traffic readback deadline")?;
        let output =
            run_with_timeout_guarded(program, args, None, remaining, || check_stop().is_ok())?;
        if output.status != 0 || !output.stderr.trim().is_empty() || output.stdout.len() > 65536 {
            return Err("traffic readback unavailable".into());
        }
        Ok(output.stdout)
    }

    /// Kernel identity includes the process's microsecond start generation, so
    /// a recycled PID cannot validate a sample taken from a previous process.
    fn process(pid: u32) -> Result<ProcessIdentity, Error> {
        let raw_pid = i32::try_from(pid)?;
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>();
        let count = unsafe {
            libc::proc_pidinfo(
                raw_pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                i32::try_from(size)?,
            )
        };
        if count != i32::try_from(size)? {
            return Err("process identity unavailable".into());
        }
        let info = unsafe { info.assume_init() };
        let mut path = [0u8; 4096];
        let count =
            unsafe { libc::proc_pidpath(raw_pid, path.as_mut_ptr().cast(), path.len() as u32) };
        if count <= 0 {
            return Err("process executable unavailable".into());
        }
        let executable = std::ffi::CStr::from_bytes_until_nul(&path)?
            .to_str()?
            .to_owned();
        Ok(ProcessIdentity {
            pid: info.pbi_pid,
            parent_pid: info.pbi_ppid,
            uid: info.pbi_uid,
            real_uid: info.pbi_ruid,
            started_seconds: info.pbi_start_tvsec,
            started_micros: info.pbi_start_tvusec,
            executable,
        })
    }
    #[derive(Eq, PartialEq)]
    struct Generation {
        receipt: Vec<u8>,
        parent: ProcessIdentity,
        child: ProcessIdentity,
    }

    fn generation(root: &Path, deadline: Instant) -> Result<Generation, Error> {
        use std::os::unix::fs::MetadataExt;
        check_stop()?;
        let receipt_path = root.join("native-xray-proxy-state.json");
        let metadata = fs::symlink_metadata(&receipt_path)?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.uid() != uid()
            || metadata.mode() & 0o077 != 0
        {
            return Err("traffic source receipt is not owned".into());
        }
        let bytes = read_file(&receipt_path, 8192, false)?;
        let receipt: Value = serde_json::from_slice(&bytes)?;
        let parent_pid = u32::try_from(receipt["pid"].as_u64().ok_or("missing supervisor PID")?)?;
        let child_pid = u32::try_from(receipt["childPid"].as_u64().ok_or("missing Xray PID")?)?;
        if receipt["schema"] != 1
            || receipt["backend"] != "native-proxy"
            || receipt["configRevision"]
                != bez_platform::runtime_update::hash_bytes(&read_file(
                    &root.join("config.json"),
                    super::super::MAX_FILE,
                    false,
                )?)
        {
            return Err("traffic source does not match the active configuration".into());
        }
        let target = format!("gui/{}/{LABEL}", uid());
        let job = read_command(Path::new("/bin/launchctl"), &["print", &target], deadline)?;
        let job_pids = job
            .lines()
            .filter_map(|line| line.trim().strip_prefix("pid = "))
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()?;
        if job_pids != [parent_pid] {
            return Err("traffic supervisor is not the owned launchd job".into());
        }
        let parent = process(parent_pid)?;
        let child = process(child_pid)?;
        let runner =
            fs::canonicalize(crate::runtime_cli::runtime_root()?.join("current/bez-native-xray"))?;
        let engine = fs::canonicalize(engine_binary(root))?;
        let expected = ExpectedProcesses {
            uid: uid(),
            parent_pid,
            child_pid,
            parent_executable: runner.to_str().ok_or("invalid supervisor path")?,
            child_executable: engine.to_str().ok_or("invalid Xray path")?,
        };
        if !owned_processes(&parent, &child, &expected) {
            return Err("traffic process ownership changed".into());
        }
        let receipt_at = receipt["startedAtUnixMs"]
            .as_u64()
            .ok_or("missing source generation")?;
        let child_at = child
            .started_seconds
            .checked_mul(1000)
            .and_then(|seconds| seconds.checked_add(child.started_micros / 1000))
            .ok_or("invalid process generation")?;
        if receipt_at < child_at || receipt_at > now_ms()? || receipt_at - child_at > 60_000 {
            return Err("traffic source generation is stale".into());
        }
        Ok(Generation {
            receipt: bytes,
            parent,
            child,
        })
    }

    pub(super) fn verified_browser_proxy_listener(
        root: &Path,
        http_port: u16,
    ) -> Result<bool, Error> {
        let deadline = Instant::now() + COLLECTION_TIMEOUT;
        let before = generation(root, deadline)?;
        let pid = before.child.pid.to_string();
        let address = format!("-iTCP@127.0.0.1:{http_port}");
        let output = read_command(
            Path::new("/usr/sbin/lsof"),
            &["-nP", "-a", "-p", &pid, &address, "-sTCP:LISTEN", "-FpnT"],
            deadline,
        )?;
        if !owned_http_listener(&output, before.child.pid, http_port) {
            return Ok(false);
        }
        let after = generation(root, deadline)?;
        check_stop()?;
        Ok(before == after && Instant::now() <= deadline)
    }

    fn collect() -> Result<Value, Error> {
        let deadline = Instant::now() + COLLECTION_TIMEOUT;
        let root = state_dir()?;
        let before = generation(&root, deadline)?;
        let pid = before.child.pid.to_string();
        let output = read_command(
            Path::new("/usr/bin/nettop"),
            &[
                "-P",
                "-L",
                "2",
                "-s",
                "1",
                "-d",
                "-n",
                "-x",
                "-J",
                "bytes_in,bytes_out",
                "-p",
                &pid,
                "-t",
                "external",
            ],
            deadline,
        )?;
        let finished_at = now_ms()?;
        let delta = nettop_delta(&output, before.child.pid).ok_or("incomplete traffic interval")?;
        let after = generation(&root, deadline)?;
        if before != after || Instant::now() > deadline {
            return Err("traffic generation changed during sample".into());
        }
        check_stop()?;
        // -s 1 is nettop's declared sample window, not a packet timestamp or the
        // command's wall duration (which includes startup and verification).
        Ok(delta_view(&delta, 1.0, finished_at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_listener_accepts_only_the_observed_owned_loopback_listen_socket() {
        let observed = "p71640\nf39\nn127.0.0.1:28109\nTST=LISTEN\nTQR=0\nTQS=0\n";
        assert!(owned_http_listener(observed, 71640, 28109));
        let without_queues = "p71640\nf39\nTST=LISTEN\nn127.0.0.1:28109\n";
        assert!(owned_http_listener(without_queues, 71640, 28109));
        assert!(!owned_http_listener(observed, 0, 28109));
        assert!(!owned_http_listener(observed, 71640, 1023));
    }

    #[test]
    fn browser_listener_rejects_foreign_pid_wildcard_or_wrong_listener() {
        let observed = "p71640\nf39\nn127.0.0.1:28109\nTST=LISTEN\nTQR=0\nTQS=0\n";
        for bad in [
            observed.replace("p71640", "p71641"),
            observed.replace("127.0.0.1", "*"),
            observed.replace("127.0.0.1", "[::1]"),
            observed.replace(":28109", ":28108"),
            observed.replace("TST=LISTEN", "TST=ESTABLISHED"),
            format!("{observed}f40\nn127.0.0.1:28110\nTST=LISTEN\n"),
            format!("{observed}p71641\nf40\nn127.0.0.1:28109\nTST=LISTEN\n"),
        ] {
            assert!(!owned_http_listener(&bad, 71640, 28109), "accepted {bad:?}");
        }
    }

    #[test]
    fn browser_listener_rejects_truncated_duplicate_or_malformed_fields() {
        let observed = "p71640\nf39\nn127.0.0.1:28109\nTST=LISTEN\nTQR=0\nTQS=0\n";
        for bad in [
            String::new(),
            observed.replace("TST=LISTEN\n", ""),
            observed.replace("f39\n", ""),
            observed.replace("f39", "f39x"),
            observed.replace("TQR=0", "TQR=-1"),
            observed.replace("TQS=0", "TQS=18446744073709551616"),
            format!("{observed}TST=LISTEN\n"),
            format!("{observed}n127.0.0.1:28109\n"),
            format!("{observed}lsof: incomplete readback\n"),
            format!("{observed}{}", " ".repeat(4096)),
        ] {
            assert!(!owned_http_listener(&bad, 71640, 28109), "accepted {bad:?}");
        }
    }

    #[test]
    fn traffic_delta_discards_baseline_and_reads_second_delta_including_zero() {
        let csv = ",bytes_in,bytes_out,\nxray.87675,1199857,103463,\n,bytes_in,bytes_out,\nxray.87675,120,31,\n";
        assert_eq!(
            nettop_delta(csv, 87675),
            Some(Delta {
                download: 120,
                upload: 31
            })
        );
        let idle = ",bytes_in,bytes_out,\nxray.87675,1154369,58314,\n,bytes_in,bytes_out,\nxray.87675,0,0,\n";
        assert_eq!(
            nettop_delta(idle, 87675),
            Some(Delta {
                download: 0,
                upload: 0
            })
        );
        let view = delta_view(
            &Delta {
                download: 0,
                upload: 0,
            },
            1.0,
            1000,
        );
        assert_eq!(view["status"], "measured");
        assert_eq!(view["downloadBytesPerSecond"].as_f64(), Some(0.0));
        assert_eq!(view["sampleSeconds"].as_f64(), Some(1.0));
    }

    #[test]
    fn traffic_delta_rejects_mixed_extra_truncated_or_overflow_rows() {
        let valid = ",bytes_in,bytes_out,\nxray.12,100,20,\n,bytes_in,bytes_out,\nxray.12,8,2,\n";
        for bad in [
            valid.replace("xray.12,8", "xray.13,8"),
            format!("{valid}xray.99,1,1,\n"),
            valid.replace(",bytes_in,bytes_out,\nxray.12,8,2,\n", ""),
            valid.replace("xray.12,8,2", "xray.12,18446744073709551616,2"),
            valid.replace("xray.12,8,2", "xray.12,-1,2"),
            valid.replace("bytes_in", "bytes_total"),
            valid.replace("xray.12,8,2", "xray.12,8"),
        ] {
            assert!(nettop_delta(&bad, 12).is_none(), "accepted {bad:?}");
        }
        assert!(nettop_delta(valid, 0).is_none());
    }

    #[test]
    fn traffic_delta_window_is_explicit_and_never_uses_invalid_elapsed() {
        let delta = Delta {
            download: 4096,
            upload: 1024,
        };
        let view = delta_view(&delta, 1.0, 1234);
        assert_eq!(view["downloadBytesPerSecond"].as_f64(), Some(4096.0));
        assert_eq!(view["uploadBytesPerSecond"].as_f64(), Some(1024.0));
        assert_eq!(view["measuredAtUnixMs"], 1234);
        for interval in [0.0, -1.0, f64::NAN, f64::INFINITY, 60.0] {
            assert_ne!(delta_view(&delta, interval, 1234)["status"], "measured");
        }
    }

    fn pair() -> (ProcessIdentity, ProcessIdentity) {
        (
            ProcessIdentity {
                pid: 20,
                parent_pid: 1,
                uid: 501,
                real_uid: 501,
                started_seconds: 100,
                started_micros: 10,
                executable: "/owned/bez-native-xray".into(),
            },
            ProcessIdentity {
                pid: 21,
                parent_pid: 20,
                uid: 501,
                real_uid: 501,
                started_seconds: 101,
                started_micros: 20,
                executable: "/owned/xray".into(),
            },
        )
    }

    #[test]
    fn traffic_source_requires_owned_parent_child_paths_and_start_generation() {
        let (parent, child) = pair();
        let expected = ExpectedProcesses {
            uid: 501,
            parent_pid: 20,
            child_pid: 21,
            parent_executable: "/owned/bez-native-xray",
            child_executable: "/owned/xray",
        };
        assert!(owned_processes(&parent, &child, &expected));
        for changed in [
            ProcessIdentity {
                uid: 0,
                ..child.clone()
            },
            ProcessIdentity {
                real_uid: 0,
                ..child.clone()
            },
            ProcessIdentity {
                parent_pid: 99,
                ..child.clone()
            },
            ProcessIdentity {
                executable: "/other/xray".into(),
                ..child.clone()
            },
            ProcessIdentity {
                started_seconds: 0,
                ..child.clone()
            },
            ProcessIdentity {
                started_micros: 1_000_000,
                ..child.clone()
            },
        ] {
            assert!(!owned_processes(&parent, &changed, &expected));
        }
        let reused = ProcessIdentity {
            started_micros: 21,
            ..child.clone()
        };
        assert_ne!(
            child, reused,
            "same PID does not imply same process generation"
        );
    }
}
