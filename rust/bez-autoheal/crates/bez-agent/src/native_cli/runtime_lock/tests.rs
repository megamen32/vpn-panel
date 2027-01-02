use super::*;
use std::os::unix::{fs::DirBuilderExt, io::AsRawFd, process::CommandExt};

fn fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "bez-runtime-lock-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    fs::write(root.join("probe"), b"owned descriptor fixture").unwrap();
    root
}

fn child(root: &Path, case: &str, inherited: Option<i32>) {
    let output = root.join(format!("{case}.out"));
    let errors = root.join(format!("{case}.err"));
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "native_cli::runtime_lock::tests::runtime_lock_child_fixture",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BEZ_TEST_RUNTIME_LOCK_ROOT", root)
        .env("BEZ_TEST_RUNTIME_LOCK_CASE", case)
        .env_remove("BEZ_RUNTIME_LOCK_FD")
        .stdin(Stdio::null())
        .stdout(File::create(&output).unwrap())
        .stderr(File::create(&errors).unwrap());
    if let Some(fd) = inherited {
        command.env("BEZ_RUNTIME_LOCK_FD", fd.to_string());
        // Change inheritance only in this owned child, never in the test
        // process where another parallel test may launch a subprocess.
        unsafe {
            command.pre_exec(move || {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut process = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = process.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = process.kill();
            let cleanup = Instant::now() + Duration::from_secs(1);
            while process.try_wait().unwrap().is_none() && Instant::now() < cleanup {
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("owned runtime-lock fixture exceeded its deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(fs::metadata(&output).unwrap().len() < 65_536);
    assert!(fs::metadata(&errors).unwrap().len() < 65_536);
    let output = fs::read_to_string(output).unwrap();
    let errors = fs::read_to_string(errors).unwrap();
    assert!(status.success(), "{case}: {status}; {output}; {errors}");
    assert!(output.contains(&format!("runtime-lock-fixture-complete:{case}")));
}

#[test]
#[ignore = "owned subprocess entrypoint, executed by the runtime-lock regressions"]
fn runtime_lock_child_fixture() {
    let root = PathBuf::from(std::env::var_os("BEZ_TEST_RUNTIME_LOCK_ROOT").unwrap());
    let case = std::env::var("BEZ_TEST_RUNTIME_LOCK_CASE").unwrap();
    if case == "contention" {
        let first = RuntimeLock::try_acquire(&root).unwrap().unwrap();
        assert!(RuntimeLock::try_acquire(&root).unwrap().is_none());
        drop(first);
        assert!(RuntimeLock::try_acquire(&root).unwrap().is_some());
        println!("runtime-lock-fixture-complete:{case}");
        return;
    }
    // Environment mutation is confined to this exact single-test child.
    match case.as_str() {
        "invalid" => std::env::set_var("BEZ_RUNTIME_LOCK_FD", i32::MAX.to_string()),
        "malformed" => std::env::set_var("BEZ_RUNTIME_LOCK_FD", "not-a-descriptor"),
        "closed" => {
            let file = File::open(root.join("probe")).unwrap();
            std::env::set_var("BEZ_RUNTIME_LOCK_FD", file.as_raw_fd().to_string());
            drop(file);
        }
        _ => {}
    }
    let result = RuntimeLock::acquire_with_timeout(&root, Duration::ZERO);
    if case == "inherited" {
        let original = std::env::var("BEZ_RUNTIME_LOCK_FD")
            .unwrap()
            .parse::<i32>()
            .unwrap();
        let guard = result.expect("the actual inherited locked description must be accepted");
        assert_ne!(guard._file.as_raw_fd(), original);
        assert_ne!(
            unsafe { libc::fcntl(guard._file.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        drop(guard);
        assert!(
            unsafe { libc::fcntl(original, libc::F_GETFD) } >= 0,
            "original descriptor was closed"
        );
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join("runtime.lock"))
            .unwrap();
        assert_ne!(
            unsafe { flock(contender.as_raw_fd(), 2 | 4) },
            0,
            "dropping a duplicate released the inherited lock"
        );
    } else {
        let error = result
            .err()
            .expect("an unrelated or invalid descriptor cannot bypass the held lock");
        assert_eq!(
            error.to_string(),
            "another BezVPN operation owns the runtime lock"
        );
    }
    println!("runtime-lock-fixture-complete:{case}");
}

#[test]
fn runtime_lock_accepts_actual_inherited_description_without_closing_original() {
    let root = fixture();
    let owner = RuntimeLock::acquire_with_timeout(&root, Duration::ZERO).unwrap();
    child(&root, "inherited", Some(owner._file.as_raw_fd()));
    drop(owner);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn runtime_lock_refuses_same_inode_unlocked_and_mismatched_descriptions() {
    let root = fixture();
    let owner = RuntimeLock::acquire_with_timeout(&root, Duration::ZERO).unwrap();
    let same = OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("runtime.lock"))
        .unwrap();
    let other = File::open(root.join("probe")).unwrap();
    child(&root, "same-inode-unlocked", Some(same.as_raw_fd()));
    child(&root, "mismatched", Some(other.as_raw_fd()));
    drop((owner, same, other));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn runtime_lock_refuses_invalid_malformed_and_recycled_descriptors() {
    let root = fixture();
    let owner = RuntimeLock::acquire_with_timeout(&root, Duration::ZERO).unwrap();
    for case in ["invalid", "malformed", "closed"] {
        child(&root, case, None);
    }
    drop(owner);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn mac_runtime_native_lock_contention_is_a_nonblocking_deferral() {
    let root = fixture();
    // A concurrent fork can briefly retain even a close-on-exec descriptor.
    // Open both descriptions in a child that never spawns another process.
    child(&root, "contention", None);
    fs::remove_dir_all(root).unwrap();
}
