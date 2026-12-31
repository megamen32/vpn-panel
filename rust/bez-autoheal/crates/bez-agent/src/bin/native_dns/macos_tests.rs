use super::*;
#[test]
fn empty_dns_snapshot_finishes_deactivation_before_health_policy_and_surfaces_failure() {
    let called = std::cell::Cell::new(false);
    assert!(complete_empty_dns_snapshot(&[], || {
        called.set(true);
        Ok(())
    })
    .unwrap());
    assert!(called.get());
    // A nonempty service snapshot must not be disabled by this recovery path.
    assert!(!complete_empty_dns_snapshot(
        &["12345678-1234-1234-1234-1234567890ab".into()],
        || panic!("owned DNS must remain active")
    )
    .unwrap());
    assert!(complete_empty_dns_snapshot(&[], || Err("restore failed".into())).is_err());
}

#[test]
fn stop_attempts_both_components_even_after_recovery_and_dns_failures() {
    let called = std::cell::RefCell::new(Vec::new());
    let error = finish_recovery(
        Err("damaged journal".into()),
        true,
        || {
            called.borrow_mut().push("dns");
            Err("DNS snapshot unavailable".into())
        },
        || {
            called.borrow_mut().push("vpn");
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(*called.borrow(), ["dns", "vpn"]);
    assert!(error.contains("damaged journal"));
    assert!(error.contains("DNS snapshot unavailable"));
}

#[test]
fn stop_interrupts_an_inflight_health_probe_before_the_network_timeout() {
    let path =
        std::env::temp_dir().join(format!("bez-native-dns-stop-test-{}", std::process::id()));
    let _ = fs::remove_file(&path);
    let trigger = path.clone();
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        fs::write(trigger, b"stop").unwrap();
    });
    let started = Instant::now();
    let result = try_run_guarded(
        "/bin/sleep",
        &["10"],
        None,
        Duration::from_secs(2),
        Some(&path),
    );
    writer.join().unwrap();
    let _ = fs::remove_file(path);
    assert!(result.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "STOP must interrupt the child while the DNS lock is held"
    );
}

#[test]
fn a_long_check_leaves_the_lock_to_the_person() {
    let path = std::env::temp_dir().join(format!("bez-native-dns-lock-{}", std::process::id()));
    let lock = || {
        let file = File::create(&path).unwrap();
        let taken = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
        taken.then_some(file)
    };
    // A child that another test has just started holds the file until it runs
    // its program, so a lock that should be free is asked for more than once.
    let free = || {
        (0..400).find_map(|_| {
            lock().or_else(|| {
                std::thread::sleep(std::time::Duration::from_millis(5));
                None
            })
        })
    };
    let held = free().unwrap();
    assert!(lock().is_none());
    let (held, off) = health::without_lock(held, || free().is_some(), free).unwrap();
    assert!(off, "Smart DNS can be turned off during the check");
    assert!(lock().is_none(), "what follows from the check has the lock");
    // The person's action is still running: nothing follows from the check.
    let mut person = None;
    let after = health::without_lock(held, || person = free(), || None);
    assert!(after.is_none() && person.is_some());
    fs::remove_file(path).unwrap();
}
