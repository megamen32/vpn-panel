use super::*;

#[test]
fn proxy_supervisor_is_not_a_native_tun_job() {
    let args = |mode: &str| {
        vec![
            "/app/bez-native-xray".into(),
            mode.into(),
            "/app/xray".into(),
            "/app/config.json".into(),
        ]
    };
    assert!(!native_tun_arguments(&args("proxy")));
    assert!(native_tun_arguments(&args("run")));
    assert!(!native_tun_arguments(&args("status")));
    assert!(native_tun_arguments(&[
        "python3".into(),
        "/app/native-xray.py".into(),
        "run".into()
    ]));
}

#[test]
fn native_tun_readiness_waits_for_route_ack_after_the_listener_is_ready() {
    let start = Instant::now();
    let elapsed = std::cell::Cell::new(Duration::ZERO);
    let observations = std::cell::Cell::new(0);
    // Actual canary: the SOCKS listener was ready while 179 routes were
    // still being installed. No valid state exists before the final ACK.
    let result = wait_native_interface(
        NATIVE_XRAY_READY_TIMEOUT,
        |_| {
            observations.set(observations.get() + 1);
            Ok((elapsed.get() >= Duration::from_secs(18)).then(|| "utun5".into()))
        },
        || Ok(()),
        || start + elapsed.get(),
        |delay| elapsed.set(elapsed.get() + delay),
    )
    .expect("a still-live route phase must be allowed to publish its verified state");
    assert_eq!(result, "utun5");
    assert_eq!(elapsed.get(), Duration::from_secs(18));
    assert!(observations.get() > 1);
}

#[test]
fn native_tun_readiness_bounds_absent_stale_and_late_status() {
    let start = Instant::now();
    let elapsed = std::cell::Cell::new(Duration::ZERO);
    let limit = Duration::from_millis(350);
    let error = wait_native_interface(
        limit,
        |remaining| {
            assert!(remaining <= limit.saturating_sub(elapsed.get()));
            // Absent, stale-PID and invalid-interface status all fail the
            // native adapter readback and cannot certify a working TUN.
            Ok(None)
        },
        || Ok(()),
        || start + elapsed.get(),
        |delay| elapsed.set(elapsed.get() + delay),
    )
    .unwrap_err();
    assert!(error.to_string().contains("did not become ready"));
    assert_eq!(elapsed.get(), limit);

    elapsed.set(Duration::ZERO);
    let error = wait_native_interface(
        limit,
        |_| {
            elapsed.set(limit);
            Ok(Some("utun5".into()))
        },
        || Ok(()),
        || start + elapsed.get(),
        |_| panic!("late status must fail before another wait"),
    )
    .unwrap_err();
    assert!(error.to_string().contains("did not become ready"));
}

#[test]
fn native_tun_readiness_honors_stop_before_and_after_a_probe() {
    let start = Instant::now();
    for stop_during_probe in [false, true] {
        let stopped = std::cell::Cell::new(!stop_during_probe);
        let observations = std::cell::Cell::new(0);
        let error = wait_native_interface(
            NATIVE_XRAY_READY_TIMEOUT,
            |_| {
                observations.set(observations.get() + 1);
                stopped.set(true);
                Ok(Some("utun5".into()))
            },
            || {
                if stopped.get() {
                    Err("STOP latch".into())
                } else {
                    Ok(())
                }
            },
            || start,
            |_| panic!("STOP must not wait or accept a ready result"),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "STOP latch");
        assert_eq!(observations.get(), usize::from(stop_during_probe));
    }
}
