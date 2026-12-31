#[test]
fn windows_native_candidates_fail_before_accessing_desktop_state() {
    let state = std::env::temp_dir().join(format!(
        "bez-native-candidate-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    for (args, reason) in [
        (
            &["windows-native-worker", "smart-dns"][..],
            "staging-only candidate",
        ),
        (
            &["windows-native-worker", "full-tun"][..],
            "staging-only candidate",
        ),
        (
            &[
                "windows-native-worker",
                "smart-dns",
                "--worker",
                "other.exe",
            ][..],
            "Usage:",
        ),
    ] {
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_bezvpn"))
            .args(args)
            .env("BEZ_DESKTOP_STATE_DIR", &state)
            .env("BEZ_HOME", &state)
            .env("BEZ_RUNTIME_ROOT", &state)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        let error = String::from_utf8(result.stderr).unwrap();
        assert!(
            error.contains(reason) && error.contains("network settings unchanged"),
            "{error}"
        );
        assert!(!state.exists());
    }
}
