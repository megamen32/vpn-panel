use std::process::Command;

fn bez() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bez"));
    command.env_remove("BEZ_NATIVE_CLI");
    // A directory cannot be parsed as a JSON state file. Read-only and
    // unsupported commands must not touch the obsolete CLI state at all.
    command.env("BEZ_CLI_STATE_PATH", std::env::temp_dir());
    command
}

#[test]
fn native_help_does_not_read_legacy_state() {
    let result = bez().arg("--help").output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("Usage:"));
}

#[cfg(not(any(target_os = "macos", windows)))]
#[test]
fn native_status_does_not_read_legacy_state() {
    let result = bez().arg("status").output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let state: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(state.get("health").is_some());
}

#[test]
fn native_probe_reaches_native_entrypoint() {
    let result = bez().args(["probe", "telegram"]).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("service=telegram"));
}

#[cfg(not(any(target_os = "macos", windows)))]
#[test]
fn missing_platform_effect_fails_without_reading_or_writing_shadow_state() {
    let result = bez().args(["connection", "smart-dns"]).output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("platform adapter"));
}

#[test]
fn native_mac_readbacks_use_installed_facts_without_touching_shadow_state() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let dir = std::env::temp_dir().join(format!(
        "bez-native-cli-facts-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("state"), "mode=smart\n").unwrap();
    fs::write(dir.join("endpoint"), "auto-maxspeed\n").unwrap();
    fs::write(dir.join("proxy-mode"), "mode=socks\n").unwrap();
    fs::write(dir.join("ports"), "socks=28108\nhttp=28109\n").unwrap();
    fs::write(
        dir.join("config.json"),
        r#"{
        "inbounds":[{"tag":"bez-canary-node-de-grpc","listen":"127.0.0.1",
            "port":49161,"protocol":"socks","settings":{"auth":"noauth"}}],
        "outbounds":[{"tag":"de-grpc","protocol":"vless"}],
        "routing":{"rules":[{"type":"field","inboundTag":
            ["bez-canary-node-de-grpc"],"outboundTag":"de-grpc"}]}
    }"#,
    )
    .unwrap();
    let mut status = bez();
    status.env("BEZ_DESKTOP_STATE_DIR", &dir);
    let status = status.args(["status", "--json"]).output().unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let state: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(state["schema"], "bez.native.status.v1");
    assert_eq!(state["desktop"]["selectedEndpoint"], "auto-maxspeed");
    assert_eq!(state["connection"], "off"); // no SOCKS listener was fabricated
    let mut endpoint = bez();
    endpoint.env("BEZ_DESKTOP_STATE_DIR", &dir);
    let output = endpoint
        .args(["endpoint", "list", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let state: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(state["selected"], "auto-maxspeed");
    assert_eq!(state["candidates"], serde_json::json!(["de-grpc"]));
    assert!(state["active"].is_null());
    assert_eq!(
        fs::read_to_string(dir.join("endpoint")).unwrap(),
        "auto-maxspeed\n"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn version_matches_installed_cli_and_auto_updater_contract() {
    let output = bez().arg("version").output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        option_env!("BEZ_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
    );
    let mut command = bez();
    command.env("BEZ_CLI_VERSION", "1.3.3");
    let output = command.arg("version").output().unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "1.3.3");
}

#[test]
fn installed_wrapper_preserves_human_cli_and_json_is_explicit() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let dir = std::env::temp_dir().join(format!(
        "bez-native-wrapper-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let adapter = dir.join("legacy.sh");
    fs::write(
        &adapter,
        "#!/bin/sh\nprintf 'LEGACY:%s:%s\\n' \"$1\" \"$2\"\n",
    )
    .unwrap();
    #[cfg(not(any(target_os = "macos", windows)))]
    for (args, expected) in [
        (vec!["status"], "LEGACY:status:"),
        (vec!["endpoint", "list"], "LEGACY:endpoint:list"),
        (vec!["help"], "LEGACY:help:"),
        (vec!["--help"], "LEGACY:help:"),
    ] {
        let output = bez()
            .env("BEZ_NATIVE_CLI", &adapter)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), expected);
    }
    fs::write(dir.join("state"), "mode=smart\n").unwrap();
    fs::write(dir.join("endpoint"), "auto-maxspeed\n").unwrap();
    fs::write(dir.join("proxy-mode"), "mode=socks\n").unwrap();
    fs::write(dir.join("ports"), "socks=28108\nhttp=28109\n").unwrap();
    #[cfg(target_os = "macos")]
    {
        // Native hosts always choose their native entrypoint. A read-only
        // human status still has to work with a fixture, never the CI user's
        // actual profile nor the legacy adapter supplied below.
        let human = bez()
            .env("BEZ_NATIVE_CLI", &adapter)
            .env("BEZ_DESKTOP_STATE_DIR", &dir)
            .arg("status")
            .output()
            .unwrap();
        assert!(
            human.status.success(),
            "{}",
            String::from_utf8_lossy(&human.stderr)
        );
        let stdout = String::from_utf8_lossy(&human.stdout);
        assert!(stdout.contains("Endpoint: auto-maxspeed"), "{stdout}");
        assert!(!stdout.contains("LEGACY:"), "{stdout}");
    }
    let output = bez()
        .env("BEZ_NATIVE_CLI", &adapter)
        .env("BEZ_DESKTOP_STATE_DIR", &dir)
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let state: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(state["schema"], "bez.native.status.v1");
    assert_eq!(state["desktop"]["selectedEndpoint"], "auto-maxspeed");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn native_telemetry_and_proxy_use_user_state_without_bash() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let dir = std::env::temp_dir().join(format!(
        "bez-native-user-effects-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("state"), "mode=smart\n").unwrap();
    fs::write(dir.join("endpoint"), "auto-maxspeed\n").unwrap();
    fs::write(dir.join("proxy-mode"), "mode=socks\n").unwrap();
    fs::write(dir.join("ports"), "socks=28108\nhttp=28109\n").unwrap();
    let run = |arguments: &[&str]| {
        let output = bez()
            .env("BEZ_DESKTOP_STATE_DIR", &dir)
            .env("BEZ_NATIVE_CLI", "/nonexistent/bez-no-legacy")
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    assert_eq!(run(&["telemetry", "status"]), "off\n");
    assert_eq!(
        run(&["telemetry", "on"]),
        "bez: телеметрия endpoint-проверок включена\n"
    );
    assert_eq!(run(&["telemetry", "status"]), "on\n");
    assert_eq!(fs::read_to_string(dir.join("telemetry")).unwrap(), "on\n");
    assert_eq!(
        run(&["telemetry", "off"]),
        "bez: телеметрия endpoint-проверок выключена\n"
    );
    assert_eq!(run(&["telemetry", "status"]), "off\n");
    assert_eq!(
        run(&["proxy"]),
        concat!(
            "export http_proxy=http://127.0.0.1:28109\n",
            "export https_proxy=http://127.0.0.1:28109\n",
            "export all_proxy=socks5h://127.0.0.1:28108\n",
            "export HTTP_PROXY=http://127.0.0.1:28109\n",
            "export HTTPS_PROXY=http://127.0.0.1:28109\n",
            "export ALL_PROXY=socks5h://127.0.0.1:28108\n",
        )
    );
    assert_eq!(
        run(&["unproxy"]),
        "unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY\n"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn installed_native_commands_have_no_shell_dependency() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};
    let dir = std::env::temp_dir().join(format!(
        "bez-native-complete-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("state"), "mode=smart\n").unwrap();
    fs::write(dir.join("endpoint"), "auto-maxspeed\n").unwrap();
    fs::write(dir.join("proxy-mode"), "mode=socks\n").unwrap();
    fs::write(dir.join("ports"), "socks=28108\nhttp=28109\n").unwrap();
    fs::write(dir.join("config-base.json"), r#"{"outbounds":[{"tag":"de-route","protocol":"vless"}],"routing":{"rules":[],"balancers":[]}}"#).unwrap();
    let run = |arguments: &[&str]| {
        let output = bez()
            .env("BEZ_DESKTOP_STATE_DIR", &dir)
            .env("BEZ_NATIVE_CLI", "/nonexistent/no-shell")
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    assert_eq!(run(&["proxy-mode"]), "proxy mode: socks\n");
    assert!(run(&["proxy-mode", "http"]).contains("http"));
    assert_eq!(
        fs::read_to_string(dir.join("proxy-mode")).unwrap(),
        "mode=http\n"
    );
    assert_eq!(run(&["endpoint", "list"]), "de-route\n");
    assert_eq!(run(&["endpoint", "status"]), "auto-maxspeed\n");
    assert!(run(&["help"]).contains("connection"));
    assert!(run(&["smart-dns-health", "get"]).contains("\"timeout\":12"));
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn configured_connection_preview_uses_explicit_role_and_never_mutates_state() {
    use std::{fs, time::SystemTime};

    let id = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bez-configured-preview-{}-{id}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    let preview = || {
        bez()
            .env("BEZ_DESKTOP_STATE_DIR", &dir)
            .args(["connection", "configured", "--plan"])
            .output()
            .unwrap()
    };
    fs::write(
        dir.join("routing-profile.json"),
        br#"{"profile":"gateway","dns_integration":"dns_only"}"#,
    )
    .unwrap();
    let gateway = preview();
    assert!(
        gateway.status.success(),
        "{}",
        String::from_utf8_lossy(&gateway.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&gateway.stdout).unwrap();
    assert_eq!(plan["host"], "unchanged");
    assert_eq!(plan["lan"], "smart");

    let rejected = bez()
        .env("BEZ_DESKTOP_STATE_DIR", &dir)
        .args(["connection", "configured"])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("serve_lan_dns"));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

    fs::remove_file(dir.join("routing-profile.json")).unwrap();
    let local = preview();
    assert!(
        local.status.success(),
        "{}",
        String::from_utf8_lossy(&local.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&local.stdout).unwrap();
    assert_eq!(plan["profile"], "standalone");
    assert_eq!(plan["host"], "smart_dns");

    fs::write(
        dir.join("routing-profile.json"),
        br#"{"profile":"standalone","policy":"full","dns_integration":"dns_only"}"#,
    )
    .unwrap();
    let invalid = preview();
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("full routing requires dns_tun"));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn emits_go_backed_smart_dns_config_without_starting_network_services() {
    use std::{io::Write, process::Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_bez"))
        .args([
            "smart-dns-config",
            "--platform",
            "windows",
            "--cache",
            "unused-cache",
            "--socks-port",
            "28108",
            "--go-resolver",
            "127.0.0.1:21553",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"rules":[]}"#)
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let config: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(config["dns"]["final"], "go-policy");
    assert_eq!(config["dns"]["servers"][0]["server_port"], 21553);
    assert!(config["dns"].get("rules").is_none());
}
