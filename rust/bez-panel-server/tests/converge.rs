#![cfg(all(unix, feature = "subscription-pg-sqlx"))]
use serde_json::Value;
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn router_cycle() {
    let root = std::env::temp_dir().join(format!("fake-router-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    for dir in [
        "etc/config",
        "etc/init.d",
        "etc/vpn-panel-smart-edge-failover",
        "tmp",
        "bin",
        "lib",
    ] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    for file in [
        "ssh",
        "uci",
        "etc/init.d/firewall",
        "etc/init.d/dnsmasq",
        "bin/dnsmasq",
    ] {
        let path = root.join(file);
        fs::write(&path, include_str!("fake-router.sh")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(
        root.join("lib/vpn-panel-smart-dns-pool.sh"),
        include_str!("../../../deploy/router/dhcp/smart-dns-pool.sh").replace("/var/run", "."),
    )
    .unwrap();
    let write = |file: &str, data: &str| fs::write(root.join(file), data).unwrap();
    let read = |file: &str| fs::read_to_string(root.join(file)).unwrap();
    let fw = "etc/config/firewall";
    let dhcp = "etc/config/dhcp";
    let policy = "etc/vpn-panel-dnsmasq.d/smart-dns.conf";
    let rules = "etc/vpn-panel-smart-dns.domains";
    write(fw, "firewall.other=zone\n");
    write(dhcp,"dhcp.@dnsmasq[0].server=10.77.0.12 10.77.0.5#2053\ndhcp.@dnsmasq[0].allservers=1\ndhcp.lan.dhcp_option=3,foo 6,wrong\n");
    write(
        "policy",
        r#"{"rules":[{"id":"a","text":"qa.example.org","match":"exact","through":["vpn2"],"conditions":["internalDns"]},{"id":"b","text":"skip.example.org","match":"suffix","through":["direct"],"conditions":["internalDns"]}]}"#,
    );
    write(
        "infra",
        r#"{"networkMap":{"routerAddress":"10.77.0.1","resolverAddress":"10.77.0.12"},"routing":{"homeNetwork":{"cidr":"10.77.0.0/24"}}}"#,
    );
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_bez-panel-server"))
            .env_clear()
            .env("PATH", format!("{}:/usr/bin", root.display()))
            .env("VPN_PANEL_SMART_DNS_POLICY", root.join("policy"))
            .env("VPN_PANEL_ROUTER_HOST", "fake.invalid")
            .env("VPN_PANEL_INFRA_CONFIG", root.join("infra"))
            .current_dir(&root)
            .arg("converge-router-lan")
            .arg("--json")
            .args(args)
            .output()
            .unwrap()
    };
    let ok = |args: &[&str]| {
        let o = run(args);
        assert!(o.status.success(), "{o:?}");
        serde_json::from_slice::<Value>(&o.stdout).unwrap()
    };
    assert!(!ok(&["--check"])["pending"].as_array().unwrap().is_empty());
    assert!(!root.join("events").exists());
    let before = read(fw);
    write("fail-reload", "");
    assert!(!run(&[]).status.success());
    assert_eq!(read(fw), before);
    let original = read(dhcp);
    write("fail-restart", "");
    assert!(!run(&[]).status.success());
    assert_eq!(read(dhcp), original);
    assert!(!root.join(policy).exists());
    assert!(read(fw).contains("vpn_panel_public_smart_edge_https.src_dip=203.0.113.1"));
    ok(&[]);
    assert!(read(dhcp).contains("3,foo 6,10.77.0.1"));
    assert!(read(dhcp).contains("10.77.0.12 10.77.0.5#2053"));
    assert!(read(policy).contains("rebind-domain-ok=/qa.example.org/"));
    assert!(!read(rules).contains("skip.example.org"));
    let events = read("events");
    assert_eq!(ok(&[])["changed"], serde_json::json!([]));
    assert_eq!(read("events"), events);
    write("race", "");
    write(fw, &read(fw).replace("10.77.0.12", "10.77.0.5"));
    let stale = run(&[]);
    assert!(!stale.status.success());
    assert!(String::from_utf8_lossy(&stale.stderr).contains("router state changed"));
    assert_eq!(read("events"), events);
    write(rules, "stale");
    let saved = read(policy);
    write("fail---test", "");
    assert!(!run(&[]).status.success());
    assert_eq!(read(policy), saved);
    assert_eq!(read(rules), "stale");
    write("fail-restart", "");
    assert!(!run(&[]).status.success());
    assert_eq!(read(policy), saved);
    assert_eq!(read(rules), "stale");
    ok(&[]);
    assert!(read(fw).contains("dest_ip=10.77.0.5"));
    assert_eq!(ok(&["--check"])["pending"], serde_json::json!([]));
    fs::remove_dir_all(root).unwrap();
}
