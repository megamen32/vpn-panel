use super::*;
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires isolated network namespaces, Xray and PySocks"]
fn native_voice_packets() {
    let mut user = json!({"inbounds":[{"protocol":"socks","listen":"127.0.0.1"}],"routing":{"balancers":[{"tag":"guard","selector":["sticky"]}],"rules":[{"type":"field","domain":["domain:claude.ai"],"balancerTag":"guard"},{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}});
    bez_core::policy::smart_dns::prepare_voice(&mut user, "guard", 31000).unwrap();
    let (engine, _bridge) = forwarder(
        &json!({"socksPort":28108,"voicePort":31000}),
        "utun17",
        PathBuf::from("slots"),
    )
    .unwrap();
    assert!(Command::new("python3")
        .env("VOICE_TUN", "native-xray")
        .args([
            "../bez-core/tests/voice_live.py",
            &user.to_string(),
            &engine.to_string()
        ])
        .status()
        .unwrap()
        .success());
}
use bez_platform::adapters::macos_xray::{forward, is_utun_name};
use std::net::Ipv4Addr;
use std::os::unix::process::CommandExt;
#[cfg(target_os = "macos")]
#[path = "stalled.rs"]
mod stalled;
#[cfg(target_os = "macos")]
#[path = "../native_xray/utun.rs"]
mod utun;

fn slot(route: &str) -> Result<Ipv4Addr> {
    route
        .strip_suffix("/32")
        .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
        .filter(|ip| matches!(ip.octets(), [198, 18 | 19, _, _]))
        .ok_or_else(|| "invalid slot route".into())
}

// Only the existing user engine selects exits. This Xray has no public outbound.
fn forwarder(policy: &Value, name: &str, snapshot: PathBuf) -> Result<(Value, forward::Bridge)> {
    if !is_utun_name(name) {
        return Err("invalid Smart device".into());
    }
    let mut engine = json!({"inbounds":[{"tag":"bez-native-tun","protocol":"tun","settings":{"name":name,"mtu":1500}},
        {"tag":"socks-in","listen":"127.0.0.1","port":policy["socksPort"]}],
        "outbounds":[{"tag":"deny","protocol":"blackhole"}],"routing":{"rules":[]}});
    let bridge = forward::bind(&mut engine, policy, snapshot).map_err(|e| e.to_string())?;
    engine["inbounds"].as_array_mut().unwrap().pop();
    let port = if policy["voicePort"].is_null() {
        &policy["socksPort"]
    } else {
        &policy["voicePort"]
    };
    engine["outbounds"].as_array_mut().unwrap().push(json!({"tag":"media","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":port}]}}));
    engine["routing"]["rules"].as_array_mut().unwrap().extend([("udp",3478),("tcp",443)].map(|(network,port)|json!({"type":"field","network":network,"port":port,"outboundTag":"media"})));
    Ok((engine, bridge))
}

#[cfg(target_os = "macos")]
pub(super) fn launch() -> Result<i32> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("Smart requires launchd".into());
    }
    unsafe {
        libc::umask(0o077);
        libc::signal(
            libc::SIGTERM,
            signal_handler as *const () as libc::sighandler_t,
        );
    }
    let (name, fd) = utun::create_utun()?;
    run(
        "/sbin/ifconfig",
        &[
            &name,
            "inet",
            "172.31.255.245",
            "172.31.255.246",
            "netmask",
            "255.255.255.252",
            "mtu",
            "1500",
            "up",
        ],
        None,
        Duration::from_secs(4),
    )?;
    // It only leaves a note: without it Smart works as before.
    thread::spawn(stalled::note);
    supervise(name, fd)
}

fn supervise(name: String, fd: std::os::fd::OwnedFd) -> Result<i32> {
    let policy = read_json(&support("smart-dns.json"))?;
    let snapshot = support("smart-slots.json");
    let (engine, bridge) = forwarder(&policy, &name, snapshot.clone())?;
    let path = support("smart-forward.json");
    save(&path, engine.to_string().as_bytes(), 0o644)?;
    let binary = support("runtime/xray");
    trusted(&binary, false)?;
    let mut child = Command::new(binary)
        .args(["run", "-config"])
        .arg(path)
        .env("XRAY_TUN_FD", "0")
        .stdin(Stdio::from(fd.try_clone().map_err(|e| e.to_string())?))
        .gid(65534)
        .uid(65534)
        .spawn()
        .map_err(|e| e.to_string())?;
    let result = (|| {
        thread::sleep(Duration::from_millis(250));
        if child.try_wait().map_err(|e| e.to_string())?.is_some() {
            return Err("Smart Xray exited".into());
        }
        voice::change(&name, [203, 0, 113, 1].into(), true)?;
        voice::replay(&name, &policy)?;
        save(&support("smart-device"), name.as_bytes(), 0o600)?;
        let input=json!({"policy":policy,"snapshot":snapshot,"port":DNS_PORT,"routes":support("smart-routes.sock")}).to_string();
        let accept = thread::spawn(move || while bridge.accept_once().is_ok() {});
        let dns = thread::spawn(move || server::native(input, &name));
        loop {
            if SIGNAL.load(Ordering::Relaxed) != 0 {
                return Ok(0);
            }
            if child.try_wait().map_err(|e| e.to_string())?.is_some()
                || dns.is_finished()
                || accept.is_finished()
            {
                return Err("Smart worker stopped".into());
            }
            thread::sleep(Duration::from_millis(200));
        }
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}

pub(super) fn install(name: &str, route: &str) -> Result<()> {
    voice::change(name, slot(route)?, true)
}
#[test]
fn native_switch() {
    let policy =
        json!({"rules":[["proxy",["chatgpt.com"],[]]],"socksPort":28108,"voicePort":28109});
    let (engine, _bridge) = forwarder(&policy, "utun17", PathBuf::from("slots")).unwrap();
    assert_eq!(engine["inbounds"].as_array().unwrap().len(), 1);
    assert_eq!(engine["inbounds"][0]["settings"]["name"], "utun17");
    assert_eq!(engine["routing"]["rules"][0]["outboundTag"], "bez-slots");
    assert!(!engine.to_string().contains("sing-box"));
    assert!(slot("198.18.0.1/32").is_ok());
    for bad in ["0.0.0.0/0", "198.18.0.1/15", "10.77.0.10/32"] {
        assert!(slot(bad).is_err());
    }
}
