use crate::device::{ask, download, lan, local, read, say, write, Failure, Home, Settings, Stored};
use bez_gateway::compose::{compose, sample, Composed, Options};
use bez_gateway::names::Name;
use bez_gateway::pick::{groups, healths, pick};
use bez_gateway::step::{fetched, step, Action, Model, Seen, Timing};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_secs(5);
const ORDINARY: &str = "ya.ru";
const CHECK: &str = "www.gstatic.com";
const LOG: &str = "/tmp/bez-gateway.log";
const LOG_LIMIT: u64 = 1 << 20;

fn options(settings: &Settings, lan: Ipv4Addr, resolver: Ipv4Addr) -> Options {
    Options {
        servers: settings.servers,
        ..Options::new(lan, resolver)
    }
}

pub fn build(
    settings: &Settings,
    stored: &Stored,
    lan: Ipv4Addr,
    resolver: Ipv4Addr,
) -> Result<Composed, Failure> {
    let o = options(settings, lan, resolver);
    compose(&stored.servers, &stored.policy, &stored.chosen, &o)
}

pub fn check(home: &Home, config: &str) -> Result<(), Failure> {
    // A configuration parser may echo malformed credential-bearing fields.
    // Neither stdout nor stderr from this process is diagnostic-safe.
    let status = xray(home, &["run", "-test", "-c", config], "60MiB")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(say("xray"))?;
    if status.success() {
        return Ok(());
    }
    Err(match status.code() {
        Some(code) => format!("Xray refused the configuration (exit {code})"),
        None => "Xray refused the configuration (terminated)".to_owned(),
    })
}

fn xray(home: &Home, arguments: &[&str], memory: &str) -> Command {
    let mut command = Command::new(home.file("xray"));
    command
        .args(arguments)
        .current_dir(&home.0)
        .stdin(Stdio::null())
        .env("GOMAXPROCS", "1")
        .env("GOMEMLIMIT", memory)
        .env("GOGC", "50");
    command
}

struct Engine<'a> {
    home: &'a Home,
    memory: String,
    child: Option<Child>,
    /// The server each group was moved to since this Xray started.
    picked: BTreeMap<String, String>,
}
impl Engine<'_> {
    fn running(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }
    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    fn start(&mut self) -> Result<(), Failure> {
        self.stop();
        self.picked.clear();
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(LOG)
            .map_err(say(LOG))?;
        let copy = log.try_clone().map_err(say(LOG))?;
        let mut command = xray(self.home, &["run", "-c", "config.json"], &self.memory);
        command.stdout(log).stderr(copy);
        // Xray must not outlive its keeper: a second one could not take the ports.
        // SAFETY: prctl is async-signal-safe and touches only the new process.
        unsafe {
            command.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                Ok(())
            });
        }
        self.child = Some(command.spawn().map_err(say("xray"))?);
        Ok(())
    }
    /// Moves the groups whose server loses connections or became much slower.
    fn steer(&mut self, config: &Value) -> Result<(), Failure> {
        let listen = |key: &str| config[key]["listen"].as_str().unwrap_or_default();
        let known = healths(&local(listen("metrics"), "/debug/vars")?);
        for (group, members) in groups(config) {
            let now = self.picked.get(&group).map(String::as_str);
            let Some(server) = pick(now, &members, &known) else {
                continue;
            };
            let address = format!("--server={}", listen("api"));
            let order = ["api", "bo", &address, "-b", &group, server];
            let output = xray(self.home, &order, "20MiB")
                .output()
                .map_err(say("xray"))?;
            if !output.status.success() {
                let text = String::from_utf8_lossy(&output.stderr).into_owned();
                return Err(format!("{group} did not move: {}", text.trim()));
            }
            eprintln!("bez-gateway: {group} goes through {server}");
            self.picked.insert(group, server.to_owned());
        }
        Ok(())
    }
    fn answers(&mut self, lan: Ipv4Addr, host: &str, within: Duration) -> bool {
        let begun = Instant::now();
        while begun.elapsed() < within && self.running() {
            if ask(lan, host) == Some(lan) {
                return true;
            }
            sleep(Duration::from_millis(500));
        }
        false
    }
    /// Puts a new configuration to work, or leaves the previous one working.
    fn adopt(&mut self, fresh: &Value, lan: Ipv4Addr) -> Result<(), Failure> {
        let file = |name| self.home.file(name);
        let (active, next) = (file("config.json"), file("config.next.json"));
        let before = read::<Value>(&active).ok();
        if before.as_ref() == Some(fresh) && self.running() {
            return Ok(());
        }
        let host = sample(fresh).ok_or("no site to check")?;
        write(&next, fresh)?;
        check(self.home, "config.next.json")?;
        std::fs::rename(&next, &active).map_err(say("config.json"))?;
        self.start()?;
        if self.answers(lan, &host, Duration::from_secs(40)) {
            return Ok(());
        }
        if let Some(before) = before {
            write(&active, &before)?;
            self.start()?;
            return Err("the new configuration did not answer, the previous one is back".into());
        }
        Err("the new configuration did not answer".into())
    }
}

fn update(
    engine: &mut Engine,
    settings: &Settings,
    model: &Model,
    stored: &Stored,
) -> Result<Stored, Failure> {
    let fresh = Stored {
        servers: download(settings, "xray-json")?,
        policy: download(settings, "happ-json")?,
        ..stored.clone()
    };
    let lan = lan().ok_or("no home network")?;
    apply(engine, settings, &fresh, lan, model.resolver)
}

fn apply(
    engine: &mut Engine,
    settings: &Settings,
    stored: &Stored,
    lan: Ipv4Addr,
    resolver: Ipv4Addr,
) -> Result<Stored, Failure> {
    let made = build(settings, stored, lan, resolver)?;
    engine.adopt(&made.config, lan)?;
    let kept = Stored {
        chosen: made.chosen,
        resolver: Some(resolver),
        ..stored.clone()
    };
    write(&engine.home.file("stored.json"), &kept)?;
    Ok(kept)
}

fn trim_log() {
    if std::fs::metadata(LOG).is_ok_and(|m| m.len() > LOG_LIMIT) {
        let _ = std::fs::File::create(LOG);
    }
}

pub fn run(home: &Home) -> Result<(), Failure> {
    let settings: Settings = read(&home.file("settings.json"))?;
    let mut stored: Stored = read(&home.file("stored.json"))?;
    let timing = Timing::default();
    let clock = Instant::now();
    let mut panel_check = None;
    let mut engine = Engine {
        home,
        memory: settings.xray_memory.clone(),
        child: None,
        picked: BTreeMap::new(),
    };
    let config = || read::<Value>(&home.file("config.json")).unwrap_or_default();
    let served = |c: &Value| c["inbounds"][0]["listen"].as_str()?.parse().ok();
    let first = settings.resolver()?;
    let mut active = config();
    let mut model = Model::new(served(&active), stored.resolver.unwrap_or(first));
    // Let Xray come up on what is stored before asking for news.
    model.fetch_at = 20;
    loop {
        if panel_check.is_none_or(|last: Instant| last.elapsed() >= Duration::from_secs(60)) {
            crate::kvm_panel::maintain(home);
            panel_check = Some(Instant::now());
        }
        let address = lan();
        let running = engine.running();
        let probe = address.filter(|a| running && model.lan == Some(*a));
        let local = probe.and_then(|a| Some(ask(a, &sample(&active)?) == Some(a)));
        let upstream = probe
            .filter(|_| local == Some(true))
            .map(|a| ask(a, ORDINARY).is_some());
        let spare = (upstream == Some(false))
            .then(|| {
                let mut others = settings.resolvers.iter().filter(|r| **r != model.resolver);
                others.find(|r| ask(**r, ORDINARY).is_some()).copied()
            })
            .flatten();
        let seen = Seen {
            now: clock.elapsed().as_secs(),
            lan: address,
            running,
            local,
            upstream,
            spare,
        };
        let (next, actions) = step(&model, &seen, &timing);
        let before = std::mem::replace(&mut model, next);
        for action in actions {
            let result = match action {
                Action::Start | Action::Restart => engine.start(),
                Action::Render { lan, resolver } => {
                    let result = apply(&mut engine, &settings, &stored, lan, resolver);
                    if result.is_err() {
                        // Not in force, so the next round sees the change again.
                        model.lan = before.lan;
                        model.resolver = before.resolver;
                    }
                    result.map(|kept| stored = kept)
                }
                Action::Fetch => update(&mut engine, &settings, &model, &stored).map(|kept| {
                    stored = kept;
                    model.lan = address;
                    model = fetched(&model, clock.elapsed().as_secs(), &timing);
                }),
            };
            if let Err(error) = result {
                eprintln!("bez-gateway: {error}");
            }
            active = config();
        }
        if local == Some(true) {
            if let Err(error) = engine.steer(&active) {
                eprintln!("bez-gateway: {error}");
            }
        }
        trim_log();
        sleep(TICK);
    }
}

pub fn render(home: &Home) -> Result<(), Failure> {
    let settings: Settings = read(&home.file("settings.json"))?;
    let stored: Stored = read(&home.file("stored.json"))?;
    let lan = lan().ok_or("no home network")?;
    let resolver = stored.resolver.unwrap_or(settings.resolver()?);
    println!("{:#}", build(&settings, &stored, lan, resolver)?.config);
    Ok(())
}

pub fn status(home: &Home) -> Result<(), Failure> {
    health(home).map(|text| println!("{text}"))
}

/// Asks the gateway the way a home device would, down to a real site.
pub fn health(home: &Home) -> Result<String, Failure> {
    let lan = lan().ok_or("Нет домашней сети: проверьте кабель.")?;
    let config: Value = read(&home.file("config.json"))?;
    let site = sample(&config).ok_or("Список сайтов пуст.")?;
    // One lost packet is not a verdict.
    let ask = |host: &str| (0..3).find_map(|_| ask(lan, host));
    if ask(&site) != Some(lan) {
        return Err(format!("Не работает: {lan} не отвечает на запросы DNS."));
    }
    if ask(ORDINARY).is_none() {
        return Err("DNS работает, но обычные сайты не находятся: проверьте интернет.".into());
    }
    let count = config["dns"]["hosts"].as_object().map_or(0, |h| h.len());
    let servers = config["burstObservatory"]["subjectSelector"]
        .as_array()
        .map_or(0, Vec::len);
    // Google's check page is tiny; when it is not listed, any listed site will do.
    let listed = config["dns"]["hosts"].as_object().is_some_and(|hosts| {
        hosts
            .keys()
            .filter_map(|k| Name::parse(k))
            .any(|n| n.covers(CHECK))
    });
    let host = if listed { CHECK } else { &site };
    let output = Command::new("curl")
        .args(["-q", "-sS", "-o", "/dev/null", "-m", "20"])
        .args(["--resolve", &format!("{host}:443:{lan}")])
        .arg(format!("https://{host}/generate_204"))
        .output()
        .map_err(say("curl"))?;
    if !output.status.success() {
        return Err("DNS работает, но ни один сервер VPN не ответил.".into());
    }
    Ok(format!(
        "Работает. Сайтов в списке: {count}, серверов: {servers}.\nВ роутере укажите DNS-сервер {lan}."
    ))
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FakeHome(Home);
    impl FakeHome {
        fn new(script: &str) -> Self {
            static COUNT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "bez-xray-diagnostic-fixture-{}-{}",
                std::process::id(),
                COUNT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&dir).unwrap();
            let home = Self(Home(dir));
            let xray = home.0.file("xray");
            std::fs::write(&xray, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&xray, std::fs::Permissions::from_mode(0o700)).unwrap();
            home
        }
    }
    impl Drop for FakeHome {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0 .0);
        }
    }

    #[test]
    fn diagnostics_xray_config_failure_is_status_only() {
        let home = FakeHome::new("printf '%s\n' 'https://fixture.invalid/sub/fictional-token' >&2; printf '%s\n' 'invalid UUID 00000000-0000-4000-8000-000000000001'; exit 23");
        let error = check(&home.0, "config.json").unwrap_err();
        assert_eq!(error, "Xray refused the configuration (exit 23)");
        assert!(!error.contains("fictional-token"));
        assert!(!error.contains("00000000-0000-4000-8000-000000000001"));
    }

    #[test]
    fn diagnostics_xray_config_success_still_succeeds() {
        let home = FakeHome::new(
            "printf '%s\n' 'fictional-token'; printf '%s\n' 'fictional-uuid' >&2; exit 0",
        );
        assert!(check(&home.0, "config.json").is_ok());
    }
}
