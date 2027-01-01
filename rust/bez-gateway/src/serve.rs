use crate::device::{ask, download, lan, local, read, say, write, Failure, Home, Settings, Stored};
use crate::kvm;
use bez_gateway::compose::{compose, country, dns_answer, sample, Composed, Options};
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
const LOG: &str = "xray.log";
const LOG_LIMIT: u64 = 1 << 20;

fn options(settings: &Settings, lan: Ipv4Addr, resolver: Ipv4Addr) -> Options {
    Options {
        servers: settings.servers,
        dns_answer: settings.dns_answer.unwrap_or(lan),
        ..Options::new(lan, resolver)
    }
}

pub fn build(
    settings: &Settings,
    stored: &Stored,
    lan: Ipv4Addr,
    resolver: Ipv4Addr,
    panel: bool,
) -> Result<Composed, Failure> {
    let o = Options {
        site_rules: stored.site_rules.clone(),
        telegram_source: panel.then(|| kvm::lan_prefix(lan)).flatten(),
        ..options(settings, lan, resolver)
    };
    compose(&stored.servers, &stored.policy, &stored.chosen, &o)
}

pub fn check(home: &Home, config: &str) -> Result<(), Failure> {
    let status = xray(home, &["run", "-test", "-c", config], "60MiB")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(say("xray"))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("Xray refused the configuration ({status})"))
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
            .open(self.home.file(LOG))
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
    fn answers(&mut self, lan: Ipv4Addr, host: &str, answer: Ipv4Addr, within: Duration) -> bool {
        let begun = Instant::now();
        while begun.elapsed() < within && self.running() {
            if ask(lan, host) == Some(answer) {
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
        let answer = dns_answer(fresh).ok_or("no DNS answer to check")?;
        write(&next, fresh)?;
        check(self.home, "config.next.json")?;
        std::fs::rename(&next, &active).map_err(say("config.json"))?;
        if self.start().is_ok() && self.answers(lan, &host, answer, Duration::from_secs(40)) {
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
    let made = build(settings, stored, lan, resolver, kvm::enabled(engine.home))?;
    engine.adopt(&made.config, lan)?;
    let kept = Stored {
        chosen: made.chosen,
        resolver: Some(resolver),
        ..stored.clone()
    };
    write(&engine.home.file("stored.json"), &kept)?;
    Ok(kept)
}

fn has_telegram(config: &Value) -> bool {
    config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|inbound| inbound["tag"] == "telegram")
}

fn self_metrics(listen: &str) -> Option<BTreeMap<String, bez_gateway::pick::Health>> {
    local(listen, "/debug/vars")
        .ok()
        .map(|report| healths(&report))
}

fn trim_log(home: &Home) {
    let path = home.file(LOG);
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > LOG_LIMIT) {
        let _ = std::fs::File::create(path);
    }
}

fn bootstrap(home: &Home) -> Result<(Settings, kvm::Outcomes), Failure> {
    // The image can start its keeper with the two binaries but no user
    // credentials. Do not disturb a damaged or incomplete existing setup.
    if !kvm::enabled(home) || home.file("settings.json").exists() || !home.file("xray").is_file() {
        return Err("Не удалось прочитать настройки BezVPN.".into());
    }
    let seed = Settings {
        subscription: String::new(),
        dns_answer: None,
        resolvers: crate::device::resolvers(),
        servers: 10,
        xray_memory: "28MiB".into(),
    };
    let resolver = seed.resolver()?;
    let mut outcomes = kvm::Outcomes::new();
    loop {
        let _ = kvm::restore(home);
        let address = lan();
        kvm::consume(home, &mut outcomes, |change| {
            let address = address.ok_or("Нет домашней сети.")?;
            let fresh = kvm::changed(change, &Stored::default(), &seed)?;
            let settings = seed.for_stored(&fresh);
            if settings.subscription.is_empty() {
                return Err("Сначала вставьте подписку.".into());
            }
            let made = build(&settings, &fresh, address, resolver, true)?;
            let mut engine = Engine {
                home,
                memory: settings.xray_memory.clone(),
                child: None,
                picked: BTreeMap::new(),
            };
            let result = engine.adopt(&made.config, address).and_then(|_| {
                health(home)?;
                write(
                    &home.file("stored.json"),
                    &Stored {
                        chosen: made.chosen,
                        resolver: Some(resolver),
                        replacement: None,
                        ..fresh
                    },
                )?;
                write(&home.file("settings.json"), &settings)
            });
            engine.stop();
            if result.is_err() {
                let _ = std::fs::remove_file(home.file("config.json"));
            }
            result
        });
        kvm::report(
            home,
            address,
            false,
            &Default::default(),
            false,
            &outcomes,
            &Default::default(),
        );
        if let Ok(settings) = read(&home.file("settings.json")) {
            return Ok((settings, outcomes));
        }
        sleep(TICK);
    }
}

pub fn run(home: &Home) -> Result<(), Failure> {
    let (initial, mut outcomes) = match read::<Settings>(&home.file("settings.json")) {
        Ok(settings) => (settings, kvm::Outcomes::new()),
        Err(_) => bootstrap(home)?,
    };
    let mut stored: Stored = read(&home.file("stored.json"))?;
    let mut settings = initial.for_stored(&stored);
    let mut web_due = 0;
    let timing = Timing::default();
    let clock = Instant::now();
    let mut engine = Engine {
        home,
        memory: settings.xray_memory.clone(),
        child: None,
        picked: BTreeMap::new(),
    };
    let config = || read::<Value>(&home.file("config.json")).unwrap_or_default();
    let served = |c: &Value| c["inbounds"][0]["listen"].as_str()?.parse().ok();
    let first = settings.resolver()?;
    let resolver = stored.resolver.unwrap_or(first);
    // Browser edits trial config.json first. Always rebuild from the last
    // committed metadata after a keeper interruption during that trial.
    let panel = kvm::enabled(home);
    if panel || has_telegram(&config()) {
        if let Some(address) = lan() {
            let committed = build(&settings, &stored, address, resolver, panel)?;
            write(&home.file("config.json"), &committed.config)?;
        }
    }
    let mut active = config();
    let mut model = Model::new(served(&active), resolver);
    // Let Xray come up on what is stored before asking for news.
    model.fetch_at = 20;
    model.lan = None;
    loop {
        let address = lan();
        let running = engine.running();
        let probe = address.filter(|a| running && model.lan == Some(*a));
        let local = probe.and_then(|a| {
            let answer = dns_answer(&active)?;
            Some(ask(a, &sample(&active)?) == Some(answer))
        });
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
        let now = clock.elapsed().as_secs();
        if now >= web_due {
            let _ = kvm::restore(home);
            web_due = now + 30;
        }
        if let Some(address) = address {
            kvm::consume(home, &mut outcomes, |change| {
                let expected = match &change {
                    kvm::Change::Site { host, proxy } => {
                        kvm::domain(host).map(|name| (name, *proxy))
                    }
                    _ => None,
                };
                let fresh = kvm::changed(change, &stored, &settings)?;
                let made = build(&settings, &fresh, address, model.resolver, true)?;
                let expected_answer = dns_answer(&made.config).ok_or("no DNS answer to check")?;
                let old = active.clone();
                engine.adopt(&made.config, address)?;
                let accepted = || {
                    if let Some((host, proxy)) = expected {
                        let response = (0..3).find_map(|_| ask(address, &host));
                        if !response.is_some_and(|resolved| (resolved == expected_answer) == proxy) {
                            return Err("DNS did not confirm the requested site rule".into());
                        }
                    }
                    health(home)?;
                    let committed = Stored {
                        chosen: made.chosen,
                        resolver: Some(model.resolver),
                        ..fresh
                    };
                    write(&home.file("stored.json"), &committed)?;
                    Ok(committed)
                };
                stored = match accepted() {
                    Ok(committed) => committed,
                    Err(error) => {
                        write(&home.file("config.json"), &old)?;
                        engine.start()?;
                        return Err(error);
                    }
                };
                settings = initial.for_stored(&stored);
                active = config();
                model.lan = Some(address);
                Ok(())
            });
        }
        if kvm::enabled(home) {
            let running = engine.running();
            let observatory = active["metrics"]["listen"]
                .as_str()
                .filter(|_| running && local == Some(true) && upstream == Some(true))
                .and_then(|listen| self_metrics(listen));
            let countries = kvm::countries(&active, &engine.picked, observatory.as_ref(), country);
            kvm::report(
                home,
                address,
                observatory
                    .as_ref()
                    .is_some_and(|checks| checks.values().any(|h| h.probes > h.lost)),
                &countries,
                has_telegram(&active) && running,
                &outcomes,
                &stored.site_rules,
            );
        }
        trim_log(home);
        sleep(TICK);
    }
}

pub fn render(home: &Home) -> Result<(), Failure> {
    let settings: Settings = read(&home.file("settings.json"))?;
    let stored: Stored = read(&home.file("stored.json"))?;
    let lan = lan().ok_or("no home network")?;
    let resolver = stored.resolver.unwrap_or(settings.resolver()?);
    println!(
        "{:#}",
        build(&settings, &stored, lan, resolver, kvm::enabled(home))?.config
    );
    Ok(())
}

pub fn status(home: &Home) -> Result<(), Failure> {
    health(home).map(|text| println!("{text}"))
}

/// Asks the gateway the way a home device would, down to a real site.
pub fn health(home: &Home) -> Result<String, Failure> {
    let lan = lan().ok_or("Нет домашней сети: проверьте сеть устройства.")?;
    let config: Value = read(&home.file("config.json"))?;
    let site = sample(&config).ok_or("Список сайтов пуст.")?;
    let answer = dns_answer(&config).ok_or("Не задан DNS-ответ для списка сайтов.")?;
    // One lost packet is not a verdict.
    let ask = |host: &str| (0..3).find_map(|_| ask(lan, host));
    if ask(&site) != Some(answer) {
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
    let listed = ask(CHECK) == Some(answer);
    let host = if listed { CHECK } else { &site };
    let output = Command::new("curl")
        .args(["-q", "-sS", "-o", "/dev/null", "--noproxy", "*", "-m", "20"])
        .args(["--resolve", &format!("{host}:443:{lan}")])
        .arg(format!("https://{host}/generate_204"))
        .output()
        .map_err(say("curl"))?;
    if !output.status.success() {
        return Err("DNS работает, но ни один сервер VPN не ответил.".into());
    }
    Ok(format!(
        "Работает. Сайтов в списке: {count}, серверов: {servers}.\nАдрес шлюза DNS: {lan}."
    ))
}
