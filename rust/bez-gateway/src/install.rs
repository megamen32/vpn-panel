use crate::device::{
    download, lan, read, resolvers, say, subscription, write, Failure, Home, Settings, Stored,
};
use crate::{kvm, serve};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const LINK: &str = "/etc/init.d/S99bezvpn";
const SERVICE: &str = include_str!("service.sh");

fn beside(home: &Home, suffix: &str) -> Home {
    let mut name = home.0.clone().into_os_string();
    name.push(suffix);
    Home(PathBuf::from(name))
}
fn service(action: &str) -> Result<(), Failure> {
    if !Path::new(LINK).exists() {
        return Ok(());
    }
    let done = Command::new(LINK).arg(action).status().map_err(say(LINK))?;
    done.success()
        .then_some(())
        .ok_or_else(|| format!("{LINK} {action} failed"))
}
fn link(home: &Home) -> Result<(), Failure> {
    let _ = std::fs::remove_file(LINK);
    symlink(home.file("service"), LINK).map_err(say(LINK))
}
fn free(lan: Ipv4Addr) -> Result<(), Failure> {
    let taken = |port: u16| {
        move |_| {
            format!("Порт {port} на {lan} занят другой программой. Для 443 выключите HTTPS в настройках NanoKVM.")
        }
    };
    TcpListener::bind((lan, 53)).map_err(taken(53))?;
    TcpListener::bind((lan, 443)).map_err(taken(443))?;
    UdpSocket::bind((lan, 53)).map_err(taken(53))?;
    Ok(())
}
fn copy(from: &Path, to: &Path) -> Result<(), Failure> {
    std::fs::copy(from, to).map_err(say(&from.display().to_string()))?;
    std::fs::set_permissions(to, PermissionsExt::from_mode(0o700)).map_err(say("permissions"))
}

/// Everything is made and checked in a new folder first; the old one is put
/// aside only then, and comes back when the new gateway does not answer.
pub fn install(home: &Home) -> Result<(), Failure> {
    let lan = lan().ok_or("Нет домашней сети: проверьте кабель.")?;
    let fresh = beside(home, ".new");
    let result = prepare(home, &fresh, lan).and_then(|_| activate(home, &fresh, lan));
    let _ = std::fs::remove_dir_all(&fresh.0);
    result
}

fn prepare(home: &Home, fresh: &Home, lan: Ipv4Addr) -> Result<(), Failure> {
    let own = std::env::current_exe().map_err(say("bez-gateway"))?;
    let package = own.parent().ok_or("bez-gateway has no folder")?;
    if package == home.0 {
        return Err("Запустите установку из распакованного архива.".into());
    }
    let previous: Stored = read(&home.file("stored.json")).unwrap_or_default();
    let known: Option<Settings> = read::<Settings>(&home.file("settings.json"))
        .ok()
        .map(|settings| settings.for_stored(&previous));
    let mut link_text = String::new();
    std::io::stdin()
        .read_line(&mut link_text)
        .map_err(say("standard input"))?;
    // An empty line on an upgrade keeps the present settings.
    let settings = match (link_text.trim(), known) {
        ("", Some(settings)) => settings,
        (text, known) => Settings {
            subscription: subscription(text)?,
            ..known.unwrap_or(Settings {
                subscription: String::new(),
                resolvers: resolvers(),
                servers: 10,
                xray_memory: "28MiB".into(),
            })
        },
    };

    let _ = std::fs::remove_dir_all(&fresh.0);
    std::fs::create_dir_all(&fresh.0).map_err(say("folder"))?;
    std::fs::set_permissions(&fresh.0, PermissionsExt::from_mode(0o700)).map_err(say("folder"))?;
    kvm::preserve(home, fresh)?;
    copy(&own, &fresh.file("bez-gateway"))?;
    symlink("bez-gateway", fresh.file("bez-keeper")).map_err(say("bez-keeper"))?;
    copy(&package.join("xray"), &fresh.file("xray"))?;
    std::fs::write(fresh.file("service"), SERVICE).map_err(say("service"))?;
    std::fs::set_permissions(fresh.file("service"), PermissionsExt::from_mode(0o700))
        .map_err(say("service"))?;
    println!("Загружаю подписку…");
    let resolver = settings.resolver()?;
    let mut stored = Stored {
        servers: download(&settings, "xray-json")?,
        policy: download(&settings, "happ-json")?,
        chosen: vec![],
        resolver: Some(resolver),
        site_rules: previous.site_rules,
        replacement: None,
    };
    let made = serve::build(&settings, &stored, lan, resolver, kvm::enabled(home))?;
    stored.chosen = made.chosen;
    write(&fresh.file("settings.json"), &settings)?;
    write(&fresh.file("stored.json"), &stored)?;
    write(&fresh.file("config.json"), &made.config)?;
    serve::check(fresh, "config.json")
}

fn activate(home: &Home, fresh: &Home, lan: Ipv4Addr) -> Result<(), Failure> {
    println!("Настройки проверены, включаю…");
    service("stop")?;
    if let Err(taken) = free(lan) {
        service("start")?;
        return Err(taken);
    }
    let had = home.0.exists();
    if had {
        // `uninstall` returns to what was there before the first gateway.
        let target = if home.file("bez-gateway").exists() {
            beside(home, ".last")
        } else {
            beside(home, ".before")
        };
        let _ = std::fs::remove_dir_all(&target.0);
        std::fs::rename(&home.0, &target.0).map_err(say("folder"))?;
        std::fs::rename(&fresh.0, &home.0).map_err(say("folder"))?;
        link(home)?;
        service("start")?;
        if let Ok(text) = ready(home) {
            println!("{text}");
            return Ok(());
        }
        service("stop")?;
        std::fs::rename(&home.0, &fresh.0).map_err(say("folder"))?;
        std::fs::rename(&target.0, &home.0).map_err(say("folder"))?;
        service("start")?;
        return Err("Новая версия не заработала, прежняя возвращена.".into());
    }
    std::fs::rename(&fresh.0, &home.0).map_err(say("folder"))?;
    link(home)?;
    service("start")?;
    println!("{}", ready(home)?);
    Ok(())
}

/// Xray needs some seconds to start and to find a server that answers.
fn ready(home: &Home) -> Result<String, Failure> {
    let begun = Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(3));
        let health = serve::health(home);
        if health.is_ok() || begun.elapsed() > Duration::from_secs(60) {
            return health;
        }
    }
}

pub fn uninstall(home: &Home) -> Result<(), Failure> {
    service("stop")?;
    let _ = std::fs::remove_file(LINK);
    kvm::remove(home)?;
    for folder in [home, &beside(home, ".last"), &beside(home, ".new")] {
        let _ = std::fs::remove_dir_all(&folder.0);
    }
    let aside = beside(home, ".before");
    if aside.0.exists() {
        std::fs::rename(&aside.0, &home.0).map_err(say("folder"))?;
        link(home)?;
        service("start")?;
    }
    println!("Удалено. Верните в роутере прежний DNS-сервер.");
    Ok(())
}
