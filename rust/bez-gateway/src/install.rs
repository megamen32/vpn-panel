use crate::device::{
    download, lan, read, resolvers, say, subscription, write, Failure, Home, Settings, Stored,
};
use crate::{kvm, serve};
use std::fs::{File, OpenOptions};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const INSTALL_HOME: &str = "/opt/bezvpn";
const UNIT: &str = "bez-gateway.service";

#[derive(Clone, Copy)]
enum Boot {
    BusyBox,
    Systemd,
}

impl Boot {
    fn on_device() -> Self {
        if Path::new("/run/systemd/system").is_dir() {
            Self::Systemd
        } else {
            Self::BusyBox
        }
    }

    fn link(self) -> &'static Path {
        Path::new(match self {
            Self::BusyBox => "/etc/init.d/S99bezvpn",
            Self::Systemd => "/etc/systemd/system/bez-gateway.service",
        })
    }

    fn service(self) -> (&'static str, &'static str) {
        match self {
            Self::BusyBox => ("service", include_str!("service.sh")),
            Self::Systemd => (UNIT, include_str!("bez-gateway.service")),
        }
    }

    fn registered(self, home: &Home) -> Result<bool, Failure> {
        match std::fs::read_link(self.link()) {
            Ok(target) if target == home.file(self.service().0) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            _ => Err("The gateway service path belongs to another installation.".into()),
        }
    }

    fn register(self, home: &Home) -> Result<(), Failure> {
        if !self.registered(home)? {
            symlink(home.file(self.service().0), self.link()).map_err(say("gateway service"))?;
        }
        self.reload()
    }

    fn reload(self) -> Result<(), Failure> {
        match self {
            Self::BusyBox => Ok(()),
            Self::Systemd => command("systemctl", &["daemon-reload"]),
        }
    }

    fn action(self, action: &str) -> Result<(), Failure> {
        match self {
            Self::BusyBox => command("/etc/init.d/S99bezvpn", &[action]),
            Self::Systemd => command("systemctl", &[action, UNIT]),
        }
    }

    fn enable(self) -> Result<(), Failure> {
        match self {
            Self::BusyBox => Ok(()),
            Self::Systemd => self.action("enable"),
        }
    }

    fn unregister(self, home: &Home) -> Result<(), Failure> {
        if !self.registered(home)? {
            return Ok(());
        }
        if matches!(self, Self::Systemd) {
            self.action("disable")?;
        }
        match std::fs::remove_file(self.link()) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(say("gateway service")(error)),
        }
        self.reload()
    }
}

fn command(program: &str, args: &[&str]) -> Result<(), Failure> {
    let status = Command::new(program)
        .args(args)
        .status()
        .map_err(say(program))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("{program} {} failed ({status})", args.join(" ")))
}

fn lock_install(home: &Home) -> Result<File, Failure> {
    if home.0 != Path::new(INSTALL_HOME) {
        return Err(format!("Install and uninstall require {INSTALL_HOME}."));
    }
    // SAFETY: geteuid has no arguments and does not change process state.
    if unsafe { libc::geteuid() } != 0 {
        return Err("Run install or uninstall as root.".into());
    }
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open("/opt/.bez-gateway.install.lock")
        .map_err(say("gateway installer lock"))?;
    // SAFETY: the live File owns this descriptor until install/uninstall returns.
    let locked = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if locked == 0 {
        Ok(lock)
    } else {
        Err(say("gateway installer lock")(
            std::io::Error::last_os_error(),
        ))
    }
}

fn beside(home: &Home, suffix: &str) -> Home {
    let mut name = home.0.clone().into_os_string();
    name.push(suffix);
    Home(PathBuf::from(name))
}
fn free(lan: Ipv4Addr) -> Result<(), Failure> {
    let taken = |port: u16| move |_| format!("Порт {port} на {lan} занят другой программой.");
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
    let _lock = lock_install(home)?;
    let boot = Boot::on_device();
    let registered = boot.registered(home)?;
    let lan = lan().ok_or("Нет домашней сети: проверьте сеть устройства.")?;
    let fresh = beside(home, ".new");
    let own = std::env::current_exe().map_err(say("bez-gateway"))?;
    if [
        home.0.clone(),
        fresh.0.clone(),
        beside(home, ".before").0,
        beside(home, ".last").0,
    ]
    .iter()
    .any(|folder| own.starts_with(folder))
    {
        return Err("Запустите установку из распакованного архива вне /opt/bezvpn.".into());
    }
    if let Err(error) = prepare(home, &fresh, lan, boot, &own) {
        remove_home(&fresh)?;
        return Err(error);
    }
    activate(home, &fresh, lan, boot, registered)
}

fn prepare(
    home: &Home,
    fresh: &Home,
    lan: Ipv4Addr,
    boot: Boot,
    own: &Path,
) -> Result<(), Failure> {
    let package = own.parent().ok_or("bez-gateway has no folder")?;
    let previous: Stored = read(&home.file("stored.json")).unwrap_or_default();
    let known: Option<Settings> = read::<Settings>(&home.file("settings.json"))
        .ok()
        .map(|settings| settings.for_stored(&previous));
    let mut link_text = String::new();
    std::io::stdin()
        .read_line(&mut link_text)
        .map_err(say("standard input"))?;
    // An empty line on an upgrade keeps the present settings.
    let saved = match (link_text.trim(), known) {
        ("", Some(settings)) => settings,
        (text, known) => Settings {
            subscription: subscription(text)?,
            ..known.unwrap_or(Settings {
                subscription: String::new(),
                dns_answer: None,
                resolvers: resolvers(),
                servers: 10,
                xray_memory: "28MiB".into(),
            })
        },
    };

    let dns_answer = match std::env::var("BEZ_DNS_ANSWER") {
        Ok(value) if value == "lan" => None,
        Ok(value) => Some(
            value
                .parse()
                .map_err(|_| "BEZ_DNS_ANSWER must be IPv4 or lan")?,
        ),
        Err(std::env::VarError::NotPresent) => saved.dns_answer,
        Err(_) => return Err("BEZ_DNS_ANSWER must be IPv4 or lan".into()),
    };
    let settings = Settings {
        dns_answer,
        ..saved
    };

    remove_home(fresh)?;
    std::fs::create_dir_all(&fresh.0).map_err(say("folder"))?;
    std::fs::set_permissions(&fresh.0, PermissionsExt::from_mode(0o700)).map_err(say("folder"))?;
    std::fs::write(fresh.file(".bez-gateway-owned"), b"").map_err(say("gateway folder"))?;
    kvm::preserve(home, fresh)?;
    copy(own, &fresh.file("bez-gateway"))?;
    symlink("bez-gateway", fresh.file("bez-keeper")).map_err(say("bez-keeper"))?;
    copy(&package.join("xray"), &fresh.file("xray"))?;
    let (service, contents) = boot.service();
    std::fs::write(fresh.file(service), contents).map_err(say("service"))?;
    let mode = if matches!(boot, Boot::Systemd) {
        0o644
    } else {
        0o700
    };
    std::fs::set_permissions(fresh.file(service), PermissionsExt::from_mode(mode))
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

fn move_home(from: &Home, to: &Home) -> Result<(), Failure> {
    std::fs::rename(&from.0, &to.0).map_err(say("gateway folder"))
}

fn remove_home(home: &Home) -> Result<(), Failure> {
    match std::fs::remove_dir_all(&home.0) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(say("gateway folder")(error)),
    }
}

fn activate(
    home: &Home,
    fresh: &Home,
    lan: Ipv4Addr,
    boot: Boot,
    registered: bool,
) -> Result<(), Failure> {
    let saved = home.0.exists().then(|| {
        // Preserve the very first contents separately for uninstall.
        beside(home, if registered { ".last" } else { ".before" })
    });
    if let Some(target) = &saved {
        if registered {
            remove_home(target)?;
        } else if target.0.exists() {
            return Err("The original gateway backup already exists; not overwriting it.".into());
        }
    }
    println!("Настройки проверены, включаю…");
    if registered {
        boot.action("stop")?;
    }
    if let Err(error) = free(lan).and_then(|()| match &saved {
        Some(target) => move_home(home, target),
        None => Ok(()),
    }) {
        if registered {
            boot.action("start")?;
        }
        return Err(error);
    }

    let activate = || {
        boot.register(home)?;
        boot.action("start")?;
        let text = ready(home)?;
        boot.enable()?;
        Ok::<_, Failure>(text)
    };
    let moved = move_home(fresh, home);
    let result = moved
        .as_ref()
        .map_err(|error| error.to_owned())
        .and_then(|()| activate());
    match result {
        Ok(text) => {
            println!("{text}");
            Ok(())
        }
        Err(error) => {
            let restore = || -> Result<(), Failure> {
                if moved.is_ok() {
                    if boot.registered(home)? {
                        boot.action("stop")?;
                        if !registered {
                            boot.unregister(home)?;
                        }
                    }
                    move_home(home, fresh)?;
                }
                if let Some(target) = &saved {
                    move_home(target, home)?;
                }
                if registered {
                    boot.register(home)?;
                    boot.action("start")?;
                }
                Ok(())
            };
            match restore() {
                Ok(()) => {
                    remove_home(fresh)?;
                    Err(format!("{error} Candidate rolled back."))
                }
                Err(restore_error) => Err(format!("{error} Rollback failed: {restore_error}")),
            }
        }
    }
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
    let _lock = lock_install(home)?;
    let boot = Boot::on_device();
    let original = beside(home, ".before");
    let registered = boot.registered(home)?;
    if registered {
        boot.action("stop")?;
        boot.unregister(home)?;
    }
    // The marker is written only into a staged gateway tree. It also lets a
    // repeated uninstall finish after the service has already been disabled.
    if registered || home.file(".bez-gateway-owned").is_file() {
        kvm::remove(home)?;
        remove_home(home)?;
    }
    for folder in [beside(home, ".last"), beside(home, ".new")] {
        remove_home(&folder)?;
    }
    if original.0.exists() {
        move_home(&original, home)?;
    }
    println!("Шлюз отключён и удалён.");
    Ok(())
}
