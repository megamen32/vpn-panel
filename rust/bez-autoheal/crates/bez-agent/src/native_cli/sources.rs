//! Subscriptions of other VPNs: downloads them, keeps them beside the panel's
//! own configuration and puts the change into the running client. What a change
//! means is decided in `bez_import::sources`; this file only does it.
use super::configuration::{materialize, validate_config, SavedFiles};
use super::*;
use bez_domain::reserve::{self, Kind, Reserve};
use bez_import::answer::{self, Plan};
use bez_import::sources::{self, Change, Choice, Kept, Sources};
use bez_platform::policy::join_link::Invitation;

const FILE: &str = "sources.json";
const REFRESH_AFTER_MS: u64 = 12 * 60 * 60 * 1000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

pub(super) fn load(root: &Path) -> Result<Sources> {
    let path = root.join(FILE);
    if !path.exists() {
        return Ok(Sources::default());
    }
    let state: Sources = serde_json::from_slice(&read_file(&path, MAX_FILE, true)?)?;
    if state.schema != sources::SCHEMA {
        return Err("список подписок записан другой версией BezVPN".into());
    }
    Ok(sources::without_sing_box(state))
}

/// The panel's configuration together with the other subscriptions.
pub(super) fn mixed(root: &Path, base: &Value) -> Result<Value> {
    Ok(sources::mix(base, &load(root)?))
}

/// A client without a panel account has no file of its own yet.
fn panel_base(root: &Path) -> Result<Value> {
    for name in ["config-base.json", "config.json"] {
        let path = root.join(name);
        if path.exists() {
            return Ok(serde_json::from_slice(&read_file(&path, MAX_FILE, false)?)?);
        }
    }
    Ok(sources::own_base(&DesktopSnapshot::read(root)?.profile))
}

/// A provider that limits devices tells them apart by this. Every provider gets
/// its own, so two of them cannot find out that they serve the same person. It
/// does not change with the link, or a renewed link would take one more place.
fn device_id(secret: &str, url: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    ring::hmac::sign(&key, host(url).to_ascii_lowercase().as_bytes())
        .as_ref()
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat()
}

fn device_secret(root: &Path) -> Result<String> {
    let path = root.join("device-secret");
    if path.exists() {
        return Ok(String::from_utf8(read_file(&path, 256, true)?)?
            .trim()
            .to_owned());
    }
    let secret = secure_token()?;
    atomic_write(&path, format!("{secret}\n").as_bytes())?;
    Ok(secret)
}

/// What curl is asked for. The address carries the person's key, so it goes
/// through stdin and not through the arguments that every program can see.
fn question(url: &str, device: &str) -> std::result::Result<String, String> {
    let system = match std::env::consts::OS {
        "macos" => "macOS",
        "windows" => "Windows",
        "android" => "Android",
        _ => "Linux",
    };
    Ok(format!(
        "url = \"{}\"\nheader = \"x-hwid: {device}\"\nheader = \"x-device-os: {system}\"\n\
         header = \"x-device-model: BezVPN\"\n",
        checked_url(url)?
    ))
}

struct Downloaded {
    title: Option<String>,
    plan: Option<Plan>,
    imported: bez_import::Imported,
}

fn download(root: &Path, url: &str) -> std::result::Result<Downloaded, String> {
    let secret = device_secret(root).map_err(|_| "не удалось прочитать папку BezVPN")?;
    let config = question(url, &device_id(&secret, url))?;
    let agent = format!("BezVPN/{}", release_version());
    let response = asked(
        &[
            "-q",
            "--config",
            "-",
            "--proto",
            "=https,http",
            "--proto-redir",
            "=https,http",
            "--location",
            "--max-redirs",
            "5",
            "--silent",
            "--show-error",
            "--include",
            "--compressed",
            "--user-agent",
            &agent,
            "--connect-timeout",
            "8",
            "--max-time",
            "20",
            "--max-filesize",
            "4194304",
        ],
        Some(config.as_bytes()),
        23,
    )
    // curl repeats the address in some of its messages.
    .map_err(|_| "не удалось связаться с сервером подписки")?;
    let answer = answer::read(&response);
    if let Some(reason) = answer::refusal(&answer) {
        return Err(reason);
    }
    Ok(Downloaded {
        imported: bez_import::read(answer.body)?,
        title: answer.title,
        plan: answer.plan,
    })
}

fn checked_url(url: &str) -> std::result::Result<&str, String> {
    let url = url.trim();
    let host = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or("");
    let plain = url
        .chars()
        .all(|c| !c.is_control() && !c.is_whitespace() && !matches!(c, '"' | '\\'));
    if host.is_empty() || !plain || url.len() > 4096 {
        return Err("Нужна ссылка на подписку, она начинается с https://".into());
    }
    Ok(url)
}

fn host(url: &str) -> &str {
    url.split("://")
        .nth(1)
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .map(|authority| authority.rsplit('@').next().unwrap_or(authority))
        .unwrap_or("")
}

/// A link to a list, or the servers themselves as text.
fn add(root: &Path, input: &str, name: Option<&str>) -> Result<String> {
    if let Some(invitation) = Invitation::read(input) {
        return invitation::join(root, &invitation, false);
    }
    let state = load(root)?;
    let input = input.trim();
    let is_address = input.starts_with("https://") || input.starts_with("http://");
    let (url, title, plan, imported) = if is_address && !input.contains(char::is_whitespace) {
        let found = download(root, input)?;
        (
            Some(input.to_owned()),
            found.title,
            found.plan,
            found.imported,
        )
    } else {
        (None, None, None, bez_import::read(input)?)
    };
    let name = name
        .map(str::to_owned)
        .filter(|name| !name.trim().is_empty())
        .or(title)
        .or_else(|| url.as_deref().map(host).map(str::to_owned))
        .unwrap_or_else(|| format!("Подписка {}", state.sources.len() + 1));
    let next = sources::change(
        &state,
        Change::Add {
            name,
            url,
            at_ms: now_ms(),
            plan,
            imported,
        },
    )?;
    let id = next
        .sources
        .last()
        .map(|source| source.id.clone())
        .ok_or("source was not added")?;
    let saved = save(root, &state, next)?;
    let source = saved
        .sources
        .iter()
        .find(|source| source.id == id)
        .ok_or("source was not saved")?;
    Ok(format!(
        "Подписка «{}» добавлена: серверов {}, пропущено {}\n",
        source.name,
        source.servers.len(),
        source.skipped.len()
    ))
}

/// Whether the program is there and its proxy speaks as the address says. The
/// way behind it is measured later, like the way to any server.
fn answers(reserve: Reserve) -> bool {
    use std::io::{Read, Write};
    let wait = Duration::from_secs(3);
    let talk = || -> std::io::Result<bool> {
        let mut socket =
            std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], reserve.port).into(), wait)?;
        socket.set_read_timeout(Some(wait))?;
        socket.set_write_timeout(Some(wait))?;
        match reserve.kind {
            Kind::Socks => {
                let mut answer = [0; 2];
                socket.write_all(&[5, 1, 0])?;
                socket.read_exact(&mut answer)?;
                Ok(answer == [5, 0])
            }
            Kind::Http => {
                socket
                    .write_all(b"CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\n\r\n")?;
                let mut line = [0; 12];
                // Silence means that the program is trying to connect.
                Ok(match socket.read_exact(&mut line) {
                    Ok(()) => reserve::lets_in(&line),
                    Err(error) => matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ),
                })
            }
        }
    };
    talk().unwrap_or(false)
}

/// Another program on this computer, for the time when no server works.
fn add_reserve(root: &Path, address: &str, name: Option<&str>) -> Result<String> {
    let reserve = Reserve::read(address)?;
    let state = load(root)?;
    let desktop = DesktopSnapshot::read(root)?;
    if [desktop.socks_port, desktop.http_port].contains(&reserve.port) {
        return Err("Это порт самого BezVPN. Нужен порт другой программы".into());
    }
    if !answers(reserve) {
        return Err(format!(
            "На порту {} нет прокси {}. Сначала запустите ту программу, потом добавьте её сюда",
            reserve.port,
            reserve.protocol()
        )
        .into());
    }
    let next = sources::change(
        &state,
        Change::AddReserve {
            name: name
                .filter(|name| !name.trim().is_empty())
                .unwrap_or("Запасной путь")
                .into(),
            at_ms: now_ms(),
            reserve,
        },
    )?;
    save(root, &state, next)?;
    Ok("Запасной путь добавлен. BezVPN пойдёт через него, только когда не работает ни один сервер\n".into())
}

fn refresh(root: &Path, wanted: impl Fn(&sources::Source) -> bool) -> Result<String> {
    let state = load(root)?;
    let due = state
        .sources
        .iter()
        .filter(|source| wanted(source))
        .filter_map(|source| Some((source.id.clone(), source.url.clone()?)))
        .collect::<Vec<_>>();
    if due.is_empty() {
        return Ok("Обновлять нечего\n".into());
    }
    let next = due.iter().try_fold(state.clone(), |state, (id, url)| {
        let id = id.clone();
        let change = match download(root, url) {
            Ok(found) => Change::Refresh {
                id,
                at_ms: now_ms(),
                plan: found.plan,
                imported: found.imported,
            },
            Err(reason) => Change::RefreshFailed {
                id,
                at_ms: now_ms(),
                reason,
            },
        };
        sources::change(&state, change)
    })?;
    let saved = save(root, &state, next)?;
    Ok(due
        .iter()
        .filter_map(|(id, _)| saved.sources.iter().find(|source| source.id == *id))
        .map(|source| match &source.failure {
            Some(reason) => format!("«{}»: {reason}\n", source.name),
            None => format!("«{}»: серверов {}\n", source.name, source.servers.len()),
        })
        .collect::<Vec<_>>()
        .concat())
}

/// Called every hour. A failure stays inside the source.
fn refresh_due(root: &Path) -> Result<String> {
    let now = now_ms();
    refresh(root, |source| {
        now.saturating_sub(source.checked_at_ms) >= REFRESH_AFTER_MS
    })
}

/// Take out the servers this version of the engine cannot run, so that one of
/// them does not stop the rest.
fn without_refused(root: &Path, state: Sources) -> Result<Sources> {
    let servers = state
        .sources
        .iter()
        .flat_map(|source| source.servers.iter().cloned())
        .collect::<Vec<Kept>>();
    let refused = sources::refused(&servers, &mut |part: &[Kept]| {
        let mut seen = std::collections::BTreeSet::new();
        let outbounds = part
            .iter()
            .filter(|server| seen.insert(server.tag.clone()))
            .map(|server| server.outbound.clone())
            .collect::<Vec<_>>();
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
            validate_config(root, &json!({"outbounds": outbounds})).is_ok(),
        )
    })?;
    if refused.is_empty() {
        return Ok(state);
    }
    let reasons = refused
        .into_iter()
        .map(|server| (server.tag, "движок не принял настройки сервера".to_owned()))
        .collect();
    Ok(sources::change(&state, Change::Refuse(reasons))?)
}

/// Keep the new list and, when the servers in use changed, run with them. If
/// the new set does not work, the old list and the old connection come back.
fn save(root: &Path, state: &Sources, next: Sources) -> Result<Sources> {
    let base = panel_base(root)?;
    let next = if next.sources == state.sources {
        next
    } else {
        sources::keep_working(state, without_refused(root, next)?)?
    };
    let bytes = serde_json::to_vec(&next)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err("Список серверов получился слишком большим. Удалите ненужную подписку".into());
    }
    let config = sources::mix(&base, &next);
    if config == sources::mix(&base, state) && root.join("config.json").exists() {
        atomic_write(&root.join(FILE), &bytes)?;
        return Ok(next);
    }
    let desktop = DesktopSnapshot::read(root)?;
    if candidates(&config).is_empty() && !has_account(root) {
        // The last subscription of a client without an account leaves.
        if desktop.socks_listening {
            return Err(
                "Это единственная подписка. Сначала выключите BezVPN, потом удалите её".into(),
            );
        }
        atomic_write(&root.join(FILE), &bytes)?;
        for name in ["config.json", "config-base.json"] {
            remove_if_exists(&root.join(name))?;
        }
        return Ok(next);
    }
    let endpoint = still_there(&desktop.selected_endpoint, &config);
    // The groups read the list of servers from the file, so the new one is in
    // place before the configuration is built. A failure puts the old one back.
    let saved = SavedFiles::take(root, &[FILE, "config-base.json", "config.json", "endpoint"])?;
    let running = saved.is_running();
    // Only a way that worked is worth going back to. When no server works, a new
    // subscription or a reserve is exactly what may help.
    let worked = running && check_traffic(root).is_ok();
    let action = (|| -> Result<String> {
        atomic_write(&root.join(FILE), &bytes)?;
        atomic_write(&root.join("config-base.json"), &serde_json::to_vec(&base)?)?;
        let ready = materialize(root, &config, &desktop.profile, &endpoint)?;
        validate_config(root, &ready)?;
        check_stop()?;
        atomic_write(&root.join("config.json"), &serde_json::to_vec(&ready)?)?;
        atomic_write(&root.join("endpoint"), format!("{endpoint}\n").as_bytes())?;
        if running {
            restart_daemon(root)?;
            if worked {
                check_traffic(root)?;
            }
        }
        Ok(String::new())
    })();
    saved.finish(action)?;
    Ok(next)
}

/// A server that was picked by hand may leave with its subscription.
pub(super) fn still_there(endpoint: &str, config: &Value) -> String {
    let automatic = matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced");
    if automatic || candidates(config).iter().any(|tag| tag == endpoint) {
        endpoint.to_owned()
    } else {
        "auto-balanced".to_owned()
    }
}

/// For the page: everything but the addresses and the keys.
fn view(state: &Sources, account: bool, site: Option<String>, first: &Value) -> Value {
    let used = sources::in_use(state)
        .iter()
        .map(|server| server.tag.clone())
        .collect::<std::collections::BTreeSet<_>>();
    json!({
        "account": account,
        "site": site,
        "home": first["home"],
        "problem": first["problem"],
        "choice": state.choice,
        "reserveRefusal": system::refusal(&["source", "reserve"]),
        "sources": state.sources.iter().map(|source| json!({
            "id": source.id,
            "name": source.name,
            "program": sources::is_program(source),
            "host": source.url.as_deref().map(host),
            "encrypted": source.url.as_deref().is_none_or(|url| url.starts_with("https://")),
            "updatedAtMs": source.updated_at_ms,
            "checkedAtMs": source.checked_at_ms,
            "failure": source.failure,
            "plan": source.plan,
            "inUse": source.servers.iter().filter(|server| used.contains(&server.tag)).count(),
            "servers": source.servers.iter().map(|server| json!({
                "tag": server.tag, "name": server.name, "protocol": server.protocol, "note": server.note
            })).collect::<Vec<_>>(),
            "skipped": source.skipped,
        })).collect::<Vec<_>>(),
    })
}

pub(super) fn execute(root: &Path, parts: &[&str]) -> Result<String> {
    let done = |text: &str| Ok(format!("{text}\n"));
    let apply = |change: Change| -> Result<Sources> {
        let state = load(root)?;
        let next = sources::change(&state, change)?;
        save(root, &state, next)
    };
    match parts {
        ["list", "--json"] => Ok(format!("{}\n", view(&load(root)?, has_account(root), invitation::site(), &invitation::first_steps(root)))),
        [] | ["list"] => {
            let state = load(root)?;
            if state.sources.is_empty() {
                return done("Чужих подписок нет. Добавить: bezvpn source add <ссылка>");
            }
            Ok(state
                .sources
                .iter()
                .map(|source| {
                    format!(
                        "{}  {}: серверов {}, пропущено {}{}\n",
                        source.id,
                        source.name,
                        source.servers.len(),
                        source.skipped.len(),
                        source
                            .failure
                            .as_ref()
                            .map(|reason| format!(", {reason}"))
                            .unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>()
                .concat())
        }
        ["add", input] => add(root, input, None),
        ["add", input, name] => add(root, input, Some(name)),
        ["reserve", address] => add_reserve(root, address, None),
        ["reserve", address, name] => add_reserve(root, address, Some(name)),
        ["join", link] | ["join", link, "--replace"] => {
            let invitation = Invitation::read(link)
                .ok_or("Это не ссылка для подключения, она выглядит так: https://сайт/join/код")?;
            invitation::join(root, &invitation, parts.len() == 3)
        }
        ["refresh"] => refresh(root, |_| true),
        ["refresh-due"] => refresh_due(root),
        ["refresh", id] => refresh(root, |source| source.id == *id),
        ["rename", id, name] => {
            apply(Change::Rename {
                id: (*id).into(),
                name: (*name).into(),
            })?;
            done("Название изменено")
        }
        ["remove", id] => {
            apply(Change::Remove { id: (*id).into() })?;
            done("Подписка удалена")
        }
        ["use", choice] => {
            apply(Change::Choose(Choice::from((*choice).to_owned())))?;
            done("Выбор сохранён")
        }
        _ => Err("bezvpn source list|add <ссылка> [название]|reserve <адрес прокси> [название]|join <ссылка> [--replace]|refresh [id]|rename <id> <название>|remove <id>|use all|own|<id>".into()),
    }
}

/// Whether this client is signed in to the panel at all.
pub(super) fn has_account(root: &Path) -> bool {
    root.join("native-client.json").exists()
}

/// The client works on foreign subscriptions alone.
pub(super) fn without_panel(root: &Path) -> Result<bool> {
    Ok(!has_account(root) && !load(root)?.sources.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "trojan://one@a.example.org:443?sni=a.example.org#A\n\
        vless://5f6f3c43-0f38-4a16-9e8b-2ad0a6b0c001@b.example.org:443?security=tls&sni=b.example.org#B";

    fn fixture(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "bez-sources-{name}-{}-{}",
            std::process::id(),
            secure_token().unwrap()
        ));
        fs::create_dir_all(&root).unwrap();
        for (name, value) in [
            ("state", "mode=smart\n"),
            ("endpoint", "auto-balanced\n"),
            ("proxy-mode", "mode=http\n"),
            ("ports", "socks=28108\nhttp=28109\n"),
        ] {
            fs::write(root.join(name), value).unwrap();
        }
        root
    }
    fn state() -> Sources {
        sources::change(
            &Sources::default(),
            Change::Add {
                name: "Друг".into(),
                url: Some("https://sub.example/secret-key".into()),
                at_ms: 1,
                plan: None,
                imported: bez_import::read(LIST).unwrap(),
            },
        )
        .unwrap()
    }

    /// Protects item 4 of the 1.5.0 plan: without a panel account the client
    /// builds a complete configuration in every profile from a foreign list.
    #[test]
    fn a_foreign_list_alone_gives_a_complete_configuration() {
        for profile in ["smart", "all", "ru"] {
            let root = fixture(profile);
            fs::write(root.join("state"), format!("mode={profile}\n")).unwrap();
            atomic_write(&root.join(FILE), &serde_json::to_vec(&state()).unwrap()).unwrap();
            let base = mixed(&root, &panel_base(&root).unwrap()).unwrap();
            let config = materialize(&root, &base, profile, "auto-balanced").unwrap();
            assert_eq!(candidates(&config).len(), 2);
            let main = config["routing"]["balancers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|balancer| matches!(balancer["tag"].as_str(), Some("bez-de" | "bez-all")))
                .unwrap()
                .clone();
            assert_eq!(main["selector"].as_array().unwrap().len(), 2);
            assert!(candidates(&config).contains(&main["fallbackTag"].as_str().unwrap().to_owned()));
            fs::remove_dir_all(root).unwrap();
        }
    }

    /// Check the built Xray rule order for a stand-alone subscription and the
    /// same exception on top of the panel's unmodified full-profile response.
    #[test]
    fn except_country_builds_one_direct_domain_and_ip_pair() {
        use bez_domain::except_country::ExceptCountry;

        for (profile, domain, ip) in [
            ("ru", "geosite:category-ru", "geoip:ru"),
            ("except-cn", "ext:bez-country-geosite.dat:cn", "ext:bez-country-geoip.dat:cn"),
            ("except-ir", "ext:bez-country-geosite.dat:category-ir", "ext:bez-country-geoip.dat:ir"),
        ] {
            let root = fixture(profile);
            let standalone = sources::own_base(profile);
            let full = sources::own_base("all");
            let account = sources::with_country_exception(
                full.clone(),
                ExceptCountry::from_profile(profile).unwrap(),
            );
            assert_eq!(account["outbounds"], full["outbounds"]);
            for base in [standalone, account] {
                let mixed = sources::mix(&base, &state());
                let config = materialize(&root, &mixed, profile, "auto-balanced").unwrap();
                let rules = config["routing"]["rules"].as_array().unwrap();
                let country_rules = rules.iter().filter(|rule| {
                    [("domain", "geosite:"), ("domain", "ext:"), ("ip", "geoip:"), ("ip", "ext:")]
                        .into_iter().any(|(field, prefix)| rule[field].as_array()
                            .into_iter().flatten().any(|value| value.as_str().is_some_and(|s| s.starts_with(prefix))))
                }).collect::<Vec<_>>();
                assert_eq!(
                    country_rules,
                    [
                        &json!({"type":"field","domain":[domain],"outboundTag":"direct"}),
                        &json!({"type":"field","ip":[ip],"outboundTag":"direct"}),
                    ],
                    "{profile}",
                );
                let fallback = rules.last().unwrap();
                assert_eq!(fallback["network"], "tcp,udp");
                assert_eq!(fallback["balancerTag"], "bez-all");
                assert!(rules[..rules.len()-1].iter().any(|rule| rule == country_rules[1]));
                println!("{profile}: {domain} and {ip} → direct; fallback → bez-all");
            }
            fs::remove_dir_all(root).unwrap();
        }
    }

    /// The engine reads the whole configuration of such a client.
    /// `BEZ_XRAY=/path/to/xray cargo test -p bez-agent the_engine -- --ignored`
    #[test]
    #[ignore = "needs the Xray engine in BEZ_XRAY"]
    fn the_engine_accepts_the_configuration_of_a_foreign_list() {
        let engine = std::env::var_os("BEZ_XRAY").expect("BEZ_XRAY names the engine");
        for choice in ["all", "one"] {
            let root = fixture(choice);
            let mut state = state();
            if choice == "one" {
                state.choice = Choice::One(state.sources[0].id.clone());
            }
            atomic_write(&root.join(FILE), &serde_json::to_vec(&state).unwrap()).unwrap();
            let base = mixed(&root, &panel_base(&root).unwrap()).unwrap();
            let config = materialize(&root, &base, "smart", "auto-balanced").unwrap();
            let file = root.join("ready.json");
            let read = bez_domain::xray_settings::for_engine(config);
            fs::write(&file, read.to_string()).unwrap();
            let result = std::process::Command::new(&engine)
                .args(["run", "-test", "-config"])
                .arg(&file)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stdout)
            );
            fs::remove_dir_all(root).unwrap();
        }
    }

    /// Protects the key inside the address: the page never receives it.
    #[test]
    fn the_page_sees_the_host_but_not_the_key() {
        let shown = view(&state(), true, None, &json!({})).to_string();
        assert!(shown.contains("sub.example"));
        for secret in ["secret-key", "one@", "5f6f3c43", "outbound"] {
            assert!(!shown.contains(secret), "{secret}");
        }
        assert_eq!(
            host("https://user:pass@sub.example:8443/x"),
            "sub.example:8443"
        );
    }

    // Protects: a mistyped port is noticed at once and not on the day when the
    // reserve is needed.
    #[test]
    fn a_reserve_is_added_only_while_its_program_answers() {
        use std::io::{Read, Write};
        let root = fixture("reserve");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let program = std::thread::spawn(move || {
            for reply in [[5_u8, 0xff], [5, 0]] {
                let mut socket = listener.accept().unwrap().0;
                socket.read_exact(&mut [0; 3]).unwrap();
                socket.write_all(&reply).unwrap();
            }
        });
        let reserve = Reserve::read(&format!("socks5://127.0.0.1:{port}")).unwrap();
        // The first answer refuses to talk without a password.
        assert!(!answers(reserve));
        assert!(answers(reserve));
        program.join().unwrap();
        assert!(!answers(reserve));
        let own = add_reserve(&root, "socks5://127.0.0.1:28108", None).unwrap_err();
        assert!(own.to_string().contains("самого BezVPN"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_a_plain_web_address_reaches_curl() {
        assert!(checked_url(" https://sub.example/a?b=c ").is_ok());
        for bad in [
            "",
            "https://",
            "file:///etc/passwd",
            "https://a.example/\"\noutput = \"/tmp/x",
            "https://a.example/ --output",
        ] {
            assert!(checked_url(bad).is_err(), "{bad}");
        }
    }

    /// A provider sees the same device after a renewed link, and two providers
    /// see two different ones.
    #[test]
    fn a_device_is_known_to_one_provider_only() {
        let id = |url: &str| device_id("secret", url);
        assert_eq!(id("https://a.example/old"), id("https://A.example/new"));
        assert_ne!(id("https://a.example/x"), id("https://b.example/x"));
        assert_ne!(
            id("https://a.example/x"),
            device_id("other", "https://a.example/x")
        );
        // What panels accept: 10 to 64 letters and digits.
        assert_eq!(id("https://a.example/x").len(), 32);
        assert!(question("https://a.example/x", "ab")
            .unwrap()
            .contains("header = \"x-hwid: ab\"\n"));
    }

    /// Protects the whole way with the real curl: what the provider is told
    /// and what of its answer is kept.
    #[cfg(unix)]
    #[test]
    fn a_provider_that_counts_devices_gives_its_list_and_plan() {
        use std::io::{Read, Write};
        let root = fixture("provider");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/key", listener.local_addr().unwrap());
        let provider = std::thread::spawn(move || {
            [
                format!("200 OK\r\nsubscription-userinfo: upload=1; download=2; total=9; expire=0\r\nContent-Length: {}\r\n\r\n{LIST}", LIST.len()),
                "404 Not Found\r\nx-hwid-max-devices-reached: true\r\nContent-Length: 0\r\n\r\n".into(),
            ]
            .map(|reply| {
                let mut socket = listener.accept().unwrap().0;
                let mut asked = Vec::new();
                while !asked.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    socket.read_exact(&mut byte).unwrap();
                    asked.push(byte[0]);
                }
                write!(socket, "HTTP/1.1 {reply}").unwrap();
                String::from_utf8(asked).unwrap().to_ascii_lowercase()
            })
        });
        let found = download(&root, &url).unwrap();
        assert_eq!(found.imported.servers.len(), 2);
        assert_eq!(found.plan.unwrap().total_bytes, Some(9));
        assert!(download(&root, &url).err().unwrap().contains("устройств"));
        let asked = provider.join().unwrap();
        let device = |text: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix("x-hwid: ").map(str::to_owned))
                .unwrap()
        };
        assert_eq!(device(&asked[0]).len(), 32);
        assert_eq!(device(&asked[0]), device(&asked[1]));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_server_picked_by_hand_gives_way_when_its_subscription_leaves() {
        let base = sources::mix(&sources::own_base("smart"), &state());
        let tag = candidates(&base)[0].clone();
        assert_eq!(still_there(&tag, &base), tag);
        assert_eq!(
            still_there(&tag, &sources::own_base("smart")),
            "auto-balanced"
        );
        assert_eq!(still_there("auto", &sources::own_base("smart")), "auto");
    }
}
