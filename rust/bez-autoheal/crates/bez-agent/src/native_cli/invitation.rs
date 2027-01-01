//! Signs this computer in with an invitation of the site.
use super::configuration::{
    change_profile, follow, following_status, has_follow_choice, policy_sync, set_country,
    SavedFiles,
};
use super::*;
use bez_platform::policy::exit_country::ExitCountry;
use bez_platform::policy::join_link::{self, account, refusal, Account, Invitation};
use bez_platform::policy::ready_settings::{Present, ReadySettings};

const ACCOUNT: &str = "native-client.json";
const FILES: [&str; 11] = [
    route_catalog::CATALOG,
    route_catalog::BINDINGS,
    ACCOUNT,
    "endpoint",
    "state",
    "config-base.json",
    "config.json",
    OFFLINE[0],
    OFFLINE[1],
    OFFLINE[2],
    OFFLINE[3],
];
/// What an archive without the internet brought: the servers of its account.
const OFFLINE: [&str; 4] = [
    "bundle-offline",
    "config-smart.json",
    "config-all.json",
    "config-ru.json",
];
/// The site that the installer came from, and why its invitation did not work.
pub(crate) const HOME_SITE: &str = "home-site";
pub(crate) const INVITATION_PROBLEM: &str = "invitation-problem";
/// The name of this computer for the site. With it a lost answer may be asked
/// for again, and nobody else can use the same link.
const DEVICE: &str = "invitation-device";

fn device(root: &Path) -> Result<String> {
    let path = root.join(DEVICE);
    if path.exists() {
        return Ok(text(&path)?.trim().to_owned());
    }
    let name = secure_token()?;
    atomic_write(&path, name.as_bytes())?;
    Ok(name)
}

/// Codes and passwords go to curl through stdin: arguments are seen by every
/// program of this computer.
fn ask(origin: &str, address: &str, body: &Value) -> Result<Account> {
    let request = format!(
        "url = \"{address}\"\nheader = \"Content-Type: application/json\"\ndata = \"{}\"\nwrite-out = \"\\n%{{http_code}}\"\n",
        body.to_string().replace('\\', "\\\\").replace('"', "\\\"")
    );
    // A code works once, so it is sent again only if the site has not seen it.
    let answer = curl(
        &[
            "-q",
            "--config",
            "-",
            "--proto",
            "=https",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "8",
            "--max-time",
            "20",
            "--max-filesize",
            "65536",
        ],
        Some(request.as_bytes()),
        23,
        never_arrived,
    )
    .map_err(|_| transport_problem(None))?;
    if answer.status != 0 {
        return Err(transport_problem(Some(answer.status)).into());
    }
    let answer = answer.stdout;
    let (body, status) = answer.rsplit_once('\n').unwrap_or(("", &answer));
    let status = status.trim().parse::<u16>().ok();
    let body = serde_json::from_str::<Value>(body).unwrap_or(Value::Null);
    if status != Some(200) {
        return Err(refusal(status, body["reason"].as_str()).into());
    }
    Ok(account(origin, &body).ok_or_else(|| refusal(status, None))?)
}

// Do not forward curl's stderr: it can contain the private invitation URL.
fn transport_problem(status: Option<i32>) -> String {
    let detail = match status {
        Some(5 | 6) => "Не удалось определить адрес (DNS)".to_owned(),
        Some(7) => "Не удалось установить соединение".to_owned(),
        Some(28) => "Истекло время ожидания".to_owned(),
        Some(35 | 51 | 58 | 60 | 77) => "Ошибка защищённого соединения (TLS)".to_owned(),
        Some(_) => "Ошибка запроса".to_owned(),
        None => "Не удалось запустить или дождаться curl".to_owned(),
    };
    let code = status
        .map(|code| format!(" (curl {code})"))
        .unwrap_or_default();
    format!("{} {detail}{code}.", refusal(None, None))
}

/// The site this computer is signed in to, for the page and for a question
/// before it is replaced.
pub(crate) fn site() -> Option<String> {
    client_configuration()
        .ok()
        .map(|account| account.base_url)
        .and_then(|url| Some(url.split("://").nth(1)?.trim_end_matches('/').to_owned()))
}

/// What the page tells and offers before the first sign-in.
pub(super) fn first_steps(root: &Path) -> Value {
    let kept = |name: &str| {
        text(&root.join(name))
            .ok()
            .map(|text| text.trim().to_owned())
    };
    let home = kept(HOME_SITE)
        .and_then(|home| join_link::site(&home))
        .map(|home| home.trim_start_matches("https://").to_owned())
        // The address an installer is built with when it names no real site.
        .filter(|home| home != "vpn.example.com");
    json!({"home": home, "problem": kept(INVITATION_PROBLEM)})
}

pub(super) fn join(root: &Path, invitation: &Invitation, replace: bool) -> Result<String> {
    let again = format!("bezvpn source join '{}' --replace", invitation.address());
    let device = device(root)?;
    enter(
        root,
        &invitation.origin,
        replace,
        &again,
        || {
            ask(
                &invitation.origin,
                &invitation.address(),
                &json!({ "device": device }),
            )
        },
        policy_sync,
    )
}

fn enter(
    root: &Path,
    origin: &str,
    replace: bool,
    again: &str,
    ask: impl FnOnce() -> Result<Account>,
    sync: impl FnOnce(&Path) -> Result<String>,
) -> Result<String> {
    let current = client_configuration_at(root).ok();
    let now = current
        .as_ref()
        .map(|now| now.base_url.trim_end_matches('/'));
    let taken = || {
        format!(
            "На этом компьютере уже есть подписка с сайта {}. Чтобы заменить её: {again}",
            site().unwrap_or_default()
        )
    };
    if !replace && now.is_some_and(|now| now != origin) {
        return Err(taken().into());
    }
    let account = ask()?;
    let same = now == Some(origin)
        && current
            .as_ref()
            .is_some_and(|now| now.config_token == account.token);
    if !same && !replace && current.is_some() {
        // The code is spent, but this computer may use it again.
        return Err(taken().into());
    }
    let host = origin.trim_start_matches("https://");
    let ready = account.settings.clone().wanted(Present {
        used: current.is_some() || sources::without_panel(root)?,
        following: has_follow_choice(root)?,
    });
    if same && root.join("config.json").exists() {
        remove_if_exists(&root.join(INVITATION_PROBLEM))?;
        let problem = finish(root, &ready);
        let _ = sync(root);
        let waiting = awaited(root, &ready);
        return Ok(format!(
            "Этот компьютер уже подключён к сайту {host}\n{problem}{waiting}"
        ));
    }
    let saved = SavedFiles::take(root, &FILES)?;
    sign_in(root, &account, saved, |usual| {
        in_profile(&ready, usual, |profile| {
            change_profile(root, profile, false)
        })
    })?;
    remove_if_exists(&root.join(INVITATION_PROBLEM))?;
    let problem = finish(root, &ready);
    // The recommended rules come again by themselves; the servers are here.
    let _ = sync(root);
    let waiting = awaited(root, &ready);
    Ok(format!(
        "Компьютер подключён к сайту {host}. Осталось включить BezVPN\n{problem}{waiting}"
    ))
}

/// The profile of the link when it loads, otherwise the usual one: settings
/// never cost a person the connection itself.
fn in_profile(
    ready: &ReadySettings,
    usual: &str,
    load: impl Fn(&str) -> Result<String>,
) -> Result<String> {
    match ready.profile.map(|profile| profile.name()) {
        Some(profile) if profile != usual => load(profile).or_else(|_| load(usual)),
        _ => load(usual),
    }
}

/// The rest of the settings, once the servers are here. The computer is signed
/// in already, so a refusal is told and changes nothing else.
fn finish(root: &Path, ready: &ReadySettings) -> String {
    let choose = |country: ExitCountry| -> Result<String> {
        let profile = DesktopSnapshot::read(root)?.profile;
        let code = serde_json::to_value(country)?;
        set_country(root, &profile, code.as_str().unwrap_or("auto"), "null")
    };
    let country = ready
        .country
        .filter(|country| country.is_real())
        .map(|country| {
            choose(country)
                .map(|_| String::new())
                .map_err(|error| format!("Страна выхода из ссылки не выбрана: {error}\n"))
        });
    let profile = ready
        .profile
        .map(|wanted| match DesktopSnapshot::read(root) {
            Ok(now) if now.profile == wanted.name() => Ok(String::new()),
            _ => Err("Режим из ссылки не загрузился, его можно выбрать в настройках\n".to_owned()),
        });
    let author = ready.follow.as_ref().map(|author| {
        follow(root, author)
            .map(|()| String::new())
            .map_err(|error| format!("Подписка на правила из ссылки не включена: {error}\n"))
    });
    [profile, country, author]
        .into_iter()
        .flatten()
        .filter_map(|done| done.err())
        .collect()
}

/// What the person must know when the author from the link gave no rules.
fn awaited(root: &Path, ready: &ReadySettings) -> String {
    ready
        .follow
        .as_ref()
        .and_then(|_| following_status(root).ok())
        .map(|now| not_yet(&now))
        .unwrap_or_default()
}
/// A person whom nobody followed for them has been told so by `finish`.
fn not_yet(now: &Value) -> String {
    if now["author"].is_null() {
        return String::new();
    }
    match now["error"].as_str() {
        Some(reason) => {
            format!("Правила автора из ссылки пока не пришли: {reason}. BezVPN попробует снова\n")
        }
        None if now["receivedAtMs"].is_null() => {
            "Правила автора из ссылки пока не пришли. BezVPN попробует снова\n".into()
        }
        None if now["active"] != true => "Автор из ссылки сейчас не делится правилами\n".into(),
        None => String::new(),
    }
}

/// Everything about the old account returns when the new one does not load.
fn sign_in(
    root: &Path,
    account: &Account,
    saved: SavedFiles,
    load: impl FnOnce(&str) -> Result<String>,
) -> Result<()> {
    let desktop = DesktopSnapshot::read(root)?;
    let action = (|| {
        atomic_write(
            &root.join(ACCOUNT),
            &serde_json::to_vec(&json!({
                "schema": "bez.native.client.v1", "baseUrl": account.origin,
                "configToken": account.token, "version": release_version(),
            }))?,
        )?;
        // A server picked by hand belonged to the old account or stays in a
        // subscription of the person's own.
        let own = sources::mixed(root, &bez_import::sources::own_base("smart"))?;
        let endpoint = sources::still_there(&desktop.selected_endpoint, &own);
        atomic_write(&root.join("endpoint"), format!("{endpoint}\n").as_bytes())?;
        for name in OFFLINE {
            remove_if_exists(&root.join(name))?;
        }
        load(&desktop.profile)
    })();
    saved.finish(action).map(drop)
}

#[cfg(test)]
mod tests {
    // Protects: a sign-in either happens whole or leaves everything as it was.
    use super::*;

    fn fixture() -> PathBuf {
        let root = std::env::temp_dir().join(format!("bez-join-{}", secure_token().unwrap()));
        fs::create_dir_all(&root).unwrap();
        for (name, value) in [
            ("state", "mode=smart\n"),
            ("endpoint", "their-server\n"),
            ("proxy-mode", "mode=http\n"),
            ("ports", "socks=39181\nhttp=39182\n"),
            (ACCOUNT, "the old account"),
            ("config.json", "{\"old\":true}"),
            ("bundle-offline", "yes"),
            ("config-smart.json", "their servers"),
        ] {
            fs::write(root.join(name), value).unwrap();
        }
        root
    }
    fn saved(root: &Path) -> SavedFiles {
        SavedFiles::capture(root, &FILES, false).unwrap()
    }
    fn new_account() -> Account {
        Account {
            origin: "https://vpn.example".into(),
            token: "a-new-key".into(),
            settings: ReadySettings::default(),
        }
    }

    #[test]
    fn rejoining_clears_an_old_failure_without_undoing_an_unfollow() {
        let root = fixture();
        let account = new_account();
        sign_in(&root, &account, saved(&root), |_| Ok(String::new())).unwrap();
        fs::write(root.join("config.json"), "{}").unwrap();
        fs::write(root.join(INVITATION_PROBLEM), "old failure").unwrap();
        atomic_write(&root.join("following.json"), br#"{"unfollowed":true}"#).unwrap();

        let mut offered = new_account();
        offered.settings = ReadySettings::offered(
            &json!({"settings":{"follow":"0ABC-DEFG-HJKM","profile":"all","country":"de"}}),
        );
        let answer = enter(
            &root,
            &account.origin,
            false,
            "again",
            || Ok(offered),
            |_| Ok(String::new()),
        )
        .unwrap();
        assert_eq!(answer, "Этот компьютер уже подключён к сайту vpn.example\n");
        assert!(!root.join(INVITATION_PROBLEM).exists());
        assert_eq!(
            text(&root.join("following.json")).unwrap(),
            r#"{"unfollowed":true}"#
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_failed_install_explains_the_missing_config_and_the_transport_failure() {
        let root = fixture();
        fs::remove_file(root.join("config.json")).unwrap();
        let reason = transport_problem(Some(6));
        fs::write(root.join(INVITATION_PROBLEM), &reason).unwrap();
        for command in ["on", "site", "exit-country", "route-check"] {
            let error = check_invitation_before_config(&root, &[command])
                .unwrap_err()
                .to_string();
            assert!(error.contains("DNS") && error.contains("curl 6"), "{error}");
        }
        assert!(check_invitation_before_config(&root, &["source", "join"]).is_ok());
        fs::write(root.join("config.json"), "{}").unwrap();
        assert!(check_invitation_before_config(&root, &["on"]).is_ok());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn update_refreshes_the_author_after_the_profile() {
        let answer = refresh_profile_and_author(
            || Ok("servers refreshed".into()),
            || Err("author refresh failed".into()),
        )
        .unwrap();
        assert!(answer.starts_with("servers refreshed"));
        assert!(answer.contains("author refresh failed"));
        assert!(refresh_profile_and_author(
            || Err("servers unavailable".into()),
            || panic!("author refresh must not run after a profile failure"),
        )
        .is_err());
    }

    #[test]
    fn rules_of_the_author_that_did_not_come_are_told() {
        let told = |received: Value, active: bool, error: Value| {
            not_yet(
                &json!({"author":"K7QM4TXD9R2H","receivedAtMs":received,"active":active,"error":error}),
            )
        };
        assert_eq!(told(json!(1), true, Value::Null), "");
        assert!(told(Value::Null, false, json!("сайт не ответил")).contains("сайт не ответил"));
        assert!(told(Value::Null, false, Value::Null).contains("пока не пришли"));
        assert!(told(json!(1), false, Value::Null).contains("не делится"));
        assert_eq!(not_yet(&json!({"author":null})), "");
    }

    #[test]
    fn a_new_account_replaces_the_old_one_whole() {
        let root = fixture();
        sign_in(&root, &new_account(), saved(&root), |profile| {
            assert_eq!(profile, "smart");
            assert_eq!(text(&root.join("endpoint"))?.trim(), "auto-balanced");
            Ok(String::new())
        })
        .unwrap();
        for old in ["bundle-offline", "config-smart.json"] {
            assert!(!root.join(old).exists(), "{old}");
        }
        let kept: ClientConfiguration =
            serde_json::from_str(&text(&root.join(ACCOUNT)).unwrap()).unwrap();
        assert_eq!(kept.base_url, "https://vpn.example");
        assert_eq!(kept.config_token, "a-new-key");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_failed_sign_in_leaves_the_old_account() {
        let root = fixture();
        let failed = sign_in(&root, &new_account(), saved(&root), |_| {
            fs::write(root.join("config.json"), "{\"half\":true}")?;
            Err("no servers".into())
        });
        assert!(failed.unwrap_err().to_string().contains("no servers"));
        for (name, before) in [
            (ACCOUNT, "the old account"),
            ("endpoint", "their-server\n"),
            ("config.json", "{\"old\":true}"),
            ("bundle-offline", "yes"),
            ("config-smart.json", "their servers"),
        ] {
            assert_eq!(text(&root.join(name)).unwrap(), before, "{name}");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn settings_of_a_link_never_cost_the_connection() {
        let ready = ReadySettings::offered(&json!({"settings":{"profile":"all"}}));
        let load = |broken: &'static str| {
            move |profile: &str| -> Result<String> {
                if profile == broken {
                    Err("no servers".into())
                } else {
                    Ok(profile.to_owned())
                }
            }
        };
        assert_eq!(in_profile(&ready, "smart", load("none")).unwrap(), "all");
        assert_eq!(in_profile(&ready, "smart", load("all")).unwrap(), "smart");
        assert_eq!(
            in_profile(&ReadySettings::default(), "ru", load("none")).unwrap(),
            "ru"
        );
        let root = fixture();
        let country = ReadySettings::offered(&json!({"settings":{"country":"de"}}));
        assert!(finish(&root, &country).contains("Страна выхода"));
        assert_eq!(finish(&root, &ReadySettings::default()), "");
        assert!(finish(&root, &ready).contains("Режим"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_computer_keeps_its_name_for_the_site() {
        let root = fixture();
        let name = device(&root).unwrap();
        assert!(name.len() >= 16 && name.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        assert_eq!(device(&root).unwrap(), name);
        fs::remove_dir_all(root).unwrap();
    }
}
