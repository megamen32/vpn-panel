//! Signs this computer in with an invitation of the site.
use super::configuration::{change_profile, policy_sync, SavedFiles};
use super::*;
use bez_platform::policy::join_link::{self, account, refusal, Account, Invitation};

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
    let answer = checked(
        Path::new("/usr/bin/curl"),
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
    )
    .map_err(|_| refusal(None, None))?;
    let (body, status) = answer.rsplit_once('\n').unwrap_or(("", &answer));
    let status = status.trim().parse::<u16>().ok();
    let body = serde_json::from_str::<Value>(body).unwrap_or(Value::Null);
    if status != Some(200) {
        return Err(refusal(status, body["reason"].as_str()).into());
    }
    Ok(account(origin, &body).ok_or_else(|| refusal(status, None))?)
}

/// The site this computer is signed in to, for the page and for a question
/// before it is replaced.
pub(super) fn site() -> Option<String> {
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
        .map(|home| home.trim_start_matches("https://").to_owned());
    json!({"home": home, "problem": kept(INVITATION_PROBLEM)})
}

pub(super) fn join(root: &Path, invitation: &Invitation, replace: bool) -> Result<String> {
    let again = format!("bez source join '{}' --replace", invitation.address());
    let device = device(root)?;
    enter(root, &invitation.origin, replace, &again, || {
        ask(
            &invitation.origin,
            &invitation.address(),
            &json!({ "device": device }),
        )
    })
}

/// The spare way in, for who has no invitation.
pub(super) fn login(root: &Path, origin: &str, name: &str, password: &str) -> Result<String> {
    // The page has named the site and has asked; in a terminal it is typed.
    enter(root, origin, true, "", || {
        ask(
            origin,
            &format!("{origin}/install/bez-activate"),
            &json!({"login": name, "password": password, "platform": "client"}),
        )
    })
}

fn enter(
    root: &Path,
    origin: &str,
    replace: bool,
    again: &str,
    ask: impl FnOnce() -> Result<Account>,
) -> Result<String> {
    let current = client_configuration().ok();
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
    if same && root.join("config.json").exists() {
        return Ok(format!("Этот компьютер уже подключён к сайту {host}\n"));
    }
    let saved = SavedFiles::take(root, &FILES)?;
    sign_in(root, &account, saved, |profile| {
        change_profile(root, profile, false)
    })?;
    remove_if_exists(&root.join(INVITATION_PROBLEM))?;
    // The recommended rules come again by themselves; the servers are here.
    let _ = policy_sync(root);
    Ok(format!(
        "Компьютер подключён к сайту {host}. Осталось включить BezVPN\n"
    ))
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
        }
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
    fn the_computer_keeps_its_name_for_the_site() {
        let root = fixture();
        let name = device(&root).unwrap();
        assert!(name.len() >= 16 && name.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        assert_eq!(device(&root).unwrap(), name);
        fs::remove_dir_all(root).unwrap();
    }
}
