//! Keeps whom this computer follows and puts their rules under its own. What an
//! answer changes is decided in `policy::follow`; this file asks and saves.
use super::*;
use bez_platform::policy::follow::{with_offer, Answer, Author, AuthorId, Choice, Following};
use std::time::{SystemTime, UNIX_EPOCH};

const FILE: &str = "following.json";
const UNKNOWN: &str = "Такого ID на сайте нет. Проверьте, что он скопирован целиком";
const UNREADABLE: &str = "Это не похоже на ID. Он выглядит так: K7QM-4TXD-9R2H";

fn choice(root: &Path) -> Result<Option<Choice>> {
    let path = root.join(FILE);
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_slice(&read_file(
        &path, MAX_FILE, true,
    )?)?))
}
fn load(root: &Path) -> Result<Option<Following>> {
    Ok(choice(root)?.and_then(Choice::following))
}
fn save(root: &Path, next: Option<&Choice>) -> Result<()> {
    match next {
        Some(next) => atomic_write(&root.join(FILE), &serde_json::to_vec(next)?),
        None => remove_if_exists(&root.join(FILE)),
    }
}
/// Both an existing subscription and an explicit opt-out are the person's choice.
pub(in crate::native_cli) fn has_follow_choice(root: &Path) -> Result<bool> {
    Ok(choice(root)?.is_some())
}

fn home() -> Option<String> {
    client_configuration().ok().map(|account| account.base_url)
}

/// Whom this computer follows.
#[cfg(test)]
fn following(root: &Path) -> Result<Option<AuthorId>> {
    Ok(load(root)?.map(|now| now.author.id))
}
/// Only writes the choice down: the next synchronisation brings the rules.
pub(in crate::native_cli) fn follow(root: &Path, id: &AuthorId) -> Result<()> {
    let author = Author::read(id.as_str(), home().as_deref()).ok_or(UNREADABLE)?;
    save(root, Some(&Choice::Following(Following::new(author))))
}
/// The rules of the author, as they came last.
pub(super) fn received(root: &Path) -> Result<Option<sites::SitePolicy>> {
    Ok(load(root)?.and_then(|now| now.policy))
}

fn ask(author: &Author) -> Answer {
    let address = author.address();
    let response = asked(
        &[
            "-q",
            "--proto",
            "=https",
            "--silent",
            "--show-error",
            "--include",
            "--connect-timeout",
            "8",
            "--max-time",
            "15",
            "--max-filesize",
            "1048576",
            &address,
        ],
        None,
        18,
    );
    let Ok(response) = response else {
        return Answer::Failed("не удалось связаться с сайтом".into());
    };
    heard(&response)
}
/// What the site said. Rules that this version cannot follow are refused whole.
fn heard(response: &str) -> Answer {
    let answer = bez_import::answer::read(response);
    match answer.status {
        Some(200) => serde_json::from_str::<bez_platform::policy::follow::Publication>(answer.body)
            .ok()
            .filter(|found| {
                found
                    .policy
                    .as_ref()
                    .is_none_or(|policy| sites::validate_site_policy(policy).is_ok())
            })
            .map(Answer::Found)
            .unwrap_or_else(|| {
                Answer::Failed("правила автора непонятны этой версии BezVPN".into())
            }),
        Some(404) => Answer::Unknown,
        _ => Answer::Failed("сайт не ответил, как ожидалось".into()),
    }
}

/// Saves the choice and restarts the routes only if some rule has changed.
fn change(
    root: &Path,
    next: Option<&Choice>,
    refresh: impl FnOnce(&Path) -> Result<String>,
) -> Result<()> {
    let before = merged_site_policy(root)?;
    // Without the services of this user nothing runs that a rollback restarts.
    let running = loaded(root).unwrap_or(false);
    let saved = SavedFiles::capture(root, &[FILE, "config.json"], running)?;
    let action = (|| -> Result<String> {
        save(root, next)?;
        if root.join("config.json").exists() && merged_site_policy(root)? != before {
            refresh(root)?;
        }
        Ok(String::new())
    })();
    saved.finish(action).map(|_| ())
}
fn now_ms() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64)
}

/// A person follows somebody: the rules come at once or the reason is told.
pub(in crate::native_cli) fn start_following(root: &Path, text: &str) -> Result<Value> {
    let author = Author::read(text, home().as_deref()).ok_or(UNREADABLE)?;
    start_with(root, author, ask, refresh_routes)
}
fn start_with(
    root: &Path,
    author: Author,
    ask: impl FnOnce(&Author) -> Answer,
    refresh: impl FnOnce(&Path) -> Result<String>,
) -> Result<Value> {
    if super::shared_policy::own_id(root)?.as_ref() == Some(&author.id) {
        return Err("Это ваш собственный ID. Дайте его тому, кому нужны ваши настройки".into());
    }
    let answer = ask(&author);
    match &answer {
        Answer::Unknown => return Err(UNKNOWN.into()),
        Answer::Failed(reason) => return Err(format!("Подписаться не вышло: {reason}").into()),
        Answer::Found(_) => {}
    }
    // Following the same person again takes nothing away either.
    let now = load(root)?.filter(|now| now.author == author);
    let next = Following {
        by_default: false,
        ..now
            .unwrap_or_else(|| Following::new(author))
            .after(answer, now_ms()?)
    };
    if let Some(reason) = &next.error {
        return Err(format!("Подписаться не вышло: {reason}").into());
    }
    change(root, Some(&Choice::Following(next)), refresh)?;
    following_status(root)
}
pub(in crate::native_cli) fn stop_following(root: &Path) -> Result<Value> {
    stop_with(root, refresh_routes)
}
fn stop_with(root: &Path, refresh: impl FnOnce(&Path) -> Result<String>) -> Result<Value> {
    if load(root)?.is_some() {
        change(
            root,
            Some(&Choice::Unfollowed { unfollowed: true }),
            refresh,
        )?;
    }
    following_status(root)
}

/// The panel may offer an author to those who have not chosen anybody. The
/// rules come right after that, with the same synchronisation.
pub(super) fn take_offer(root: &Path, response: &Value) -> Result<()> {
    offer_with(root, response, home().as_deref(), refresh_routes)
}
fn offer_with(
    root: &Path,
    response: &Value,
    home: Option<&str>,
    refresh: impl FnOnce(&Path) -> Result<String>,
) -> Result<()> {
    let id = |value: &Value| value.as_str().and_then(AuthorId::read);
    let offer = id(&response["defaultAuthor"]).and_then(|id| Author::read(id.as_str(), home));
    let own = id(&response["sharedPolicy"]["id"]);
    let now = choice(root)?;
    let next = with_offer(now.clone(), offer, own.as_ref());
    if next != now {
        change(root, next.as_ref(), refresh)?;
    }
    Ok(())
}

/// Runs with every synchronisation. Whatever goes wrong is kept for the page,
/// and the rules that came before stay in force.
pub(in crate::native_cli) fn sync_following(root: &Path) -> Result<()> {
    sync_with(root, ask, refresh_routes)
}
fn sync_with(
    root: &Path,
    ask: impl FnOnce(&Author) -> Answer,
    refresh: impl FnOnce(&Path) -> Result<String>,
) -> Result<()> {
    let Some(now) = load(root)? else {
        return Ok(());
    };
    let next = now.clone().after(ask(&now.author), now_ms()?);
    if let Err(error) = change(root, Some(&Choice::Following(next)), refresh) {
        let reason = format!("новые правила автора не применились: {error}");
        let failed = now.after(Answer::Failed(reason), now_ms()?);
        save(root, Some(&Choice::Following(failed)))?;
    }
    Ok(())
}

/// For the page: whom this computer follows and what came from there.
pub(in crate::native_cli) fn following_status(root: &Path) -> Result<Value> {
    let Some(now) = load(root)? else {
        return Ok(json!({"author":null}));
    };
    let policy = now.policy.unwrap_or_default();
    Ok(json!({
        "author": now.author.id,
        "site": now.author.site.trim_start_matches("https://"),
        "name": now.name,
        "active": now.active,
        "byDefault": now.by_default,
        "receivedAtMs": now.received_at_ms,
        "error": now.error,
        "sites": policy.sites.iter().map(|(host, route)| json!({"host":host.as_str(),"route":route})).collect::<Vec<_>>(),
        "groups": policy.groups.iter().filter(|group| group.enabled).map(|group| json!({"name":group.name,
            "domains":group.domains.iter().map(|host| host.as_str()).collect::<Vec<_>>()})).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests;
