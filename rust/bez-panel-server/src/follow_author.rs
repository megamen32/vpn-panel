//! A server keeps its own Smart DNS on the rules of one person, by the ID that
//! others follow. The resolver already asks this panel for rules by itself; only
//! the address of that question changes, so there is no second way to sync.
//! Decisions are pure, `run` reads, writes and checks.
use bez_platform::policy::follow::AuthorId;
use bez_platform::routing::{route_decision, RoutingCondition, RoutingRule, RoutingTarget};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    io::{self, Write},
    os::unix::fs::{chown, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

const USAGE: &str = "usage: bez-panel-server follow-author <ID|off> [--apply]";
const UNIT: &str = "smart-dns.service";

fn failed(text: &str) -> io::Error {
    io::Error::other(text.to_owned())
}

#[derive(Debug, PartialEq)]
struct Wish {
    author: Option<AuthorId>,
    apply: bool,
}
fn wish(args: &[String]) -> Option<Wish> {
    let (who, apply) = match args {
        [who] => (who, false),
        [who, flag] if flag == "--apply" => (who, true),
        _ => return None,
    };
    let author = match who.as_str() {
        "off" => None,
        id => Some(AuthorId::read(id)?),
    };
    Some(Wish { author, apply })
}

/// The address the resolver asks, with this author instead of any earlier one.
fn address(current: &str, author: Option<&AuthorId>) -> Option<String> {
    let mut url = url::Url::parse(current).ok()?;
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| key != "author")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    url.set_query(None);
    let author = author.map(|id| ("author".to_owned(), id.as_str().to_owned()));
    for (key, value) in kept.into_iter().chain(author) {
        url.query_pairs_mut().append_pair(&key, &value);
    }
    Some(url.into())
}

/// The settings of the resolver with another address, everything else as it was.
fn readdressed(settings: &Value, address: &str) -> Option<Value> {
    let mut next = settings.clone();
    *next.get_mut("sync")?.get_mut("url")? = address.into();
    Some(next)
}

#[derive(Debug, PartialEq)]
struct Answer {
    rules: Vec<RoutingRule>,
    revision: String,
}
fn answer(body: &[u8]) -> Option<Answer> {
    let doc: Value = serde_json::from_slice(body).ok()?;
    let policy = doc.get("policy").filter(|_| doc["ok"] == true)?;
    Some(Answer {
        rules: serde_json::from_value(policy["rules"].clone()).ok()?,
        revision: policy["revision"].as_str()?.to_owned(),
    })
}

/// What no rule names goes directly in the home profile.
fn way(rules: &[RoutingRule], name: &str) -> RoutingTarget {
    route_decision(rules, name, RoutingCondition::InternalDns)
        .ok()
        .and_then(|decision| decision.through.first().copied())
        .unwrap_or(RoutingTarget::Direct)
}
fn label(target: RoutingTarget) -> String {
    let text = serde_json::to_value(target).unwrap_or_default();
    text.as_str().unwrap_or_default().to_owned()
}
/// The names that would go another way, one line for each.
fn changes(before: &[RoutingRule], after: &[RoutingRule]) -> Vec<String> {
    let names: BTreeSet<&str> = before
        .iter()
        .chain(after)
        .map(|rule| rule.text.as_str())
        .collect();
    names
        .into_iter()
        .map(|name| (name, way(before, name), way(after, name)))
        .filter(|(_, was, will)| was != will)
        .map(|(name, was, will)| format!("{name}: {} -> {}", label(was), label(will)))
        .collect()
}

/// Whether the resolver itself has written down that it works by this answer.
fn accepted(state: &[u8], revision: &str) -> bool {
    serde_json::from_slice::<Value>(state)
        .is_ok_and(|state| state["payload"]["policy"]["revision"] == revision)
}

/// The key and the ID go through stdin: arguments are visible to every process.
fn ask(address: &str, key: &str) -> io::Result<Answer> {
    if [address, key]
        .iter()
        .any(|text| text.contains(['"', '\\', '\n', '\r']))
    {
        return Err(failed("the sync address or key has unexpected characters"));
    }
    let mut child = Command::new("curl")
        .args(["-q", "-fsS", "--max-time", "10", "--noproxy", "127.0.0.1"])
        .args(["-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = child.stdin.take().ok_or_else(|| failed("no stdin"))?;
    writeln!(input, "url = \"{address}\"")?;
    writeln!(input, "header = \"authorization: Bearer {key}\"")?;
    drop(input);
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(failed("the panel gave no rules, nothing was changed"));
    }
    answer(&output.stdout).ok_or_else(|| failed("the panel gave no valid rules"))
}

/// Replaces a file whole and leaves its owner and rights as they were.
fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let old = std::fs::metadata(path)?;
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}.tmp", rand::random::<u64>()));
    let temp = PathBuf::from(name);
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp)?;
    let done = file
        .write_all(bytes)
        .and_then(|()| chown(&temp, Some(old.uid()), Some(old.gid())))
        .and_then(|()| {
            let rights = std::fs::Permissions::from_mode(old.mode() & 0o7777);
            std::fs::set_permissions(&temp, rights)
        })
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temp, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    done
}

/// The resolver rereads its settings without closing a listener or a connection.
fn reload() -> io::Result<()> {
    let status = Command::new("systemctl")
        .args(["kill", "--signal=HUP", "--kill-who=main", UNIT])
        .status()?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| failed("the resolver did not take the signal"))
}

/// Writes, reloads and waits for the resolver's own record. Without it the
/// earlier settings return.
fn switch(
    settings: &Path,
    state: &Path,
    next: &[u8],
    revision: &str,
    reload: impl Fn() -> io::Result<()>,
    (tries, pause): (u32, Duration),
) -> io::Result<()> {
    let before = std::fs::read(settings)?;
    replace(settings, next)?;
    let taken = reload().is_ok()
        && (0..tries).any(|_| {
            std::thread::sleep(pause);
            std::fs::read(state).is_ok_and(|state| accepted(&state, revision))
        });
    if taken {
        return Ok(());
    }
    replace(settings, &before)?;
    reload()?;
    Err(failed(
        "the resolver did not take the rules, the earlier settings are back",
    ))
}

pub(crate) fn run(args: &[String]) -> io::Result<()> {
    let wish = wish(args).ok_or_else(|| failed(USAGE))?;
    let file = |key: &str, default: &str| {
        PathBuf::from(std::env::var_os(key).unwrap_or_else(|| default.into()))
    };
    let settings = file("SMART_DNS_CONFIG", "/opt/smart-dns/config.json");
    let state = file("SMARTDNS_STATE_DIR", "/var/lib/smart-dns").join("policy-v1.json");
    let doc: Value = serde_json::from_slice(&std::fs::read(&settings)?)?;
    let now = doc["sync"]["url"]
        .as_str()
        .ok_or_else(|| failed("the resolver has no sync address"))?;
    let key = doc["sync"]["token"].as_str().unwrap_or_default();
    let next = address(now, wish.author.as_ref()).ok_or_else(|| failed("bad sync address"))?;

    let after = ask(&next, key)?;
    let changes = changes(&ask(now, key)?.rules, &after.rules);
    changes.iter().for_each(|line| println!("{line}"));
    println!("{} names change their way", changes.len());
    if !wish.apply || next == now {
        return Ok(());
    }
    let next = readdressed(&doc, &next).ok_or_else(|| failed("bad settings"))?;
    let mut bytes = serde_json::to_vec_pretty(&next)?;
    bytes.push(b'\n');
    let patience = (40, Duration::from_millis(500));
    switch(&settings, &state, &bytes, &after.revision, reload, patience)?;
    println!("the resolver works by these rules");
    Ok(())
}

#[cfg(test)]
mod tests {
    // Protects: the server changes nothing but the author it asks about, and a
    // resolver that did not take the rules gets its earlier settings back.
    use super::*;
    use serde_json::json;

    const URL: &str = "http://127.0.0.1:1/api/internal/smart-dns/clients";
    fn id() -> AuthorId {
        AuthorId::read("K7QM-4TXD-9R2H").unwrap()
    }
    fn rules(list: Value) -> Vec<RoutingRule> {
        serde_json::from_value(list).unwrap()
    }
    fn home(text: &str, kind: &str, through: &str) -> Value {
        json!({"id":format!("{text}:{through}"),"text":text,"match":kind,"through":[through],"conditions":["internalDns"]})
    }

    #[test]
    fn the_command_is_read_strictly() {
        let read = |args: &[&str]| wish(&args.iter().map(|x| x.to_string()).collect::<Vec<_>>());
        let (author, apply) = (Some(id()), true);
        assert_eq!(
            read(&["K7QM4TXD9R2H", "--apply"]),
            Some(Wish { author, apply })
        );
        let (author, apply) = (None, false);
        assert_eq!(read(&["off"]), Some(Wish { author, apply }));
        assert_eq!(read(&["nobody"]), None);
        assert_eq!(read(&["off", "--force"]), None);
        assert_eq!(read(&[]), None);
    }

    #[test]
    fn one_author_at_a_time_and_a_clean_way_back() {
        let first = address(URL, Some(&id())).unwrap();
        assert_eq!(first, format!("{URL}?author=K7QM4TXD9R2H"));
        let other = AuthorId::read("000000000000").unwrap();
        let second = address(&first, Some(&other)).unwrap();
        assert_eq!(second, format!("{URL}?author=000000000000"));
        assert_eq!(address(&second, None).unwrap(), URL);
        let kept = address(&format!("{URL}?a=1&author=x"), None).unwrap();
        assert_eq!(kept, format!("{URL}?a=1"));
    }

    #[test]
    fn only_the_address_changes_in_the_settings() {
        let doc = json!({"rules":[1],"sync":{"url":URL,"token":"t"},"z":{"port":53}});
        let next = readdressed(&doc, "new").unwrap();
        assert_eq!(
            next,
            json!({"rules":[1],"sync":{"url":"new","token":"t"},"z":{"port":53}})
        );
        assert_eq!(readdressed(&json!({}), "new"), None);
    }

    #[test]
    fn changes_name_only_what_goes_another_way() {
        let before = rules(json!([home("video.example", "suffix", "vpn2")]));
        let after = rules(json!([
            home("video.example", "suffix", "vpn2"),
            home("cdn.video.example", "exact", "vpn2"),
            home("live.video.example", "exact", "direct"),
            home("work.example", "exact", "vpn2"),
            home("shop.example", "exact", "direct")
        ]));
        assert_eq!(
            changes(&before, &after),
            [
                "live.video.example: vpn2 -> direct",
                "work.example: direct -> vpn2"
            ]
        );
        assert!(changes(&after, &after).is_empty());
    }

    #[test]
    fn a_refused_answer_is_no_rules() {
        assert_eq!(answer(br#"{"error":"unauthorized"}"#), None);
        assert_eq!(answer(br#"{"ok":true,"clients":[]}"#), None);
        let body = json!({"ok":true,"policy":{"rules":[],"revision":"r"}}).to_string();
        assert_eq!(answer(body.as_bytes()).unwrap().revision, "r");
    }

    fn switched(resolver_takes: bool) -> (io::Result<()>, String, u32) {
        let dir = tempfile::tempdir().unwrap();
        let (settings, state) = (dir.path().join("config"), dir.path().join("state"));
        std::fs::write(&settings, "old").unwrap();
        std::fs::set_permissions(&settings, std::fs::Permissions::from_mode(0o640)).unwrap();
        let resolver = || {
            let new = std::fs::read_to_string(&settings)? == "new";
            let revision = if new && resolver_takes { "r2" } else { "r1" };
            let doc = json!({"payload":{"policy":{"revision":revision}}});
            std::fs::write(&state, doc.to_string())
        };
        let done = switch(
            &settings,
            &state,
            b"new",
            "r2",
            resolver,
            (2, Duration::ZERO),
        );
        let rights = std::fs::metadata(&settings).unwrap().mode() & 0o777;
        (done, std::fs::read_to_string(&settings).unwrap(), rights)
    }
    #[test]
    fn a_resolver_that_did_not_take_the_rules_gets_its_settings_back() {
        let (done, settings, rights) = switched(true);
        assert!(done.is_ok());
        assert_eq!((settings.as_str(), rights), ("new", 0o640));
        let (done, settings, rights) = switched(false);
        assert!(done.is_err());
        assert_eq!((settings.as_str(), rights), ("old", 0o640));
    }
}
