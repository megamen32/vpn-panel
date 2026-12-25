//! The administrator's part that changes the proxy and the DNS of macOS. The
//! change itself is always made by a second copy of this program: macOS may not
//! answer for minutes, and then only that copy is ended, not the one that knows
//! how to put everything back.
use super::{read_bounded, save, support, trusted, user_home, Result, BINARY, MAX_BYTES, SUPPORT};
use bez_core::policy::mac_proxy::Values;
use bez_platform::adapters::mac_network::{change_dns, SystemProxy, PLIST};
use bez_platform::adapters::mac_proxy::{
    self as proxy, failure, refusal, supervise, worker, Failure, Request, Store,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

const WORKER: &str = "proxy-worker";
const DNS: &str = "dns-preferences";

/// `None` when the words are for somebody else.
pub fn execute(arguments: &[String]) -> Option<Result<i32>> {
    let words = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    Some(match words[..] {
        [WORKER, action, "--owner-uid", uid] => Ok(answer(action, uid, Some(false))),
        [WORKER, action, "--owner-uid", uid, "--rollback"] => Ok(answer(action, uid, Some(true))),
        [action, "--owner-uid", uid] if action.starts_with("proxy-") => {
            Ok(answer(action, uid, None))
        }
        [DNS, action @ ("apply" | "restore")] => dns(action == "apply", None).map(|()| 0),
        [DNS, action @ ("apply" | "restore"), service] => {
            dns(action == "apply", Some(service)).map(|()| 0)
        }
        _ => return None,
    })
}
pub fn dns_words<'a>(action: &'a str, service: Option<&'a str>) -> Vec<&'a str> {
    [DNS, action].into_iter().chain(service).collect()
}

fn administrator() -> std::result::Result<(), Failure> {
    let root = unsafe { libc::getuid() == 0 && libc::geteuid() == 0 };
    root.then_some(())
        .ok_or_else(|| failure("permission_denied", "root-required"))?;
    trusted(Path::new(BINARY), false).map_err(|_| failure("untrusted_component", "component"))
}
fn store(uid: u32) -> std::result::Result<Store, Failure> {
    let home = user_home(uid).map_err(|_| failure("invalid_request", "owner"))?;
    let above = ["/Library", "/Library/Application Support", SUPPORT];
    Ok(Store {
        uid,
        root: support("proxy-state"),
        owner: 0,
        above: above.map(PathBuf::from).to_vec(),
        stop: home.join("Library/Application Support/BezCanary/STOP.json"),
        codec: PLIST,
    })
}
/// Whatever happens, one line with the answer.
fn answer(action: &str, uid: &str, back: Option<bool>) -> i32 {
    let value = serve(action, uid, back).unwrap_or_else(|error| error);
    println!("{value}");
    match value["code"].as_str() {
        _ if value["ok"] == true => 0,
        Some("permission_denied") => 77,
        _ => 1,
    }
}
fn serve(action: &str, uid: &str, back: Option<bool>) -> std::result::Result<Value, Value> {
    let early = |error: Failure| {
        json!({"schema": proxy::PROTOCOL, "ok": false, "code": error.code, "stage": error.stage,
            "verified": false, "durableRestore": false, "rollback": "not_started"})
    };
    unsafe { libc::umask(0o077) };
    let uid = uid
        .parse::<u32>()
        .ok()
        .filter(|uid| *uid >= 500)
        .ok_or_else(|| early(failure("invalid_request", "arguments")))?;
    administrator().map_err(early)?;
    let required = action == "proxy-on";
    let patience = Duration::from_millis(if required || back.is_some() {
        1000
    } else {
        150
    });
    let input = if action == "proxy-capabilities" {
        Ok(Vec::new())
    } else {
        proxy::input(required, patience)
    };
    let request = input
        .and_then(|input| Request::read(action, &input))
        .map_err(early)?;
    let store = store(uid).map_err(early)?;
    match back {
        Some(back) => worker(&store, &request, back, SystemProxy::open),
        None => {
            proxy::listen_to_signals();
            supervise(&store, &request, Path::new(BINARY))
        }
    }
    .map_err(|error| refusal(&request, uid, &error, "not_started"))
}

fn dns(on: bool, service: Option<&str>) -> Result<()> {
    let words = |error: Failure| match error.code.as_str() {
        "service_gone" => "Сетевая служба больше недоступна".to_owned(),
        code => format!(
            "macOS не изменила настройки DNS ({code}, {}, {})",
            error.stage,
            error.native.unwrap_or_default()
        ),
    };
    administrator().map_err(words)?;
    unsafe { libc::umask(0o077) };
    let file = support("smart-dns-network.plist");
    let mut saved = if super::exists(&file) {
        trusted(&file, false)?;
        let value = (PLIST.read)(&read_bounded(&file, MAX_BYTES)?)?;
        serde_json::from_value::<Values>(value).map_err(|_| "Invalid saved DNS preferences")?
    } else {
        Values::new()
    };
    let keep = |saved: &Values| {
        let failed = |_| failure("journal_io", "dns-snapshot");
        let bytes = (PLIST.write)(&json!(saved)).map_err(failed)?;
        save(&file, &bytes, 0o600).map_err(failed)
    };
    change_dns(on, super::DNS_PORT, service, &mut saved, &keep).map_err(words)
}
