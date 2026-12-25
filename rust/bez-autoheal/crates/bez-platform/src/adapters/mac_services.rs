//! What a person sets for one network by hand on the page: its proxy and its
//! DNS servers. macOS allows this to an administrator of the computer without a
//! password. What was there before lies in a file of that person.
use super::mac_network::{Now, Preferences, Service, PLIST};
use super::mac_proxy::{failure, Result};
use bez_core::policy::mac_proxy::{
    choose, given_back, unfinished, unknown_pac, Fields, Mode, Records, Values, DNS_ADDRESSES,
    DNS_PORT, GROUPS,
};
use serde_json::{json, Value};
use std::path::Path;

const NAME: &str = "Bez connections";

fn number(fields: &Fields, key: &str) -> i64 {
    match fields.get(key) {
        Some(Value::Bool(value)) => i64::from(*value),
        value => value.and_then(Value::as_i64).unwrap_or(0),
    }
}
/// The proxies that are on, as people read them.
fn proxies(proxy: &Fields) -> Vec<String> {
    let direct = ["HTTP", "HTTPS", "SOCKS"]
        .iter()
        .filter(|kind| number(proxy, &format!("{kind}Enable")) == 1)
        .map(|kind| {
            let host = proxy.get(&format!("{kind}Proxy")).and_then(Value::as_str);
            let port = number(proxy, &format!("{kind}Port"));
            format!("{kind} {}:{port}", host.unwrap_or("?"))
        });
    let found = [
        ("ProxyAutoConfigEnable", "PAC"),
        ("ProxyAutoDiscoveryEnable", "WPAD"),
    ];
    let found = found
        .iter()
        .filter(|(key, _)| number(proxy, key) == 1)
        .map(|(_, name)| (*name).to_owned());
    direct.chain(found).collect()
}
fn describe(service: &Service, now: &Now, primary: &[String]) -> Value {
    let (proxy, dns) = (service.proxies(), service.dns());
    let settings = dns.as_ref().map(|part| part.read()).unwrap_or_default();
    let list = |fields: &Fields| fields.get(DNS_ADDRESSES).cloned().unwrap_or(json!([]));
    let vpn = service.kind() == "VPN";
    let ours = !vpn && service.enabled();
    json!({
        "id": service.id, "name": service.name(), "enabled": service.enabled(), "vpn": vpn,
        "primary": primary.contains(&service.id), "connected": now.connected(&service.id),
        "proxies": proxy.as_ref().map(|part| proxies(&part.read())).unwrap_or_default(),
        "canProxy": ours && proxy.is_some(), "canDns": ours && dns.is_some(),
        "dns": list(&settings),
        "dnsPort": settings.get(DNS_PORT).and_then(Value::as_i64).unwrap_or(53),
        "networkDns": list(&now.of(&service.id, "DNS")),
    })
}
/// The main network first, then the connected ones, then by name.
fn list() -> Result<Value> {
    let now = Now::open(NAME)?;
    let primary = now.primary();
    let mut rows = Preferences::open(NAME)?
        .present()?
        .iter()
        .map(|service| describe(service, &now, &primary))
        .collect::<Vec<_>>();
    rows.sort_by_key(|row| {
        let name = row["name"].as_str().unwrap_or_default().to_lowercase();
        (row["primary"] != true, row["connected"] != true, name)
    });
    Ok(Value::Array(rows))
}

fn saved(file: &Path) -> Result<Records> {
    let damaged = || failure("invalid_journal", "restore_ownership");
    match std::fs::read(file) {
        Ok(bytes) => {
            let value = (PLIST.read)(&bytes).map_err(|_| damaged())?;
            serde_json::from_value(value).map_err(|_| damaged())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Records::new()),
        Err(_) => Err(damaged()),
    }
}
fn save(file: &Path, records: &Records) -> Result<()> {
    let failed = || failure("journal_io", "journal_write");
    if records.is_empty() {
        return match std::fs::remove_file(file) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(failed()),
            _ => Ok(()),
        };
    }
    let value = serde_json::to_value(records).map_err(|_| failed())?;
    let bytes = (PLIST.write)(&value).map_err(|_| failed())?;
    crate::line_state::write_atomic(file, &bytes).map_err(|_| failed())
}
fn finish(preferences: &Preferences) -> Result<()> {
    preferences.commit()?;
    preferences.apply()
}
fn chosen(preferences: &Preferences, id: &str) -> Result<Service> {
    preferences
        .present()?
        .into_iter()
        .find(|service| service.id == id && service.enabled() && service.kind() != "VPN")
        .ok_or_else(|| failure("service_gone", "select_service"))
}
fn set_proxy(file: &Path, id: &str, mode: Mode, port: u16) -> Result<()> {
    let mut preferences = Preferences::open_to_change(NAME)?;
    preferences.lock(true)?;
    let part = chosen(&preferences, id)?
        .proxies()
        .ok_or_else(|| failure("service_gone", "read_proxy"))?;
    let (current, previous) = (part.read(), saved(file)?);
    let (next, record) = choose(id, &current, &previous, mode, port);
    let mut records = previous.clone();
    records.insert(id.into(), record);
    save(file, &records)?;
    let keys = GROUPS.concat();
    let changed = part.write(&keys, &next).and_then(|()| finish(&preferences));
    if changed.is_err() {
        let back = part
            .write(&keys, &current)
            .and_then(|()| finish(&preferences));
        if back.is_ok() {
            save(file, &previous)?;
        }
    }
    changed
}
/// Without addresses the network decides again.
fn set_dns(id: &str, addresses: &[&str]) -> Result<()> {
    let mut preferences = Preferences::open_to_change(NAME)?;
    preferences.lock(true)?;
    let part = chosen(&preferences, id)?
        .dns()
        .ok_or_else(|| failure("service_gone", "read_dns"))?;
    let current = part.read();
    let mut next = Fields::new();
    if !addresses.is_empty() {
        next.insert(DNS_ADDRESSES.into(), json!(addresses));
    }
    let keys = [DNS_ADDRESSES, DNS_PORT];
    let changed = part.write(&keys, &next).and_then(|()| finish(&preferences));
    if changed.is_err() {
        let _ = part
            .write(&keys, &current)
            .and_then(|()| finish(&preferences));
    }
    changed
}
fn all_proxies(preferences: &Preferences) -> Result<Values> {
    let services = preferences.all()?;
    let rows = services
        .iter()
        .filter_map(|service| Some((service.id.clone(), service.proxies()?.read())));
    Ok(rows.collect())
}
/// Gives back every proxy that was set by hand here. The file stays until macOS
/// itself shows the earlier settings.
fn restore(file: &Path) -> Result<()> {
    let records = saved(file)?;
    if records.is_empty() {
        return save(file, &records);
    }
    let mut preferences = Preferences::open_to_change(NAME)?;
    preferences.lock(false)?;
    let mut changed = false;
    for service in preferences.all()? {
        if let (Some(record), Some(part)) = (records.get(&service.id), service.proxies()) {
            if let Some(next) = given_back(&part.read(), record) {
                part.write(&GROUPS.concat(), &next)?;
                changed = true;
            }
        }
    }
    if changed {
        finish(&preferences)?;
    }
    let now = all_proxies(&Preferences::open(NAME)?)?;
    let left = unfinished(&records, &now);
    save(file, &left)?;
    if left.is_empty() {
        return Ok(());
    }
    let unknown = left
        .iter()
        .any(|(id, record)| now.get(id).is_some_and(|now| unknown_pac(now, record)));
    let code = if unknown {
        "unknown_pac"
    } else {
        "external_change"
    };
    Err(failure(code, "restore_ownership"))
}

fn words_for_people(code: &str) -> &'static str {
    match code {
        "permission_denied" => "macOS не разрешила изменить настройки сети",
        "service_gone" => "Служба недоступна в текущем сетевом размещении Mac",
        "invalid_journal" => "Повреждён снимок прежних настроек прокси",
        "unknown_pac" => {
            "В старом снимке не подтверждён адрес PAC, часть настроек прокси сохранена как есть"
        }
        "external_change" => "Часть настроек прокси изменил кто-то другой, они сохранены как есть",
        "invalid_request" => "Некорректная настройка сети",
        _ => "macOS не применила настройки сети",
    }
}
/// `file` keeps what was there before a proxy was set by hand.
pub fn run(file: &Path, words: &[&str]) -> std::result::Result<String, String> {
    let port = |text: &str| text.parse::<u16>().ok().filter(|port| *port > 0);
    let answer = match words {
        ["list"] => list().map(|rows| format!("{rows}\n")),
        ["proxy", id, mode, number] => match (Mode::read(mode), port(number)) {
            (Some(mode), Some(port)) => set_proxy(file, id, mode, port).map(|()| String::new()),
            _ => Err(failure("invalid_request", "arguments")),
        },
        ["dns", id, "auto"] => set_dns(id, &[]).map(|()| String::new()),
        ["dns", id, "custom", addresses @ ..] if !addresses.is_empty() => {
            set_dns(id, addresses).map(|()| String::new())
        }
        ["restore-proxies"] => restore(file).map(|()| String::new()),
        _ => Err(failure("invalid_request", "arguments")),
    };
    answer.map_err(|error| {
        let native = error.native.map(|code| format!(", {code}"));
        format!(
            "{} ({}{})",
            words_for_people(&error.code),
            error.stage,
            native.unwrap_or_default()
        )
    })
}

#[cfg(test)]
mod tests {
    // Protects: the page shows the networks of this Mac without any right.
    use super::*;

    #[test]
    fn the_networks_of_this_mac_are_listed() {
        let nowhere = Path::new("/nowhere/service-proxies.plist");
        let rows = serde_json::from_str::<Value>(&run(nowhere, &["list"]).unwrap()).unwrap();
        for row in rows.as_array().unwrap() {
            assert!(row["id"].is_string() && row["proxies"].is_array() && row["dns"].is_array());
        }
        assert!(run(nowhere, &["proxy", "x", "http", "0"]).is_err());
        assert!(run(nowhere, &["restore-proxies"]).is_ok());
    }

    #[test]
    fn proxies_are_named_as_people_read_them() {
        let proxy = json!({"HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 28109, "SOCKSEnable": 0, "ProxyAutoConfigEnable": true});
        let names = proxies(proxy.as_object().unwrap());
        assert_eq!(names, ["HTTP 127.0.0.1:28109", "PAC"]);
    }
}
