//! Sipeed owns HTTP and authentication. The only uploaded files we consume
//! are one-line shell comments containing Base64 JSON; they are never executed.
mod inbox;

use crate::device::{download, read, say, subscription, write, Failure, Home, Settings, Stored};
use bez_gateway::{
    names::Name,
    pick::{groups, Health},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WEB: &str = "/kvmapp/server/web";
const SCRIPTS: &str = "/etc/kvm/scripts";
const BRIDGE: &str = "bezvpn.sh";
const VERSION: &str = "/kvmapp/version";
// Both tags share the script, session and stock web contracts in KVM_PAGE.md.
const SUPPORTED_VERSIONS: &[&str] = &["1.4.3", "2.5.4"];
const ENABLED: &str = "kvm-panel.json";
const SCRIPT_MODE: &str = "sipeed-script-mode.json";
const MARKER: &str = r#"<script defer src="/bezvpn/overlay.js" data-bezvpn></script>"#;
const REPORT: &str = "/var/run/bezvpn-kvm-status.json";
const MAX_RULES: usize = 64;
const ASSETS: &[(&str, &[u8])] = &[
    ("index.html", include_bytes!("kvm/index.html")),
    ("page.js", include_bytes!("kvm/page.js")),
    ("overlay.js", include_bytes!("kvm/overlay.js")),
    ("logo.svg", include_bytes!("kvm/logo.svg")),
    ("style.css", include_bytes!("kvm/style.css")),
    (
        "LICENSE-Sipeed.txt",
        include_bytes!("kvm/LICENSE-Sipeed.txt"),
    ),
];

fn patch_index(index: &str, install: bool) -> Result<String, Failure> {
    let stock = index.replace(MARKER, "");
    if !install {
        return Ok(stock);
    }
    if !stock.contains("id=\"root\"") || !stock.contains("</head>") {
        return Err("unsupported Sipeed web index".into());
    }
    Ok(stock.replacen("</head>", &format!("{MARKER}</head>"), 1))
}

fn put(path: &Path, content: &[u8], mode: u32) -> Result<(), Failure> {
    if fs::read(path).is_ok_and(|bytes| bytes == content) {
        return Ok(());
    }
    let stage = path.with_extension(format!("bezvpn-{}.new", std::process::id()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(&stage)
        .map_err(say("web staging"))?;
    let result = file
        .write_all(content)
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&stage, path));
    if result.is_err() {
        let _ = fs::remove_file(stage);
    }
    result.map_err(say("web overlay"))
}

fn script_path() -> &'static Path {
    Path::new(SCRIPTS)
}

pub fn enabled(home: &Home) -> bool {
    home.0 == Path::new("/opt/bezvpn") && read::<bool>(&home.file(ENABLED)) == Ok(true)
}

fn supported(version: &str) -> bool {
    let version = version.trim();
    SUPPORTED_VERSIONS.contains(&version.strip_prefix('v').unwrap_or(version))
}

fn installed_supported() -> bool {
    fs::read_to_string(VERSION).is_ok_and(|version| supported(&version))
}

// Verify the running stock server, not a browser's assertion or a config file.
fn gated() -> bool {
    use std::net::TcpStream;
    let wait = Duration::from_secs(1);
    let attempt = || -> std::io::Result<bool> {
        let mut connection = TcpStream::connect_timeout(&([127, 0, 0, 1], 80).into(), wait)?;
        connection.set_read_timeout(Some(wait))?;
        connection.set_write_timeout(Some(wait))?;
        connection.write_all(
            b"GET /api/vm/script HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )?;
        let mut line = [0; 13];
        connection.read_exact(&mut line)?;
        Ok(&line == b"HTTP/1.1 401 ")
    };
    attempt().unwrap_or(false)
}

pub fn enable(home: &Home) -> Result<(), Failure> {
    if home.0 != Path::new("/opt/bezvpn") || !installed_supported() {
        return Err(format!(
            "Для этой панели нужен штатный Sipeed ({}) и шлюз /opt/bezvpn.",
            SUPPORTED_VERSIONS.join(", ")
        ));
    }
    write(&home.file(ENABLED), &true)?;
    restore(home)
}

pub fn preserve(home: &Home, fresh: &Home) -> Result<(), Failure> {
    if enabled(home) {
        write(&fresh.file(ENABLED), &true)?;
        if let Ok(mode) = read::<u32>(&home.file(SCRIPT_MODE)) {
            write(&fresh.file(SCRIPT_MODE), &mode)?;
        }
    }
    Ok(())
}

pub fn restore(home: &Home) -> Result<(), Failure> {
    if !enabled(home) {
        return Ok(());
    }
    inbox::discard_stale(script_path());
    if !installed_supported() {
        // A replaced stock UI must not display a stale control link.
        let index = Path::new(WEB).join("index.html");
        if let Ok(stock) = fs::read_to_string(&index) {
            put(&index, patch_index(&stock, false)?.as_bytes(), 0o644)?;
        }
        return Err("Панель BezVPN не поддерживает установленную версию Sipeed.".into());
    }
    let web = Path::new(WEB);
    let index = web.join("index.html");
    let stock = fs::read_to_string(&index).map_err(say("Sipeed web index"))?;
    let patched = patch_index(&stock, true)?;
    let dir = web.join("bezvpn");
    fs::create_dir_all(&dir).map_err(say("web assets"))?;
    for (name, bytes) in ASSETS {
        put(&dir.join(name), bytes, 0o644)?;
    }
    let scripts = script_path();
    fs::create_dir_all(scripts).map_err(say("Sipeed scripts"))?;
    // Gin creates uploads before the gateway reads them. Protect them even
    // during that interval; Sipeed itself runs as root and retains access.
    let mode = fs::symlink_metadata(scripts).map_err(say("Sipeed scripts"))?;
    if !mode.is_dir() {
        return Err("not a Sipeed scripts directory".into());
    }
    let previous = home.file(SCRIPT_MODE);
    if mode.permissions().mode() & 0o777 != 0o700 {
        if !previous.exists() {
            write(&previous, &(mode.permissions().mode() & 0o777))?;
        }
        fs::set_permissions(scripts, fs::Permissions::from_mode(0o700))
            .map_err(say("Sipeed scripts"))?;
    }
    // A fixed installer path, never constructed with browser input.
    put(
        &scripts.join(BRIDGE),
        b"#!/bin/sh\nexec /opt/bezvpn/bez-gateway kvm-status\n",
        0o700,
    )?;
    put(&index, patched.as_bytes(), 0o644)
}

pub fn remove(home: &Home) -> Result<(), Failure> {
    if !home.file(ENABLED).is_file() && !home.file(SCRIPT_MODE).is_file() {
        return Ok(());
    }
    if home.0 != Path::new("/opt/bezvpn") {
        return Ok(());
    }
    write(&home.file(ENABLED), &false)?;
    let index = Path::new(WEB).join("index.html");
    if let Ok(stock) = fs::read_to_string(&index) {
        put(&index, patch_index(&stock, false)?.as_bytes(), 0o644)?;
    }
    let _ = fs::remove_file(script_path().join(BRIDGE));
    let _ = fs::remove_file(REPORT);
    // Remove pending subscription uploads before restoring the old mode.
    inbox::discard_all(script_path());
    if let Ok(mode) = read::<u32>(&home.file(SCRIPT_MODE)) {
        if fs::symlink_metadata(script_path()).is_ok_and(|meta| meta.is_dir()) {
            fs::set_permissions(script_path(), fs::Permissions::from_mode(mode))
                .map_err(say("Sipeed scripts"))?;
        }
    }
    for (name, _) in ASSETS {
        let _ = fs::remove_file(Path::new(WEB).join("bezvpn").join(name));
    }
    let _ = fs::remove_dir(Path::new(WEB).join("bezvpn"));
    let _ = fs::remove_file(home.file(SCRIPT_MODE));
    fs::remove_file(home.file(ENABLED)).map_err(say("disable KVM panel"))
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", deny_unknown_fields)]
pub enum Change {
    #[serde(rename = "subscription")]
    Subscription { link: String },
    #[serde(rename = "site")]
    Site { host: String, proxy: bool },
}

pub fn domain(input: &str) -> Option<String> {
    let host = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        host.as_str(),
        "use-application-dns.net" | "mask.icloud.com" | "mask-h2.icloud.com"
    ) {
        return None;
    }
    let name = Name::parse(&format!("full:{host}"))?;
    (host.contains('.')
        && host
            .rsplit('.')
            .next()?
            .bytes()
            .any(|b| b.is_ascii_alphabetic())
        && host.split('.').all(|label| {
            label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !label.contains('_')
        }))
    .then_some(name.host)
}

pub fn changed(change: Change, stored: &Stored, settings: &Settings) -> Result<Stored, Failure> {
    let mut next = stored.clone();
    match change {
        Change::Subscription { link } => {
            let link = subscription(&link)?;
            let authority = link
                .strip_prefix("https://")
                .and_then(|rest| rest.split('/').next());
            if !authority.is_some_and(|host| domain(host).is_some()) {
                return Err("Нужна HTTPS-ссылка на подписку с доменным именем.".into());
            }
            if link == settings.subscription {
                return Ok(next);
            }
            let candidate = Settings {
                subscription: link.clone(),
                ..settings.clone()
            };
            // Do not surface curl errors or subscription contents to the browser.
            next.servers =
                download(&candidate, "xray-json").map_err(|_| "Не удалось загрузить серверы.")?;
            next.policy = download(&candidate, "happ-json")
                .map_err(|_| "Не удалось загрузить список сайтов.")?;
            next.chosen.clear();
            next.replacement = Some(link);
        }
        Change::Site { host, proxy } => {
            let host = domain(&host).ok_or("Укажите домен, например example.org.")?;
            if !next.site_rules.contains_key(&host) && next.site_rules.len() >= MAX_RULES {
                return Err("Достигнут предел списка сайтов.".into());
            }
            next.site_rules.insert(host, proxy);
        }
    }
    Ok(next)
}

pub type Outcomes = BTreeMap<String, (u64, bool)>;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn consume(
    home: &Home,
    outcomes: &mut Outcomes,
    apply: impl FnOnce(Change) -> Result<(), Failure>,
) {
    if !enabled(home) || !installed_supported() {
        return;
    }
    outcomes.retain(|_, (time, _)| now().saturating_sub(*time) < 600);
    let Some((id, change)) = inbox::take(script_path()) else {
        return;
    };
    if outcomes.contains_key(&id) {
        return;
    }
    let success = change.is_some_and(|change| gated() && apply(change).is_ok());
    if outcomes.len() >= 32 {
        if let Some(old) = outcomes
            .iter()
            .min_by_key(|(_, (time, _))| time)
            .map(|(id, _)| id.clone())
        {
            outcomes.remove(&old);
        }
    }
    outcomes.insert(id, (now(), success));
}

fn private_lan_cidr(address: Ipv4Addr, mask: u32) -> Option<String> {
    let private_bits = match address.octets() {
        [10, ..] => 8,
        [172, 16..=31, ..] => 12,
        [192, 168, ..] => 16,
        _ => return None,
    };
    let bits = mask.leading_ones();
    // Require a contiguous mask whose full range stays inside the same
    // RFC 1918 block as the interface address.
    if bits < private_bits || mask.count_ones() != bits {
        return None;
    }
    let base = Ipv4Addr::from(u32::from(address) & mask);
    Some(format!("{base}/{bits}"))
}

/// Do not guess /24 or accept requests from all private networks. Use the
/// mask of the actual interface holding the gateway's LAN address.
pub fn lan_prefix(address: Ipv4Addr) -> Option<String> {
    if !address.is_private() {
        return None;
    }
    let mut list = std::ptr::null_mut();
    // SAFETY: libc owns the linked list until freeifaddrs; IPv4 entries
    // point to sockaddr_in, and null/non-IPv4 entries are skipped.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return None;
        }
        let mut cursor = list;
        let mut prefix = None;
        while let Some(item) = cursor.as_ref() {
            cursor = item.ifa_next;
            if item.ifa_addr.is_null()
                || item.ifa_netmask.is_null()
                || (*item.ifa_addr).sa_family as i32 != libc::AF_INET
            {
                continue;
            }
            let ip = |ptr: *const libc::sockaddr| {
                u32::from_be((*ptr.cast::<libc::sockaddr_in>()).sin_addr.s_addr)
            };
            if Ipv4Addr::from(ip(item.ifa_addr)) != address {
                continue;
            }
            if let Some(cidr) = private_lan_cidr(address, ip(item.ifa_netmask)) {
                prefix = Some(cidr);
                break;
            }
        }
        libc::freeifaddrs(list);
        prefix
    }
}

pub fn countries(
    config: &Value,
    chosen: &BTreeMap<String, String>,
    checks: Option<&BTreeMap<String, Health>>,
    country: impl Fn(&str) -> &str,
) -> BTreeSet<String> {
    let Some(checks) = checks else {
        return BTreeSet::new();
    };
    groups(config)
        .iter()
        .filter_map(|(group, members)| {
            let server = chosen.get(group).or_else(|| {
                // Without a keeper override, Xray chooses; don't infer a
                // country unless every member belongs to that same country.
                let first = members.first()?;
                members
                    .iter()
                    .all(|tag| country(tag) == country(first))
                    .then_some(first)
            })?;
            let alive = if chosen.contains_key(group) {
                checks.get(server).is_some_and(|h| h.probes > h.lost)
            } else {
                members
                    .iter()
                    .any(|tag| checks.get(tag).is_some_and(|h| h.probes > h.lost))
            };
            let code = country(server);
            (alive && code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()))
                .then(|| code.to_ascii_uppercase())
        })
        .collect()
}

#[derive(Serialize, Deserialize)]
struct Report {
    time: u64,
    address: Option<Ipv4Addr>,
    countries: BTreeSet<String>,
    telegram: bool,
    outcomes: BTreeMap<String, bool>,
    sites: BTreeMap<String, bool>,
    working: bool,
    #[serde(default)]
    subscription: bool,
}

pub fn report(
    home: &Home,
    address: Option<Ipv4Addr>,
    working: bool,
    countries: &BTreeSet<String>,
    telegram: bool,
    outcomes: &Outcomes,
    sites: &BTreeMap<String, bool>,
) {
    if !enabled(home) {
        return;
    }
    let _ = write(
        Path::new(REPORT),
        &Report {
            time: now(),
            address,
            working,
            countries: countries.clone(),
            telegram,
            subscription: false,
            outcomes: outcomes
                .iter()
                .map(|(id, (_, ok))| (id.clone(), *ok))
                .collect(),
            sites: sites.clone(),
        },
    );
}

pub fn status(home: &Home) -> Result<(), Failure> {
    if !installed_supported() {
        return Err("Панель BezVPN не поддерживает установленную версию Sipeed.".into());
    }
    if !enabled(home) || !gated() {
        return Err("Панель требует входа в штатный Sipeed.".into());
    }
    inbox::admit(script_path());
    let mut report: Report = read(Path::new(REPORT)).unwrap_or(Report {
        time: 0,
        address: crate::device::lan(),
        working: false,
        countries: BTreeSet::new(),
        telegram: false,
        subscription: false,
        outcomes: BTreeMap::new(),
        sites: BTreeMap::new(),
    });
    let age = now().saturating_sub(report.time);
    report.subscription = age < 120 && inbox::volatile(script_path());
    if age >= 120 {
        report.working = false;
        report.telegram = false;
        report.countries.clear();
    }
    let mut safe = json!(report);
    safe.as_object_mut().unwrap().remove("time");
    println!("{safe}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_reviewed_sipeed_versions_are_supported() {
        for marker in ["1.4.3", "v1.4.3", "2.5.4\n", "v2.5.4"] {
            assert!(supported(marker), "{marker:?}");
        }
        for marker in ["", "vv2.5.4", "1.4.4", "2.5.3", "2.5.5", "2.5.4-rc1"] {
            assert!(!supported(marker), "{marker:?}");
        }
    }

    #[test]
    fn telegram_cidr_stays_in_the_interfaces_private_block() {
        let cidr = |base: [u8; 4], bits| Some(format!("{}/{bits}", Ipv4Addr::from(base)));
        let cases = [
            ([10, 4, 3, 2], 0xff00_0000, cidr([10, 0, 0, 0], 8)),
            ([172, 31, 4, 5], 0xfff0_0000, cidr([172, 16, 0, 0], 12)),
            ([192, 168, 4, 5], 0xffff_0000, cidr([192, 168, 0, 0], 16)),
            ([172, 20, 4, 5], 0xffff_ff00, cidr([172, 20, 4, 0], 24)),
            ([10, 4, 3, 2], 0xfe00_0000, None),
            ([172, 31, 4, 5], 0xffe0_0000, None),
            ([192, 168, 4, 5], 0xfffe_0000, None),
            ([172, 32, 4, 5], 0xffff_ff00, None),
            ([172, 16, 4, 5], 0xfff0_ff00, None),
        ];
        for (address, mask, expected) in cases {
            assert_eq!(private_lan_cidr(address.into(), mask), expected);
        }
    }

    #[test]
    fn domain_is_data() {
        assert_eq!(domain(" Example.ORG. "), Some("example.org".into()));
        for invalid in [
            "a;id.example",
            "https://example.org",
            "127.0.0.1",
            "localhost",
            "-a.test",
            "foo..org",
            "use-application-dns.net",
            "mask.icloud.com",
            "mask-h2.icloud.com",
        ] {
            assert!(domain(invalid).is_none());
        }
    }
    #[test]
    fn overlay_is_idempotent_and_reversible() {
        let stock = "<head></head><body><div id=\"root\"></div></body>";
        let patched = patch_index(stock, true).unwrap();
        assert_eq!(patch_index(&patched, true).unwrap(), patched);
        assert_eq!(patch_index(&patched, false).unwrap(), stock);
        assert!(patch_index("<head></head>", true).is_err());
    }
}
