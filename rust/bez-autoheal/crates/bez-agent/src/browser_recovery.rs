//! Narrow Chrome Native Messaging boundary. No listener, browser URL or page data.
use bez_core::policy::exit_country::ExitCountry;
use bez_core::policy::site_choice::{SiteChoice, SiteView};
use bez_platform::policy::site_rules::SiteHost;
use serde::Serialize;
use serde_json::Value;
use std::io::{self, Read, Write};
use std::path::Path;

pub(crate) const HOST_NAME: &str = "com.bezrabotnyi.bez.recovery";
pub(crate) const ORIGIN: &str = "chrome-extension://pdhmbckigbfbpjehgcakfnkglfdjplbj/";
const MAX_SITES: usize = 64;
/// Each of them is asked over the network.
const MAX_STALLED: usize = 8;
const MAX_FRAME: usize = 64 * 1024;
const MANAGED_DESCRIPTION: &str = "Bez Smart browser recovery (managed by bez browser install)";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Voice(Voice),
    Status {
        browser_ingress: Option<BrowserIngress>,
    },
    Repair {
        host: String,
        browser_ingress: Option<BrowserIngress>,
    },
    /// The person looks at the route of one site or, with a choice, sets it.
    Site {
        host: String,
        choice: Option<SiteChoice>,
    },
    /// The same for the names a page takes its parts from.
    Sites {
        hosts: Vec<SiteHost>,
        choice: Option<SiteChoice>,
    },
    /// Names that did not answer the page: which of them would the VPN open?
    Stalled(Vec<StalledName>),
    /// The extension is here; nothing is asked.
    Hello {
        version: String,
        site_access: bool,
    },
}

/// A name that the browser waited for in vain, and how long ago.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StalledName {
    pub(crate) host: SiteHost,
    pub(crate) ages_ms: Vec<u64>,
}

#[derive(Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Voice {
    pub ips: Vec<std::net::Ipv4Addr>,
    pub username: Option<String>,
    pub key: Option<String>,
}

impl std::fmt::Debug for Voice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Voice(redacted)")
    }
}

fn voice(value: &Value) -> Option<Voice> {
    let ips = bez_core::policy::smart_dns::validated_voice_hosts(&value["ips"]).ok()?;
    let input: Voice = serde_json::from_value(value.clone()).ok()?;
    let token = |s: &str| {
        (1..=256).contains(&s.len())
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+/".contains(&c))
    };
    let valid = match (&input.username, &input.key) {
        (None, None) => true,
        (Some(name), Some(key)) => {
            token(key)
                && name
                    .split_once(':')
                    .is_some_and(|(a, b)| token(a) && token(b))
        }
        _ => false,
    };
    (valid && !ips.is_empty()).then_some(input)
}

/// A claim made only after the extension reads its effective Chrome setting.
/// The native side independently matches it to the current owned listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BrowserIngress {
    pub(crate) port: u16,
    pub(crate) revision: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct BrowserProxy {
    scheme: &'static str,
    host: &'static str,
    pub(crate) port: u16,
    pub(crate) revision: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Request {
    id: String,
    pub(crate) action: Action,
}

#[derive(Debug, PartialEq, Eq)]
struct InvalidRequest {
    id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    Ready,
    Repaired,
    DirectAvailable,
    ProxyFailed,
    Disabled,
    Disconnected,
    Busy,
    Unsupported,
    InvalidRequest,
    Error,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Reply {
    ok: bool,
    status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(rename = "expiresAt", skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connected: Option<bool>,
    #[serde(rename = "browserProxy", skip_serializing_if = "Option::is_none")]
    browser_proxy: Option<BrowserProxy>,
    #[serde(rename = "extensionVersion", skip_serializing_if = "Option::is_none")]
    extension_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    site: Option<SiteView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sites: Option<Vec<SiteView>>,
}

impl Reply {
    pub(crate) fn new(status: Status) -> Self {
        Self {
            ok: matches!(
                status,
                Status::Ready | Status::Repaired | Status::DirectAvailable
            ),
            status,
            host: None,
            expires_at: None,
            enabled: None,
            connected: None,
            browser_proxy: None,
            extension_version: None,
            site: None,
            sites: None,
        }
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn status(&self) -> Status {
        self.status
    }

    /// The version that lies in the folder of the client.
    pub(crate) fn hello(version: String) -> Self {
        Self {
            extension_version: Some(version),
            ..Self::new(Status::Ready)
        }
    }

    pub(crate) fn with_site(mut self, site: SiteView) -> Self {
        self.site = Some(site);
        self
    }

    pub(crate) fn with_sites(mut self, sites: Vec<SiteView>) -> Self {
        self.sites = Some(sites);
        self
    }

    pub(crate) fn with_readiness(mut self, enabled: bool, connected: bool) -> Self {
        self.enabled = Some(enabled);
        self.connected = Some(connected);
        self
    }

    pub(crate) fn with_browser_proxy(mut self, proxy: Option<BrowserProxy>) -> Self {
        self.browser_proxy = proxy;
        self
    }

    pub(crate) fn repaired(host: String, expires_at: u64, now: u64) -> Self {
        if !expires_at
            .checked_sub(now)
            .is_some_and(|remaining| remaining > 0 && remaining <= 86_400)
        {
            return Self::new(Status::Error);
        }
        Self {
            host: Some(host),
            expires_at: Some(expires_at),
            ..Self::new(Status::Repaired)
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Readiness {
    pub(crate) supported: bool,
    pub(crate) enabled: bool,
    pub(crate) stopped: bool,
    pub(crate) smart: bool,
    pub(crate) connected: bool,
}

pub(crate) fn eligibility(state: Readiness) -> Status {
    if !state.supported {
        Status::Unsupported
    } else if state.stopped || !state.enabled || !state.smart {
        Status::Disabled
    } else if !state.connected {
        Status::Disconnected
    } else {
        Status::Ready
    }
}

pub(crate) fn browser_ingress(running: bool, connection: &str) -> bool {
    running && matches!(connection, "smart-dns" | "global" | "vpn")
}

pub(crate) fn verified_browser_ingress(
    running: bool,
    connection: &str,
    claim: Option<&BrowserIngress>,
    proxy: Option<&BrowserProxy>,
) -> bool {
    match claim {
        // A browser override takes precedence over OS proxy settings, so a stale
        // claim must not fall through to otherwise-valid global/VPN ingress.
        Some(claim) => {
            running
                && matches!(connection, "local" | "smart-dns" | "global" | "vpn")
                && proxy.is_some_and(|proxy| {
                    proxy.port == claim.port && proxy.revision == claim.revision
                })
        }
        None => browser_ingress(running, connection),
    }
}

/// Describe only the existing unauthenticated loopback HTTP inbound. Effects
/// must separately verify its current owned process and listening socket.
/// Routing rules and process generations are deliberately absent from the
/// revision: repairing a rule may legitimately replace both of them.
pub(crate) fn browser_proxy_descriptor(config: &Value, port: u16) -> Option<BrowserProxy> {
    if port < 1024 {
        return None;
    }
    let inbounds = config["inbounds"].as_array()?;
    let mut matching = inbounds
        .iter()
        .filter(|inbound| inbound["port"].as_u64() == Some(u64::from(port)));
    let inbound = matching.next()?;
    if matching.next().is_some()
        || inbound["protocol"] != "http"
        || inbound["listen"] != "127.0.0.1"
    {
        return None;
    }
    let object = inbound.as_object()?;
    if object.keys().any(|key| {
        ![
            "tag",
            "protocol",
            "listen",
            "port",
            "settings",
            "streamSettings",
            "sniffing",
        ]
        .contains(&key.as_str())
    }) {
        return None;
    }
    let tag = inbound["tag"].as_str()?;
    if tag.is_empty()
        || tag.len() > 128
        || !tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return None;
    }
    // Accounts, TLS, transport options, and unknown settings need an explicit
    // implementation; never present a credentialed or non-HTTP endpoint as ready.
    if object.get("settings").is_some_and(|settings| {
        !settings
            .as_object()
            .is_some_and(|settings| settings.is_empty())
    }) {
        return None;
    }
    if object.get("streamSettings").is_some_and(|stream| {
        !stream.as_object().is_some_and(|stream| {
            stream.iter().all(|(key, value)| {
                (key == "network" && value == "tcp") || (key == "security" && value == "none")
            })
        })
    }) {
        return None;
    }
    let normalized = serde_json::json!({
        "schema":"bez.browser-proxy.v1", "scheme":"http", "host":"127.0.0.1",
        "port":port, "tag":tag, "auth":"none", "network":"tcp", "security":"none"
    });
    let bytes = serde_json::to_vec(&normalized).ok()?;
    Some(BrowserProxy {
        scheme: "http",
        host: "127.0.0.1",
        port,
        revision: bez_platform::runtime_update::hash_bytes(&bytes),
    })
}

fn parse_browser_ingress(value: &Value) -> Option<BrowserIngress> {
    let object = value.as_object()?;
    if object.len() != 2 || !object.contains_key("port") || !object.contains_key("revision") {
        return None;
    }
    let port = u16::try_from(value["port"].as_u64()?).ok()?;
    let revision = value["revision"].as_str()?;
    if port < 1024
        || revision.len() != 64
        || !revision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    Some(BrowserIngress {
        port,
        revision: revision.to_owned(),
    })
}

fn parse_extension(value: &Value) -> Option<(String, bool)> {
    let version = value["version"].as_str()?;
    let numbers = version.split('.').collect::<Vec<_>>();
    let valid = value.as_object()?.len() == 2
        && (2..=4).contains(&numbers.len())
        && numbers.iter().all(|number| {
            (1..=5).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_digit())
        });
    valid.then_some((version.to_owned(), value["siteAccess"].as_bool()?))
}

fn parse_choice(value: &Value) -> Option<SiteChoice> {
    match value.as_str()? {
        "direct" => Some(SiteChoice::Direct),
        "direct-unguarded" => Some(SiteChoice::DirectUnguarded),
        "proxy" => Some(SiteChoice::Proxy),
        "default" => Some(SiteChoice::Default),
        other => ExitCountry::parse(other.strip_prefix("only-")?)
            .ok()
            .filter(|country| country.is_real())
            .map(SiteChoice::Only),
    }
}

/// Every name must be good: a list with a part left out would mislead.
fn parse_hosts(value: &Value) -> Option<Vec<SiteHost>> {
    let names = value.as_array()?;
    if !(1..=MAX_SITES).contains(&names.len()) {
        return None;
    }
    names
        .iter()
        .map(|name| SiteHost::parse(&public_hostname(name.as_str()?)?).ok())
        .collect()
}

fn parse_stalled(value: &Value) -> Option<Vec<StalledName>> {
    let rows = value.as_array()?;
    if !(1..=MAX_STALLED).contains(&rows.len()) {
        return None;
    }
    rows.iter()
        .map(|row| {
            let ages = row["agesMs"].as_array()?;
            if row.as_object()?.len() != 2 || !(1..=MAX_STALLED).contains(&ages.len()) {
                return None;
            }
            Some(StalledName {
                host: SiteHost::parse(&public_hostname(row["host"].as_str()?)?).ok()?,
                ages_ms: ages.iter().map(Value::as_u64).collect::<Option<_>>()?,
            })
        })
        .collect()
}

fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

pub(crate) fn public_hostname(value: &str) -> Option<String> {
    if value.len() > 253
        || value.ends_with('.')
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return None;
    }
    let lower = value.to_ascii_lowercase();
    // Reject local/reserved names and numeric alternatives to IPv4 literals.
    let last = lower.rsplit('.').next()?;
    if !last.bytes().all(|b| b.is_ascii_alphabetic()) && !last.starts_with("xn--") {
        return None;
    }
    if [
        "localhost",
        "local",
        "lan",
        "internal",
        "invalid",
        "test",
        "onion",
        "home.arpa",
    ]
    .iter()
    .any(|suffix| lower == *suffix || lower.strip_suffix(suffix).is_some_and(|p| p.ends_with('.')))
    {
        return None;
    }
    SiteHost::parse(&lower)
        .ok()
        .map(|host| host.as_str().to_owned())
}

fn parse_request(bytes: &[u8]) -> Result<Request, InvalidRequest> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| InvalidRequest { id: String::new() })?;
    let id = value["id"]
        .as_str()
        .filter(|id| safe_id(id))
        .unwrap_or("")
        .to_owned();
    let invalid = || InvalidRequest { id: id.clone() };
    let object = value.as_object().ok_or_else(invalid)?;
    if id.is_empty()
        || value["version"].as_u64() != Some(1)
        || object.contains_key("voice") != (value["op"] == "voice")
        || (object.contains_key("choice") && value["op"] != "site" && value["op"] != "sites")
        || object.contains_key("hosts") != (value["op"] == "sites")
        || object.contains_key("stalled") != (value["op"] == "stalled")
        || object.contains_key("extension") != (value["op"] == "hello")
        || object.keys().any(|key| {
            ![
                "version",
                "id",
                "op",
                "host",
                "hosts",
                "stalled",
                "method",
                "browserIngress",
                "extension",
                "voice",
                "choice",
            ]
            .contains(&key.as_str())
        })
    {
        return Err(invalid());
    }
    let browser_ingress = object
        .get("browserIngress")
        .map(|value| parse_browser_ingress(value).ok_or_else(invalid))
        .transpose()?;
    let action = match value["op"].as_str() {
        Some("voice") if object.len() == 4 => {
            Action::Voice(voice(&value["voice"]).ok_or_else(invalid)?)
        }
        Some("status") if !object.contains_key("host") && !object.contains_key("method") => {
            Action::Status { browser_ingress }
        }
        Some("hello") if object.len() == 4 => {
            let (version, site_access) =
                parse_extension(&value["extension"]).ok_or_else(invalid)?;
            Action::Hello {
                version,
                site_access,
            }
        }
        Some("site") if object.len() == 4 + usize::from(object.contains_key("choice")) => {
            Action::Site {
                host: value["host"]
                    .as_str()
                    .and_then(public_hostname)
                    .ok_or_else(invalid)?,
                choice: object
                    .get("choice")
                    .map(|value| parse_choice(value).ok_or_else(invalid))
                    .transpose()?,
            }
        }
        Some("sites") if object.len() == 4 + usize::from(object.contains_key("choice")) => {
            let hosts = parse_hosts(&value["hosts"]).ok_or_else(invalid)?;
            // A warning is about one site, and so is the consent.
            let single = hosts.len() == 1;
            Action::Sites {
                hosts,
                choice: object
                    .get("choice")
                    .map(|value| {
                        // A country would close many sites at once.
                        parse_choice(value)
                            .filter(|choice| match choice {
                                SiteChoice::Only(_) => false,
                                SiteChoice::DirectUnguarded => single,
                                _ => true,
                            })
                            .ok_or_else(invalid)
                    })
                    .transpose()?,
            }
        }
        Some("stalled") if object.len() == 4 => {
            Action::Stalled(parse_stalled(&value["stalled"]).ok_or_else(invalid)?)
        }
        Some("repair") if value["method"] == "GET" => Action::Repair {
            host: value["host"]
                .as_str()
                .and_then(public_hostname)
                .ok_or_else(invalid)?,
            browser_ingress,
        },
        _ => return Err(invalid()),
    };
    Ok(Request { id, action })
}

fn native_origin(args: &[String]) -> Result<&str, &'static str> {
    let origin = match args {
        [origin] => origin,
        [command, origin] if command == "browser-host" => origin,
        // Chrome on Windows also names its window.
        [origin, window] if window.starts_with("--parent-window=") => origin,
        _ => return Err("invalid native messaging invocation"),
    };
    if origin != ORIGIN {
        return Err("native messaging origin is not allowed");
    }
    Ok(origin)
}

fn read_frame(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut prefix = [0_u8; 4];
    // EOF between complete messages is normal; a partial prefix is not.
    loop {
        match reader.read(&mut prefix[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    reader.read_exact(&mut prefix[1..])?;
    let size = u32::from_ne_bytes(prefix) as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid native message size",
        ));
    }
    let mut body = vec![0; size];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

fn serve(
    reader: &mut impl Read,
    writer: &mut impl Write,
    mut handle: impl FnMut(&Action) -> Reply,
) -> io::Result<()> {
    while let Some(body) = read_frame(reader)? {
        let (id, reply) = match parse_request(&body) {
            Ok(request) => (request.id, handle(&request.action)),
            Err(error) => (error.id, Reply::new(Status::InvalidRequest)),
        };
        #[derive(Serialize)]
        struct Response<'a> {
            version: u8,
            id: &'a str,
            #[serde(flatten)]
            reply: Reply,
        }
        let bytes = serde_json::to_vec(&Response {
            version: 1,
            id: &id,
            reply,
        })?;
        if bytes.len() > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "native response too large",
            ));
        }
        writer.write_all(&(bytes.len() as u32).to_ne_bytes())?;
        writer.write_all(&bytes)?;
        writer.flush()?;
    }
    Ok(())
}

pub(crate) fn expected_manifest(binary: &Path) -> crate::native_cli::Result<Value> {
    let path = binary.to_str().ok_or("browser host path is not UTF-8")?;
    if !binary.is_absolute() || path.chars().any(|c| c.is_control()) {
        return Err("browser host path must be absolute".into());
    }
    Ok(serde_json::json!({
        "name": HOST_NAME,
        "description": MANAGED_DESCRIPTION,
        "path": path,
        "type": "stdio",
        "allowed_origins": [ORIGIN]
    }))
}

pub(crate) fn managed_manifest(value: &Value) -> bool {
    value["name"] == HOST_NAME
        && value["description"] == MANAGED_DESCRIPTION
        && value["type"] == "stdio"
        && value["allowed_origins"] == serde_json::json!([ORIGIN])
        && value["path"].as_str().is_some_and(|path| {
            Path::new(path).is_absolute() && !path.chars().any(|c| c.is_control())
        })
        && value.as_object().is_some_and(|object| {
            object.keys().all(|key| {
                ["name", "description", "path", "type", "allowed_origins"].contains(&key.as_str())
            })
        })
}

/// Dispatch before tracing or any other stdout writer.
pub(crate) fn dispatch(args: &[String]) -> Option<crate::native_cli::Result<()>> {
    match args.first().map(String::as_str) {
        Some("browser") => {
            Some(crate::native_cli::browser_registration(&args[1..]).map(|text| print!("{text}")))
        }
        Some("browser-host") => Some(run_host(args)),
        Some(first) if first.starts_with("chrome-extension://") => Some(run_host(args)),
        _ => None,
    }
}

fn run_host(args: &[String]) -> crate::native_cli::Result<()> {
    native_origin(args)?;
    let input = io::stdin();
    let output = io::stdout();
    serve(
        &mut input.lock(),
        &mut output.lock(),
        crate::native_cli::browser_recovery_request,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
