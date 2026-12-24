//! Narrow Chrome Native Messaging boundary. No listener, browser URL or page data.
use bez_platform::policy::site_rules::SiteHost;
use serde::Serialize;
use serde_json::Value;
use std::io::{self, Read, Write};
use std::path::Path;

pub(crate) const HOST_NAME: &str = "com.bezrabotnyi.bez.recovery";
pub(crate) const ORIGIN: &str = "chrome-extension://pdhmbckigbfbpjehgcakfnkglfdjplbj/";
const MAX_FRAME: usize = 64 * 1024;
const MANAGED_DESCRIPTION: &str = "Bez Smart browser recovery (managed by bez browser install)";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Status {
        browser_ingress: Option<BrowserIngress>,
    },
    Repair {
        host: String,
        browser_ingress: Option<BrowserIngress>,
    },
    /// The extension is here; nothing is asked.
    Hello { version: String, site_access: bool },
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
        }
    }

    /// The version that lies in the folder of the client.
    pub(crate) fn hello(version: String) -> Self {
        Self {
            extension_version: Some(version),
            ..Self::new(Status::Ready)
        }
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

fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn public_hostname(value: &str) -> Option<String> {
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
        || object.contains_key("extension") != (value["op"] == "hello")
        || object.keys().any(|key| {
            ![
                "version",
                "id",
                "op",
                "host",
                "method",
                "browserIngress",
                "extension",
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
mod tests {
    use super::*;
    use std::io::Cursor;

    fn request(value: serde_json::Value) -> Result<Request, InvalidRequest> {
        parse_request(&serde_json::to_vec(&value).unwrap())
    }

    fn frame(bytes: &[u8]) -> Vec<u8> {
        let mut framed = (bytes.len() as u32).to_ne_bytes().to_vec();
        framed.extend_from_slice(bytes);
        framed
    }

    #[test]
    fn browser_recovery_only_accepts_host_only_get_and_status() {
        let parsed = request(serde_json::json!({
            "version":1,"id":"tab-7:attempt-2","op":"repair","host":"EXAMPLE.org","method":"GET"
        }))
        .unwrap();
        assert_eq!(
            parsed.action,
            Action::Repair {
                host: "example.org".into(),
                browser_ingress: None,
            }
        );
        assert!(request(serde_json::json!({"version":1,"id":"s","op":"status"})).is_ok());
        assert_eq!(
            request(serde_json::json!({"version":1,"id":"h","op":"hello",
                "extension":{"version":"0.3.0","siteAccess":true}}))
            .unwrap()
            .action,
            Action::Hello {
                version: "0.3.0".into(),
                site_access: true
            }
        );
        for body in [
            serde_json::json!({"version":1,"id":"h","op":"hello"}),
            serde_json::json!({"version":1,"id":"h","op":"hello","extension":{"version":"0.3.0"}}),
            serde_json::json!({"version":1,"id":"h","op":"hello","extension":{"version":"new","siteAccess":true}}),
            serde_json::json!({"version":1,"id":"h","op":"hello","host":"example.org","extension":{"version":"0.3.0","siteAccess":true}}),
            serde_json::json!({"version":1,"id":"h","op":"status","extension":{"version":"0.3.0","siteAccess":true}}),
            serde_json::json!({"version":2,"id":"r","op":"status"}),
            serde_json::json!({"version":1,"id":"r","op":"status","host":"example.org"}),
            serde_json::json!({"version":1,"id":"r","op":"repair","host":"example.org","method":"POST"}),
            serde_json::json!({"version":1,"id":"r","op":"repair","host":"example.org","method":"GET","url":"https://example.org/private?token=secret"}),
            serde_json::json!({"version":1,"id":"r","op":"execute","command":"whoami"}),
            serde_json::json!({"version":1,"id":"","op":"status"}),
        ] {
            assert!(request(body).is_err());
        }
        for host in [
            "https://example.org/",
            "example.org/path",
            "example.org:443",
            "u:p@example.org",
            "localhost",
            "device.local",
            "example.org\n",
            "127.0.0.1",
            "2130706433",
            "0x7f.0.0.1",
            "example.invalid",
            "service.internal",
            "*.example.org",
            "example.org?x=y",
            "example.org.",
        ] {
            assert!(
                request(serde_json::json!({
                    "version":1,"id":"r","op":"repair","host":host,"method":"GET"
                }))
                .is_err(),
                "{host}"
            );
        }
    }

    #[test]
    fn browser_recovery_origin_is_exact_for_both_invocations() {
        assert_eq!(native_origin(&[ORIGIN.into()]).unwrap(), ORIGIN);
        assert_eq!(
            native_origin(&["browser-host".into(), ORIGIN.into()]).unwrap(),
            ORIGIN
        );
        for args in [
            vec!["browser-host".into()],
            vec![
                "browser-host".into(),
                "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".into(),
            ],
            vec![format!("{ORIGIN}suffix")],
            vec![ORIGIN.into(), "extra".into()],
        ] {
            assert!(native_origin(&args).is_err());
        }
        let identity: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../browser/bez-recovery/identity.json"
        ))
        .unwrap();
        assert_eq!(identity["host_name"], HOST_NAME);
        assert_eq!(
            format!(
                "chrome-extension://{}/",
                identity["extension_id"].as_str().unwrap()
            ),
            ORIGIN
        );
    }

    #[test]
    fn browser_recovery_frames_are_bounded_and_truncation_is_fatal() {
        assert!(read_frame(&mut Cursor::new(Vec::<u8>::new()))
            .unwrap()
            .is_none());
        assert_eq!(
            read_frame(&mut Cursor::new(frame(b"{}"))).unwrap(),
            Some(b"{}".to_vec())
        );
        for bytes in [
            vec![1, 0],
            0_u32.to_ne_bytes().to_vec(),
            ((MAX_FRAME + 1) as u32).to_ne_bytes().to_vec(),
            {
                let mut b = 4_u32.to_ne_bytes().to_vec();
                b.extend_from_slice(b"{}");
                b
            },
        ] {
            assert!(read_frame(&mut Cursor::new(bytes)).is_err());
        }
    }

    #[test]
    fn browser_recovery_invalid_input_never_reaches_backend_and_stdout_is_only_framed() {
        let mut input =
            frame(br#"{"version":1,"id":"x","op":"repair","host":"example.org","method":"POST"}"#);
        input.extend(frame(br#"{"version":1,"id":"y","op":"status"}"#));
        let mut output = Vec::new();
        let mut calls = 0;
        serve(&mut Cursor::new(input), &mut output, |_| {
            calls += 1;
            Reply::new(Status::Ready).with_readiness(true, true)
        })
        .unwrap();
        assert_eq!(calls, 1);
        let mut reader = Cursor::new(output);
        let first: serde_json::Value =
            serde_json::from_slice(&read_frame(&mut reader).unwrap().unwrap()).unwrap();
        let second: serde_json::Value =
            serde_json::from_slice(&read_frame(&mut reader).unwrap().unwrap()).unwrap();
        assert_eq!(first["status"], "invalid_request");
        assert_eq!(first["ok"], false);
        assert_eq!(second["id"], "y");
        assert_eq!(second["status"], "ready");
        assert_eq!(second["enabled"], true);
        assert!(read_frame(&mut reader).unwrap().is_none());
    }

    #[test]
    fn browser_recovery_stopped_disabled_and_bypassed_ingress_never_ready() {
        let ready = Readiness {
            supported: true,
            enabled: true,
            stopped: false,
            smart: true,
            connected: true,
        };
        assert_eq!(eligibility(ready), Status::Ready);
        assert_eq!(
            eligibility(Readiness {
                stopped: true,
                ..ready
            }),
            Status::Disabled
        );
        assert_eq!(
            eligibility(Readiness {
                enabled: false,
                ..ready
            }),
            Status::Disabled
        );
        assert_eq!(
            eligibility(Readiness {
                smart: false,
                ..ready
            }),
            Status::Disabled
        );
        assert_eq!(
            eligibility(Readiness {
                connected: false,
                ..ready
            }),
            Status::Disconnected
        );
        assert_eq!(
            eligibility(Readiness {
                supported: false,
                ..ready
            }),
            Status::Unsupported
        );
        for mode in ["local", "off", "unknown", ""] {
            assert!(!browser_ingress(true, mode), "{mode}");
        }
        for mode in ["smart-dns", "global", "vpn"] {
            assert!(browser_ingress(true, mode), "{mode}");
            assert!(!browser_ingress(false, mode), "{mode}");
        }
    }

    #[test]
    fn browser_recovery_registration_is_scoped_and_reversible() {
        let binary = std::path::Path::new("/Users/person/.local/lib/bez-rust/current/bez");
        let manifest = expected_manifest(binary).unwrap();
        assert_eq!(manifest["name"], HOST_NAME);
        assert_eq!(manifest["allowed_origins"], serde_json::json!([ORIGIN]));
        assert_eq!(manifest["type"], "stdio");
        assert!(managed_manifest(&manifest));
        let mut foreign = manifest.clone();
        foreign["allowed_origins"] =
            serde_json::json!(["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]);
        assert!(!managed_manifest(&foreign));
        assert!(expected_manifest(std::path::Path::new("relative/bez")).is_err());
    }
    #[test]
    fn browser_recovery_only_authorizes_finite_future_receipts() {
        let valid =
            serde_json::to_value(Reply::repaired("example.org".into(), 86_500, 100)).unwrap();
        assert_eq!(valid["status"], "repaired");
        assert_eq!(valid["expiresAt"], 86_500);
        for expiry in [0, 99, 100, 86_501, u64::MAX] {
            let invalid =
                serde_json::to_value(Reply::repaired("example.org".into(), expiry, 100)).unwrap();
            assert_eq!(invalid["status"], "error");
            assert!(invalid.get("expiresAt").is_none());
        }
    }

    fn proxy_config() -> Value {
        serde_json::json!({"inbounds":[{
            "tag":"http-in","protocol":"http","listen":"127.0.0.1","port":28109,
            "sniffing":{"enabled":true,"destOverride":["http","tls"]}
        }],"routing":{"rules":[{"outboundTag":"direct"}]}})
    }

    #[test]
    fn browser_recovery_proxy_revision_survives_healing_without_authorizing_another_listener() {
        let config = proxy_config();
        let original = browser_proxy_descriptor(&config, 28109).unwrap();
        assert_eq!(original.scheme, "http");
        assert_eq!(original.host, "127.0.0.1");
        assert_eq!(original.revision.len(), 64);
        let mut healed = config.clone();
        healed["routing"]["rules"] = serde_json::json!([
            {"domain":["full:example.org"],"outboundTag":"proxy"},
            {"outboundTag":"direct"}
        ]);
        healed["inbounds"][0]["settings"] = serde_json::json!({});
        healed["inbounds"][0]["streamSettings"] =
            serde_json::json!({"network":"tcp","security":"none"});
        assert_eq!(
            browser_proxy_descriptor(&healed, 28109),
            Some(original.clone())
        );
        healed["inbounds"][0]["port"] = serde_json::json!(28111);
        assert!(browser_proxy_descriptor(&healed, 28109).is_none());
        assert_ne!(
            browser_proxy_descriptor(&healed, 28111).unwrap().revision,
            original.revision
        );
        healed["inbounds"][0]["port"] = serde_json::json!(28109);
        healed["inbounds"][0]["tag"] = serde_json::json!("other-http");
        assert_ne!(
            browser_proxy_descriptor(&healed, 28109).unwrap().revision,
            original.revision
        );
    }

    #[test]
    fn browser_recovery_proxy_descriptor_rejects_ambiguous_remote_or_credentialed_inbounds() {
        for (field, value) in [
            ("listen", serde_json::json!("0.0.0.0")),
            ("listen", serde_json::json!("localhost")),
            ("listen", serde_json::json!("192.0.2.1")),
            ("protocol", serde_json::json!("socks")),
            (
                "settings",
                serde_json::json!({"accounts":[{"user":"test","pass":"fixture"}]}),
            ),
            ("settings", Value::Null),
            ("streamSettings", serde_json::json!({"network":"ws"})),
            ("streamSettings", serde_json::json!({"security":"tls"})),
            (
                "streamSettings",
                serde_json::json!({"sockopt":{"tproxy":"redirect"}}),
            ),
            ("allocate", serde_json::json!({"strategy":"random"})),
            ("tag", serde_json::json!("bad\nname")),
        ] {
            let mut config = proxy_config();
            config["inbounds"][0][field] = value;
            assert!(
                browser_proxy_descriptor(&config, 28109).is_none(),
                "{field}"
            );
        }
        let mut duplicate = proxy_config();
        let second = duplicate["inbounds"][0].clone();
        duplicate["inbounds"].as_array_mut().unwrap().push(second);
        assert!(browser_proxy_descriptor(&duplicate, 28109).is_none());
        assert!(browser_proxy_descriptor(&proxy_config(), 80).is_none());
        assert!(browser_proxy_descriptor(&serde_json::json!({}), 28109).is_none());
    }

    #[test]
    fn browser_recovery_local_requires_exact_browser_claim_and_stale_override_never_falls_back() {
        let proxy = browser_proxy_descriptor(&proxy_config(), 28109).unwrap();
        let claim = BrowserIngress {
            port: proxy.port,
            revision: proxy.revision.clone(),
        };
        assert!(!verified_browser_ingress(true, "local", None, Some(&proxy)));
        for connection in ["local", "global", "vpn", "smart-dns"] {
            assert!(verified_browser_ingress(
                true,
                connection,
                Some(&claim),
                Some(&proxy)
            ));
            assert!(!verified_browser_ingress(
                false,
                connection,
                Some(&claim),
                Some(&proxy)
            ));
            assert!(!verified_browser_ingress(
                true,
                connection,
                Some(&claim),
                None
            ));
            let stale = BrowserIngress {
                port: claim.port + 1,
                ..claim.clone()
            };
            assert!(!verified_browser_ingress(
                true,
                connection,
                Some(&stale),
                Some(&proxy)
            ));
            let stale = BrowserIngress {
                revision: "0".repeat(64),
                ..claim.clone()
            };
            assert!(!verified_browser_ingress(
                true,
                connection,
                Some(&stale),
                Some(&proxy)
            ));
        }
        for connection in ["off", "unknown", ""] {
            assert!(!verified_browser_ingress(
                true,
                connection,
                Some(&claim),
                Some(&proxy)
            ));
        }
        assert!(verified_browser_ingress(true, "global", None, None));
    }

    #[test]
    fn browser_recovery_ingress_protocol_is_additive_bounded_and_host_only() {
        let witness = serde_json::json!({"port":28109,"revision":"a".repeat(64)});
        let status = request(serde_json::json!({
            "version":1,"id":"status-2","op":"status","browserIngress":witness
        }))
        .unwrap();
        assert_eq!(
            status.action,
            Action::Status {
                browser_ingress: Some(BrowserIngress {
                    port: 28109,
                    revision: "a".repeat(64)
                })
            }
        );
        let repair = request(serde_json::json!({
            "version":1,"id":"repair-2","op":"repair","host":"example.org","method":"GET",
            "browserIngress":witness
        }))
        .unwrap();
        assert!(matches!(
            repair.action,
            Action::Repair {
                browser_ingress: Some(_),
                ..
            }
        ));
        for invalid in [
            Value::Null,
            serde_json::json!({"port":80,"revision":"a".repeat(64)}),
            serde_json::json!({"port":65536,"revision":"a".repeat(64)}),
            serde_json::json!({"port":"28109","revision":"a".repeat(64)}),
            serde_json::json!({"port":28109,"revision":"A".repeat(64)}),
            serde_json::json!({"port":28109,"revision":"a".repeat(65)}),
            serde_json::json!({"port":28109,"revision":"a".repeat(64),"host":"remote.example.org"}),
        ] {
            assert!(request(serde_json::json!({
                "version":1,"id":"bad","op":"status","browserIngress":invalid
            }))
            .is_err());
        }
        let proxy = browser_proxy_descriptor(&proxy_config(), 28109).unwrap();
        let reply = serde_json::to_value(
            Reply::new(Status::Disconnected)
                .with_readiness(true, false)
                .with_browser_proxy(Some(proxy)),
        )
        .unwrap();
        assert_eq!(reply["connected"], false);
        assert_eq!(reply["browserProxy"]["port"], 28109);
        assert_eq!(reply["browserProxy"]["host"], "127.0.0.1");
        assert_eq!(reply["browserProxy"].as_object().unwrap().len(), 4);
    }
}
