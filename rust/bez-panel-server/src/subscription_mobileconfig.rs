//! Apple profile rendering and the compatibility projection for an authorized DNS row.
#[path = "subscription_mobileconfig_http.rs"]
pub mod http;
pub const CONTENT_TYPE: &str = "application/x-apple-aspen-config";

pub struct PreparedMobileconfig<'a> {
    pub display_name: &'a str,
    pub doh_url: &'a str,
    pub server_addresses: &'a [&'a str],
    pub profile_identifier: &'a str,
    pub dns_identifier: &'a str,
    pub profile_uuid: &'a str,
    pub dns_uuid: &'a str,
}

fn xml_text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn mobileconfig_document(input: PreparedMobileconfig<'_>) -> String {
    let doh_url = xml_text(input.doh_url);
    let display_name = xml_text(input.display_name);
    let dns_identifier = xml_text(input.dns_identifier);
    let profile_identifier = xml_text(input.profile_identifier);
    let dns_uuid = xml_text(input.dns_uuid);
    let profile_uuid = xml_text(input.profile_uuid);
    let addresses = input
        .server_addresses
        .iter()
        .map(|address| format!("          <string>{}</string>", xml_text(address)))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>HTTPS</string>
        <key>ServerURL</key>
        <string>{doh_url}</string>
        <key>ServerAddresses</key>
        <array>
{addresses}
        </array>
      </dict>
      <key>PayloadDescription</key>
      <string>Use BezVPN Smart DNS over HTTPS.</string>
      <key>PayloadDisplayName</key>
      <string>{display_name}</string>
      <key>PayloadIdentifier</key>
      <string>{dns_identifier}</string>
      <key>PayloadScope</key>
      <string>System</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>{dns_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>BezVPN Smart DNS profile for iOS, iPadOS and macOS.</string>
  <key>PayloadDisplayName</key>
  <string>{display_name}</string>
  <key>PayloadIdentifier</key>
  <string>{profile_identifier}</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadScope</key>
  <string>System</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{profile_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_xml_escapes_values_and_preserves_owned_order() {
        let xml = mobileconfig_document(PreparedMobileconfig {
            display_name: "A & B <C>",
            doh_url: "https://dns.invalid/query?a=one&b=two",
            server_addresses: &["198.51.100.1", "198.51.100.2"],
            profile_identifier: "fixture.invalid",
            dns_identifier: "fixture.invalid.dns",
            profile_uuid: "PROFILE-FIXTURE",
            dns_uuid: "DNS-FIXTURE",
        });
        assert!(xml.contains("<string>https://dns.invalid/query?a=one&amp;b=two</string>"));
        assert_eq!(
            xml.matches("<string>A &amp; B &lt;C&gt;</string>").count(),
            2
        );
        assert!(
            xml.contains("<string>198.51.100.1</string>\n          <string>198.51.100.2</string>")
        );
        assert!(xml.contains("<string>fixture.invalid.dns</string>"));
        assert!(xml.ends_with("</plist>\n"));
    }
}

pub const CACHE_CONTROL: &str = "no-store";

pub fn content_disposition(login: &str) -> String {
    let mut safe = String::new();
    let mut last_invalid = false;
    for ch in login.chars() {
        let allowed = ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-');
        if allowed {
            safe.push(ch);
        } else if !last_invalid {
            safe.push('-');
        }
        last_invalid = !allowed;
    }
    format!("attachment; filename=\"bezvpn-smart-dns-{safe}.mobileconfig\"")
}

/// The two modes have different persisted client IDs and profile identities.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Full,
    Smart,
}

impl Mode {
    pub fn from_query(query: Option<&str>) -> Option<Self> {
        match query {
            None | Some("full") => Some(Self::Full),
            Some("smart") => Some(Self::Smart),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Full => "Full",
            Self::Smart => "Smart",
        }
    }
}

/// ECMAScript String.trim whitespace (including BOM and excluding U+0085).
fn js_trim(input: &str) -> &str {
    input.trim_matches(|c| {
        matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}' |
            '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' |
            '\u{205f}' | '\u{3000}' | '\u{feff}')
    })
}

fn encode_uri_component(value: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            write!(encoded, "%{byte:02X}").expect("writing to a String cannot fail");
        }
    }
    encoded
}

fn identifier_suffix(value: &str) -> String {
    // The existing producer replaces per UTF-16 code unit, before slicing.
    value
        .to_lowercase()
        .encode_utf16()
        .take(80)
        .map(|unit| {
            u8::try_from(unit)
                .ok()
                .filter(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(b))
                .map_or('-', char::from)
        })
        .collect()
}

fn stable_uuid(seed: &str) -> String {
    use sha2::{Digest, Sha256};
    let bytes = Sha256::digest(seed.as_bytes());
    let hex = bytes[..16]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<String>();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Byte-compatible with the mobileconfig produced for this admitted DNS row.
/// No network access or randomness is needed; stable UUIDs preserve updates
/// and removal of profiles a device has previously installed.
pub fn mobileconfig_for_account(mode: Mode, login: &str, registered_client_id: &str) -> String {
    let scoped_client_id = match mode {
        Mode::Full => registered_client_id.to_owned(),
        Mode::Smart => format!("smart-{registered_client_id}"),
    };
    let client_id = js_trim(&scoped_client_id);
    let name = format!("BezVPN Smart DNS {} - {login}", mode.label());
    let url = format!(
        "https://dns.example.com/dns-query/{}",
        encode_uri_component(client_id)
    );
    let profile_id = format!(
        "com.bezrabotnyi.vpn.smartdns.{}",
        identifier_suffix(client_id)
    );
    mobileconfig_document(PreparedMobileconfig {
        display_name: js_trim(&name),
        doh_url: &url,
        server_addresses: &["192.0.2.17"],
        profile_identifier: &profile_id,
        dns_identifier: &format!("{profile_id}.dns"),
        profile_uuid: &stable_uuid(&format!("profile:{client_id}")),
        dns_uuid: &stable_uuid(&format!("dns:{client_id}")),
    })
}
