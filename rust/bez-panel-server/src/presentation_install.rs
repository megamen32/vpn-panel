//! Public installation guide presentation for the isolated Rust panel.
//!
//! The only input is the configured public base URL, never request metadata.
//! The URL appears in commands copied out of a code element: validate it for
//! both the surrounding shell quotes and HTML, not HTML alone.

use std::net::Ipv6Addr;

const ORIGIN_MARKER: &str = "https://bez-install-origin-fixture.invalid";
const TEMPLATE: &str = include_str!("presentation_assets/install.html");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstallBaseUrl<'a>(&'a str);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidInstallBaseUrl;

impl<'a> InstallBaseUrl<'a> {
    /// A configured HTTP(S) URL with a host, optional port and path prefix.
    /// No userinfo, query, fragment, raw quotes, or whitespace are allowed.
    pub fn parse(raw: &'a str) -> Result<Self, InvalidInstallBaseUrl> {
        let value = raw.trim_end_matches('/');
        let (scheme, address) = value.split_once("://").ok_or(InvalidInstallBaseUrl)?;
        if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
            return Err(InvalidInstallBaseUrl);
        }
        let (authority, path) = address.split_once('/').unwrap_or((address, ""));
        if !valid_authority(authority) || !valid_path(path.as_bytes()) {
            return Err(InvalidInstallBaseUrl);
        }
        Ok(Self(value))
    }
    /// Without a slash at the end, fit for quotes of a shell and of HTML.
    pub fn as_str(&self) -> &str {
        self.0
    }
}

fn valid_authority(authority: &str) -> bool {
    if let Some(ipv6) = authority.strip_prefix('[') {
        let Some((ip, suffix)) = ipv6.split_once(']') else {
            return false;
        };
        return ip.parse::<Ipv6Addr>().is_ok()
            && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port));
    }

    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && port.is_none_or(valid_port)
}

fn valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn valid_path(mut bytes: &[u8]) -> bool {
    while let Some((&byte, rest)) = bytes.split_first() {
        bytes = if byte == b'%' {
            match rest {
                [a, b, suffix @ ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => suffix,
                _ => return false,
            }
        } else if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'/'
                    | b':'
                    | b'@'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            )
        {
            rest
        } else {
            return false;
        };
    }
    true
}

fn escaped_html(text: &str) -> String {
    text.chars()
        .fold(String::with_capacity(text.len()), |mut html, ch| {
            match ch {
                '&' => html.push_str("&amp;"),
                '<' => html.push_str("&lt;"),
                '>' => html.push_str("&gt;"),
                '"' => html.push_str("&quot;"),
                '\'' => html.push_str("&#39;"),
                _ => html.push(ch),
            }
            html
        })
}

/// Render trusted markup with validated, escaped configuration as the only
/// substitution. The surrounding shell quotes are part of the legacy markup.
pub fn install_page(base: InstallBaseUrl<'_>) -> String {
    TEMPLATE.replace(ORIGIN_MARKER, &escaped_html(base.0))
}

#[cfg(test)]
mod tests {
    use super::{install_page, InstallBaseUrl, ORIGIN_MARKER, TEMPLATE};

    #[test]
    fn port_path_and_trailing_slashes_keep_the_install_paths() {
        let base = InstallBaseUrl::parse("https://panel.example:8443/path&more///").unwrap();
        let html = install_page(base);
        assert!(html.contains("https://panel.example:8443/path&amp;more/install/bez-windows"));
        assert!(html.contains("https://panel.example:8443/path&amp;more/install/bez'"));
        assert_eq!(TEMPLATE.matches(ORIGIN_MARKER).count(), 2);
        assert!(!html.contains(ORIGIN_MARKER));
        assert!(html.contains("function copyInstallCommand(id)"));
        assert!(InstallBaseUrl::parse("http://[::1]:8080/").is_ok());
    }

    #[test]
    fn configuration_cannot_break_out_of_copied_shell_quotes() {
        for input in [
            "https://example.invalid/quote'",
            "https://example.invalid/\"bad",
            "https://example.invalid/&#39;",
            "https://example.invalid/\nnext",
            "https://example.invalid/\\bad",
            "ftp://example.invalid",
            "https://user@example.invalid",
            "https://example.invalid/?q=1",
            "http://example.invalid:65536",
            "https://example.invalid/%no",
        ] {
            assert!(InstallBaseUrl::parse(input).is_err(), "{input}");
        }
    }
}
