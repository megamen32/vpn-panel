//! Pure producer of the existing Hysteria2 subscription URI. No connection or access checks.
pub struct Hysteria2Endpoint<'a> {
    pub id: &'a str,
    pub label: &'a str,
    pub address: &'a str,
    pub port: u16,
    pub enabled: bool,
    pub sni: Option<&'a str>,
    pub query_sni: Option<&'a str>,
    pub obfs: Option<&'a str>,
    pub obfs_password: Option<&'a str>,
}

pub(crate) fn nonempty(value: Option<&str>) -> Option<&str> {
    value.filter(|text| !text.is_empty())
}

pub(crate) fn encoded(text: &str, form: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let tail: &[u8] = if form { b"*-._" } else { b"!'()*-._~" };
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || tail.contains(&byte) {
            out.push(char::from(byte));
        } else if form && byte == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
    out
}

pub(crate) fn endpoint_icon_name(id: &str, label: &str) -> String {
    let raw = if label.is_empty() { id } else { label };
    let prefix = match id {
        id if id.starts_with("de-") => "🇩🇪 ",
        id if id.starts_with("ru-") => "🇷🇺 ",
        id if id.starts_with("us-") => "🇺🇸 ",
        id if id.starts_with("fi-") => "🇫🇮 ",
        _ => "",
    };
    format!("{prefix}{raw}")
}

/// The caller must pass the already-authorized client UUID and normalized
/// endpoint fields. Preserve the legacy strict TLS setting and field order.
pub fn hysteria2_link(endpoint: &Hysteria2Endpoint<'_>, uuid: &str) -> Option<String> {
    if !endpoint.enabled {
        return None;
    }
    let icon_name = endpoint_icon_name(endpoint.id, endpoint.label);
    let suffix = if icon_name.to_ascii_lowercase().contains("hysteria2") {
        ""
    } else {
        " (Hysteria2)"
    };
    let title = format!("{icon_name}{suffix}");
    let sni = nonempty(endpoint.sni)
        .or_else(|| nonempty(endpoint.query_sni))
        .unwrap_or(endpoint.address);
    let mut query = format!("sni={}&insecure=0", encoded(sni, true));
    if let Some(obfs) = nonempty(endpoint.obfs) {
        query.push_str("&obfs=");
        query.push_str(&encoded(obfs, true));
        if let Some(password) = nonempty(endpoint.obfs_password) {
            query.push_str("&obfs-password=");
            query.push_str(&encoded(password, true));
        }
    }
    Some(format!(
        "hy2://{uuid}@{}:{}?{query}#{}",
        endpoint.address,
        endpoint.port,
        encoded(&title, false)
    ))
}
