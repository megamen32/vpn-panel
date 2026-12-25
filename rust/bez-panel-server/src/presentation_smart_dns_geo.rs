use super::smart_dns_sections::fill;
use crate::presentation_shell::html_text;
use serde_json::Value;

const GEO: &str = include_str!("presentation_assets/smart-dns-geo-catalog.html");

#[derive(Default)]
pub struct SmartDnsNotices<'a> {
    pub route_error: Option<&'a str>,
    pub edge_message: Option<&'a str>,
    pub edge_error: Option<&'a str>,
}

fn text<'a>(input: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    input[key].as_str().ok_or("missing Geo catalog text")
}

fn array<'a>(input: &'a Value, key: &str) -> Result<&'a [Value], &'static str> {
    input[key]
        .as_array()
        .map(Vec::as_slice)
        .ok_or("missing Geo catalog list")
}

fn geo_row(asset: &Value) -> Result<String, &'static str> {
    let kind = match text(asset, "kind")? {
        "geoip" => "geoip",
        "geosite" => "geosite",
        _ => return Err("unknown Geo catalog file type"),
    };
    let file = html_text(text(asset, "file")?);
    let size = html_text(text(asset, "size")?);
    let exists = asset["exists"]
        .as_bool()
        .ok_or("missing Geo asset status")?;
    let (tag, status, bytes) = if exists {
        let bytes = asset["bytes"].as_u64().ok_or("missing Geo asset size")?;
        (
            "tag-success",
            "available",
            format!(" <small>({bytes} bytes)</small>"),
        )
    } else {
        ("tag-warning", "not found", String::new())
    };
    let tags = array(asset, "tags")?
        .iter()
        .map(|value| {
            let value = value.as_str().ok_or("invalid Geo asset tag")?;
            Ok(format!("<code>{kind}:{}</code>", html_text(value)))
        })
        .collect::<Result<Vec<_>, &'static str>>()?;
    let tags = if tags.is_empty() {
        "—".into()
    } else {
        tags.join(" ")
    };
    Ok(format!("<tr><td><code>{kind}</code></td><td><code>{file}</code></td><td>{size}{bytes}</td><td><span class=\"tag {tag}\">{status}</span></td><td>{tags}</td></tr>"))
}

/// Display the caller's Geo filesystem observation without inspecting files.
pub(super) fn geo_catalog_section(catalog: Option<&Value>) -> Result<String, &'static str> {
    let Some(catalog) = catalog else {
        return Ok(String::new());
    };
    let rows = array(catalog, "assets")?
        .iter()
        .map(geo_row)
        .collect::<Result<String, _>>()?;
    let available = array(catalog, "availableFiles")?
        .iter()
        .map(|value| value.as_str().ok_or("invalid Geo catalog filename"))
        .collect::<Result<Vec<_>, _>>()?;
    let files = if available.is_empty() {
        "none".into()
    } else {
        html_text(&available.join(", "))
    };
    Ok(fill(
        GEO,
        &[
            ("@@DIRECTORY@@", &html_text(text(catalog, "directory")?)),
            ("@@ROWS@@", &rows),
            ("@@TIME@@", &html_text(text(catalog, "generatedAt")?)),
            ("@@FILES@@", &files),
        ],
    ))
}

pub(super) fn operator_notices(input: SmartDnsNotices<'_>) -> Vec<String> {
    [(input.route_error, "error"), (input.edge_message, "success"), (input.edge_error, "error")]
        .into_iter().filter_map(|(message, kind)| {
            message.filter(|message| !message.is_empty()).map(|message| format!(
                "<div class=\"card\" style=\"border-color:var(--{kind});color:var(--{kind})\">{}</div>",
                html_text(message),
            ))
        }).collect()
}
