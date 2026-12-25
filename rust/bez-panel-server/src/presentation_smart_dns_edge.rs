use super::smart_dns_sections::fill;
use crate::presentation_shell::html_text;
use serde_json::Value;

const EDGE: &str = include_str!("presentation_assets/smart-dns-edge-section.html");
const TARGET: &str = include_str!("presentation_assets/smart-dns-edge-target.html");
const ACTIVE: &str = include_str!("presentation_assets/smart-dns-edge-active.html");
const SELECT: &str = include_str!("presentation_assets/smart-dns-edge-select.html");
const LAST: &str = include_str!("presentation_assets/smart-dns-edge-last.html");

fn text<'a>(input: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    input[key].as_str().ok_or("missing Smart Edge display text")
}

fn array<'a>(input: &'a Value, key: &str) -> Result<&'a [Value], &'static str> {
    input[key]
        .as_array()
        .map(Vec::as_slice)
        .ok_or("missing Smart Edge display list")
}

fn routes(target: &Value) -> Result<String, &'static str> {
    let custom = array(target, "specialRoutes")?.iter().map(|route| {
        Ok(format!(
            "{} -> {}",
            text(route, "sni")?,
            text(route, "backend")?
        ))
    });
    let local = array(target, "ownSni")?.iter().map(|sni| {
        let sni = sni.as_str().ok_or("invalid Smart Edge displayed SNI")?;
        Ok(format!("{sni} -> {}", text(target, "ownBackend")?))
    });
    let fallback = format!("default -> {}", text(target, "edgeBackend")?);
    Ok(custom
        .chain(local)
        .chain(std::iter::once(Ok(fallback)))
        .collect::<Result<Vec<_>, &'static str>>()?
        .join("\n"))
}

fn target_html(target: &Value, active_id: &str) -> Result<String, &'static str> {
    let id = text(target, "id")?;
    let active = id == active_id;
    let id = html_text(id);
    let select = if active {
        ACTIVE.into()
    } else {
        fill(SELECT, &[("@@ID@@", &id)])
    };
    let (border, tag, role) = if active {
        ("var(--success)", "tag-success", "PRIMARY")
    } else {
        ("var(--border)", "tag-neutral", "standby")
    };
    Ok(fill(
        TARGET,
        &[
            ("@@BORDER@@", border),
            ("@@LABEL@@", &html_text(text(target, "label")?)),
            ("@@TAG@@", tag),
            ("@@ROLE@@", role),
            ("@@ID@@", &id),
            ("@@SSH_USER@@", &html_text(text(target, "sshUser")?)),
            ("@@SSH_HOST@@", &html_text(text(target, "sshHost")?)),
            ("@@IP@@", &html_text(text(target, "publicIp")?)),
            ("@@CONFIG@@", &html_text(text(target, "streamConfigPath")?)),
            ("@@ROUTES@@", &html_text(&routes(target)?)),
            ("@@DEPLOY_ID@@", &id),
            ("@@SELECT@@", &select),
            ("@@VALIDATE_ID@@", &id),
        ],
    ))
}

/// Render only fresh caller-provided display state. Does not read credentials,
/// run a command, or change authorization for any transaction.
pub(super) fn edge_section(config: Option<&Value>) -> Result<String, &'static str> {
    let Some(config) = config else {
        return Ok(String::new());
    };
    let state = &config["state"];
    let active = text(state, "activeEdgeId")?;
    let targets = array(config, "targets")?
        .iter()
        .map(|target| target_html(target, active))
        .collect::<Result<String, _>>()?;
    let last = state["lastAction"]
        .as_str()
        .filter(|action| !action.is_empty())
        .map_or_else(String::new, |action| {
            fill(
                LAST,
                &[
                    ("@@ACTION@@", &html_text(action)),
                    (
                        "@@STATUS@@",
                        &html_text(state["lastActionStatus"].as_str().unwrap_or("")),
                    ),
                    (
                        "@@OUTPUT@@",
                        &html_text(state["lastActionOutput"].as_str().unwrap_or("")),
                    ),
                ],
            )
        });
    Ok(fill(
        EDGE,
        &[
            ("@@ACTIVE_ID@@", &html_text(active)),
            ("@@CONFIG_PATH@@", &html_text(text(config, "targetsPath")?)),
            ("@@TARGETS@@", &targets),
            ("@@LAST@@", &last),
        ],
    ))
}
