//! Sends the owner's rules to the panel, which gives them to the other clients
//! as recommendations. What may leave is decided in `policy::shared_policy`.
use super::*;
use bez_platform::policy::shared_policy::{must_send, outgoing, Sharing};
use std::time::{SystemTime, UNIX_EPOCH};

const FILE: &str = "shared-policy.json";

fn load(root: &Path) -> Result<Sharing> {
    Ok(serde_json::from_value(optional_json(
        &root.join(FILE),
        json!({}),
    )?)?)
}
fn save(root: &Path, sharing: &Sharing) -> Result<()> {
    atomic_write(&root.join(FILE), &serde_json::to_vec(sharing)?)
}
fn digest(body: &[u8]) -> String {
    bez_platform::runtime_update::hash_bytes(body)
}

/// The whole list for the page: the person sees every rule before it leaves.
pub(in crate::native_cli) fn sharing_status(root: &Path) -> Result<Value> {
    let sharing = load(root)?;
    let policy = merged_site_policy(root)?;
    let everything = outgoing(
        &policy,
        &Sharing {
            private_sites: Default::default(),
            private_groups: Default::default(),
            ..sharing.clone()
        },
    );
    let sites = everything
        .sites
        .iter()
        .map(|(host, route)| {
            json!({"host":host.as_str(),"route":route,"shared":!sharing.private_sites.contains(host.as_str())})
        })
        .collect::<Vec<_>>();
    let groups = everything
        .groups
        .iter()
        .map(|group| {
            json!({"id":group.id,"name":group.name,"domains":group.domains.iter().map(|d| d.as_str()).collect::<Vec<_>>(),
                "shared":!sharing.private_groups.contains(&group.id)})
        })
        .collect::<Vec<_>>();
    Ok(
        json!({"allowed":sharing.allowed,"enabled":sharing.enabled,"sites":sites,"groups":groups,
        "sentAtMs":sharing.sent_at_ms,"error":sharing.error}),
    )
}

/// Saves the switch and the private marks. The next synchronisation sends.
pub(in crate::native_cli) fn set_sharing(root: &Path, choice: &Value) -> Result<Value> {
    let names = |field: &str| -> Result<_> { Ok(serde_json::from_value(choice[field].clone())?) };
    let saved = load(root)?;
    let enabled = choice["enabled"].as_bool().ok_or("enabled is required")?;
    if enabled && !saved.allowed {
        return Err("настройки для друзей отправляет только владелец панели".into());
    }
    save(
        root,
        &Sharing {
            enabled,
            private_sites: names("privateSites")?,
            private_groups: names("privateGroups")?,
            error: None,
            ..saved
        },
    )?;
    sharing_status(root)
}

/// Runs after every synchronisation with the panel. A failure is kept for the
/// page and tried again next time; the received settings stay in force.
pub(super) fn share_after_sync(
    root: &Path,
    response: &Value,
    send: impl FnOnce(&[u8]) -> Result<()>,
) -> Result<bool> {
    let saved = load(root)?;
    let offer = &response["sharedPolicy"];
    let sharing = Sharing {
        allowed: offer["allowed"] == true,
        ..saved.clone()
    };
    let body = serde_json::to_vec(&outgoing(&merged_site_policy(root)?, &sharing))?;
    // Without the current recommendations the rules here lack the inherited
    // groups, and sending them would take those groups away from everybody.
    let complete = response["bezRecommendations"].is_object();
    let mut sent = false;
    let next = if complete && must_send(&sharing, &digest(&body), offer["active"] == true) {
        match send(&body) {
            Ok(()) => {
                sent = true;
                Sharing {
                    sent: Some(digest(&body)),
                    sent_at_ms: Some(
                        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64
                    ),
                    error: None,
                    ..sharing
                }
            }
            Err(error) => Sharing {
                error: Some(error.to_string()),
                ..sharing
            },
        }
    } else {
        sharing
    };
    // Every other computer never gets this file at all.
    if next != saved {
        save(root, &next)?;
    }
    Ok(sent)
}

pub(super) fn send_to_panel(conf: &ClientConfiguration, body: &[u8]) -> Result<()> {
    // The rules are the body, so the key goes in through the same private pipe.
    let quoted = |text: &str| text.replace('\\', "\\\\").replace('"', "\\\"");
    let input = format!(
        "header = \"Authorization: Bearer {}\"\nheader = \"Content-Type: application/json\"\ndata-raw = \"{}\"\n",
        quoted(&conf.config_token),
        quoted(std::str::from_utf8(body)?)
    );
    let url = format!(
        "{}/api/user/shared-policy",
        conf.base_url.trim_end_matches('/')
    );
    asked(
        &[
            "-q",
            "--config",
            "-",
            "--proto",
            "=https",
            "--fail",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "8",
            "--max-time",
            "15",
            "--max-filesize",
            "65536",
            &url,
        ],
        Some(input.as_bytes()),
        18,
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests;
