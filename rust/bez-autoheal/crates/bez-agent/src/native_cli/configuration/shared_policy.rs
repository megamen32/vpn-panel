//! Sends this person's rules to the panel, which gives them to those who follow
//! the ID. What may leave and when is decided in `policy::shared_policy`.
use super::*;
use bez_platform::policy::follow::{author_name, AuthorId};
use bez_platform::policy::shared_policy::{outgoing, step, Sharing, Step};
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

pub(super) fn own_id(root: &Path) -> Result<Option<AuthorId>> {
    Ok(load(root)?.id)
}

/// The whole list for the page: the person sees every rule before it leaves.
pub(in crate::native_cli) fn sharing_status(root: &Path) -> Result<Value> {
    let sharing = load(root)?;
    let policy = groups::own(root)?;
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
        json!({"id":sharing.id,"name":sharing.name,"active":sharing.active,"enabled":sharing.enabled,"sites":sites,"groups":groups,
        "sentAtMs":sharing.sent_at_ms,"error":sharing.error}),
    )
}

/// Saves the switch and the private marks. The next synchronisation sends.
pub(in crate::native_cli) fn set_sharing(root: &Path, choice: &Value) -> Result<Value> {
    let names = |field: &str| -> Result<_> { Ok(serde_json::from_value(choice[field].clone())?) };
    let saved = load(root)?;
    let enabled = choice["enabled"].as_bool().ok_or("enabled is required")?;
    save(
        root,
        &Sharing {
            enabled,
            name: choice["name"].as_str().and_then(author_name),
            private_sites: names("privateSites")?,
            private_groups: names("privateGroups")?,
            error: None,
            ..saved
        },
    )?;
    sharing_status(root)
}

/// Runs after every synchronisation with the panel. A failure is kept for the
/// page and tried again next time. `send` takes the rules, or nothing to take
/// the earlier ones back.
pub(super) fn share_after_sync(
    root: &Path,
    response: &Value,
    send: impl FnOnce(Option<&[u8]>) -> Result<()>,
) -> Result<Step> {
    let saved = load(root)?;
    let known = &response["sharedPolicy"];
    let id: Option<AuthorId> = serde_json::from_value(known["id"].clone()).unwrap_or(None);
    // What another account received says nothing about this one.
    let same = saved.id.is_none() || saved.id == id;
    let sharing = Sharing {
        id,
        sent: saved.sent.clone().filter(|_| same),
        sent_at_ms: saved.sent_at_ms.filter(|_| same),
        active: known["active"] == true,
        ..saved.clone()
    };
    let policy = outgoing(&groups::own(root)?, &sharing);
    let body = serde_json::to_vec(
        &json!({"name":sharing.name,"sites":policy.sites,"groups":policy.groups}),
    )?;
    // Without the current recommendations the rules here lack the inherited
    // groups, and sending them would take those groups away from followers.
    let complete = response["bezRecommendations"].is_object();
    let due = match step(&sharing, &digest(&body)) {
        Step::Send if !complete => Step::Nothing,
        due => due,
    };
    let result = match due {
        Step::Nothing => None,
        Step::Send => Some(send(Some(&body))),
        Step::Withdraw => Some(send(None)),
    };
    let (done, next) = match result {
        None => (Step::Nothing, sharing),
        Some(Err(error)) => (
            Step::Nothing,
            Sharing {
                error: Some(error.to_string()),
                ..sharing
            },
        ),
        Some(Ok(())) if due == Step::Withdraw => (
            due,
            Sharing {
                active: false,
                sent: None,
                sent_at_ms: None,
                error: None,
                ..sharing
            },
        ),
        Some(Ok(())) => (
            due,
            Sharing {
                active: true,
                sent: Some(digest(&body)),
                sent_at_ms: Some(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64),
                error: None,
                ..sharing
            },
        ),
    };
    if next != saved {
        save(root, &next)?;
    }
    Ok(done)
}

pub(super) fn send_to_panel(conf: &ClientConfiguration, body: Option<&[u8]>) -> Result<()> {
    // The rules are the body, so the key goes in through the same private pipe.
    let quoted = |text: &str| text.replace('\\', "\\\\").replace('"', "\\\"");
    let key = format!(
        "header = \"Authorization: Bearer {}\"\n",
        quoted(&conf.config_token)
    );
    let input = match body {
        Some(body) => format!(
            "{key}header = \"Content-Type: application/json\"\ndata-raw = \"{}\"\n",
            quoted(std::str::from_utf8(body)?)
        ),
        None => format!("{key}request = \"DELETE\"\n"),
    };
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
