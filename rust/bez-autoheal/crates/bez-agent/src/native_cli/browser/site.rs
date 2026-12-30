//! The routes of the site in front of the person and of the names its page asks,
//! read and changed from Chrome.
use super::*;
use bez_core::policy::site_choice::{
    choose_all, site_view, ChoiceError, CurrentRoute, SiteChoice, SiteView,
};

fn exit_confirmed(root: &Path, group: &str) -> bool {
    optional_json(&root.join("egress-guard-state.json"), json!({})).is_ok_and(|state| {
        state["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|row| row["id"] == group && row["state"] == "allowed")
    })
}
/// The files are read once for all the names.
pub(super) fn views(root: &Path, hosts: &[SiteHost]) -> Result<Vec<SiteView>> {
    let config = configuration::running_config(root)?;
    let policy = configuration::merged_site_policy(root)?;
    let recommended = configuration::recommended_site_policy(root)?;
    let running = snapshot_at(root)?["running"] == true;
    let exits = exit_countries(&route_catalog::status(root)?);
    hosts
        .iter()
        .map(|host| {
            let decision = configuration::route_of(&config, &policy, host)?;
            Ok(site_view(
                &policy,
                &recommended,
                host,
                CurrentRoute {
                    route: decision["route"].as_str().unwrap_or("conditional"),
                    group: decision["group"].as_str(),
                    running,
                },
                &exits,
                |group| exit_confirmed(root, group),
            ))
        })
        .collect()
}
pub(in crate::native_cli) fn view(root: &Path, host: &SiteHost) -> Result<SiteView> {
    Ok(views(root, std::slice::from_ref(host))?.remove(0))
}
/// Writes the choice into the running rules. The caller holds the runtime lock.
pub(in crate::native_cli) fn commit(
    root: &Path,
    hosts: &[SiteHost],
    choice: SiteChoice,
) -> Result<std::result::Result<(), ChoiceError>> {
    let policy = configuration::merged_site_policy(root)?;
    let recommended = configuration::recommended_site_policy(root)?;
    let next = match choose_all(&policy, &recommended, hosts, choice) {
        Ok(next) => next,
        Err(refused) => return Ok(Err(refused)),
    };
    configuration::write_site_choice(
        root,
        &serde_json::to_value(next)?,
        configuration::Consent {
            hosts,
            given: choice == SiteChoice::DirectUnguarded,
        },
    )?;
    Ok(Ok(()))
}
/// Saves the choice, if there is one, and tells how it went.
fn change(root: &Path, hosts: &[SiteHost], choice: Option<SiteChoice>) -> Result<Status> {
    let Some(choice) = choice else {
        return Ok(Status::Ready);
    };
    if check_stop().is_err() {
        return Ok(Status::Disabled);
    }
    {
        let Some(_lock) = RuntimeLock::try_acquire(root)? else {
            return Ok(Status::Busy);
        };
        configuration::recover_heal_transaction(root, true)?;
        // The view names the group that decides.
        if commit(root, hosts, choice)?.is_err() {
            return Ok(Status::Unsupported);
        }
    }
    if matches!(choice, SiteChoice::Only(_)) {
        // The site stays closed until its exit is seen. Ask now rather than at
        // the next tick; an answer that is late is told as "not confirmed yet".
        let _ = egress::reconcile_committing_under_runtime_lock(root);
    }
    Ok(Status::Ready)
}
pub(super) fn apply_all(
    root: &Path,
    hosts: &[SiteHost],
    choice: Option<SiteChoice>,
) -> Result<Reply> {
    Ok(match change(root, hosts, choice)? {
        Status::Busy => Reply::new(Status::Busy),
        status => Reply::new(status).with_sites(views(root, hosts)?),
    })
}
pub(super) fn apply(root: &Path, host: &str, choice: Option<SiteChoice>) -> Result<Reply> {
    let hosts = [SiteHost::parse(host)?];
    Ok(match change(root, &hosts, choice)? {
        Status::Busy => Reply::new(Status::Busy),
        status => Reply::new(status).with_site(views(root, &hosts)?.remove(0)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_fresh_verdict_of_the_same_group_confirms_a_country() {
        let root = std::env::temp_dir().join(format!("bez-site-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        assert!(!exit_confirmed(&root, "only-us"));
        let state = json!({"groups":[{"id":"only-us","state":"allowed"},{"id":"only-de","state":"blocked"}]});
        fs::write(root.join("egress-guard-state.json"), state.to_string()).unwrap();
        assert!(exit_confirmed(&root, "only-us"));
        assert!(!exit_confirmed(&root, "only-de"));
        assert!(!exit_confirmed(&root, "only-fi"));
        fs::remove_dir_all(root).unwrap();
    }
}
