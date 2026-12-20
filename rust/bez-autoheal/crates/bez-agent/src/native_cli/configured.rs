use super::{read_file, Result};
use bez_domain::routing_profile::{
    plan, select_action, DnsIntegration, RoutingAction, RoutingConfig, RoutingPlan, RoutingPolicy,
    RoutingProfile,
};
use std::{fs, io, path::Path};

const MACOS_ACTIONS: &[RoutingAction] = &[RoutingAction::RouteHostSmart];

fn parse(bytes: Option<&[u8]>) -> Result<RoutingPlan> {
    let config = match bytes {
        Some(bytes) => serde_json::from_slice(bytes)
            .map_err(|error| format!("invalid routing-profile.json: {error}"))?,
        None => RoutingConfig {
            profile: RoutingProfile::Standalone,
            policy: RoutingPolicy::Smart,
            dns_integration: DnsIntegration::DnsTun,
        },
    };
    plan(config).map_err(|error| error.to_string().into())
}

pub(super) fn load(root: &Path) -> Result<RoutingPlan> {
    let path = root.join("routing-profile.json");
    match fs::symlink_metadata(&path) {
        Ok(_) => parse(Some(&read_file(&path, 4_096, false)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => parse(None),
        Err(error) => Err(error.into()),
    }
}

fn mode(plan: &RoutingPlan, actions: &[RoutingAction]) -> Result<&'static str> {
    match select_action(plan, actions).map_err(|error| error.to_string())? {
        RoutingAction::RouteHostSmart => Ok("smart-dns"),
        _ => Err("desktop routing action is not implemented".into()),
    }
}

fn verify_profile_bytes(bytes: &[u8]) -> Result<()> {
    if std::str::from_utf8(bytes)?.trim_end_matches(['\n', '\r']) == "mode=smart" {
        Ok(())
    } else {
        Err("configured Smart DNS requires the installed Smart policy; select it with bez profile smart first".into())
    }
}

pub(super) fn verify_installed_policy(root: &Path) -> Result<()> {
    verify_profile_bytes(&read_file(&root.join("state"), 1024, false)?)
}

pub(super) fn activation_mode(plan: &RoutingPlan) -> Result<&'static str> {
    mode(
        plan,
        if cfg!(target_os = "macos") {
            MACOS_ACTIONS
        } else {
            &[]
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_smart_cannot_silently_run_with_a_different_installed_policy() {
        assert!(verify_profile_bytes(b"mode=smart\n").is_ok());
        for existing in [
            b"mode=all\n".as_slice(),
            b"mode=custom\n",
            b"mode=smart\nmode=all\n",
        ] {
            assert!(verify_profile_bytes(existing).is_err());
        }
    }

    #[test]
    fn only_a_proven_macos_action_is_eligible_for_the_existing_lifecycle() {
        assert_eq!(
            mode(&parse(None).unwrap(), MACOS_ACTIONS).unwrap(),
            "smart-dns"
        );
        for (request, action) in [
            (
                br#"{"profile":"gateway","dns_integration":"dns_only"}"#.as_slice(),
                "serve_lan_dns",
            ),
            (
                br#"{"profile":"standalone","dns_integration":"dns_only"}"#.as_slice(),
                "configure_host_dns",
            ),
            (
                br#"{"profile":"standalone","policy":"full"}"#.as_slice(),
                "route_host_full",
            ),
        ] {
            let error = mode(&parse(Some(request)).unwrap(), MACOS_ACTIONS).unwrap_err();
            assert!(error.to_string().contains(action));
        }
    }
}
