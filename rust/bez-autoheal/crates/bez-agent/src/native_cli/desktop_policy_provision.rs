use super::*;
use bez_domain::routing_profile::{
    select_action, DnsIntegration, RoutingAction, RoutingConfig, RoutingPolicy, RoutingProfile,
};
use bez_domain::standalone_dns_policy::MAX_DESKTOP_RESPONSE_BYTES;

fn provision<T>(
    mut load: impl FnMut() -> Result<ClientConfiguration>,
    fetch: impl FnOnce(&ClientConfiguration, &str) -> Result<String>,
    compile: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<T> {
    let conf = load().map_err(|_| "could not read desktop provisioning credentials")?;
    let endpoint = format!(
        "{}/api/user/client-policy?schema=2&desktopSmartDns=1",
        conf.base_url.trim_end_matches('/')
    );
    let response = fetch(&conf, &endpoint).map_err(|_| "desktop policy request failed")?;
    let (body, status) = response
        .rsplit_once('\n')
        .ok_or("unsuccessful desktop policy response")?;
    if status != "200" {
        return Err("unsuccessful desktop policy response".into());
    }
    if body.len() > MAX_DESKTOP_RESPONSE_BYTES {
        return Err("desktop policy response exceeds its size limit".into());
    }
    let current = load().map_err(|_| "could not recheck desktop provisioning credentials")?;
    if current.base_url != conf.base_url || current.config_token != conf.config_token {
        return Err("desktop policy credential changed during provisioning".into());
    }
    compile(body.as_bytes())
}

/// Explicit provisioning check, with no disk policy cache or privileged
/// handoff: the response has no independently verifiable audience receipt.
pub(super) fn check(root: &Path) -> Result<String> {
    if !cfg!(target_os = "macos") {
        return Err("desktop Smart DNS provisioning check requires macOS".into());
    }
    if root.join("bundle-offline").exists() {
        return Err("reviewed desktop Smart DNS policy unavailable in offline bundle".into());
    }
    let configured = super::configured::load(root)?;
    select_action(&configured, &[RoutingAction::RouteHostSmart])
        .map_err(|_| "unsupported routing profile for desktop DNS provisioning")?;
    super::configured::verify_installed_policy(root)?;
    let socks = DesktopSnapshot::read(root)?.socks_port;
    let profile = RoutingConfig {
        profile: RoutingProfile::Standalone,
        policy: RoutingPolicy::Smart,
        dns_integration: DnsIntegration::DnsTun,
    };
    let _candidate = provision(client_configuration, fetch, |body| {
        crate::desktop_dns_bundle::assemble(profile, "macos", socks, body)
            .map_err(|error| error.to_string().into())
    })?;
    Ok("{\"compile_only\":true,\"network_readiness_verified\":false}\n".into())
}

fn fetch(conf: &ClientConfiguration, url: &str) -> Result<String> {
    let auth = format!(
        "header = \"Authorization: Bearer {}\"\n",
        conf.config_token.replace('\\', "\\\\").replace('"', "\\\"")
    );
    checked(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "--config",
            "-",
            "--proto",
            "=https",
            "--fail",
            "--silent",
            "--connect-timeout",
            "8",
            "--max-time",
            "15",
            "--max-filesize",
            "1048576",
            "--write-out",
            "\n%{http_code}",
            url,
        ],
        Some(auth.as_bytes()),
        18,
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    fn client(token: &str) -> ClientConfiguration {
        ClientConfiguration {
            schema: "bez.native.client.v1".into(),
            base_url: "https://panel.example.test".into(),
            config_token: token.into(),
            version: None,
        }
    }

    #[test]
    fn exact_opt_in_and_same_authority_are_required_before_handoff() {
        let wire = "{\"desktopSmartDns\":{}}\n200";
        let ok = provision(
            || Ok(client("test-a")),
            |_, url| {
                assert_eq!(
                    url,
                    "https://panel.example.test/api/user/client-policy?schema=2&desktopSmartDns=1"
                );
                Ok(wire.into())
            },
            |body| {
                assert_eq!(body, b"{\"desktopSmartDns\":{}}");
                Ok(())
            },
        );
        assert!(ok.is_ok());
        let mut read = 0;
        let err = provision(
            || {
                read += 1;
                Ok(client(if read == 1 { "test-a" } else { "test-b" }))
            },
            |_, _| Ok(wire.into()),
            |_| -> Result<()> { panic!("must not compile for the replaced account") },
        )
        .unwrap_err();
        assert!(err.to_string().contains("credential changed"));
    }

    #[test]
    fn non_successful_or_missing_status_cannot_be_a_candidate() {
        for wire in ["{}", "{}\n204", "{}\n302", "{}\n401"] {
            let error = provision(
                || Ok(client("test-a")),
                |_, _| Ok(wire.into()),
                |_| -> Result<()> { panic!("must not compile an invalid response") },
            )
            .unwrap_err();
            assert!(error.to_string().contains("unsuccessful"));
        }
    }
}
