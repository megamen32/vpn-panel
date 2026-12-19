use super::*;
use bez_domain::routing_profile::{DnsIntegration, RoutingConfig, RoutingPolicy, RoutingProfile};
use bez_platform::runtime_update::{hash_bytes, host_platform, macos_go_dns_candidate::*};

fn verify_report(bytes: &[u8]) -> Result<()> {
    let report: Value = serde_json::from_slice(bytes).map_err(|_| "invalid Go preflight report")?;
    if report["schema_version"] != 1
        || report["listen_host"] != "127.0.0.1"
        || report["dns_port"] != 21553
        || report["doh_port"] != 0
        || report["answer_mode"] != "local_tun"
        || report["rule_scope"] != "desktop"
        || report["probe_name"] != PROBE
        || report["probe_ipv4"] != "127.0.0.1"
    {
        return Err("Go preflight did not confirm the confined desktop probe".into());
    }
    Ok(())
}

fn preflight(
    config: &[u8],
    probe: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    unchanged: impl FnOnce() -> Result<()>,
) -> Result<()> {
    verify_report(&probe(config)?)?;
    unchanged()
}

pub(super) fn prepare(context: &Context, lock: &File) -> Result<()> {
    context.cancellation()?;
    let pin = pinned_release_key().ok_or("macOS Go DNS release signer is not pinned")?;
    if exists(&support("smart-dns-pending.json"))
        || exists(&support("smart-dns-network.plist"))
        || exists(&daemon(LABEL))
        || loaded(LABEL)?
    {
        return Err("existing Smart DNS state must be recovered or disabled first".into());
    }
    let pending = PendingActivation::new(false, context.snapshot()?, false);
    pending.validate()?;
    let release = support("runtime/go-dns-candidate");
    trusted(&release, true)?;
    let signature = release.join("runtime-manifest.sig");
    let binary = release.join(GO_DNS_ASSET);
    let review = support(&format!("go-dns-review-{}.json", context.uid));
    for path in [
        &signature,
        &binary,
        &review,
        &release.join("runtime-manifest.json"),
    ] {
        trusted(path, false)?;
    }
    let signature = read_bounded(&signature, 64)?;
    let expected = ExpectedRelease {
        source_commit: env!("BEZ_SOURCE_COMMIT"),
        version: env!("BEZ_RELEASE_VERSION"),
        platform: host_platform()?,
    };
    let receipt = verify_macos_go_dns_candidate(&release, expected, &pin, &signature)?;
    let policy = read_bounded(
        &review,
        bez_domain::standalone_dns_policy::MAX_DESKTOP_RESPONSE_BYTES,
    )?;
    let bundle = crate::desktop_dns_bundle::assemble(
        RoutingConfig {
            profile: RoutingProfile::Standalone,
            policy: RoutingPolicy::Smart,
            dns_integration: DnsIntegration::DnsTun,
        },
        "macos",
        28108,
        &policy,
    )
    .map_err(|_| "invalid reviewed desktop DNS bundle")?;
    // The pair is compiled from one reviewed snapshot. Reject any transport
    // that does not hand policy DNS back to its confined companion.
    if bundle.transport_config()["dns"]["final"] != "go-policy"
        || bundle.transport_config()["dns"]["servers"][0]["server"] != "127.0.0.1"
        || bundle.transport_config()["dns"]["servers"][0]["server_port"] != 21553
    {
        return Err("desktop DNS pair does not target the confined resolver".into());
    }
    let config = serde_json::to_vec(bundle.go_config()).map_err(|_| "cannot encode Go config")?;
    let path = support(&format!(
        "go-dns-preflight-{}-{}.json",
        std::process::id(),
        TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let probe = |bytes: &[u8]| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| e.to_string())?;
        let result = (|| {
            file.write_all(bytes).map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
            let config = format!("SMART_DNS_CONFIG={}", path.display());
            let binary = binary.to_str().ok_or("invalid Go DNS executable path")?;
            run(
                "/usr/bin/env",
                &["-i", &config, binary, "--check-config"],
                None,
                Duration::from_secs(8),
            )
        })();
        let cleanup = remove(&path);
        result.and_then(|out| cleanup.map(|()| out))
    };
    preflight(&config, probe, || {
        context.cancellation()?;
        let after = verify_macos_go_dns_candidate(&release, expected, &pin, &signature)?;
        if after.manifest_sha256() != receipt.manifest_sha256()
            || hash_bytes(&read_bounded(
                &review,
                bez_domain::standalone_dns_policy::MAX_DESKTOP_RESPONSE_BYTES,
            )?) != hash_bytes(&policy)
        {
            return Err("candidate or exact reviewed profile changed during preflight".into());
        }
        go_transaction::go_journal::require_clear_locked(
            lock,
            &go_transaction::go_journal::PreparedIdentity {
                commit: after.manifest().source_commit.clone(),
                manifest: after.manifest_sha256().into(),
                profile: hash_bytes(&config),
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preflight_requires_probe_and_checks_immutability_afterward() {
        let good = serde_json::to_vec(&json!({"schema_version":1,"listen_host":"127.0.0.1",
            "dns_port":21553,"doh_port":0,"answer_mode":"local_tun","rule_scope":"desktop",
            "probe_name":PROBE,"probe_ipv4":"127.0.0.1"}))
        .unwrap();
        assert!(preflight(
            b"config",
            |_| Ok(b"{}".to_vec()),
            || panic!("invalid probe")
        )
        .is_err());
        assert!(preflight(b"config", |_| Ok(good.clone()), || Err("changed".into())).is_err());
        assert!(preflight(
            b"config",
            |bytes| {
                assert_eq!(bytes, b"config");
                Ok(good)
            },
            || Ok(())
        )
        .is_ok());
    }
}

/// Fail closed on an unreadable resolver listing, or any scope that could
/// still be addressing the shared local transport. A saved preference map
/// alone cannot establish that the OS stopped using the listener.
pub(super) fn detached_dns(output: &[u8]) -> Result<()> {
    let output = std::str::from_utf8(output).map_err(|_| "invalid scoped DNS readback")?;
    if !output
        .lines()
        .any(|line| line.trim().starts_with("DNS configuration"))
    {
        return Err("scoped DNS readback unavailable".into());
    }
    for line in output.lines().map(str::trim) {
        if line.starts_with("nameserver[") {
            let (_, address) = line
                .split_once(':')
                .ok_or("malformed scoped DNS nameserver")?;
            let address = address.trim();
            if matches!(address, "127.0.0.1" | "::1") {
                return Err(
                    "a resolver scope still points to loopback; keep Go and TUN for retry".into(),
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn scoped_dns_recovery_needs_independent_detachment() {
    assert!(detached_dns(b"").is_err());
    assert!(detached_dns(b"DNS configuration\nresolver #1\n nameserver[0] : 192.0.2.1\nDNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : 127.0.0.1\n").is_err());
    assert!(detached_dns(b"DNS configuration\nresolver #1\n nameserver[0] : 192.0.2.1\n").is_ok());
}
