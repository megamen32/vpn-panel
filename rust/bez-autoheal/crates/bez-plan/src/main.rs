mod benchmark_cli;
mod benchmark_plan;
mod haos_private_suffix;
mod history_import_metadata;
mod lan_smart_edge_listeners;
mod ocx_events;
mod openai_probe_observation;
mod openwrt_dns_file;
mod proxy5_cache_health;
mod regional_relay_order;
mod restricted_policy_projection;
mod restricted_probe_attempts;
mod restricted_summary;
mod routing_policy_file_migration;
mod ru_geo_assets;
mod smart_dns_policy_export;
mod tailscale_recovery_routes;
mod telegram_lane_candidate;
mod telegram_probe_schedule;
mod telegram_validation;

use std::io::{self, Read, Write};

mod smartdns_policy_projection;

mod endpoint_health_coverage;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments
        .first()
        .is_some_and(|command| command == "smart-dns-policy-export-file")
    {
        let result = smart_dns_policy_export::execute(&arguments[1..])
            .and_then(|report| Ok(io::stdout().lock().write_all(report.as_bytes())?));
        if let Err(error) = result {
            eprintln!("bez-plan: {error}");
            std::process::exit(1);
        }
        return;
    }
    let openwrt = match arguments.first().map(String::as_str) {
        Some("openwrt-dns-rules-file") => Some(openwrt_dns_file::execute(&arguments[1..])),
        Some("openwrt-dns-policy-file") => Some(openwrt_dns_file::execute_policy(&arguments[1..])),
        _ => None,
    };
    if let Some(result) = openwrt {
        let result =
            result.and_then(|report| Ok(io::stdout().lock().write_all(report.as_bytes())?));
        if let Err(error) = result {
            eprintln!("bez-plan: {error}");
            std::process::exit(1);
        }
        return;
    }

    if arguments
        .first()
        .is_some_and(|command| command == "telegram-lane-candidate-file")
    {
        let result = if arguments.len() == 1 {
            telegram_lane_candidate::read_canonical_candidate()
        } else {
            Err(io::Error::other("expected telegram-lane-candidate-file without arguments").into())
        };
        if let Err(error) =
            result.and_then(|candidate| Ok(io::stdout().lock().write_all(candidate.as_bytes())?))
        {
            eprintln!("bez-plan: {error}");
            std::process::exit(1);
        }
        return;
    }

    if arguments
        .first()
        .is_some_and(|command| command == "routing-policy-migrate-file")
    {
        let result = routing_policy_file_migration::execute(&arguments[1..])
            .and_then(|report| Ok(io::stdout().lock().write_all(report.as_bytes())?));
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }

    if arguments
        .first()
        .is_some_and(|command| command == "benchmark-test-plan")
    {
        if let Err(error) = benchmark_cli::run(&arguments[1..]) {
            eprintln!("bez-plan: {error}");
            std::process::exit(2);
        }
        return;
    }
    if arguments
        .first()
        .is_some_and(|command| command == "telegram-lane-validation-file")
    {
        let output = if arguments.len() == 1 {
            telegram_validation::read_canonical_file()
        } else {
            Err(io::Error::other("expected telegram-lane-validation-file without arguments").into())
        };
        if let Err(error) =
            output.and_then(|report| Ok(io::stdout().lock().write_all(report.as_bytes())?))
        {
            eprintln!("bez-plan: {error}");
            std::process::exit(1);
        }
        return;
    }
    let result = if arguments
        .first()
        .is_some_and(|command| command == "ocx-event-classify")
    {
        ocx_events::execute(&arguments[1..], io::stdin().lock()).map(Some)
    } else if arguments
        .first()
        .is_some_and(|command| command == "ru-geo-build")
    {
        ru_geo_assets::execute(&arguments[1..]).map(Some)
    } else if arguments == ["legacy-history-metadata", "--json"] {
        (|| {
            const MAX_BYTES: u64 = 64 * 1024;
            let mut input = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_BYTES + 1)
                .read_to_end(&mut input)?;
            if input.len() as u64 > MAX_BYTES {
                return Err(io::Error::other("legacy history metadata exceeds 64 KiB").into());
            }
            let metadata = history_import_metadata::normalize(&serde_json::from_slice(&input)?)
                .map_err(io::Error::other)?;
            Ok(Some(serde_json::to_string(&metadata)?))
        })()
    } else if arguments == ["restricted-policy-projection", "--json"] {
        (|| {
            const MAX_BYTES: u64 = 256 * 1024;
            let mut input = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_BYTES + 1)
                .read_to_end(&mut input)?;
            if input.len() as u64 > MAX_BYTES {
                return Err(
                    io::Error::other("restricted policy projection exceeds 256 KiB").into(),
                );
            }
            let rules = restricted_policy_projection::project(&serde_json::from_slice(&input)?)
                .map_err(io::Error::other)?;
            Ok(Some(serde_json::to_string(&rules)?))
        })()
    } else if arguments == ["lan-smart-edge-listeners", "--json"] {
        (|| {
            const MAX_BYTES: u64 = 128 * 1024;
            let mut input = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_BYTES + 1)
                .read_to_end(&mut input)?;
            if input.len() as u64 > MAX_BYTES {
                return Err(
                    io::Error::other("LAN Smart Edge listener input exceeds 128 KiB").into(),
                );
            }
            let listeners = lan_smart_edge_listeners::select(&serde_json::from_slice(&input)?)
                .map_err(io::Error::other)?;
            Ok(Some(serde_json::to_string(&listeners)?))
        })()
    } else if arguments == ["regional-relay-order", "--json"] {
        (|| {
            const MAX_BYTES: u64 = 128 * 1024;
            let mut input = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_BYTES + 1)
                .read_to_end(&mut input)?;
            if input.len() as u64 > MAX_BYTES {
                return Err(io::Error::other("regional relay order input exceeds 128 KiB").into());
            }
            let order = regional_relay_order::plan(&serde_json::from_slice(&input)?)
                .map_err(io::Error::other)?;
            Ok(Some(serde_json::to_string(&order)?))
        })()
    } else if arguments == ["restricted-probe-attempts", "--json"] {
        (|| {
            const MAX_BYTES: u64 = 1024 * 1024;
            let mut input = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_BYTES + 1)
                .read_to_end(&mut input)?;
            if input.len() as u64 > MAX_BYTES {
                return Err(io::Error::other("restricted probe attempts exceed 1 MiB").into());
            }
            let decisions = restricted_probe_attempts::adjudicate(&serde_json::from_slice(&input)?)
                .map_err(io::Error::other)?;
            Ok(Some(serde_json::to_string(&decisions)?))
        })()
    } else if arguments == ["restricted-summary", "--json"] {
        (|| {
            const MAX_BYTES: u64 = 1024 * 1024;
            let mut bytes = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_BYTES {
                return Err(io::Error::other("restricted summary input exceeds 1 MiB").into());
            }
            let input = serde_json::from_slice(&bytes)?;
            let projected = restricted_summary::summarize(&input).map_err(io::Error::other)?;
            Ok(Some(serde_json::to_string(&projected)?))
        })()
    } else if arguments == ["telegram-lane-candidate", "--json"] {
        (|| {
            const MAX_BYTES: u64 = 256 * 1024;
            let mut input = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_BYTES + 1)
                .read_to_end(&mut input)?;
            if input.len() as u64 > MAX_BYTES {
                return Err(
                    io::Error::other("Telegram lane candidate input exceeds 256 KiB").into(),
                );
            }
            let candidate = telegram_lane_candidate::overlay(&serde_json::from_slice(&input)?)
                .map_err(io::Error::other)?;
            Ok(Some(serde_json::to_string(&candidate)?))
        })()
    } else if arguments == ["telegram-lane-validation", "--json"] {
        (|| {
            const MAX_BYTES: u64 = 64 * 1024;
            let mut input = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_BYTES + 1)
                .read_to_end(&mut input)?;
            if input.len() as u64 > MAX_BYTES {
                return Err(io::Error::other("Telegram validation input exceeds 64 KiB").into());
            }
            let projected = telegram_validation::render(&serde_json::from_slice(&input)?)
                .map_err(io::Error::other)?;
            Ok(Some(serde_json::to_string(&projected)?))
        })()
    } else if arguments
        .first()
        .is_some_and(|command| command == "telegram-probe-schedule")
    {
        telegram_probe_schedule::execute(&arguments[1..], io::stdin().lock()).map(Some)
    } else if arguments
        .first()
        .is_some_and(|command| command == "openai-probe-observation")
    {
        openai_probe_observation::execute(&arguments[1..], io::stdin().lock()).map(Some)
    } else if arguments
        .first()
        .is_some_and(|command| command == "proxy5-cache-health")
    {
        proxy5_cache_health::execute(&arguments[1..], io::stdin().lock()).map(Some)
    } else if arguments == ["vps-registry-plan", "--json"] {
        (|| {
            const MAX_BYTES: u64 = 64 * 1024;
            let mut input = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_BYTES + 1)
                .read_to_end(&mut input)?;
            if input.len() as u64 > MAX_BYTES {
                return Err(io::Error::other("VPS registry plan exceeds 64 KiB").into());
            }
            bez_domain::vps_reconcile::render(&input).map(Some)
        })()
    } else if arguments
        .first()
        .is_some_and(|command| command == "haos-private-suffix")
    {
        haos_private_suffix::execute(&arguments[1..], io::stdin().lock()).map(Some)
    } else if arguments == ["endpoint-score-projection", "--json"] {
        (|| {
            const MAX_BYTES: u64 = 256 * 1024;
            let mut input = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_BYTES + 1)
                .read_to_end(&mut input)?;
            if input.len() as u64 > MAX_BYTES {
                return Err(io::Error::other("endpoint score input exceeds 256 KiB").into());
            }
            bez_domain::endpoint_score::render_scores(&input).map(Some)
        })()
    } else if arguments
        .first()
        .is_some_and(|command| command == "tailscale-recovery-routes")
    {
        tailscale_recovery_routes::execute(&arguments[1..], io::stdin().lock()).map(Some)
    } else if arguments
        .first()
        .is_some_and(|command| command == "smartdns-policy-projection")
    {
        smartdns_policy_projection::execute(&arguments[1..], io::stdin().lock()).map(Some)
    } else if arguments
        .first()
        .is_some_and(|command| command == "endpoint-health-coverage")
    {
        endpoint_health_coverage::execute(&arguments[1..], io::stdin().lock()).map(Some)
    } else if arguments == ["routing-policy-migration", "--json"] {
        (|| {
            const MAX_BYTES: u64 = 512 * 1024;
            let mut input = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_BYTES + 1)
                .read_to_end(&mut input)?;
            if input.len() as u64 > MAX_BYTES {
                return Err(
                    io::Error::other("routing policy migration input exceeds 512 KiB").into(),
                );
            }
            let policy = serde_json::from_slice(&input)?;
            let rules =
                bez_domain::routing_policy::migrate_legacy_smart_dns_policy_to_routing_rules(
                    &policy,
                )?;
            Ok(Some(serde_json::to_string(&rules)?))
        })()
    } else {
        bez_plan::execute(&arguments, io::stdin().lock())
    };
    let result = result.and_then(|output| {
        let output = output.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected infrastructure-plan --json, engine-version --json or service-catalog-plan --json",
            )
        })?;
        io::stdout().lock().write_all(output.as_bytes())?;
        Ok(())
    });
    if let Err(error) = result {
        eprintln!("bez-plan: {error}");
        std::process::exit(2);
    }
}
