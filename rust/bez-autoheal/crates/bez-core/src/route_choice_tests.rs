//! These protect the choice itself: a blocked or unproven exit is never taken,
//! a kept address is not lost to a faster stranger, and close results do not
//! make the connection jump.

mod configurable_group_policy_tests {
    use super::super::*;
    use serde_json::json;
    const NOW: u64 = 1_800_000_000_000;
    fn context(id: &str, tag: &str, enabled: bool) -> Value {
        json!({"sites":{"sites":{},"groups":[{
            "id":id,"routingTag":tag,"name":"Configured service","enabled":enabled,
            "domains":["example.org"],"country":"auto","strategy":"maxspeed",
            "check":"chatgpt","maxLatencyMs":850,"minSpeedMbps":5
        }]}})
    }
    #[test]
    fn probe_policy_depends_on_configuration_and_excludes_disabled_groups() {
        let custom = group_policy(
            &context("research", "bez-research", true),
            "bez-research",
            "auto",
        )
        .unwrap();
        let historical = group_policy(
            &context("bez-ai-us", "bez-ai-us", true),
            "bez-ai-us",
            "auto",
        )
        .unwrap();
        assert_eq!(custom.witness, historical.witness);
        assert_eq!(custom.service, historical.service);
        let service = custom.service.unwrap();
        assert_eq!(
            service.url,
            "https://chatgpt.com/backend-api/codex/responses"
        );
        assert!(service.accepted_statuses.contains(&405));
        assert!(!service.accepted_statuses.contains(&403));
        assert_eq!(custom.strategy, Strategy::MaxSpeed);
        assert_eq!(custom.max_latency_ms, Some(850.0));
        assert_eq!(custom.min_speed_mbps, Some(5.0));
        assert!(group_policy(
            &context("research", "bez-research", false),
            "bez-research",
            "auto"
        )
        .is_err());
    }
    #[test]
    fn slow_current_route_is_not_promoted_when_no_candidate_meets_unchanged_rules() {
        let policy = group_policy(
            &context("research", "bez-research", true),
            "bez-research",
            "auto",
        )
        .unwrap();
        let slow = Sample {
            endpoint: "us-a".into(),
            reachable: true,
            latency_ms: Some(535),
            service_latency_ms: Some(467),
            speed_mbps: Some(1.36),
            ..Sample::default()
        };
        let alternative = Sample {
            endpoint: "us-b".into(),
            reachable: true,
            latency_ms: Some(1150),
            service_latency_ms: Some(1150),
            speed_mbps: Some(4.61),
            ..Sample::default()
        };
        assert_eq!(quality(&slow, &policy), Quality::Fail);
        assert_eq!(quality(&alternative, &policy), Quality::Fail);
        assert_eq!(
            proposed_target("us-a", &[slow.clone(), alternative], &policy, NOW),
            None
        );
        let qualified = Sample {
            endpoint: "de-good".into(),
            reachable: true,
            latency_ms: Some(350),
            service_latency_ms: Some(300),
            speed_mbps: Some(17.27),
            ..Sample::default()
        };
        assert_eq!(
            proposed_target("us-a", &[slow, qualified], &policy, NOW).as_deref(),
            Some("de-good")
        );
    }
}

mod sticky_selection_tests {
    use super::super::*;
    use serde_json::json;
    const NOW: u64 = 1_800_000_000_000;
    fn policy(sticky: bool) -> GroupPolicy {
        let mut group = json!({"id":"claude","name":"Claude","domains":["claude.ai"],"country":"us","strategy":"leastping","maxLatencyMs":2000,"minSpeedMbps":5});
        if sticky {
            group["selection"] = json!({"mode":"sticky","affinity":"egress-ip"});
        }
        group_policy(
            &json!({"sites":{"groups":[group]}}),
            "bez-user-claude",
            "auto",
        )
        .unwrap()
    }
    fn sample(endpoint: &str, latency: u32, speed: Option<f64>) -> Sample {
        Sample {
            endpoint: endpoint.into(),
            reachable: true,
            latency_ms: Some(latency),
            speed_mbps: speed,
            ..Sample::default()
        }
    }
    #[test]
    fn sticky_catalog_preference_uses_bound_metadata_and_never_guesses_when_present() {
        let mut row = sample("us-hysteria2", 100, Some(20.0));
        row.route_catalog_present = true;
        assert_eq!(sample_country(&row, NOW), None);
        row.declared_exit_country = Some("DE".into());
        assert_eq!(sample_country(&row, NOW), Some(country::ExitCountry::De));
        row.endpoint = "custom-name".into();
        row.declared_exit_country = Some("US".into());
        assert_eq!(sample_country(&row, NOW), Some(country::ExitCountry::Us));
        row.egress_ip = Some("8.8.8.8".parse().unwrap());
        row.egress_country = Some("NL".into());
        row.egress_checked_at_unix_ms = Some(NOW);
        assert_eq!(sample_country(&row, NOW), None);
        row.egress_country = Some("FI".into());
        assert_eq!(sample_country(&row, NOW), Some(country::ExitCountry::Fi));
        row.egress_checked_at_unix_ms = Some(NOW.saturating_sub(EGRESS_MAX_AGE_MS + 1));
        assert_eq!(sample_country(&row, NOW), Some(country::ExitCountry::Us));
    }
    #[test]
    fn sticky_initial_fallback_keeps_admission_hard_when_quality_is_degraded() {
        let mut p = policy(true);
        p.egress_guard = Some(
            serde_json::from_value(json!({"denyCountries":["RU"],"unknown":"block"})).unwrap(),
        );
        let mut ru = sample("us-hysteria2", 100, Some(50.0));
        ru.egress_ip = Some("8.8.8.8".parse().unwrap());
        ru.egress_country = Some("RU".into());
        ru.egress_checked_at_unix_ms = Some(NOW);
        let de = Sample {
            endpoint: "de-hysteria2".into(),
            latency_ms: Some(2500),
            speed_mbps: Some(4.0),
            egress_country: Some("DE".into()),
            ..ru.clone()
        };
        let nl = Sample {
            endpoint: "custom-nl".into(),
            latency_ms: Some(2100),
            speed_mbps: Some(4.8),
            egress_country: Some("NL".into()),
            ..ru.clone()
        };
        assert_eq!(
            initial_target(&[ru.clone(), de.clone(), nl.clone()], &p, NOW).as_deref(),
            Some("custom-nl")
        );
        let healthy = Sample {
            endpoint: "de-healthy".into(),
            latency_ms: Some(1800),
            speed_mbps: Some(5.0),
            ..de
        };
        assert_eq!(
            initial_target(&[ru.clone(), nl, healthy.clone()], &p, NOW).as_deref(),
            Some("de-healthy")
        );
        assert_eq!(initial_target(&[ru], &p, NOW), None);
    }
    #[test]
    fn guarded_service_probe_waits_for_country_admission_even_on_private_canary() {
        let mut p = policy(true);
        p.allow_system = true;
        p.egress_guard = Some(
            serde_json::from_value(json!({"denyCountries":["RU"],"unknown":"block"})).unwrap(),
        );
        let mut row = sample("bez-system", 100, Some(20.0));
        assert!(!service_probe_admitted(&row, &p, false, NOW));
        row.egress_ip = Some("8.8.8.8".parse().unwrap());
        row.egress_country = Some("RU".into());
        row.egress_checked_at_unix_ms = Some(NOW);
        assert!(!service_probe_admitted(&row, &p, false, NOW));
        assert!(!service_probe_admitted(&row, &p, true, NOW));
        row.egress_country = Some("NL".into());
        assert!(service_probe_admitted(&row, &p, false, NOW));
        row.endpoint = "us-hysteria2".into();
        row.egress_country = Some("RU".into());
        assert!(!service_probe_admitted(&row, &p, false, NOW));
        p.egress_guard = None;
        row.endpoint = "bez-system".into();
        row.egress_ip = None;
        row.egress_country = None;
        row.egress_checked_at_unix_ms = None;
        assert!(!service_probe_admitted(&row, &p, false, NOW));
        assert!(service_probe_admitted(&row, &p, true, NOW));
    }
    #[test]
    fn system_route_requires_opt_in_and_verified_egress_before_adoption() {
        let mut p = policy(true);
        p.allow_system = true;
        let mut system = sample("bez-system", 100, Some(20.0));
        assert_eq!(initial_target(&[system.clone()], &p, NOW), None);
        system.egress_ip = Some("8.8.8.8".parse().unwrap());
        system.egress_country = Some("NL".into());
        system.egress_checked_at_unix_ms = Some(NOW);
        assert_eq!(
            initial_target(&[system.clone()], &p, NOW).as_deref(),
            Some("bez-system")
        );
        p.allow_system = false;
        assert_eq!(initial_target(&[system.clone()], &p, NOW), None);
        p.allow_system = true;
        p.egress_guard = Some(
            serde_json::from_value(json!({"denyCountries":["RU"],"unknown":"block"})).unwrap(),
        );
        system.egress_country = Some("RU".into());
        assert_eq!(initial_target(&[system.clone()], &p, NOW), None);
        system.egress_country = Some("NL".into());
        system.egress_ip = Some("192.168.1.1".parse().unwrap());
        assert_eq!(initial_target(&[system.clone()], &p, NOW), None);
        system.egress_ip = Some("8.8.8.8".parse().unwrap());
        system.egress_checked_at_unix_ms = Some(NOW.saturating_sub(EGRESS_MAX_AGE_MS + 1));
        assert_eq!(initial_target(&[system.clone()], &p, NOW), None);
        system.egress_checked_at_unix_ms = Some(NOW);
        let us = Sample {
            endpoint: "us-hysteria2".into(),
            egress_ip: Some("1.1.1.1".parse().unwrap()),
            egress_country: Some("US".into()),
            ..system.clone()
        };
        assert_eq!(proposed_target("bez-system", &[system, us], &p, NOW), None);
    }
    #[test]
    fn sticky_keeps_healthy_foreign_exit_without_us_failback_or_score_churn() {
        let samples = [
            sample("de-hysteria2", 1800, Some(5.5)),
            sample("us-hysteria2", 100, Some(50.0)),
        ];
        assert_eq!(
            proposed_target("de-hysteria2", &samples, &policy(true), NOW),
            None
        );
        assert_eq!(
            initial_target(&samples, &policy(true), NOW).as_deref(),
            Some("us-hysteria2")
        );
        assert_eq!(
            proposed_target("de-hysteria2", &samples, &policy(false), NOW).as_deref(),
            Some("us-hysteria2")
        );
    }
    #[test]
    fn sticky_accepts_quality_boundaries_and_switches_only_beyond_them() {
        let p = policy(true);
        assert_eq!(
            quality(&sample("us-hysteria2", 2000, Some(5.0)), &p),
            Quality::Pass
        );
        assert_eq!(
            quality(&sample("us-hysteria2", 2001, Some(5.0)), &p),
            Quality::Fail
        );
        assert_eq!(
            quality(&sample("us-hysteria2", 2000, Some(4.99)), &p),
            Quality::Fail
        );
        let samples = [
            sample("us-hysteria2", 2001, Some(5.0)),
            sample("de-hysteria2", 100, Some(10.0)),
        ];
        assert_eq!(
            proposed_target("us-hysteria2", &samples, &p, NOW).as_deref(),
            Some("de-hysteria2")
        );
    }
    #[test]
    fn sticky_does_not_interpret_missing_throughput_as_failure() {
        let samples = [
            sample("de-hysteria2", 1500, None),
            sample("us-hysteria2", 100, Some(50.0)),
        ];
        assert_eq!(quality(&samples[0], &policy(true)), Quality::Unknown);
        assert_eq!(
            proposed_target("de-hysteria2", &samples, &policy(true), NOW),
            None
        );
    }
    #[test]
    fn configured_country_guard_rejects_unobserved_candidate_even_with_us_tag() {
        let group = json!({"id":"claude","name":"Claude","domains":["claude.ai"],"country":"us","strategy":"leastping","selection":{"mode":"sticky","affinity":"egress-ip"},"egressGuard":{"denyCountries":["RU"],"unknown":"block"}});
        let p = group_policy(
            &json!({"sites":{"groups":[group]}}),
            "bez-user-claude",
            "auto",
        )
        .unwrap();
        assert_eq!(
            initial_target(&[sample("us-hysteria2", 100, Some(20.0))], &p, NOW),
            None
        );
    }
    #[test]
    fn claude_has_an_independent_configurable_service_probe() {
        let group = json!({"id":"docs","name":"Docs","domains":["claude.ai"],"country":"auto","strategy":"leastping","check":"claude"});
        let p = group_policy(
            &json!({"sites":{"groups":[group]}}),
            "bez-user-docs",
            "auto",
        )
        .unwrap();
        assert!(p.witness.url.contains("anthropic.com"));
        assert!(p.service.unwrap().url.contains("claude.ai"));
    }
    #[test]
    fn sticky_prefers_fresh_same_ip_transport_before_a_new_us_exit() {
        let p = policy(true);
        let mut current = sample("de-hysteria2", 2500, Some(3.0));
        current.egress_ip = Some("8.8.8.8".parse().unwrap());
        current.egress_country = Some("DE".into());
        current.egress_checked_at_unix_ms = Some(NOW);
        let mut same = sample("de-other", 1500, Some(6.0));
        same.egress_ip = current.egress_ip;
        same.egress_country = Some("DE".into());
        same.egress_checked_at_unix_ms = Some(NOW);
        let mut us = sample("us-hysteria2", 100, Some(50.0));
        us.egress_ip = Some("1.1.1.1".parse().unwrap());
        us.egress_country = Some("US".into());
        us.egress_checked_at_unix_ms = Some(NOW);
        assert_eq!(
            proposed_target(
                &current.endpoint,
                &[current.clone(), same.clone(), us.clone()],
                &p,
                NOW
            )
            .as_deref(),
            Some("de-other")
        );
        same.egress_checked_at_unix_ms = Some(NOW.saturating_sub(EGRESS_MAX_AGE_MS + 1));
        assert_eq!(
            proposed_target(&current.endpoint, &[current.clone(), same, us], &p, NOW).as_deref(),
            Some("us-hysteria2")
        );
    }
    #[test]
    fn sticky_guard_blocks_ru_unknown_and_stale_but_adopts_any_fresh_foreign_exit() {
        let mut p = policy(true);
        p.egress_guard = Some(
            serde_json::from_value(json!({"denyCountries":["RU"],"unknown":"block"})).unwrap(),
        );
        let mut row = sample("us-hysteria2", 100, Some(50.0));
        row.egress_ip = Some("8.8.8.8".parse().unwrap());
        row.egress_checked_at_unix_ms = Some(NOW);
        for code in ["RU", "XX", "ZZ", ""] {
            row.egress_country = Some(code.into());
            assert!(!egress_admitted(&row, &p, NOW), "{code}");
        }
        row.egress_country = Some("NL".into());
        assert!(egress_admitted(&row, &p, NOW));
        let alternative = Sample {
            endpoint: "us-other".into(),
            egress_country: Some("US".into()),
            egress_ip: Some("1.1.1.1".parse().unwrap()),
            ..row.clone()
        };
        assert_eq!(
            proposed_target(&row.endpoint, &[row.clone(), alternative], &p, NOW),
            None
        );
        row.egress_checked_at_unix_ms = Some(NOW.saturating_sub(EGRESS_MAX_AGE_MS + 1));
        assert!(!egress_admitted(&row, &p, NOW));
    }
    #[test]
    fn generic_guard_checks_exit_ip_before_selection_service_probe_and_sticky_reuse() {
        let mut p = policy(true);
        p.country = None;
        p.allow_system = true;
        p.egress_guard = Some(serde_json::from_value(json!({
            "denyCountries": ["JP", "CN"], "denyIps": ["8.8.8.0/24", "2001:4860::/32"], "unknown": "block"
        })).unwrap());
        for endpoint in ["de-hysteria2", "bez-system"] {
            let mut denied = sample(endpoint, 100, Some(50.0));
            denied.egress_ip = Some("8.8.8.8".parse().unwrap());
            denied.egress_country = Some("FI".into());
            denied.egress_checked_at_unix_ms = Some(NOW);
            let mut allowed = denied.clone();
            allowed.endpoint = "fi-allowed".into();
            allowed.egress_ip = Some("1.1.1.1".parse().unwrap());
            assert!(!candidate_admitted(&denied, &p, NOW), "{endpoint}");
            assert!(
                !service_probe_admitted(&denied, &p, false, NOW),
                "{endpoint}"
            );
            assert!(
                !service_probe_admitted(&denied, &p, true, NOW),
                "{endpoint}"
            );
            assert_eq!(
                initial_target(&[denied.clone(), allowed.clone()], &p, NOW).as_deref(),
                Some("fi-allowed")
            );
            assert_eq!(
                proposed_target(endpoint, &[denied.clone(), allowed.clone()], &p, NOW).as_deref(),
                Some("fi-allowed")
            );
            denied.egress_ip = Some("::ffff:8.8.8.8".parse().unwrap());
            assert!(!candidate_admitted(&denied, &p, NOW));
            denied.egress_ip = Some("2001:4860:1234::1".parse().unwrap());
            assert!(!candidate_admitted(&denied, &p, NOW));
            denied.egress_ip = Some("1.1.1.1".parse().unwrap());
            assert!(candidate_admitted(&denied, &p, NOW));
            assert!(service_probe_admitted(&denied, &p, true, NOW));
            denied.egress_country = Some("JP".into());
            assert!(!candidate_admitted(&denied, &p, NOW));
        }
    }
}

mod quality_reason_tests {
    use super::super::*;
    #[test]
    fn failed_quality_without_replacement_never_claims_rules_passed() {
        let reason = round_reason(false, Some(Quality::Fail), false);
        assert!(reason.contains("не соответствует"));
        assert!(reason.contains("замена пока не найдена"));
        assert!(!reason.contains("в пределах"));
        assert!(round_reason(false, Some(Quality::Unknown), false).contains("Недостаточно"));
        assert!(round_reason(false, Some(Quality::Pass), false).contains("в пределах"));
    }
}

mod strategy_tests {
    use super::super::*;
    use serde_json::json;
    const NOW: u64 = 1_800_000_000_000;
    #[test]
    fn healthy_maxspeed_never_substitutes_ping_for_missing_throughput() {
        let policy = group_policy(&json!({}), "bez-de", "auto-maxspeed").unwrap();
        let mut samples = vec![
            Sample {
                endpoint: "de-a".into(),
                reachable: true,
                latency_ms: Some(500),
                ..Default::default()
            },
            Sample {
                endpoint: "de-b".into(),
                reachable: true,
                latency_ms: Some(50),
                ..Default::default()
            },
        ];
        assert_eq!(proposed_target("de-a", &samples, &policy, NOW), None);
        samples[0].speed_mbps = Some(5.0);
        samples[1].speed_mbps = Some(10.0);
        assert_eq!(
            proposed_target("de-a", &samples, &policy, NOW),
            Some("de-b".into())
        );
    }

    #[test]
    fn first_maxspeed_choice_requires_measured_throughput_and_policy_quality() {
        let mut policy = group_policy(&json!({}), "bez-de", "auto-maxspeed").unwrap();
        let mut samples = vec![
            Sample {
                endpoint: "de-a".into(),
                reachable: true,
                latency_ms: Some(50),
                ..Default::default()
            },
            Sample {
                endpoint: "de-b".into(),
                reachable: true,
                latency_ms: Some(100),
                ..Default::default()
            },
        ];
        assert_eq!(initial_target(&samples, &policy, NOW), None);
        samples[0].speed_mbps = Some(5.0);
        samples[1].speed_mbps = Some(10.0);
        assert_eq!(initial_target(&samples, &policy, NOW), Some("de-b".into()));
        policy.min_speed_mbps = Some(12.0);
        assert_eq!(initial_target(&samples, &policy, NOW), None);
        samples[1].speed_mbps = Some(f64::NAN);
        assert_eq!(initial_target(&samples, &policy, NOW), None);
        policy.min_speed_mbps = None;
        samples[0].reachable = false;
        assert_eq!(initial_target(&samples, &policy, NOW), None);
    }

    fn route(endpoint: &str, latency_ms: u32, speed_mbps: Option<f64>) -> Sample {
        Sample {
            endpoint: endpoint.into(),
            reachable: true,
            latency_ms: Some(latency_ms),
            speed_mbps,
            ..Default::default()
        }
    }

    #[test]
    fn balanced_auto_prefers_the_shorter_wait_over_raw_throughput() {
        let policy = group_policy(&json!({}), "bez-de", "auto-balanced").unwrap();
        assert_eq!(policy.strategy, Strategy::Balanced);
        // 900 Mbit/s that answers after 3 s loses to 40 Mbit/s that answers at once.
        let samples = vec![
            route("de-a", 3_000, Some(900.0)),
            route("de-b", 150, Some(40.0)),
        ];
        assert_eq!(initial_target(&samples, &policy, NOW), Some("de-b".into()));
        // With similar latency, throughput decides.
        let samples = vec![
            route("de-a", 300, Some(3.0)),
            route("de-b", 330, Some(60.0)),
        ];
        assert_eq!(initial_target(&samples, &policy, NOW), Some("de-b".into()));
        // A measured latency is enough to start; speed is optional.
        let samples = vec![route("de-a", 400, None), route("de-b", 200, None)];
        assert_eq!(initial_target(&samples, &policy, NOW), Some("de-b".into()));
    }

    #[test]
    fn balanced_auto_switches_only_for_a_clear_saving() {
        let policy = group_policy(&json!({}), "bez-de", "auto-balanced").unwrap();
        let close = vec![
            route("de-a", 300, Some(50.0)),
            route("de-b", 260, Some(55.0)),
        ];
        assert_eq!(proposed_target("de-a", &close, &policy, NOW), None);
        let clear = vec![
            route("de-a", 1_500, Some(50.0)),
            route("de-b", 250, Some(30.0)),
        ];
        assert_eq!(
            proposed_target("de-a", &clear, &policy, NOW),
            Some("de-b".into())
        );
    }

    #[test]
    fn direct_first_is_per_exit_and_needs_a_working_route() {
        for mode in ["auto", "auto-balanced", "auto-maxspeed"] {
            let mut policy = group_policy(&json!({}), "bez-de", mode).unwrap();
            let mut rows = [route("a", 400, Some(5.0)), route("b", 10, Some(500.0))];
            rows[0].path = Some(ExitPath::Direct("one".into()));
            rows[1].path = Some(ExitPath::Relay("one".into()));
            assert_eq!(initial_target(&rows, &policy, NOW).as_deref(), Some("a"));
            assert_eq!(proposed_target("a", &rows, &policy, NOW), None);
            assert_eq!(
                proposed_target("b", &rows, &policy, NOW).as_deref(),
                Some("a")
            );
            policy.sticky = true;
            assert_eq!(proposed_target("b", &rows, &policy, NOW), None);
            policy.sticky = false;
            policy.max_latency_ms = Some(100.0);
            assert_eq!(initial_target(&rows, &policy, NOW).as_deref(), Some("b"));
            policy.max_latency_ms = None;
            rows[0].reachable = false;
            assert_eq!(
                proposed_target("a", &rows, &policy, NOW).as_deref(),
                Some("b")
            );
            rows[0].reachable = true;
            rows[1].path = Some(ExitPath::Relay("two".into()));
            assert_eq!(initial_target(&rows, &policy, NOW).as_deref(), Some("b"));
        }
    }

    #[test]
    fn preferred_countries_never_override_the_observed_guard() {
        let mut policy = group_policy(&json!({}), "default", "auto").unwrap();
        let mut rows = [route("a", 5, None), route("b", 300, None)];
        rows[0].path = Some(ExitPath::Direct("one".into()));
        rows[1].path = Some(ExitPath::Relay("one".into()));
        for (row, code) in rows.iter_mut().zip(["FI", "DE"]) {
            row.egress_ip = Some("8.8.8.8".parse().unwrap());
            row.egress_checked_at_unix_ms = Some(NOW);
            row.egress_country = Some(code.into());
        }
        policy.country = Some(country::ExitCountry::De);
        assert_eq!(initial_target(&rows, &policy, NOW).as_deref(), Some("b"));
        assert_eq!(proposed_target("b", &rows, &policy, NOW), None);
        policy.preferred_countries = Some(BTreeSet::from([
            country::ExitCountry::De,
            country::ExitCountry::Fi,
        ]));
        policy.egress_guard = Some(
            serde_json::from_value(json!({"denyCountries":["FI"],"unknown":"block"})).unwrap(),
        );
        assert!(preferred_sample(&rows[0], &policy, NOW));
        assert_eq!(initial_target(&rows, &policy, NOW).as_deref(), Some("b"));
        assert_eq!(proposed_target("b", &rows, &policy, NOW), None);
        assert_eq!(
            proposed_target("a", &rows, &policy, NOW).as_deref(),
            Some("b")
        );
    }

    const PROGRAM: &str = "reserve-socks-1080";

    // Protects: another program carries the traffic only while no ordinary
    // server works, however fast it is.
    #[test]
    fn the_reserve_is_taken_only_when_nothing_else_works() {
        for mode in ["auto", "auto-maxspeed", "auto-balanced"] {
            let policy = group_policy(&json!({}), "bez-de", mode).unwrap();
            let mut samples = vec![route("de-a", 900, Some(1.0)), route(PROGRAM, 5, None)];
            assert_eq!(initial_target(&samples, &policy, NOW), Some("de-a".into()));
            assert_eq!(proposed_target("de-a", &samples, &policy, NOW), None);
            // The speed is still unknown, but the server answers.
            samples[0].speed_mbps = None;
            assert_ne!(initial_target(&samples, &policy, NOW), Some(PROGRAM.into()));
            samples[0].reachable = false;
            assert_eq!(initial_target(&samples, &policy, NOW), Some(PROGRAM.into()));
            assert_eq!(
                proposed_target("de-a", &samples, &policy, NOW),
                Some(PROGRAM.into())
            );
        }
    }

    // Protects: the traffic returns as soon as a server works again, and does
    // not wander while none does.
    #[test]
    fn the_reserve_gives_way_to_the_first_working_server() {
        let policy = group_policy(&json!({}), "bez-de", "auto-balanced").unwrap();
        let mut samples = vec![route(PROGRAM, 5, None), route("de-a", 2_000, None)];
        assert_eq!(
            proposed_target(PROGRAM, &samples, &policy, NOW),
            Some("de-a".into())
        );
        samples[1].reachable = false;
        assert_eq!(proposed_target(PROGRAM, &samples, &policy, NOW), None);
        assert_eq!(country::known_exit_country(PROGRAM), None);
    }
}
