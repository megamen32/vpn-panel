use super::*;
use crate::policy::smart_dns::{plan_smart_dns_route, RouteTarget, RuleMatch, SmartDnsRule};
use serde_json::json;

const STANDALONE: DnsListener = DnsListener::ClientStandalone {
    bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
};

const LISTENERS: [DnsListener; 6] = [
    STANDALONE,
    DnsListener::Local,
    DnsListener::Lan,
    DnsListener::Public,
    DnsListener::Gateway,
    DnsListener::Recovery,
];

fn fixture() -> SmartDnsPolicy {
    use DnsScope::*;
    use RouteTarget::*;
    use RuleMatch::*;
    let rows = [
        ("reviewed", "reviewed.example", Suffix, Vusa, ExternalDns),
        ("tie-loses", "reviewed.example", Suffix, Direct, ExternalDns),
        (
            "external-exact",
            "direct.reviewed.example",
            Exact,
            Direct,
            ExternalDns,
        ),
        (
            "internal-exact",
            "leaf.reviewed.example",
            Exact,
            Direct,
            InternalDns,
        ),
        ("lan-only", "lan.example", Suffix, Vpn2, InternalDns),
        ("openai-us:test", "compat.example", Exact, Vusa, InternalDns),
        ("vpn-only", "vpn.example", Exact, Vpn2, Vpn),
    ];
    SmartDnsPolicy {
        rules: rows
            .into_iter()
            .map(|(id, text, match_kind, target, condition)| SmartDnsRule {
                id: id.into(),
                text: text.into(),
                match_kind,
                through: vec![target],
                conditions: vec![condition],
            })
            .collect(),
        updated_at: None,
    }
}

#[test]
fn desktop_is_not_local_lan_gateway_recovery_or_public_policy() {
    use ResolvedRoute::{Direct, Proxy};
    let policy = fixture();
    let desktop = ListenerPolicy::bind(
        STANDALONE,
        ListenerRuleScope::Desktop,
        false,
        DnsPolicyInput::Startup(&policy),
    )
    .unwrap();

    for (name, desktop_route, local_route, public_route) in [
        ("reviewed.example", Proxy, Direct, Proxy),
        ("LEAF.reviewed.example.", Proxy, Direct, Proxy),
        ("direct.reviewed.example", Direct, Direct, Direct),
        ("notreviewed.example", Direct, Direct, Direct),
        ("lan.example", Direct, Proxy, Direct),
        ("compat.example", Direct, Proxy, Proxy),
        ("vpn.example", Direct, Direct, Direct),
        ("unmatched.example", Direct, Direct, Direct),
    ] {
        assert_eq!(desktop.route(name).unwrap(), desktop_route, "{name}");
        let legacy = plan_smart_dns_route(name, &policy).unwrap();
        assert_eq!(legacy.local_route, local_route, "{name}");
        assert_eq!(legacy.public_route, public_route, "{name}");
        for listener in LISTENERS {
            let bound = ListenerPolicy::bind(
                listener,
                ListenerRuleScope::default(),
                false,
                DnsPolicyInput::Startup(&policy),
            )
            .unwrap();
            let expected = if listener == DnsListener::Public {
                public_route
            } else {
                local_route
            };
            assert_eq!(bound.route(name).unwrap(), expected, "{listener:?}: {name}");
        }
    }
}

#[test]
fn desktop_requires_explicit_scope_and_client_owned_loopback() {
    for (value, scope) in [
        (json!("local"), ListenerRuleScope::Local),
        (json!("desktop"), ListenerRuleScope::Desktop),
    ] {
        assert_eq!(
            serde_json::from_value::<ListenerRuleScope>(value).unwrap(),
            scope
        );
    }
    for value in [
        json!("public"),
        json!(""),
        json!("Desktop"),
        json!(null),
        json!(true),
    ] {
        assert!(
            serde_json::from_value::<ListenerRuleScope>(value.clone()).is_err(),
            "{value}"
        );
    }
    let policy = fixture();
    for (listener, valid) in LISTENERS
        .into_iter()
        .map(|listener| (listener, listener == STANDALONE))
        .chain(
            [
                ("::1", true),
                ("0.0.0.0", false),
                ("::", false),
                ("192.0.2.34", false),
                ("203.0.113.1", false),
                ("::ffff:127.0.0.1", false),
            ]
            .map(|(ip, valid)| {
                (
                    DnsListener::ClientStandalone {
                        bind: ip.parse().unwrap(),
                    },
                    valid,
                )
            }),
        )
    {
        let result = ListenerPolicy::bind(
            listener,
            ListenerRuleScope::Desktop,
            false,
            DnsPolicyInput::Startup(&policy),
        );
        assert_eq!(
            result.err(),
            (!valid).then_some(ListenerPolicyError::DesktopRequiresClientLoopback),
            "{listener:?}",
        );
    }
}

#[test]
fn desktop_rejects_live_and_restored_gateway_sync_and_all_policy_reloads() {
    use DnsPolicyInput::*;
    use ListenerRuleScope::*;
    let policy = fixture();
    let replacement = SmartDnsPolicy {
        rules: vec![],
        updated_at: None,
    };
    for (sync_enabled, input, accepted) in [
        (false, Startup(&policy), true),
        (true, Startup(&policy), false),
        (false, GatewaySync(&replacement), false),
        (true, GatewaySync(&replacement), false),
        (false, RestoredGatewaySync(&replacement), false),
        (true, RestoredGatewaySync(&replacement), false),
    ] {
        let result = ListenerPolicy::bind(STANDALONE, Desktop, sync_enabled, input);
        assert_eq!(
            result.err(),
            (!accepted).then_some(ListenerPolicyError::DesktopRequiresStartupPolicy)
        );
    }

    let desktop = || ListenerPolicy::bind(STANDALONE, Desktop, false, Startup(&policy)).unwrap();
    let next_desktop =
        ListenerPolicy::bind(STANDALONE, Desktop, false, Startup(&replacement)).unwrap();
    assert_eq!(
        desktop().reload(next_desktop).unwrap_err(),
        ListenerPolicyError::DesktopRequiresRestart
    );

    for listener in LISTENERS {
        let current = ListenerPolicy::bind(listener, Local, true, Startup(&policy)).unwrap();
        assert_eq!(
            current.reload(desktop()).unwrap_err(),
            ListenerPolicyError::DesktopRequiresRestart
        );
        for input in [
            Startup(&replacement),
            GatewaySync(&replacement),
            RestoredGatewaySync(&replacement),
        ] {
            let candidate = || ListenerPolicy::bind(listener, Local, true, input).unwrap();
            let running = desktop();
            assert_eq!(
                running.reload(candidate()).unwrap_err(),
                ListenerPolicyError::DesktopRequiresRestart
            );
            assert_eq!(
                running.route("reviewed.example").unwrap(),
                ResolvedRoute::Proxy
            );
            assert_eq!(
                current
                    .reload(candidate())
                    .unwrap()
                    .route("lan.example")
                    .unwrap(),
                ResolvedRoute::Direct
            );
        }
    }
}
