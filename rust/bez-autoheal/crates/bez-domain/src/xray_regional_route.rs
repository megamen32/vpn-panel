use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RegionalFacts {
    pub us_tcp_socks: bool,
    pub proxy5: bool,
    pub smart_aivpn: bool,
    pub smart_us_udp: bool,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum SmartUsTcpOverride {
    None,
    Proxy5,
    SmartAivpn,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegionalRoutePlan {
    full_us_split: bool,
    smart_us_split: bool,
    smart_us_tcp_override: SmartUsTcpOverride,
    smart_de_override: bool,
    smart_us_udp_override: bool,
}

/// The renderer owns transport config and tag assignment; only precedence is decided here.
pub fn plan_regional_routes(facts: &RegionalFacts) -> RegionalRoutePlan {
    RegionalRoutePlan {
        full_us_split: facts.us_tcp_socks,
        smart_us_split: facts.us_tcp_socks || facts.proxy5,
        smart_us_tcp_override: match (facts.proxy5, facts.smart_aivpn) {
            (true, _) => SmartUsTcpOverride::Proxy5,
            (false, true) => SmartUsTcpOverride::SmartAivpn,
            (false, false) => SmartUsTcpOverride::None,
        },
        smart_de_override: facts.smart_aivpn,
        smart_us_udp_override: facts.smart_aivpn && facts.smart_us_udp,
    }
}

#[cfg(test)]
mod tests {
    use super::{plan_regional_routes, RegionalFacts, SmartUsTcpOverride};

    #[test]
    fn proxy5_precedes_smart_aivpn_for_tcp_without_stealing_udp() {
        let plan = plan_regional_routes(&RegionalFacts {
            us_tcp_socks: true,
            proxy5: true,
            smart_aivpn: true,
            smart_us_udp: true,
        });
        assert_eq!(plan.smart_us_tcp_override, SmartUsTcpOverride::Proxy5);
        assert!(plan.full_us_split && plan.smart_us_split && plan.smart_us_udp_override);
    }

    #[test]
    fn only_smart_us_splits_for_standalone_proxy5() {
        let plan = plan_regional_routes(&RegionalFacts {
            us_tcp_socks: false,
            proxy5: true,
            smart_aivpn: false,
            smart_us_udp: true,
        });
        assert!(!plan.full_us_split && plan.smart_us_split && !plan.smart_us_udp_override);
        assert!(!plan.smart_de_override);
    }
}
