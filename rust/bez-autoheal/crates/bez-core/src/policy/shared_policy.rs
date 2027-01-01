//! What a person's computer hands to those who follow them.
//! Pure decisions only: which rules may leave the computer and when.
use super::follow::AuthorId;
use super::site_rules::{SiteCountry, SiteGroup, SiteGroupStrategy, SiteHost, SitePolicy};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Names that exist only inside somebody's own network.
const INSIDE: [&str; 6] = [
    ".arpa",
    ".corp",
    ".home",
    ".internal",
    ".intranet",
    ".ts.net",
];
/// The countries every installed client understands in a recommendation.
const COUNTRIES: [&str; 4] = ["auto", "us", "de", "fi"];

/// ISO 3166-1. Clients before 1.6.0 refuse the whole document when it names
/// allowed countries, so "only these" travels as "none of the others".
pub const ISO_COUNTRY_CODES: &str = "\
    AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN \
    BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ \
    DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL \
    GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM \
    JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME \
    MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP \
    NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD \
    SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO \
    TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW";

fn all_but(allowed: &[String], denied: &[String]) -> Vec<String> {
    ISO_COUNTRY_CODES
        .split_whitespace()
        .filter(|code| {
            let is = |list: &[String]| list.iter().any(|item| item == code);
            !is(allowed) || is(denied)
        })
        .map(str::to_owned)
        .collect()
}

/// The person's choice and the outcome of the last sending.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Sharing {
    /// The ID of this account, once the panel has told it.
    pub id: Option<AuthorId>,
    /// The panel gives the rules of this account out now. Another computer of
    /// the same person may be the one that sends them.
    pub active: bool,
    pub enabled: bool,
    /// The name that followers see.
    pub name: Option<String>,
    pub private_sites: BTreeSet<String>,
    pub private_groups: BTreeSet<String>,
    /// Digest of the rules the panel accepted last from this computer.
    pub sent: Option<String>,
    pub sent_at_ms: Option<u64>,
    pub error: Option<String>,
}

fn inside(host: &SiteHost) -> bool {
    INSIDE.iter().any(|suffix| host.as_str().ends_with(suffix))
}

fn outgoing_group(group: &SiteGroup, public: impl Fn(&SiteHost) -> bool) -> SiteGroup {
    let mut group = group.clone();
    group.domains.retain(|host| public(host));
    // Keep the published format readable by installed single-country clients.
    if let Some(countries) = group.preferred_countries.take() {
        let legacy = countries
            .iter()
            .find(|code| code.as_str() == group.country.as_str())
            .or_else(|| countries.first());
        group.country = legacy
            .and_then(|code| SiteCountry::parse(code.as_str()).ok())
            .unwrap_or_else(SiteCountry::auto);
    }
    if !COUNTRIES.contains(&group.country.as_str()) {
        group.country = SiteCountry::auto();
    }
    if group.strategy == SiteGroupStrategy::Balanced {
        group.strategy = SiteGroupStrategy::LeastPing;
    }
    // Leaving without a VPN was allowed for this person's own network only.
    if let Some(selection) = group.selection.as_mut() {
        selection.allow_system = false;
        // Clients up to 1.5.2 refuse a whole policy with a field they do not know.
        selection.switch_gain_percent = None;
    }
    // Addresses describe this person's servers; the countries are for everybody.
    if let Some(guard) = group.egress_guard.as_mut() {
        guard.deny_ips.clear();
        if !guard.allow_countries.is_empty() {
            guard.deny_countries = all_but(&guard.allow_countries, &guard.deny_countries);
            guard.allow_countries.clear();
        }
    }
    group
}

/// The rules that leave the computer: without the ones marked private, without
/// names of home networks and without permissions meant for this person alone.
pub fn outgoing(policy: &SitePolicy, sharing: &Sharing) -> SitePolicy {
    let public = |host: &SiteHost| !inside(host) && !sharing.private_sites.contains(host.as_str());
    SitePolicy {
        sites: policy
            .sites
            .iter()
            .filter(|(host, _)| public(host))
            .map(|(host, route)| (host.clone(), *route))
            .collect(),
        groups: policy
            .groups
            .iter()
            .filter(|group| !sharing.private_groups.contains(&group.id))
            .map(|group| outgoing_group(group, public))
            .filter(|group| !group.domains.is_empty())
            .collect(),
    }
}

/// What this computer owes to the panel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Nothing,
    Send,
    Withdraw,
}
/// Send when the rules changed here or the panel has none. Comparing with the
/// last sending, not with what the panel gives out, keeps two computers of one
/// person from overwriting each other for ever. For the same reason only the
/// computer that has sent takes the rules back.
pub fn step(sharing: &Sharing, digest: &str) -> Step {
    let sent = sharing.sent.as_deref();
    match (sharing.enabled, sent) {
        (true, _) if sharing.id.is_none() => Step::Nothing,
        (true, sent) if !sharing.active || sent != Some(digest) => Step::Send,
        (false, Some(_)) => Step::Withdraw,
        _ => Step::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy() -> SitePolicy {
        serde_json::from_value(json!({
            "sites":{"example.org":"direct","bank.example":"direct","nas.tail1234.ts.net":"direct","pi.home.arpa":"direct"},
            "groups":[
                {"id":"work","name":"Work","domains":["claude.ai","box.internal"],"country":"us","strategy":"balanced",
                 "selection":{"mode":"sticky","affinity":"egress-ip","allowSystem":true},
                 "egressGuard":{"denyCountries":["RU"],"denyIps":["192.0.2.1"],"unknown":"block"}},
                {"id":"home","name":"Home","domains":["cam.home.arpa"],"country":"auto","strategy":"leastping"},
                {"id":"mine","name":"Mine","domains":["mine.example"],"country":"nl","strategy":"maxspeed"}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn home_names_and_own_permissions_stay_on_the_computer() {
        let sent = serde_json::to_value(outgoing(&policy(), &Sharing::default())).unwrap();
        assert_eq!(
            sent["sites"],
            json!({"example.org":"direct","bank.example":"direct"})
        );
        assert_eq!(sent["groups"].as_array().unwrap().len(), 2);
        let work = &sent["groups"][0];
        assert_eq!(work["domains"], json!(["claude.ai"]));
        assert_eq!(work["country"], "us");
        assert_eq!(work["strategy"], "leastping");
        assert_eq!(work["selection"]["allowSystem"], false);
        assert_eq!(
            work["egressGuard"],
            json!({"denyCountries":["RU"],"unknown":"block"})
        );
        assert_eq!(sent["groups"][1]["country"], "auto");
    }

    #[test]
    fn a_strict_country_stays_strict_for_clients_that_know_only_bans() {
        let strict: SitePolicy = serde_json::from_value(json!({"sites":{},"groups":[
            {"id":"only-us","name":"Только США","domains":["a.example"],"country":"us","strategy":"leastping",
             "egressGuard":{"allowCountries":["US"],"denyCountries":[],"unknown":"block"}}]}))
        .unwrap();
        let sent = outgoing(&strict, &Sharing::default());
        crate::policy::site_rules::validate_site_policy(&sent).unwrap();
        let guard = sent.groups[0].egress_guard.as_ref().unwrap();
        assert!(guard.allow_countries.is_empty());
        assert_eq!(guard.deny_countries.len(), 248);
        assert!(!guard.deny_countries.contains(&"US".to_owned()));
        assert!(guard.deny_countries.contains(&"RU".to_owned()));
    }

    #[test]
    fn private_marks_remove_a_site_everywhere_and_a_whole_group() {
        let sharing = Sharing {
            private_sites: ["bank.example".into(), "claude.ai".into()].into(),
            private_groups: ["mine".into()].into(),
            ..Sharing::default()
        };
        let sent = serde_json::to_value(outgoing(&policy(), &sharing)).unwrap();
        assert_eq!(sent, json!({"sites":{"example.org":"direct"},"groups":[]}));
    }

    #[test]
    fn a_computer_sends_its_changes_and_takes_back_only_its_own() {
        let on = Sharing {
            id: AuthorId::read("K7QM-4TXD-9R2H"),
            active: true,
            enabled: true,
            sent: Some("a".into()),
            ..Sharing::default()
        };
        let step_of = |change: &dyn Fn(&mut Sharing), digest: &str| {
            let mut sharing = on.clone();
            change(&mut sharing);
            step(&sharing, digest)
        };
        assert_eq!(step_of(&|_| (), "a"), Step::Nothing);
        assert_eq!(step_of(&|_| (), "b"), Step::Send);
        assert_eq!(step_of(&|s| s.active = false, "a"), Step::Send);
        assert_eq!(step_of(&|s| s.sent = None, "a"), Step::Send);
        assert_eq!(step_of(&|s| s.id = None, "b"), Step::Nothing);
        assert_eq!(step_of(&|s| s.enabled = false, "a"), Step::Withdraw);
        let another = |s: &mut Sharing| (s.enabled, s.sent) = (false, None);
        assert_eq!(step_of(&another, "b"), Step::Nothing);
    }
}
