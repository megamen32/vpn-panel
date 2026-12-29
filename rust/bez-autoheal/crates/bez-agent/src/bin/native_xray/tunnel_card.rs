//! Linux: leads packets and names into the card that Xray has made, and back.
//! What exactly is said to `ip` is decided in `tunnel_routes`; here it is said.
use super::{answer_of, call, tool, Result, RESOLVED};
use bez_core::policy::full_tunnel::{Request, CARD};
use bez_core::policy::tunnel_routes::{self as routes, Family, CARD_RESOLVER, RULES};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;

fn say(family: Family, lines: &[String]) -> Result<()> {
    call(
        "ip",
        &[family.flag(), "-batch", "-"],
        &(lines.join("\n") + "\n"),
    )
}
/// The card is there: brings it up and leads the packets of programs into it.
pub(super) fn lead_in(request: &Request, resolvers: &BTreeSet<IpAddr>, ipv6: bool) -> Result<()> {
    lead_out(ipv6);
    routes::families(ipv6)
        .try_for_each(|family| say(family, &routes::lead_in(request, resolvers, family)))?;
    hand_over_names();
    Ok(())
}
/// Tells systemd-resolved that every name is asked behind the card. Whether it
/// has understood is looked at afterwards, see `names`. It forgets by itself
/// when the card goes away.
fn hand_over_names() {
    let Ok(program) = tool("resolvectl") else {
        return;
    };
    if !Path::new(RESOLVED).is_dir() {
        return;
    }
    for words in [
        ["domain", CARD, "~."],
        ["default-route", CARD, "true"],
        ["dns", CARD, CARD_RESOLVER],
    ] {
        let _ = answer_of(&program, &words);
    }
}
/// Pure: which rules of `ip rule` are ours, as orders to remove them.
fn removals(listing: &str) -> Vec<String> {
    listing
        .lines()
        .filter_map(|line| line.split_once(':')?.0.trim().parse::<u32>().ok())
        .filter(|number| RULES.contains(number))
        .map(|number| format!("rule del pref {number}"))
        .collect()
}
/// Nothing leads into the card any more, whoever has left it there.
pub(super) fn lead_out(ipv6: bool) {
    let Ok(program) = tool("ip") else {
        return;
    };
    for family in routes::families(ipv6) {
        let listing = answer_of(&program, &[family.flag(), "rule", "show"]).unwrap_or_default();
        let _ = say(family, &removals(&listing));
        for line in routes::forget_routes() {
            // A table that never was is no trouble.
            let _ = say(family, &[line]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: the rules of the system and of the kill switch stay.
    #[test]
    fn only_our_own_rules_are_removed() {
        let listing = "0:\tfrom all lookup local\n9001:\tfrom all lookup main\n\
            9001:\tfrom all to 10.0.0.1 prohibit\n9102:\tfrom all unreachable\n\
            32766:\tfrom all lookup main\n";
        assert_eq!(
            removals(listing),
            ["rule del pref 9001", "rule del pref 9001"]
        );
    }
}
