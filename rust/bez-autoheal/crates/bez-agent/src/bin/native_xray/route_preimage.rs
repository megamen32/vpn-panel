#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_route_preimage_checks_darwin_abbreviations_and_not_default_coverage() {
        let routes = "Routing tables\n\nInternet:\nDestination Gateway Flags Netif Expire\ndefault 192.0.2.1 UGScg en0\n198.18/15 link#9 UC en5\n169.254 link#5 UCS en0\n203.0.113.11 127.0.0.1 UGHS lo0\n";
        assert!(require_absent(routes, ["198.18.254.249/32"]).is_ok());
        assert!(require_absent(routes, ["198.18.0.0/15"]).is_err());
        assert!(require_absent(routes, ["169.254.0.0/16"]).is_err());
        assert!(require_absent(routes, ["203.0.113.11/32"]).is_err());
        assert!(require_absent("partial result", ["198.18.254.249/32"]).is_err());
        assert!(require_absent(
            "Destination Gateway Flags Netif\n198.18.254.249\n",
            ["198.18.254.249/32"]
        )
        .is_err());
    }
}

fn canonical_destination(value: &str) -> Option<(u32, u8)> {
    if value == "default" {
        return Some((0, 0));
    }
    let (address, prefix) = value
        .split_once('/')
        .map_or((value, None), |(address, prefix)| {
            (address, Some(prefix.parse::<u8>().unwrap_or(u8::MAX)))
        });
    let mut octets = [0; 4];
    let parts: Vec<_> = address.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    // Darwin netstat omits the slash for byte-aligned network destinations.
    let prefix = prefix.unwrap_or(parts.len() as u8 * 8);
    if prefix > 32 {
        return None;
    }
    for (out, part) in octets.iter_mut().zip(parts) {
        *out = part.parse::<u8>().ok()?;
    }
    let address = u32::from_be_bytes(octets);
    let canonical = if prefix == 0 {
        0
    } else {
        address & (u32::MAX << (32 - prefix))
    };
    (canonical == address).then_some((canonical, prefix))
}

pub fn require_absent<'a>(
    table: &str,
    intended: impl IntoIterator<Item = &'a str>,
) -> Result<(), String> {
    let intended: Vec<_> = intended.into_iter().collect();
    if absent_count(table, intended.iter().copied())? != intended.len() {
        return Err("intended native IPv4 route already exists".into());
    }
    Ok(())
}

fn parsed_routes(table: &str) -> Result<std::collections::BTreeMap<(u32, u8), Vec<&str>>, String> {
    let mut rows = table.lines();
    if !rows.any(|row| {
        row.split_whitespace()
            .take(4)
            .eq(["Destination", "Gateway", "Flags", "Netif"])
    }) {
        return Err("native IPv4 route table header is missing".into());
    }
    let mut existing = std::collections::BTreeMap::new();
    for row in rows.filter(|line| !line.trim().is_empty()) {
        let parts: Vec<_> = row.split_whitespace().take(4).collect();
        if parts.len() != 4 {
            return Err("native IPv4 route row is incomplete".into());
        }
        let destination = canonical_destination(parts[0])
            .ok_or("native IPv4 route destination is unrecognized")?;
        existing
            .entry(destination)
            .or_insert_with(Vec::new)
            .push(parts[3]);
    }
    Ok(existing)
}
pub fn absent_count<'a>(
    table: &str,
    intended: impl IntoIterator<Item = &'a str>,
) -> Result<usize, String> {
    use std::collections::BTreeSet;
    let existing = parsed_routes(table)?;
    let mut scoped = BTreeSet::new();
    let mut absent = 0;
    for value in intended {
        let route = canonical_destination(value).ok_or("intended native IPv4 route is invalid")?;
        if !scoped.insert(route) {
            return Err("duplicate intended native IPv4 route".into());
        }
        if !existing.contains_key(&route) {
            absent += 1;
        }
    }
    Ok(absent)
}

#[test]
fn retained_attempt_must_be_same_owner_and_exact_old_prefixes_absent() {
    let absent = "Destination Gateway Flags Netif\ndefault 192.0.2.1 UGScg en0\n";
    let occupied = format!("{absent}198.18.254.249 127.0.0.1 UGHS lo0\n");
    let stored = absent_preimage(501, "utun12", &["198.18.254.249/32".to_string()]).unwrap();
    assert!(check_retained_preimage(&stored, 501, absent).is_ok());
    assert!(check_retained_preimage(&stored, 502, absent).is_err());
    assert!(check_retained_preimage(&stored, 501, &occupied).is_err());
    assert!(check_retained_preimage(&stored.replace("utun12", "lo0"), 501, absent).is_err());
    assert!(check_retained_preimage(&format!("{stored}198.18.254.249/32\n"), 501, absent).is_err());
}

pub fn all_scoped_routes_owned<'a>(
    table: &str,
    intended: impl IntoIterator<Item = &'a str>,
    interface: &str,
) -> Result<bool, String> {
    if !valid_tun(interface) {
        return Ok(false);
    }
    let existing = parsed_routes(table)?;
    let mut count = 0;
    for value in intended {
        let route = canonical_destination(value).ok_or("invalid guarded route scope")?;
        let Some([owner]) = existing.get(&route).map(Vec::as_slice) else {
            return Ok(false);
        };
        if *owner != interface {
            return Ok(false);
        }
        count += 1;
    }
    Ok(count > 0)
}

fn valid_tun(name: &str) -> bool {
    name.strip_prefix("utun").is_some_and(|suffix| {
        !suffix.is_empty() && suffix.len() <= 6 && suffix.bytes().all(|b| b.is_ascii_digit())
    })
}

pub fn absent_preimage(uid: u32, interface: &str, intended: &[String]) -> Result<String, String> {
    let unique = intended.iter().collect::<std::collections::BTreeSet<_>>();
    if uid == 0
        || !valid_tun(interface)
        || intended.is_empty()
        || intended.len() > 4096
        || unique.len() != intended.len()
        || intended
            .iter()
            .any(|route| !route.contains('/') || canonical_destination(route).is_none())
    {
        return Err("invalid native route preimage identity".into());
    }
    let record = format!(
        "bez.native-xray.absent-route-preimage.v1\n{uid}\n{interface}\n{}\n",
        intended.join("\n")
    );
    if record.len() > 65536 {
        return Err("native route preimage exceeds its bound".into());
    }
    Ok(record)
}

pub fn check_retained_preimage(data: &str, uid: u32, table: &str) -> Result<(), String> {
    if data.len() > 65536 || !data.ends_with('\n') {
        return Err("invalid native route preimage record length".into());
    }
    let mut fields = data.lines();
    if fields.next() != Some("bez.native-xray.absent-route-preimage.v1")
        || fields.next().and_then(|field| field.parse::<u32>().ok()) != Some(uid)
    {
        return Err("native route preimage has different schema or installing owner".into());
    }
    let interface = fields
        .next()
        .ok_or("native route preimage has no interface")?;
    let intended: Vec<_> = fields.map(str::to_owned).collect();
    if absent_preimage(uid, interface, &intended)? != data {
        return Err("noncanonical native route preimage".into());
    }
    require_absent(table, intended.iter().map(String::as_str))
}

#[test]
fn counts_only_exact_owned_prefixes_and_refuses_ambiguous_evidence() {
    let table =
        "Destination Gateway Flags Netif\ndefault 192.0.2.1 UGScg en0\n198.18/15 link#9 UC en5\n";
    assert_eq!(
        absent_count(table, ["198.18.254.249/32", "198.18.0.0/15"]),
        Ok(1)
    );
    assert!(absent_count(table, ["198.18.254.249/32", "198.18.254.249/32"]).is_err());
    assert!(absent_count("truncated", ["198.18.254.249/32"]).is_err());
}

#[test]
fn off_proof_refuses_wrong_interface_and_present_route() {
    let absent = "Destination Gateway Flags Netif\ndefault 192.0.2.1 UGScg en0\n";
    let present = format!("{absent}198.18.254.249 127.0.0.1 UGHS lo0\n");
    let r = absent_preimage(501, "utun4", &["198.18.254.249/32".into()]).unwrap();
    assert!(check_owned_off_preimage(&r, 501, "utun4", absent).is_ok());
    assert!(check_owned_off_preimage(&r, 501, "utun5", absent).is_err());
    assert!(check_owned_off_preimage(&r, 501, "utun4", &present).is_err());
}

pub fn check_owned_off_preimage(
    data: &str,
    uid: u32,
    interface: &str,
    table: &str,
) -> Result<(), String> {
    if !valid_tun(interface) || data.lines().nth(2) != Some(interface) {
        return Err("retained native route preimage belongs to a different tunnel".into());
    }
    check_retained_preimage(data, uid, table)
}

#[test]
fn guarded_dns_requires_every_route_on_the_same_exact_utun() {
    let own = "Destination Gateway Flags Netif\n198.18.254.249 link#9 UHS utun4\n";
    assert!(all_scoped_routes_owned(own, ["198.18.254.249/32"], "utun4").unwrap());
    assert!(!all_scoped_routes_owned(own, ["198.18.254.249/32"], "utun5").unwrap());
    assert!(!all_scoped_routes_owned(
        &format!("{own}198.18.254.249 link#10 UHS en0\n"),
        ["198.18.254.249/32"],
        "utun4"
    )
    .unwrap());
}
