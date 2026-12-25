//! Pure selection/projection of canonical protobuf GeoIP and GeoSite lists.
use serde_json::json;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

const MAX_FILE: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
enum Wire<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn take<'a>(input: &mut &'a [u8], count: usize) -> io::Result<&'a [u8]> {
    let (prefix, rest) = input
        .split_at_checked(count)
        .ok_or_else(|| invalid("truncated geo protobuf field"))?;
    *input = rest;
    Ok(prefix)
}

fn varint(input: &mut &[u8]) -> io::Result<u64> {
    let mut value = 0;
    for shift in (0..=63).step_by(7) {
        let byte = take(input, 1)?[0];
        if shift == 63 && byte > 1 {
            return Err(invalid("invalid geo protobuf varint"));
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(invalid("invalid geo protobuf varint"))
}

fn fields(mut input: &[u8]) -> impl Iterator<Item = io::Result<(u64, Wire<'_>)>> {
    std::iter::from_fn(move || {
        if input.is_empty() {
            return None;
        }
        let mut read = || {
            let tag = varint(&mut input)?;
            let wire = match tag & 7 {
                0 => Wire::Varint(varint(&mut input)?),
                1 => {
                    take(&mut input, 8)?;
                    Wire::Fixed
                }
                2 => {
                    let size = usize::try_from(varint(&mut input)?)
                        .map_err(|_| invalid("geo protobuf field too large"))?;
                    Wire::Bytes(take(&mut input, size)?)
                }
                5 => {
                    take(&mut input, 4)?;
                    Wire::Fixed
                }
                _ => return Err(invalid("unsupported geo protobuf wire type")),
            };
            Ok((tag >> 3, wire))
        };
        let result = read();
        if result.is_err() {
            input = &[];
        }
        Some(result)
    })
}

fn nested(input: &[u8], field: u64) -> impl Iterator<Item = io::Result<&[u8]>> {
    fields(input).filter_map(move |item| match item {
        Ok((tag, Wire::Bytes(bytes))) if field == tag => Some(Ok(bytes)),
        Ok(_) => None,
        Err(error) => Some(Err(error)),
    })
}

fn code(entry: &[u8]) -> io::Result<Option<String>> {
    nested(entry, 1)
        .next()
        .transpose()
        .map(|code| code.map(|code| String::from_utf8_lossy(code).to_uppercase()))
}

fn matching<'a>(input: &'a [u8], codes: &[&str]) -> io::Result<Vec<&'a [u8]>> {
    let mut selected = Vec::new();
    for entry in nested(input, 1) {
        let entry = entry?;
        if code(entry)?
            .as_deref()
            .is_some_and(|code| codes.contains(&code))
        {
            selected.push(entry);
        }
    }
    if selected.is_empty() {
        return Err(invalid("no entries for requested geo codes"));
    }
    Ok(selected)
}

fn encode_varint(output: &mut Vec<u8>, mut number: usize) {
    while number >= 128 {
        output.push((number as u8 & 127) | 128);
        number >>= 7;
    }
    output.push(number as u8);
}

fn pack(entries: &[&[u8]]) -> Vec<u8> {
    let mut output = Vec::new();
    for entry in entries {
        output.push(10);
        encode_varint(&mut output, entry.len());
        output.extend_from_slice(entry);
    }
    output
}

#[derive(Default)]
struct DomainRules {
    xray: Vec<String>,
    exact: Vec<String>,
    suffix: Vec<String>,
    keyword: Vec<String>,
    skipped: Vec<usize>,
}

fn number_and_bytes(
    input: &[u8],
    number_field: u64,
    bytes_field: u64,
) -> io::Result<(Option<u64>, Option<&[u8]>)> {
    let (mut number, mut bytes) = (None, None);
    for item in fields(input) {
        match item? {
            (field, Wire::Varint(value)) if field == number_field => number = Some(value),
            (field, Wire::Bytes(value)) if field == bytes_field => bytes = Some(value),
            _ => {}
        }
    }
    Ok((number, bytes))
}

fn domains(entries: &[&[u8]]) -> io::Result<DomainRules> {
    let mut rules = DomainRules::default();
    for entry in entries {
        let mut skipped = 0;
        for domain in nested(entry, 2) {
            let (kind, value) = number_and_bytes(domain?, 1, 2)?;
            let Some(value) = value.filter(|value| !value.is_empty()) else {
                continue;
            };
            let value = String::from_utf8_lossy(value).into_owned();
            match kind {
                Some(0) => {
                    rules.keyword.push(value);
                    skipped += 1;
                }
                Some(2) => {
                    rules.xray.push(format!("domain:{value}"));
                    rules.suffix.push(value);
                }
                Some(3) => {
                    rules.xray.push(format!("full:{value}"));
                    rules.exact.push(value);
                }
                _ => skipped += 1,
            }
        }
        rules.skipped.push(skipped);
    }
    if rules.xray.is_empty() {
        return Err(invalid(
            "the RU geosite entry carries no usable domain rules",
        ));
    }
    Ok(rules)
}

#[derive(Clone, Copy)]
enum MappedIpv6 {
    Hex,
    Dotted,
}

fn address_text(address: &[u8], mapped_style: MappedIpv6) -> io::Result<String> {
    match address {
        [a, b, c, d] => Ok(Ipv4Addr::new(*a, *b, *c, *d).to_string()),
        _ if address.len() == 16 => {
            let address = Ipv6Addr::from(<[u8; 16]>::try_from(address).expect("length checked"));
            Ok(match (address.to_ipv4_mapped(), mapped_style) {
                (Some(mapped), MappedIpv6::Dotted) => format!("::ffff:{mapped}"),
                (Some(_), MappedIpv6::Hex) => {
                    let segments = address.segments();
                    format!("::ffff:{:x}:{:x}", segments[6], segments[7])
                }
                (None, _) => address.to_string(),
            })
        }
        _ => Err(invalid("unexpected geo address length")),
    }
}

fn cidrs(entries: &[&[u8]], mapped_style: MappedIpv6) -> io::Result<Vec<String>> {
    for entry in entries {
        if code(entry)?.as_deref() != Some("RU") {
            continue;
        }
        let mut result = Vec::new();
        for range in nested(entry, 2) {
            let (prefix, address) = number_and_bytes(range?, 2, 1)?;
            if let Some(address) = address {
                result.push(format!(
                    "{}/{}",
                    address_text(address, mapped_style)?,
                    prefix.unwrap_or(0)
                ));
            }
        }
        return Ok(result);
    }
    Ok(Vec::new())
}

struct Assets {
    geoip: Vec<u8>,
    geosite: Vec<u8>,
    domains: DomainRules,
    cidrs: Vec<String>,
}

fn project(geoip: &[u8], geosite: &[u8], mapped_style: MappedIpv6) -> io::Result<Assets> {
    let geoip = matching(geoip, &["RU", "PRIVATE"])?;
    let geosite = matching(geosite, &["CATEGORY-RU"])?;
    let domains = domains(&geosite)?;
    let cidrs = cidrs(&geoip, mapped_style)?;
    if cidrs.is_empty() {
        return Err(invalid(
            "the RU geoip entry carries no usable address ranges",
        ));
    }
    Ok(Assets {
        geoip: pack(&geoip),
        geosite: pack(&geosite),
        domains,
        cidrs,
    })
}

fn read_file(path: &str) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?
        .take((MAX_FILE + 1) as u64)
        .read_to_end(&mut data)?;
    if data.len() > MAX_FILE {
        return Err(invalid("geo database exceeds input size limit"));
    }
    Ok(data)
}

fn save(path: &Path, bytes: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(bytes)
}

/// I/O adapter runs only on already staged source files and a private staging directory.
pub fn execute(args: &[String]) -> Result<String, Box<dyn std::error::Error>> {
    let [geoip, geosite, output, mapped_style] = args else {
        return Err(invalid("expected ru-geo-build GEOIP GEOSITE STAGING_DIR hex|dotted").into());
    };
    let mapped_style = match mapped_style.as_str() {
        "hex" => MappedIpv6::Hex,
        "dotted" => MappedIpv6::Dotted,
        _ => return Err(invalid("unexpected geo IPv6 mapping style").into()),
    };
    let assets = project(&read_file(geoip)?, &read_file(geosite)?, mapped_style)?;
    let payload = json!({
        "domains": assets.domains.xray,
        "buckets": {
            "domain": assets.domains.exact,
            "domain_suffix": assets.domains.suffix,
            "domain_keyword": assets.domains.keyword,
        },
        "cidrs": assets.cidrs,
        "skipped": assets.domains.skipped,
    });
    let text = serde_json::to_string(&payload)?;
    let output = Path::new(output);
    save(&output.join("geoip.dat"), &assets.geoip)?;
    save(&output.join("geosite.dat"), &assets.geosite)?;
    Ok(format!("{text}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protobuf_parsing_is_bounded_and_fails_closed() {
        for input in [&[0x0a, 0x01][..], &[0x80; 11][..], &[0x0f][..], &[0x09][..]] {
            let mut rows = fields(input);
            assert!(rows.next().unwrap().is_err());
            assert!(rows.next().is_none());
        }
    }

    #[test]
    fn mapped_ipv6_supports_both_runtime_spellings() {
        let address: Ipv6Addr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(
            address_text(&address.octets(), MappedIpv6::Hex).unwrap(),
            "::ffff:c000:201"
        );
        assert_eq!(
            address_text(&address.octets(), MappedIpv6::Dotted).unwrap(),
            "::ffff:192.0.2.1"
        );
    }

    #[test]
    fn pack_preserves_payloads_and_entry_order() {
        let first = vec![1; 321];
        let second = vec![2; 143];
        let encoded = pack(&[&first, &second]);
        assert_eq!(
            nested(&encoded, 1).collect::<io::Result<Vec<_>>>().unwrap(),
            [&first[..], &second[..]],
        );
    }
}
