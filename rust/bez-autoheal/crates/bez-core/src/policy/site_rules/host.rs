//! A site as people type it, and as rules compare it.
use super::*;

/// A normalized public DNS name used by a site rule.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SiteHost(String);

impl SiteHost {
    pub fn parse(value: &str) -> Result<Self, SitePolicyError> {
        let value = value.trim();
        if value.is_empty() || value.len() > 4096 {
            return Err(SitePolicyError::InvalidHost {
                value: value.to_owned(),
                reason: "host is empty or too long",
            });
        }
        if value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
            || value.contains('\\')
        {
            return Err(SitePolicyError::InvalidHost {
                value: value.to_owned(),
                reason: "host contains whitespace or a backslash",
            });
        }

        let (authority, has_explicit_scheme) = if let Some((scheme, rest)) = value.split_once("://")
        {
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return Err(SitePolicyError::InvalidHost {
                    value: value.to_owned(),
                    reason: "only http and https URLs are supported",
                });
            }
            (rest, true)
        } else {
            (value, false)
        };

        let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() || authority.contains('@') {
            return Err(SitePolicyError::InvalidHost {
                value: value.to_owned(),
                reason: "a public hostname without credentials is required",
            });
        }

        let host = if authority.starts_with('[') {
            return Err(SitePolicyError::InvalidHost {
                value: value.to_owned(),
                reason: "IP addresses are not site domains",
            });
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            if !has_explicit_scheme {
                return Err(SitePolicyError::InvalidHost {
                    value: value.to_owned(),
                    reason: "a port requires an explicit http or https scheme",
                });
            }
            if host.is_empty()
                || port.is_empty()
                || !port.chars().all(|character| character.is_ascii_digit())
            {
                return Err(SitePolicyError::InvalidHost {
                    value: value.to_owned(),
                    reason: "the URL port is invalid",
                });
            }
            host
        } else {
            authority
        };

        let host = normalize_idna_host(host, value)?;
        if host.parse::<std::net::IpAddr>().is_ok()
            || host.len() > MAX_HOST_LENGTH
            || !host.contains('.')
            || host.ends_with(".local")
            || host.ends_with(".lan")
            || host.ends_with(".localhost")
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .chars()
                        .all(|character| character.is_ascii_alphanumeric() || character == '-')
            })
        {
            return Err(SitePolicyError::InvalidHost {
                value: value.to_owned(),
                reason: "a public ASCII domain name is required",
            });
        }

        Ok(Self(host))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub(super) fn normalize_idna_host(host: &str, original: &str) -> Result<String, SitePolicyError> {
    let labels = host
        .trim_end_matches('.')
        .to_lowercase()
        .split('.')
        .map(punycode_label)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| SitePolicyError::InvalidHost {
            value: original.to_owned(),
            reason: "the domain name could not be IDNA-normalized",
        })?;
    Ok(labels.join("."))
}

pub(super) fn punycode_label(label: &str) -> Option<String> {
    pub(super) const BASE: u64 = 36;
    pub(super) const T_MIN: u64 = 1;
    pub(super) const T_MAX: u64 = 26;
    pub(super) const INITIAL_BIAS: u64 = 72;
    pub(super) const INITIAL_N: u64 = 128;

    if label.is_ascii() {
        return Some(label.to_owned());
    }
    let codepoints = label
        .chars()
        .map(|character| character as u32)
        .collect::<Vec<_>>();
    let mut output = codepoints
        .iter()
        .copied()
        .filter(|codepoint| *codepoint < 0x80)
        .filter_map(char::from_u32)
        .collect::<String>();
    let basic_count = output.chars().count();
    let mut handled = basic_count as u64;
    if basic_count > 0 {
        output.push('-');
    }

    let mut n = INITIAL_N;
    let mut delta = 0u64;
    let mut bias = INITIAL_BIAS;
    while handled < codepoints.len() as u64 {
        let next = codepoints
            .iter()
            .copied()
            .map(u64::from)
            .filter(|codepoint| *codepoint >= n)
            .min()?;
        delta = delta.checked_add((next - n).checked_mul(handled + 1)?)?;
        n = next;
        for codepoint in codepoints.iter().copied().map(u64::from) {
            if codepoint < n {
                delta = delta.checked_add(1)?;
            }
            if codepoint != n {
                continue;
            }
            let mut quotient = delta;
            let mut k = BASE;
            loop {
                let threshold = if k <= bias + T_MIN {
                    T_MIN
                } else if k >= bias + T_MAX {
                    T_MAX
                } else {
                    k - bias
                };
                if quotient < threshold {
                    output.push(punycode_digit(quotient)?);
                    break;
                }
                let digit = threshold + (quotient - threshold) % (BASE - threshold);
                output.push(punycode_digit(digit)?);
                quotient = (quotient - threshold) / (BASE - threshold);
                k = k.checked_add(BASE)?;
            }
            bias = punycode_adapt(delta, handled + 1, handled == basic_count as u64);
            delta = 0;
            handled += 1;
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    if output.ends_with('-') {
        output.pop();
    }
    Some(if basic_count == codepoints.len() {
        output
    } else {
        format!("xn--{output}")
    })
}

pub(super) fn punycode_digit(value: u64) -> Option<char> {
    match value {
        0..=25 => char::from_u32(u32::from(b'a') + value as u32),
        26..=35 => char::from_u32(u32::from(b'0') + value as u32 - 26),
        _ => None,
    }
}

pub(super) fn punycode_adapt(mut delta: u64, points: u64, first: bool) -> u64 {
    pub(super) const BASE: u64 = 36;
    pub(super) const T_MIN: u64 = 1;
    pub(super) const T_MAX: u64 = 26;
    pub(super) const SKEW: u64 = 38;
    pub(super) const DAMP: u64 = 700;
    delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > ((BASE - T_MIN) * T_MAX) / 2 {
        delta /= BASE - T_MIN;
        k += BASE;
    }
    k + (BASE - T_MIN + 1) * delta / (delta + SKEW)
}

impl Serialize for SiteHost {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SiteHost {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}
