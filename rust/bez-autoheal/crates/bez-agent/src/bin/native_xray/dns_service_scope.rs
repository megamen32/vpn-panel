// Fixed schema for one administrator-approved service in the current SC set.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Scope<'a> {
    pub(super) location: &'a str,
    pub(super) service: &'a str,
}

const SCHEMA: &str = "bez.native-watchdog-dns-scope.v1";

fn canonical_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

pub(super) fn parse(scope: &[u8], uid: u32) -> Option<Scope<'_>> {
    let source = std::str::from_utf8(scope).ok()?.strip_suffix('\n')?;
    let mut fields = source.split('\n');
    if fields.next()? != SCHEMA || fields.next()? != uid.to_string() {
        return None;
    }
    let location = fields.next()?;
    let service = fields.next()?;
    if fields.next().is_some() || !canonical_id(location) || !canonical_id(service) {
        return None;
    }
    Some(Scope { location, service })
}

#[cfg(test)]
mod tests {
    use super::*;
    const LOCATION: &str = "f8b1ce50-98b9-4c84-921d-482b674f3a90";
    const SERVICE: &str = "9F1413EB-868F-4FCD-9AE5-45B6454C0E36";

    #[test]
    fn exact_authenticated_sc_identity_only() {
        let marker = format!("{SCHEMA}\n501\n{LOCATION}\n{SERVICE}\n");
        assert_eq!(
            parse(marker.as_bytes(), 501),
            Some(Scope {
                location: LOCATION,
                service: SERVICE
            })
        );
        assert_eq!(parse(marker.as_bytes(), 502), None);
        for rejected in [
            marker.trim_end().to_owned(),
            format!("{marker}\n"),
            marker.replace("501", "0501"),
            marker.replace(SERVICE, "/Library/preferences.plist"),
            marker.replace(LOCATION, "Wi-Fi"),
            marker.replace(SERVICE, "9F1413EB-868F-4FCD-9AE5-45B6454C0EGG"),
        ] {
            assert_eq!(parse(rejected.as_bytes(), 501), None);
        }
    }
}
