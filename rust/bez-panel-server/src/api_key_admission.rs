//! Detached API-key admission. No secrets, crypto implementation, or live route.
pub trait TimingSafeKeyVerifier {
    /// Implement using the already approved constant-time primitive.
    /// Both byte slices have the same length and are never logged.
    fn verify_same_length(&self, presented: &[u8], configured: &[u8]) -> bool;
}

pub enum AuthorizationHeader<'a> {
    Missing,
    Single(&'a str),
    Multiple(&'a [&'a str]),
}

fn ecmascript_whitespace(c: char) -> bool {
    matches!(c, '\u{0009}'..='\u{000d}' | ' ' | '\u{00a0}' | '\u{1680}' |
        '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' |
        '\u{205f}' | '\u{3000}' | '\u{feff}')
}

fn bearer_candidate(header: &str) -> Option<&str> {
    let (scheme, tail) = (header.get(..6)?, header.get(6..)?);
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let mut last_separator = None;
    let mut payload_start = tail.len();
    for (index, c) in tail.char_indices() {
        if !ecmascript_whitespace(c) {
            payload_start = index;
            break;
        }
        last_separator = Some(index);
    }
    let last_separator = last_separator?;
    // The existing greedy \s+ group can leave the last whitespace as the
    // payload when the remainder is all whitespace. Do not silently trim.
    let payload = if payload_start == tail.len() {
        if last_separator == 0 {
            return None;
        }
        &tail[last_separator..]
    } else {
        &tail[payload_start..]
    };
    if payload
        .chars()
        .any(|c| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}'))
    {
        return None;
    }
    Some(payload)
}

pub fn check_bearer_key(
    header: AuthorizationHeader<'_>,
    configured: &str,
    verifier: &impl TimingSafeKeyVerifier,
) -> bool {
    if configured.is_empty() {
        return false;
    }
    let raw = match header {
        AuthorizationHeader::Missing => return false,
        AuthorizationHeader::Single(raw) => raw,
        AuthorizationHeader::Multiple(values) => match values.first() {
            Some(raw) => raw,
            None => return false,
        },
    };
    let Some(presented) = bearer_candidate(raw) else {
        return false;
    };
    let (presented, configured) = (presented.as_bytes(), configured.as_bytes());
    presented.len() == configured.len() && verifier.verify_same_length(presented, configured)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct FixtureVerifier(Cell<usize>);

    impl TimingSafeKeyVerifier for FixtureVerifier {
        fn verify_same_length(&self, presented: &[u8], configured: &[u8]) -> bool {
            self.0.set(self.0.get() + 1);
            // Fixtures only. Production must implement the vetted primitive.
            presented == configured
        }
    }

    #[test]
    fn denies_without_key_and_never_uses_convenient_fallback_headers() {
        use AuthorizationHeader::*;
        let verifier = FixtureVerifier(Cell::new(0));
        for (header, expected) in [
            (Single("Bearer fixture"), ""),
            (Missing, "fixture"),
            (Multiple(&[]), "fixture"),
            (Multiple(&["Basic fixture", "Bearer fixture"]), "fixture"),
            (Single("BearERfixture"), "fixture"),
            (Single("Bearer "), "fixture"),
            (Single("Bearer "), " "),
            (Single("Bearer fixture\n"), "fixture"),
            (Single("Bearer short"), "fixture"),
        ] {
            assert!(!check_bearer_key(header, expected, &verifier));
        }
        assert_eq!(verifier.0.get(), 0);
    }

    #[test]
    fn uses_exact_first_header_and_forwarded_utf8_bytes() {
        use AuthorizationHeader::*;
        let verifier = FixtureVerifier(Cell::new(0));
        assert!(check_bearer_key(
            Single("bEaReR\tсинтетика "),
            "синтетика ",
            &verifier
        ));
        assert!(check_bearer_key(
            Multiple(&["Bearer fixture", "Bearer ignored"]),
            "fixture",
            &verifier
        ));
        assert!(!check_bearer_key(
            Single("Bearer invalid"),
            "fixture",
            &verifier
        ));
        assert!(check_bearer_key(Single("Bearer  "), " ", &verifier));
        assert_eq!(verifier.0.get(), 4);
    }
}
