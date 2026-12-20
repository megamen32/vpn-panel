const SCHEMA: &str = "bez.native-watchdog-lab-resolver.v1";

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Approval<'a> {
    pub(super) binary: &'a str,
    pub(super) configuration: &'a str,
}

fn sha(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn parse<'a>(raw: &'a [u8], uid: u32, generation: &str) -> Option<Approval<'a>> {
    let source = std::str::from_utf8(raw).ok()?.strip_suffix('\n')?;
    let mut fields = source.split('\n');
    if !sha(generation)
        || fields.next()? != SCHEMA
        || fields.next()? != uid.to_string()
        || fields.next()? != generation
    {
        return None;
    }
    let binary = fields.next()?;
    let configuration = fields.next()?;
    if fields.next().is_some() || !sha(binary) || !sha(configuration) {
        return None;
    }
    Some(Approval {
        binary,
        configuration,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_lab_generation_uid_artifacts_only() {
        let generation = "a".repeat(64);
        let binary = "b".repeat(64);
        let config = "c".repeat(64);
        let correct = format!("{SCHEMA}\n501\n{generation}\n{binary}\n{config}\n");
        assert_eq!(
            parse(correct.as_bytes(), 501, &generation),
            Some(Approval {
                binary: &binary,
                configuration: &config,
            })
        );
        assert_eq!(parse(correct.as_bytes(), 502, &generation), None);
        assert_eq!(parse(correct.as_bytes(), 501, &config), None);
        for invalid in [
            correct.trim_end().to_owned(),
            format!("{correct}extra\n"),
            correct.replace(&binary, "/bin/sh"),
            correct.replace(&binary, &binary.to_uppercase()),
            correct.replace("501", "0501"),
        ] {
            assert_eq!(parse(invalid.as_bytes(), 501, &generation), None);
        }
    }
}
