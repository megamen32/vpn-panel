//! Parse the observed selector; choosing a route remains the planner's job.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Section<'a> {
    #[default]
    Absent,
    Header,
    Row(&'a str),
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Override,
    Strategy,
}

#[derive(Clone, Copy, Debug, Default)]
struct Sections<'a> {
    active: Option<Kind>,
    selected_override: Section<'a>,
    strategy: Section<'a>,
}

fn valid_target(tag: &str) -> bool {
    (1..=128).contains(&tag.len())
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn header(name: &str) -> Result<Kind, &'static str> {
    let name = name.trim();
    match name.strip_suffix(':').unwrap_or(name) {
        "Selecting Override" => Ok(Kind::Override),
        "Selects" => Ok(Kind::Strategy),
        _ => Err("unknown Xray readback section"),
    }
}

fn row(line: &str) -> Result<Section<'_>, &'static str> {
    let mut fields = line.split_whitespace();
    match (fields.next(), fields.next(), fields.next()) {
        (Some("1"), None, None) => Ok(Section::Row("")),
        (Some("1"), Some(tag), None) if valid_target(tag) => Ok(Section::Row(tag)),
        (Some("1"), Some(_), None) => Err("invalid Xray readback target"),
        _ => Err("invalid Xray readback row"),
    }
}

fn update<'a>(state: Sections<'a>, text: &'a str) -> Result<Sections<'a>, &'static str> {
    if let Some(name) = text.strip_prefix('-') {
        return match header(name)? {
            Kind::Override if state.selected_override == Section::Absent => Ok(Sections {
                active: Some(Kind::Override),
                selected_override: Section::Header,
                ..state
            }),
            Kind::Strategy if state.strategy == Section::Absent => Ok(Sections {
                active: Some(Kind::Strategy),
                strategy: Section::Header,
                ..state
            }),
            _ => Err("duplicate Xray readback section"),
        };
    }
    match state.active {
        Some(Kind::Override) if state.selected_override == Section::Header => Ok(Sections {
            selected_override: row(text)?,
            ..state
        }),
        Some(Kind::Strategy) if state.strategy == Section::Header => Ok(Sections {
            strategy: row(text)?,
            ..state
        }),
        _ => Err("invalid Xray readback row"),
    }
}

pub(super) fn parse(bytes: &[u8]) -> Result<(&str, &str), &'static str> {
    let input = std::str::from_utf8(bytes).map_err(|_| "invalid Xray readback encoding")?;
    let parsed = input
        .split('\n')
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .try_fold(Sections::default(), update)?;
    match (parsed.selected_override, parsed.strategy) {
        (Section::Row(selected), Section::Row(strategy)) => Ok((selected, strategy)),
        _ => Err("incomplete Xray readback"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_override_separate_from_strategy() {
        assert_eq!(
            parse(b"- Selecting Override:\n  1 relay\n- Selects:\n  1 direct\n"),
            Ok(("relay", "direct"))
        );
        assert_eq!(
            parse(b"\r\n- Selects:\r\n 1 direct\r\n- Selecting Override:\r\n1\r\n"),
            Ok(("", "direct"))
        );
        assert_eq!(
            parse(b"- Selecting Override\n1\n- Selects\n1\n"),
            Ok(("", ""))
        );
    }

    #[test]
    fn rejects_incomplete_duplicate_and_unrecognized_rows() {
        for input in [
            b"".as_slice(),
            b"1 relay\n- Selects:\n1 direct\n",
            b"- Selecting Override:\n1 relay\n",
            b"- Selecting Override:\n1 relay extra\n- Selects:\n1 direct\n",
            b"- Selecting Override:\n1 bad/tag\n- Selects:\n1 direct\n",
            b"- Selecting Override:\n1 relay\n- Selects:\n1 direct\nnoise\n",
            b"- Selecting Override:\n1 relay\n- Selects:\n1 direct\n- Selects:\n1\n",
            b"- Selecting Override:\n1 relay\n- Other:\n1 direct\n",
            b"\xff",
        ] {
            assert!(parse(input).is_err());
        }
    }

    #[test]
    fn enforces_ascii_tag_length_at_both_boundaries() {
        let target = |tag: &str| format!("- Selecting Override:\n1 {tag}\n- Selects:\n1\n");
        assert!(parse(target(&"x".repeat(128)).as_bytes()).is_ok());
        assert!(parse(target(&"x".repeat(129)).as_bytes()).is_err());
        assert!(parse(target("ä").as_bytes()).is_err());
    }
}
