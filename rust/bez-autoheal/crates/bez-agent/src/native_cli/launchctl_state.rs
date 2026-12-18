//! Pure interpretation of one owned service's launchd disabled override.
use super::Result;

pub(crate) fn disabled(output: &str, label: &str) -> Result<bool> {
    let target = format!("\"{label}\"");
    let mut found = None;
    for line in output.lines() {
        let Some(rest) = line.trim().strip_prefix(&target) else {
            continue;
        };
        let value = rest
            .trim_start()
            .strip_prefix("=>")
            .ok_or("invalid native service enable state")?
            .trim();
        let value = value.strip_suffix(',').unwrap_or(value).trim_end();
        let value = match value {
            "true" | "disabled" => true,
            "false" | "enabled" => false,
            _ => return Err("invalid native service enable state".into()),
        };
        if found.replace(value).is_some() {
            return Err("ambiguous native service enable state".into());
        }
    }
    // launchd omits services without an explicit disabled override.
    Ok(found.unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_states_from_actual_macos_output_preserve_each_owned_service() {
        // Owned-label projection of the actual Mac M1 print-disabled output.
        let output = "\n\tdisabled services = {\n\t\t\"com.bezrabotnyi.bez-web\" => enabled\n\t\t\"com.bezrabotnyi.bez\" => enabled\n\t\t\"com.bezrabotnyi.bez-auto-update\" => enabled\n\t\t\"com.bezrabotnyi.bez-tray\" => enabled\n\t}\n";
        for label in [
            "com.bezrabotnyi.bez",
            "com.bezrabotnyi.bez-web",
            "com.bezrabotnyi.bez-auto-update",
            "com.bezrabotnyi.bez-tray",
        ] {
            assert!(!disabled(output, label).unwrap(), "{label}");
            let changed = output.replace(
                &format!("\"{label}\" => enabled"),
                &format!("\"{label}\" => disabled"),
            );
            assert!(disabled(&changed, label).unwrap(), "{label}");
        }
    }

    #[test]
    fn boolean_states_missing_override_and_exact_labels_remain_compatible() {
        let label = "com.bezrabotnyi.bez";
        for (value, expected) in [("true", true), ("false", false)] {
            let output = format!("  \"{label}\"\t =>  {value},  \n");
            assert_eq!(disabled(&output, label).unwrap(), expected);
        }
        assert!(!disabled("disabled services = {\n}\n", label).unwrap());
        assert!(!disabled(
            "\"com.bezrabotnyi.bez-web\" => disabled\n\"foreign\" => unknown\n",
            label,
        )
        .unwrap());
    }

    #[test]
    fn duplicate_unknown_or_malformed_owned_overrides_are_rejected() {
        let label = "com.bezrabotnyi.bez-web";
        for value in ["unknown", "", "enabled,,", "true extra", "disabled false"] {
            assert!(disabled(&format!("\"{label}\" => {value}\n"), label).is_err());
        }
        assert!(disabled(&format!("\"{label}\" = enabled\n"), label).is_err());
        for second in ["enabled", "disabled", "false", "true"] {
            let output = format!("\"{label}\" => enabled\n\"{label}\" => {second}\n");
            assert!(disabled(&output, label).is_err());
        }
    }
}
