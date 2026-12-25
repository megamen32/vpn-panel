use super::{parse_selected_override, SelectorAdapter, XraySelectorAdapter};
use std::path::PathBuf;

#[test]
fn parses_xray_selector_override() {
    let output =
        "  - Selecting Override:\n    1 to-de-httpupgrade  \n  - Selects:\n    1 to-us-cdn2\n";
    assert_eq!(
        parse_selected_override(output).as_deref(),
        Some("to-de-httpupgrade")
    );
}

#[test]
fn missing_override_is_distinct_from_selected_outbound() {
    let output = "Balancer: bez-all\nSelecting Override:\n  -\nSelects:\n  1 to-us-cdn2\n";
    assert_eq!(parse_selected_override(output), None);
}

#[cfg(unix)]
#[tokio::test]
async fn xray_adapter_commits_and_rolls_back_through_cli() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!("bez-xray-adapter-{}", std::process::id()));
    let script = root.with_extension("sh");
    let state = root.with_extension("state");
    std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ \"$2\" = bi ]; then value=$(cat '{}'); printf 'Selecting Override:\\n  1 %s\\n' \"$value\"; exit 0; fi\nif [ \"$2\" = bo ]; then for last do :; done; [ \"$last\" = -r ] && : > '{}' || printf '%s' \"$last\" > '{}'; exit 0; fi\nexit 1\n",
                state.display(),
                state.display(),
                state.display()
            ),
        )
        .expect("write fake xray");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))
        .expect("chmod fake xray");
    let adapter = XraySelectorAdapter {
        binary: PathBuf::from(&script),
        api: "127.0.0.1:10085".into(),
        balancer: "bez-all".into(),
    };
    adapter
        .commit("to-de-httpupgrade", 1)
        .await
        .expect("commit");
    assert_eq!(
        adapter.selected().await.expect("read selection").as_deref(),
        Some("to-de-httpupgrade")
    );
    adapter
        .rollback(Some("to-us-cdn2"), 2)
        .await
        .expect("rollback");
    assert_eq!(
        adapter.selected().await.expect("read rollback").as_deref(),
        Some("to-us-cdn2")
    );
    let _ = std::fs::remove_file(script);
    let _ = std::fs::remove_file(state);
}
