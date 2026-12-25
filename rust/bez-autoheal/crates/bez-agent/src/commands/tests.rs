use super::*;

fn parse(arguments: &[&str]) -> Command {
    parse_command(
        &arguments
            .iter()
            .map(|value| (*value).into())
            .collect::<Vec<_>>(),
    )
    .expect("command should parse")
    .expect("command should be known")
}

#[test]
fn a_command_without_a_word_shows_the_state() {
    assert_eq!(
        parse(&["endpoint"]),
        Command::Endpoint(EndpointCommand::Status)
    );
    assert_eq!(
        parse(&["telemetry"]),
        Command::Telemetry(TelemetryCommand::Status)
    );
    assert_eq!(parse(&["line"]), Command::Line(LineCommand::List));
    assert_eq!(
        parse(&["smart-dns-health-settings"]),
        Command::SmartDnsHealthSettings
    );
}

#[test]
fn commands_of_the_client_and_unknown_words_are_left_to_others() {
    for arguments in [
        &[][..],
        &["connection", "vpn"],
        &["endpoint", "auto", "maxspeed"],
        &["endpoint", "de-route"],
        &["future-command"],
    ] {
        let arguments = arguments.iter().map(|v| (*v).into()).collect::<Vec<_>>();
        assert_eq!(parse_command(&arguments), Ok(None), "{arguments:?}");
    }
}

#[test]
fn parses_diagnostics_measurements_network_filter_forms() {
    assert_eq!(
        parse(&["diagnostics-measurements"]),
        Command::DiagnosticsMeasurements(DiagnosticsMeasurementsInput { network_key: None })
    );
    assert_eq!(
        parse(&["diagnostics-measurements", "--network-key", "wifi-red"]),
        Command::DiagnosticsMeasurements(DiagnosticsMeasurementsInput {
            network_key: Some("wifi-red".into()),
        })
    );
    assert_eq!(
        parse(&["diagnostics-measurements", "--network-key=wifi-red"]),
        Command::DiagnosticsMeasurements(DiagnosticsMeasurementsInput {
            network_key: Some("wifi-red".into()),
        })
    );
}

#[test]
fn rejects_invalid_diagnostics_measurements_arguments() {
    assert!(matches!(
        parse_command(&[
            "diagnostics-measurements".into(),
            "--network-key".into(),
            "".into()
        ]),
        Err(CommandParseError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_command(&["diagnostics-measurements".into(), "--unexpected".into()]),
        Err(CommandParseError::UnexpectedArguments { .. })
    ));
}

#[test]
fn parses_line_management_commands_with_stable_status_entrypoint() {
    assert_eq!(parse(&["line", "list"]), Command::Line(LineCommand::List));
    assert_eq!(
        parse(&["line", "status"]),
        Command::Line(LineCommand::Status)
    );
    assert_eq!(
        parse(&["line", "show", "main"]),
        Command::Line(LineCommand::Show("main".into()))
    );
    assert_eq!(
        parse(&["line", "show", "bez-ai-us"]),
        Command::Line(LineCommand::Show("bez-ai-us".into()))
    );
}
