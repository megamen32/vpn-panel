//! What macOS says about the name servers it uses now.

/// Pure parser for the primary resolver section emitted by `scutil --dns`.
pub fn system_dns_applied(output: &str, address: &str, port: u16) -> bool {
    let primary = output.split("resolver #2").next().unwrap_or(output);
    let addresses = primary
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver["))
        .filter_map(|line| {
            line.split_once(':')
                .map(|(_, value)| value.trim().to_owned())
        })
        .collect::<Vec<_>>();
    let ports = primary
        .lines()
        .filter_map(|line| line.trim().strip_prefix("port"))
        .filter_map(|line| {
            line.split_once(':')
                .map(|(_, value)| value.trim().to_owned())
        })
        .collect::<Vec<_>>();
    addresses == [address.to_owned()] && ports == [port.to_string()]
}
