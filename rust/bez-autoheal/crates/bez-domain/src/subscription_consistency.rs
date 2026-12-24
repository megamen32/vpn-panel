//! Offline parity for the legacy subscription consistency check.
//!
//! The caller supplies already decoded records. This module has no network,
//! authorization, operating-system, URL parsing, logging, or storage effects.
//! Evidence types intentionally implement neither Debug nor Display.

const REQUIRED_RELAYS: [&str; 4] = [
    "smart-de-relay",
    "full-de-relay",
    "smart-us-relay",
    "full-us-relay",
];

pub struct Client<'a> {
    pub reference: &'a str,
    pub token_enabled: bool,
    pub client_enabled: bool,
}

#[derive(Default)]
pub struct ConnectionFields<'a> {
    pub public_key: Option<&'a str>,
    pub short_id: Option<&'a str>,
    pub server_name: Option<&'a str>,
    pub flow: Option<&'a str>,
}

pub struct Link<'a> {
    pub name: &'a str,
    pub client: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub fields: ConnectionFields<'a>,
}

pub struct Endpoint<'a> {
    pub id: &'a str,
    pub label: &'a str,
    pub address: &'a str,
    pub port: u16,
    pub requires_connection_fields: bool,
    pub fields: ConnectionFields<'a>,
}

pub struct Inbound<'a> {
    pub tag: &'a str,
    pub clients: &'a [&'a str],
    pub short_ids: &'a [&'a str],
    pub server_names: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkField {
    Client,
    Endpoint,
    Host,
    Port,
    PublicKey,
    ShortId,
    ServerName,
    Flow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayField {
    Inbound,
    Client,
    ShortId,
    ServerName,
}

/// Errors expose stable ordinals and field names, never supplied evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    TokenDisabled,
    ClientDisabled,
    Link { index: usize, field: LinkField },
    Relay { index: usize, field: RelayField },
}

fn configured(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.is_empty())
}

fn endpoint_for<'a>(links_name: &str, endpoints: &'a [Endpoint<'a>]) -> Option<&'a Endpoint<'a>> {
    // The TypeScript Map keeps the first label order but the last record for
    // a duplicated label. Match a label first, then resolve that same label.
    let first = endpoints
        .iter()
        .find(|row| links_name.contains(row.label))?;
    endpoints.iter().rev().find(|row| row.label == first.label)
}

fn link_findings(
    client: &Client<'_>,
    index: usize,
    link: &Link<'_>,
    endpoints: &[Endpoint<'_>],
) -> Vec<Finding> {
    let endpoint = endpoint_for(link.name, endpoints);
    let common = [
        (link.client != client.reference, LinkField::Client),
        (endpoint.is_none(), LinkField::Endpoint),
    ];
    let endpoint_fields = endpoint.map(|endpoint| {
        let expected = &endpoint.fields;
        let saw = &link.fields;
        [
            (link.host != endpoint.address, LinkField::Host),
            (link.port != endpoint.port, LinkField::Port),
            (
                endpoint.requires_connection_fields && saw.public_key != expected.public_key,
                LinkField::PublicKey,
            ),
            (
                endpoint.requires_connection_fields && saw.short_id != expected.short_id,
                LinkField::ShortId,
            ),
            (
                endpoint.requires_connection_fields
                    && saw.server_name != configured(expected.server_name).or(Some("ya.ru")),
                LinkField::ServerName,
            ),
            (
                endpoint.requires_connection_fields
                    && saw.flow != configured(expected.flow).or(Some("xtls-rprx-vision")),
                LinkField::Flow,
            ),
        ]
    });
    common
        .into_iter()
        .chain(endpoint_fields.into_iter().flatten())
        .filter_map(|(differs, field)| differs.then_some(Finding::Link { index, field }))
        .collect()
}

fn relay_findings(
    client: &Client<'_>,
    index: usize,
    tag: &str,
    endpoints: &[Endpoint<'_>],
    inbounds: &[Inbound<'_>],
) -> Vec<Finding> {
    let Some(inbound) = inbounds.iter().rev().find(|row| row.tag == tag) else {
        return vec![Finding::Relay {
            index,
            field: RelayField::Inbound,
        }];
    };
    let endpoint = endpoints.iter().find(|row| row.id == tag);
    let expected_short = endpoint.and_then(|row| configured(row.fields.short_id));
    let expected_name = endpoint.and_then(|row| configured(row.fields.server_name));
    [
        (
            !inbound.clients.contains(&client.reference),
            RelayField::Client,
        ),
        (
            expected_short.is_some_and(|value| !inbound.short_ids.contains(&value)),
            RelayField::ShortId,
        ),
        (
            expected_name.is_some_and(|value| !inbound.server_names.contains(&value)),
            RelayField::ServerName,
        ),
    ]
    .into_iter()
    .filter_map(|(differs, field)| differs.then_some(Finding::Relay { index, field }))
    .collect()
}

/// Preserve diagnostic order on normalized VLESS observations. The boundary
/// deliberately omits credential-bearing error details from the prior CLI.
pub fn check(
    client: &Client<'_>,
    links: &[Link<'_>],
    endpoints: &[Endpoint<'_>],
    inbounds: &[Inbound<'_>],
) -> Vec<Finding> {
    [
        (!client.token_enabled).then_some(Finding::TokenDisabled),
        (!client.client_enabled).then_some(Finding::ClientDisabled),
    ]
    .into_iter()
    .flatten()
    .chain(
        links
            .iter()
            .enumerate()
            .flat_map(|(index, link)| link_findings(client, index, link, endpoints)),
    )
    .chain(
        REQUIRED_RELAYS
            .into_iter()
            .enumerate()
            .flat_map(|(index, tag)| relay_findings(client, index, tag, endpoints, inbounds)),
    )
    .collect()
}
