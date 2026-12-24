#[path = "../../../rust/bez-autoheal/crates/bez-domain/src/subscription_consistency.rs"]
mod subscription_consistency;

use subscription_consistency::{check, Client, ConnectionFields, Endpoint, Finding, Inbound, Link};

fn main() {
    let endpoints = [
        Endpoint {
            id: "smart-de-relay",
            label: "Example",
            address: "old.invalid",
            port: 444,
            requires_connection_fields: true,
            fields: ConnectionFields {
                short_id: Some("fixture-short-id"),
                ..ConnectionFields::default()
            },
        },
        Endpoint {
            id: "fixture-duplicate-label",
            label: "Example",
            address: "edge.invalid",
            port: 443,
            requires_connection_fields: true,
            fields: ConnectionFields {
                public_key: Some("fictional-public-metadata"),
                server_name: Some(""),
                ..ConnectionFields::default()
            },
        },
        Endpoint {
            id: "fixture-later-label",
            label: "Later",
            address: "later.invalid",
            port: 443,
            requires_connection_fields: false,
            fields: ConnectionFields::default(),
        },
    ];
    let client = Client {
        reference: "fictional-client",
        token_enabled: true,
        client_enabled: true,
    };
    let endpoints_links = [
        Link {
            name: "Example Later",
            client: "fictional-client",
            host: "edge.invalid",
            port: 443,
            fields: ConnectionFields {
                public_key: Some("fictional-public-metadata"),
                server_name: Some("ya.ru"),
                flow: Some("xtls-rprx-vision"),
                ..ConnectionFields::default()
            },
        },
        Link {
            name: "Later only",
            client: "fictional-client",
            host: "later.invalid",
            port: 443,
            fields: ConnectionFields::default(),
        },
    ];
    let inbounds = [
        Inbound {
            tag: "smart-de-relay",
            clients: &[],
            short_ids: &[],
            server_names: &[],
        },
        Inbound {
            tag: "smart-de-relay",
            clients: &["fictional-client"],
            short_ids: &["fixture-short-id"],
            server_names: &[],
        },
        Inbound {
            tag: "full-de-relay",
            clients: &["fictional-client"],
            short_ids: &[],
            server_names: &[],
        },
        Inbound {
            tag: "smart-us-relay",
            clients: &["fictional-client"],
            short_ids: &[],
            server_names: &[],
        },
        Inbound {
            tag: "full-us-relay",
            clients: &["fictional-client"],
            short_ids: &[],
            server_names: &[],
        },
    ];
    report(
        "parity-pass",
        check(&client, &endpoints_links, &endpoints, &inbounds),
    );

    let disabled = Client {
        token_enabled: false,
        client_enabled: false,
        ..client
    };
    let mismatched = [
        Link {
            name: "Example Later",
            client: "fictional-other",
            host: "unexpected.invalid",
            port: 444,
            fields: ConnectionFields {
                short_id: Some("unexpected-short-id"),
                ..ConnectionFields::default()
            },
        },
        Link {
            name: "Unknown",
            client: "fictional-client",
            host: "unexpected.invalid",
            port: 443,
            fields: ConnectionFields::default(),
        },
    ];
    report(
        "drift",
        check(&disabled, &mismatched, &endpoints, &inbounds[..1]),
    );
    report("empty-links", check(&client, &[], &endpoints, &inbounds));
}

fn report(case: &str, values: Vec<Finding>) {
    println!("{case}");
    for finding in values {
        match finding {
            Finding::TokenDisabled => println!("token-disabled"),
            Finding::ClientDisabled => println!("client-disabled"),
            Finding::Link { index, field } => println!("link:{index}:{field:?}"),
            Finding::Relay { index, field } => println!("relay:{index}:{field:?}"),
        }
    }
}
