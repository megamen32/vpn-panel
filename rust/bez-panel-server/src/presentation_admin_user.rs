use super::account::initials;
use super::admin_tests_chrome::admin_layout;
use crate::presentation_shell::{html_text, page};

const HEADER: &str = include_str!("presentation_assets/admin-user-readonly-header.html");

#[derive(Clone, Copy)]
pub enum AdminUserEndpointScope {
    All,
    Working,
}

#[derive(Clone, Copy)]
pub enum AdminUserSmartDns {
    Absent,
    Disabled,
    Enabled,
}

#[derive(Clone, Copy)]
pub enum AdminUserHapp {
    NotLinked,
    Linked {
        active: bool,
        registered: u32,
        limit: u32,
    },
}

#[derive(Clone, Copy)]
pub enum AdminUserEndpointState {
    Ready,
    Disabled,
    NoResult,
    Failed,
}

#[derive(Clone, Copy)]
pub struct AdminUserEndpoint<'a> {
    pub label: &'a str,
    pub kind: &'a str,
    pub state: AdminUserEndpointState,
}

#[derive(Clone, Copy)]
pub struct AdminUserDeviceCounts {
    pub visible: u32,
    pub online: u32,
}

/// Prepared display data from the existing admin-checked read path. No
/// account identifier, token, HWID, command, credential, or action URL.
#[derive(Clone, Copy)]
pub struct AdminUserReadOnlyView<'a> {
    pub display_name: &'a str,
    pub login: &'a str,
    pub account_enabled: bool,
    pub client_enabled: bool,
    pub scope: AdminUserEndpointScope,
    pub smart_dns: AdminUserSmartDns,
    pub happ_routing_enabled: bool,
    pub happ: AdminUserHapp,
    pub devices: Option<AdminUserDeviceCounts>,
    pub assigned_endpoints: &'a [AdminUserEndpoint<'a>],
}

fn insert_fields(template: &str, values: &[(&str, &str)]) -> String {
    let (mut output, rest) = values.iter().fold(
        (String::new(), template),
        |(mut html, tail), &(marker, value)| {
            let (before, after) = tail.split_once(marker).expect("static admin user markup");
            html.push_str(before);
            html.push_str(value);
            (html, after)
        },
    );
    output.push_str(rest);
    output
}

fn header(view: AdminUserReadOnlyView<'_>) -> String {
    let active = view.account_enabled && view.client_enabled;
    insert_fields(
        HEADER,
        &[
            (
                "__BEZ_ADMIN_USER_AVATAR__",
                &html_text(&initials(view.display_name)),
            ),
            ("__BEZ_ADMIN_USER_NAME__", &html_text(view.display_name)),
            ("__BEZ_ADMIN_USER_LOGIN__", &html_text(view.login)),
            (
                "__BEZ_ADMIN_USER_ACTIVE_CLASS__",
                if active { "tag-success" } else { "tag-error" },
            ),
            (
                "__BEZ_ADMIN_USER_ACTIVE_LABEL__",
                if active { "Active" } else { "Disabled" },
            ),
        ],
    )
}

fn badge(class: &str, label: &str) -> String {
    // All uses pass static text and classes selected by typed enums.
    format!("<span class=\"tag {class}\">{label}</span>")
}

fn card(title: &str, status: &str, details: &str) -> String {
    // Title and status are built from static vocabulary; details are trusted
    // renderer fragments whose dynamic text is escaped at each call site.
    format!("<div class=\"card\"><div class=\"card-header\"><h3>{title}</h3>{status}</div>{details}</div>")
}

fn user_settings(view: AdminUserReadOnlyView<'_>) -> String {
    let scope = match view.scope {
        AdminUserEndpointScope::All => "All endpoints",
        AdminUserEndpointScope::Working => "Tested only",
    };
    let flag = |enabled| if enabled { "Enabled" } else { "Disabled" };
    card("User Settings", "", &format!(
        "<dl><dt>Endpoint scope</dt><dd>{scope}</dd><dt>Account</dt><dd>{}</dd><dt>VPN client</dt><dd>{}</dd></dl>",
        flag(view.account_enabled), flag(view.client_enabled),
    ))
}

fn smart_dns(state: AdminUserSmartDns) -> String {
    let badge = match state {
        AdminUserSmartDns::Absent => badge("tag-neutral", "No client_id"),
        AdminUserSmartDns::Disabled => badge("tag-error", "Disabled"),
        AdminUserSmartDns::Enabled => badge("tag-success", "Enabled"),
    };
    card("Smart DNS", &badge, "")
}

fn happ_routing(active: bool) -> String {
    let routing = if active {
        badge("tag-warning", "Enabled")
    } else {
        badge("tag-success", "Disabled")
    };
    card(
        "Happ routing",
        &routing,
        "<p>Imports domain rules into Happ.</p>",
    )
}

fn happ(state: AdminUserHapp) -> String {
    let AdminUserHapp::Linked {
        active,
        registered,
        limit,
    } = state
    else {
        return card("Happ Integration", &badge("tag-warning", "Not linked"), "");
    };
    let status = if active {
        badge("tag-success", "Active")
    } else {
        badge("tag-error", "Disabled")
    };
    let reached = if registered >= limit {
        badge("tag-error", "Limit reached!")
    } else {
        String::new()
    };
    card("Happ Integration", &badge("tag-success", "Linked"), &format!(
        "<p>Limit: <strong>{limit}</strong> devices · Registered: <strong>{registered}</strong>/{limit} · Status: {status}{reached}</p>",
    ))
}

fn devices(counts: Option<AdminUserDeviceCounts>) -> String {
    let details = counts.map_or_else(
        || "<p>Device report summary not loaded.</p>".into(),
        |counts| {
            format!(
                "<p>Reported clients: {} · Online: {}</p>",
                counts.visible, counts.online
            )
        },
    );
    card("Bez client reports", "", &details)
}

fn endpoints(rows: &[AdminUserEndpoint<'_>]) -> String {
    let details = if rows.is_empty() {
        "<p>No assigned endpoints.</p>".into()
    } else {
        let items = rows
            .iter()
            .map(|ep| {
                let state = match ep.state {
                    AdminUserEndpointState::Ready => badge("tag-success", "Works"),
                    AdminUserEndpointState::Disabled => badge("tag-neutral", "Disabled"),
                    AdminUserEndpointState::NoResult => badge("tag-neutral", "Not checked"),
                    AdminUserEndpointState::Failed => badge("tag-error", "Error"),
                };
                format!(
                    "<li><strong>{}</strong> · {} {state}</li>",
                    html_text(ep.label),
                    html_text(ep.kind)
                )
            })
            .collect::<Vec<_>>()
            .concat();
        format!("<ul>{items}</ul>")
    };
    card("Assigned endpoints", "", &details)
}

/// Inert profile overview of the authorized admin user record. Existing
/// missing-user response, admin actions, subscription QR, installer grants,
/// and private device detail remain with the trusted legacy route.
pub fn admin_user_readonly_html(view: AdminUserReadOnlyView<'_>) -> String {
    let body = format!(
        "{}\n\n    <div class=\"two-col\"><div>{}{}{}{}</div><div>{}{}</div></div>",
        header(view),
        user_settings(view),
        smart_dns(view.smart_dns),
        happ_routing(view.happ_routing_enabled),
        happ(view.happ),
        devices(view.devices),
        endpoints(view.assigned_endpoints),
    );
    page(
        &format!("User {}", view.login),
        &admin_layout("/admin", &body),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn exact_existing_header_and_typed_read_only_profile_cards() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../tests/admin-user-readonly-contract.json"))
                .unwrap();
        for case in cases {
            let expected = case["header"].as_str().unwrap();
            let endpoints = [AdminUserEndpoint {
                label: "Fixture <&> link",
                kind: "relay",
                state: AdminUserEndpointState::NoResult,
            }];
            let view = AdminUserReadOnlyView {
                display_name: case["display_name"].as_str().unwrap(),
                login: case["login"].as_str().unwrap(),
                account_enabled: case["account_enabled"].as_bool().unwrap(),
                client_enabled: case["client_enabled"].as_bool().unwrap(),
                scope: AdminUserEndpointScope::Working,
                smart_dns: AdminUserSmartDns::Disabled,
                happ_routing_enabled: true,
                happ: AdminUserHapp::Linked {
                    active: true,
                    registered: 2,
                    limit: 2,
                },
                devices: Some(AdminUserDeviceCounts {
                    visible: 3,
                    online: 1,
                }),
                assigned_endpoints: &endpoints,
            };
            assert_eq!(header(view), expected);
            let output = admin_user_readonly_html(view);
            let names = [
                "<h3>User Settings</h3>",
                "<h3>Smart DNS</h3>",
                "<h3>Happ routing</h3>",
                "<h3>Happ Integration</h3>",
                "<h3>Bez client reports</h3>",
                "<h3>Assigned endpoints</h3>",
            ];
            assert!(names
                .windows(2)
                .all(|p| output.find(p[0]).unwrap() < output.find(p[1]).unwrap()));
            for fragment in [
                "Tested only",
                "Limit reached!",
                "Reported clients: 3 · Online: 1",
                "Fixture &lt;&amp;&gt; link",
            ] {
                assert!(output.contains(fragment), "{fragment}");
            }
            for forbidden in [
                "/api/admin/users/",
                "new-password",
                "Installation command",
                "Install code",
                "Delete this HWID?",
            ] {
                assert!(!output.contains(forbidden), "{forbidden}");
            }
        }
    }
}
