//! Offline byte-oracle for the maintained native presentation function.
use std::io::{self, Read, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    const MAX_BYTES: u64 = 512 * 1024;
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut input = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_BYTES + 1)
        .read_to_end(&mut input)?;
    if input.len() as u64 > MAX_BYTES {
        return Err("service catalog fixture input exceeds 512 KiB".into());
    }
    let input = serde_json::from_slice(&input)?;
    use bez_panel_server::presentation::{
        service_catalog_editor_html, smart_dns_draft_section_html, SmartDnsDraft,
    };
    let html = if args == ["service-catalog-editor", "--json"] {
        service_catalog_editor_html(&input)?
    } else if args == ["smart-dns-draft", "--json"] {
        let draft = match input["state"].as_str() {
            Some("loaded") => SmartDnsDraft::Loaded {
                catalog: &input["catalog"],
                targets: &input["targets"],
            },
            Some("absent") => SmartDnsDraft::Absent,
            Some("unavailable") => SmartDnsDraft::Unavailable,
            _ => return Err("unrecognized draft fixture state".into()),
        };
        smart_dns_draft_section_html(draft)?
    } else if args == ["smart-dns-delivery", "--json"] {
        bez_panel_server::presentation::smart_dns_delivery_section_html(
            (!input.is_null()).then_some(&input),
        )?
    } else if args == ["smart-dns-sections", "--json"] || args == ["smart-dns-page", "--json"] {
        use bez_panel_server::presentation::{
            smart_dns_page_sections, SmartDnsNotices, SmartDnsPageSectionsInput,
        };
        let draft = match input["draft"].as_object() {
            None => SmartDnsDraft::Absent,
            Some(_) => SmartDnsDraft::Loaded {
                catalog: &input["draft"]["catalog"],
                targets: &input["draft"]["targets"],
            },
        };
        let prepared = SmartDnsPageSectionsInput {
            draft,
            delivery: input.get("delivery").filter(|value| !value.is_null()),
            check: input.get("check").filter(|value| !value.is_null()),
            revision: input["revision"].as_str(),
            restricted: bez_panel_server::presentation::SmartDnsRestricted {
                view: input
                    .get("restrictedServices")
                    .filter(|value| !value.is_null()),
                status_error: input["restrictedStatusError"].as_str(),
                now_ms: input["nowMs"].as_i64().unwrap_or_default(),
                generated_ms: input["generatedMs"].as_i64(),
            },
            smart_edge: input.get("smartEdge").filter(|value| !value.is_null()),
            rules_editor: input.get("rulesEditor").filter(|value| !value.is_null()),
            geo_catalog: input.get("geoCatalog").filter(|value| !value.is_null()),
            notices: SmartDnsNotices {
                route_error: input["error"].as_str(),
                edge_message: input["edgeMessage"].as_str(),
                edge_error: input["edgeError"].as_str(),
            },
        };
        if args == ["smart-dns-page", "--json"] {
            use bez_panel_server::presentation::{smart_dns_page_html, SmartDnsPageInput};
            smart_dns_page_html(SmartDnsPageInput::from_prepared_sections(prepared)?)?
        } else {
            let sections = smart_dns_page_sections(prepared)?;
            serde_json::json!({"draft": sections.draft, "delivery": sections.delivery,
            "routeCheck": sections.route_check, "quickRouteScript": sections.quick_route_script,
            "geoCatalog": sections.geo_catalog, "notices": sections.notices, "rulesEditor": sections.rules_editor, "smartEdge": sections.smart_edge, "restrictedServices": sections.restricted_services})
            .to_string()
        }
    } else {
        return Err(
            "expected service-catalog-editor, smart-dns-draft, smart-dns-delivery, or smart-dns-sections --json".into(),
        );
    };
    io::stdout().lock().write_all(html.as_bytes())?;
    Ok(())
}
