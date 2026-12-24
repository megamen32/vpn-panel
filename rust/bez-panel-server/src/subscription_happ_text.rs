//! Happ plaintext composition; the caller owns the routing flag and policy.
use crate::subscription_plain::{PlainReply, PlainSubscriptionPorts};

/// Use the same assignment, metadata and link ports as plain subscriptions.
/// The adapter returns None for routing disabled, or formats the pre-approved
/// routing link for this bundle. Missing bundles have no downstream effects.
pub trait HappTextPorts: PlainSubscriptionPorts {
    fn routing_prefix(
        &self,
        bundle: &Self::Bundle,
    ) -> impl std::future::Future<Output = Result<Option<String>, Self::Error>>;
}

pub fn happ_text_body(prefix: Option<&str>, plain: &str) -> String {
    match prefix {
        Some(link) => format!("{link}\n{plain}"),
        None => plain.to_owned(),
    }
}

pub async fn read_happ_text<P: HappTextPorts>(
    ports: &P,
    token: &str,
) -> Result<PlainReply<P::Metadata>, P::Error> {
    let Some(bundle) = ports.find_bundle(token).await? else {
        return Ok(PlainReply::NotFound);
    };
    let metadata = ports.build_metadata(&bundle).await?;
    let _ = ports.capture_hwid_best_effort(&bundle).await;
    let prefix = ports.routing_prefix(&bundle).await?;
    let lines: Vec<_> = ports
        .endpoints(&bundle)
        .iter()
        .filter(|endpoint| ports.endpoint_enabled(endpoint))
        .flat_map(|endpoint| ports.format_endpoint_links(&bundle, endpoint))
        .collect();
    Ok(PlainReply::Found {
        metadata,
        body: happ_text_body(
            prefix.as_deref(),
            &crate::subscription_plain::plain_body(&lines),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_composition_preserves_plain_lf() {
        let line = "fixture.invalid/#Ж\n";
        assert_eq!(happ_text_body(None, line), line);
        assert_eq!(
            happ_text_body(Some("route.invalid"), line),
            "route.invalid\nfixture.invalid/#Ж\n"
        );
        assert_eq!(
            happ_text_body(Some("route.invalid"), "\n"),
            "route.invalid\n\n"
        );
    }
}
