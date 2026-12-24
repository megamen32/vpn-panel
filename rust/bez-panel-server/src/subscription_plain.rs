//! Detached migration service for GET /sub/:token/plain.
//! Nothing here registers a route, authenticates a key, or accesses runtime data.

use std::future::Future;

pub const CONTENT_TYPE: &str = "text/plain; charset=utf-8";
pub const NOT_FOUND: &str = "subscription not found";

/// Look up the token with the existing access boundary. A missing bundle must
/// not reach any downstream adapter. All data and effect implementations remain
/// with the calling boundary.
pub trait PlainSubscriptionPorts {
    type Bundle;
    type Endpoint;
    type Metadata;
    type Error;

    fn find_bundle(
        &self,
        token: &str,
    ) -> impl Future<Output = Result<Option<Self::Bundle>, Self::Error>>;

    fn build_metadata(
        &self,
        bundle: &Self::Bundle,
    ) -> impl Future<Output = Result<Self::Metadata, Self::Error>>;

    fn capture_hwid_best_effort(
        &self,
        bundle: &Self::Bundle,
    ) -> impl Future<Output = Result<(), Self::Error>>;

    fn endpoints<'a>(&self, bundle: &'a Self::Bundle) -> &'a [Self::Endpoint];

    fn endpoint_enabled(&self, endpoint: &Self::Endpoint) -> bool;

    fn format_endpoint_links(
        &self,
        bundle: &Self::Bundle,
        endpoint: &Self::Endpoint,
    ) -> Vec<String>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum PlainReply<M> {
    NotFound,
    Found { metadata: M, body: String },
}

/// As in the current text formatter, retain ordering and one trailing LF,
/// including when the authorized bundle contributes no links at all.
pub fn plain_body(lines: &[String]) -> String {
    let mut body = lines.join("\n");
    body.push('\n');
    body
}

pub async fn read_plain_subscription<P: PlainSubscriptionPorts>(
    ports: &P,
    token: &str,
) -> Result<PlainReply<P::Metadata>, P::Error> {
    let Some(bundle) = ports.find_bundle(token).await? else {
        return Ok(PlainReply::NotFound);
    };
    let metadata = ports.build_metadata(&bundle).await?;
    let _ = ports.capture_hwid_best_effort(&bundle).await;
    let lines: Vec<_> = ports
        .endpoints(&bundle)
        .iter()
        .filter(|endpoint| ports.endpoint_enabled(endpoint))
        .flat_map(|endpoint| ports.format_endpoint_links(&bundle, endpoint))
        .collect();
    Ok(PlainReply::Found {
        metadata,
        body: plain_body(&lines),
    })
}
