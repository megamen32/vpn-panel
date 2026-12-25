//! Shared pure browser-origin and bounded-form admission for native admin writes.
use axum::http::{header,HeaderMap,HeaderName};
use serde_json::{json,Map,Value};

pub(crate) fn public_origin(base: &str) -> Option<String> {
    let url = url::Url::parse(base).ok()?;
    (matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
        && url.host_str().is_some())
    .then(|| url.origin().ascii_serialization())
}

fn single_header(headers: &HeaderMap, name: HeaderName) -> Result<Option<&str>, ()> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .map(|value| value.to_str().map_err(|_| ()))
        .transpose()?;
    if values.next().is_some() {
        return Err(());
    }
    Ok(value)
}

/// Cookie session alone is insufficient for a state-changing browser request.
/// Bind to the configured public origin, never Host or forwarded headers.
/// An explicit Origin takes precedence; Referer is allowed only if absent.
pub(crate) fn same_origin(headers: &HeaderMap, expected: &str) -> bool {
    if !matches!(
        single_header(headers, HeaderName::from_static("sec-fetch-site")),
        Ok(None) | Ok(Some("same-origin"))
    ) {
        return false;
    }
    match single_header(headers, header::ORIGIN) {
        Ok(Some(origin)) => origin == expected,
        Ok(None) => matches!(single_header(headers,header::REFERER),
            Ok(Some(referer)) if public_origin(referer).as_deref()==Some(expected)),
        Err(()) => false,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FormEncoding {
    Json,
    UrlEncoded,
}
pub(crate) fn form_encoding(headers: &HeaderMap) -> Option<FormEncoding> {
    let value = single_header(headers, header::CONTENT_TYPE)
        .ok()
        .flatten()?;
    let media = value.split(';').next()?.trim();
    if media.eq_ignore_ascii_case("application/json") {
        Some(FormEncoding::Json)
    } else if media.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        Some(FormEncoding::UrlEncoded)
    } else {
        None
    }
}

pub(crate) fn parse_form(bytes: &[u8], encoding: FormEncoding) -> Option<Value> {
    if encoding == FormEncoding::Json {
        let value: Value = serde_json::from_slice(bytes).ok()?;
        return value.is_object().then_some(value);
    }
    let mut fields = Map::new();
    for (key, value) in url::form_urlencoded::parse(bytes) {
        let key = key.into_owned();
        let value = json!(value);
        // Fastify's existing form parser retains repeated form keys as arrays.
        if let Some(previous) = fields.get_mut(&key) {
            match previous {
                Value::Array(values) => values.push(value),
                other => {
                    let previous = std::mem::replace(other, Value::Null);
                    *other = Value::Array(vec![previous, value]);
                }
            }
        } else {
            fields.insert(key, value);
        }
    }
    Some(Value::Object(fields))
}
