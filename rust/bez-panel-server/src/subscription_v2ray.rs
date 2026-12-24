//! Detached V2Ray format over the exact existing plain subscription boundary.
use crate::subscription_plain::{read_plain_subscription, PlainReply, PlainSubscriptionPorts};

pub async fn read_v2ray_subscription<P: PlainSubscriptionPorts>(
    ports: &P,
    token: &str,
) -> Result<PlainReply<P::Metadata>, P::Error> {
    Ok(match read_plain_subscription(ports, token).await? {
        PlainReply::NotFound => PlainReply::NotFound,
        PlainReply::Found { metadata, body } => PlainReply::Found {
            metadata,
            body: v2ray_body(&body),
        },
    })
}

pub fn v2ray_body(plain: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut body = String::new();
    for chunk in plain.as_bytes().chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        let sextets = [
            a >> 2,
            ((a & 3) << 4) | (b >> 4),
            ((b & 15) << 2) | (c >> 6),
            c & 63,
        ];
        for (index, sextet) in sextets.into_iter().enumerate() {
            body.push(if index <= chunk.len() {
                ALPHABET[sextet as usize] as char
            } else {
                '='
            });
        }
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_standard_base64_and_utf8() {
        for (plain, encoded) in [
            ("\n", "Cg=="),
            ("ab", "YWI="),
            ("abc", "YWJj"),
            ("fixture.invalid/#Ж\n", "Zml4dHVyZS5pbnZhbGlkLyPQlgo="),
        ] {
            assert_eq!(v2ray_body(plain), encoded);
        }
    }
}
