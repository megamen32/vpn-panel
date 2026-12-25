//! Wire compatibility for existing installer grants. Time, nonce generation,
//! account-key lookup and final authoritative bundle checks belong to callers.
//! Parsing is not authorization and an unverified account ID is lookup-only.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const TTL_SECONDS: u64 = 72 * 60 * 60;
const MAX_EXPIRY: u64 = 9_999_999_999;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Copy)]
pub enum Platform {
    Macos,
    Windows,
}

impl Platform {
    fn prefix(self) -> &'static str {
        match self {
            Self::Macos => "bezmac1.",
            Self::Windows => "bezwin1.",
        }
    }

    fn purpose(self) -> &'static [u8] {
        match self {
            Self::Macos => b"vpn-panel/macOS/install/GET:/install/bez/v1\0",
            Self::Windows => b"vpn-panel/windows/install/GET:/install/bez-windows/v1\0",
        }
    }
}

fn decimal(value: &str, max_digits: usize) -> Option<u64> {
    (!value.is_empty()
        && value.len() <= max_digits
        && !value.starts_with('0')
        && value.bytes().all(|b| b.is_ascii_digit()))
    .then(|| value.parse().ok())
    .flatten()
}

fn valid_account_id(value: &str) -> bool {
    decimal(value, 19).is_some_and(|id| id <= i64::MAX as u64)
}

fn authenticator(platform: Platform, key: &str, payload: &str) -> Hmac<Sha256> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
    mac.update(platform.purpose());
    mac.update(payload.as_bytes());
    mac
}

/// `nonce` is exactly 16 bytes from the caller's operating-system RNG in
/// ordinary use. It is an explicit input to keep this codec effect-free.
pub fn issue(
    platform: Platform,
    account_id: &str,
    key: &str,
    now: u64,
    ttl: u64,
    nonce: [u8; 16],
) -> Option<String> {
    if !valid_account_id(account_id) || key.is_empty() || !(1..=TTL_SECONDS).contains(&ttl) {
        return None;
    }
    let expires = now.checked_add(ttl).filter(|n| *n <= MAX_EXPIRY)?;
    let payload = format!("{account_id}.{expires}.{}", URL_SAFE_NO_PAD.encode(nonce));
    let tag = authenticator(platform, key, &payload)
        .finalize()
        .into_bytes();
    Some(format!(
        "{}{payload}.{}",
        platform.prefix(),
        hex::encode(tag)
    ))
}

/// No Debug/Display: this structure contains a usable installer credential.
pub struct UnverifiedGrant<'a> {
    platform: Platform,
    account_id: &'a str,
    payload: &'a str,
    tag: [u8; 32],
}

impl UnverifiedGrant<'_> {
    /// An untrusted lookup selector. Do not select or touch a full bundle yet.
    pub fn account_id(&self) -> &str {
        self.account_id
    }

    /// Check only against the existing eligible account's current token.
    /// Caller still performs the existing authoritative bundle identity check.
    pub fn verify(&self, key: &str) -> bool {
        !key.is_empty()
            && authenticator(self.platform, key, self.payload)
                .verify_slice(&self.tag)
                .is_ok()
    }
}

pub fn parse(platform: Platform, wire: &str, now: u64) -> Option<UnverifiedGrant<'_>> {
    if wire.len() > 128 || now > MAX_SAFE_INTEGER {
        return None;
    }
    let (payload, tag) = wire.strip_prefix(platform.prefix())?.rsplit_once('.')?;
    let mut parts = payload.split('.');
    let account_id = parts.next()?;
    let expires = decimal(parts.next()?, 10)?;
    let nonce = parts.next()?;
    let remaining = expires.checked_sub(now)?;
    if parts.next().is_some()
        || !valid_account_id(account_id)
        || !(1..=TTL_SECONDS).contains(&remaining)
        || nonce.len() != 22
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || tag.len() != 64
        || !tag
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    let mut decoded = [0; 32];
    hex::decode_to_slice(tag, &mut decoded).ok()?;
    Some(UnverifiedGrant {
        platform,
        account_id,
        payload,
        tag: decoded,
    })
}
