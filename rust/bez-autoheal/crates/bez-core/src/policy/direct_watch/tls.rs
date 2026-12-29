//! The name of the site inside the first message of TLS (RFC 8446, RFC 6066).

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hello {
    Name(String),
    /// The message goes on in the next packet.
    Incomplete,
    /// Not a ClientHello, or one without a name.
    Nameless,
}

pub const HANDSHAKE: u8 = 0x16;
pub const ALERT: u8 = 0x15;

/// Splits off a part whose length stands in front of it in `width` bytes.
fn part(bytes: &[u8], width: usize) -> Option<(&[u8], &[u8])> {
    let length = bytes
        .get(..width)?
        .iter()
        .fold(0usize, |sum, byte| sum << 8 | usize::from(*byte));
    let rest = &bytes[width..];
    (length <= rest.len()).then(|| rest.split_at(length))
}

/// The message inside the records; `None` while a record is not finished.
fn message(mut stream: &[u8]) -> Option<Vec<u8>> {
    let mut message = Vec::new();
    loop {
        if message.get(1..).is_some_and(|rest| part(rest, 3).is_some()) {
            return Some(message);
        }
        if stream.first() != Some(&HANDSHAKE) {
            return None;
        }
        let (record, rest) = part(stream.get(3..)?, 2)?;
        message.extend_from_slice(record);
        stream = rest;
    }
}

fn name(message: &[u8]) -> Option<String> {
    let (hello, _) = part(message.get(1..)?, 3)?;
    // Version and random, then session, ciphers, compression, extensions.
    let (_, rest) = part(hello.get(34..)?, 1)?;
    let (_, rest) = part(rest, 2)?;
    let (_, rest) = part(rest, 1)?;
    let (mut extensions, _) = part(rest, 2)?;
    while extensions.len() >= 4 {
        let (value, rest) = part(&extensions[2..], 2)?;
        if extensions[..2] == [0, 0] {
            let (list, _) = part(value, 2)?;
            let (host, _) = part(list.strip_prefix(&[0])?, 2)?;
            return String::from_utf8(host.to_vec()).ok();
        }
        extensions = rest;
    }
    None
}

pub fn hello(stream: &[u8]) -> Hello {
    if stream.first() != Some(&HANDSHAKE) || stream.get(5).is_some_and(|kind| *kind != 1) {
        return Hello::Nameless;
    }
    message(stream).map_or(Hello::Incomplete, |message| {
        name(&message).map_or(Hello::Nameless, Hello::Name)
    })
}

#[cfg(test)]
pub(super) mod samples {
    fn sized(width: usize, bytes: &[u8]) -> Vec<u8> {
        [&(bytes.len() as u32).to_be_bytes()[4 - width..], bytes].concat()
    }
    /// `before` is another extension: browsers shuffle them.
    pub fn client_hello(host: Option<&str>, before: usize) -> Vec<u8> {
        let mut extensions = [&[0, 51][..], &sized(2, &vec![9; before])].concat();
        if let Some(host) = host {
            let list = [&[0][..], &sized(2, host.as_bytes())].concat();
            extensions.extend([&[0, 0][..], &sized(2, &sized(2, &list))].concat());
        }
        let body = [
            &[3, 3][..],
            &[5; 32],
            &sized(1, &[1; 32]),
            &sized(2, &[0x13, 1]),
            &sized(1, &[0]),
            &sized(2, &extensions),
        ]
        .concat();
        let message = [&[1][..], &sized(3, &body)].concat();
        [&[22, 3, 1][..], &sized(2, &message)].concat()
    }
}

#[cfg(test)]
mod tests {
    use super::{samples::client_hello, *};

    #[test]
    fn finds_the_name_after_a_large_key_share() {
        let bytes = client_hello(Some("site.example.org"), 1700);
        assert_eq!(hello(&bytes), Hello::Name("site.example.org".into()));
        // The same message in two records.
        let (a, b) = bytes[5..].split_at(900);
        let record =
            |part: &[u8]| [&[22, 3, 1][..], &(part.len() as u16).to_be_bytes(), part].concat();
        assert_eq!(
            hello(&[record(a), record(b)].concat()),
            Hello::Name("site.example.org".into())
        );
    }

    #[test]
    fn every_cut_is_incomplete_and_foreign_bytes_are_nameless() {
        let bytes = client_hello(Some("site.example.org"), 40);
        for end in 1..bytes.len() {
            assert_eq!(hello(&bytes[..end]), Hello::Incomplete, "{end}");
        }
        assert_eq!(hello(&client_hello(None, 4)), Hello::Nameless);
        assert_eq!(hello(b"GET / HTTP/1.1"), Hello::Nameless);
        assert_eq!(hello(&[22, 3, 3, 0, 4, 2, 0, 0, 0]), Hello::Nameless);
    }
}
