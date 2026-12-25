//! Bounded ZIP32 store writer. No recompression and no metadata from a
//! caller-controlled filename. Installer bytes stream through fixed memory.
use std::io::{self, Read, Write};

const CHUNK: usize = 64 * 1024;
const FLAGS: u16 = 8; // data descriptor follows stored content
const DATE: u16 = 0x21; // deterministic DOS 1980-01-01
const VERSION: u16 = 20;
const fn crc_table() -> [u32; 256] {
    let mut result = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut v = i as u32;
        let mut j = 0;
        while j < 8 {
            v = if v & 1 != 0 {
                (v >> 1) ^ 0xedb88320
            } else {
                v >> 1
            };
            j += 1;
        }
        result[i] = v;
        i += 1;
    }
    result
}
const TABLE: [u32; 256] = crc_table();
fn crc_update(crc: u32, bytes: &[u8]) -> u32 {
    bytes.iter().fold(crc, |v, b| {
        (v >> 8) ^ TABLE[((v ^ u32::from(*b)) & 0xff) as usize]
    })
}
fn u16le(out: &mut Vec<u8>, n: u16) {
    out.extend(n.to_le_bytes());
}
fn u32le(out: &mut Vec<u8>, n: u32) {
    out.extend(n.to_le_bytes());
}
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn name_len(name: &str) -> io::Result<u16> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err(invalid());
    }
    u16::try_from(name.len()).map_err(|_| invalid())
}
fn extent(name: &str, size: u32) -> u64 {
    30 + name.len() as u64 + u64::from(size) + 16
}
fn central_extent(name: &str) -> u64 {
    46 + name.len() as u64
}
pub(super) fn bounded_sizes(
    installer_name: &str,
    installer_size: u64,
    activation_name: &str,
    activation_size: usize,
) -> io::Result<(u32, u32)> {
    name_len(installer_name)?;
    name_len(activation_name)?;
    let installer = u32::try_from(installer_size).map_err(|_| invalid())?;
    let activation = u32::try_from(activation_size).map_err(|_| invalid())?;
    let total = extent(installer_name, installer)
        + extent(activation_name, activation)
        + central_extent(installer_name)
        + central_extent(activation_name)
        + 22;
    if total > u64::from(u32::MAX) {
        return Err(invalid());
    }
    Ok((installer, activation))
}
struct Entry<'a> {
    name: &'a str,
    crc: u32,
    size: u32,
    offset: u32,
    mode: u32,
}
fn write_entry<'a>(
    out: &mut impl Write,
    mut input: impl Read,
    name: &'a str,
    size: u32,
    offset: u32,
    mode: u32,
) -> io::Result<Entry<'a>> {
    let mut header = Vec::with_capacity(30 + name.len());
    u32le(&mut header, 0x04034b50);
    u16le(&mut header, VERSION);
    u16le(&mut header, FLAGS);
    u16le(&mut header, 0);
    u16le(&mut header, 0);
    u16le(&mut header, DATE);
    for _ in 0..3 {
        u32le(&mut header, 0);
    }
    u16le(&mut header, name_len(name)?);
    u16le(&mut header, 0);
    header.extend(name.as_bytes());
    out.write_all(&header)?;
    let mut remaining = u64::from(size);
    let mut crc = !0u32;
    let mut buffer = vec![0u8; CHUNK];
    while remaining > 0 {
        let n = remaining.min(CHUNK as u64) as usize;
        input.read_exact(&mut buffer[..n])?;
        crc = crc_update(crc, &buffer[..n]);
        out.write_all(&buffer[..n])?;
        remaining -= n as u64;
    }
    // A changed installer must not produce an apparently complete archive.
    let mut extra = [0u8; 1];
    if input.read(&mut extra)? != 0 {
        return Err(invalid());
    }
    crc = !crc;
    let mut descriptor = Vec::with_capacity(16);
    u32le(&mut descriptor, 0x08074b50);
    u32le(&mut descriptor, crc);
    u32le(&mut descriptor, size);
    u32le(&mut descriptor, size);
    out.write_all(&descriptor)?;
    Ok(Entry {
        name,
        crc,
        size,
        offset,
        mode,
    })
}
fn central(out: &mut impl Write, entry: &Entry<'_>) -> io::Result<()> {
    let mut header = Vec::with_capacity(46 + entry.name.len());
    u32le(&mut header, 0x02014b50);
    u16le(&mut header, 0x0314);
    u16le(&mut header, VERSION);
    u16le(&mut header, FLAGS);
    u16le(&mut header, 0);
    u16le(&mut header, 0);
    u16le(&mut header, DATE);
    u32le(&mut header, entry.crc);
    u32le(&mut header, entry.size);
    u32le(&mut header, entry.size);
    u16le(&mut header, name_len(entry.name)?);
    for _ in 0..4 {
        u16le(&mut header, 0);
    }
    u32le(&mut header, entry.mode << 16);
    u32le(&mut header, entry.offset);
    header.extend(entry.name.as_bytes());
    out.write_all(&header)
}
pub(super) fn write_zip(
    out: &mut impl Write,
    installer: impl Read,
    installer_size: u64,
    installer_name: &str,
    activation: &[u8],
    activation_name: &str,
) -> io::Result<()> {
    let (a, b) = bounded_sizes(
        installer_name,
        installer_size,
        activation_name,
        activation.len(),
    )?;
    let first = write_entry(out, installer, installer_name, a, 0, 0o100644)?;
    let second_offset = u32::try_from(extent(installer_name, a)).map_err(|_| invalid())?;
    let second = write_entry(out, activation, activation_name, b, second_offset, 0o100600)?;
    let directory_offset = u32::try_from(u64::from(second_offset) + extent(activation_name, b))
        .map_err(|_| invalid())?;
    central(out, &first)?;
    central(out, &second)?;
    let directory_size =
        u32::try_from(central_extent(installer_name) + central_extent(activation_name))
            .map_err(|_| invalid())?;
    let mut end = Vec::with_capacity(22);
    u32le(&mut end, 0x06054b50);
    u16le(&mut end, 0);
    u16le(&mut end, 0);
    u16le(&mut end, 2);
    u16le(&mut end, 2);
    u32le(&mut end, directory_size);
    u32le(&mut end, directory_offset);
    u16le(&mut end, 0);
    out.write_all(&end)
}
