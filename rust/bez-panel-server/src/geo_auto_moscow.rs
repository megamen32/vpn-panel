//! Bounded TZif v2+ Moscow date projection with no process-global timezone changes.
use std::io;
const MAX_BYTES: usize = 128 * 1024;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidZone;
#[derive(Clone, Copy)]
struct Counts {
    ut: usize,
    std: usize,
    leap: usize,
    time: usize,
    types: usize,
    chars: usize,
}
fn u32_at(b: &[u8], i: usize) -> Option<usize> {
    Some(u32::from_be_bytes(b.get(i..i.checked_add(4)?)?.try_into().ok()?) as usize)
}
fn header(b: &[u8], at: usize) -> Option<(u8, Counts)> {
    let h = b.get(at..at.checked_add(44)?)?;
    if &h[..4] != b"TZif" || !matches!(h[4], b'2' | b'3' | b'4') {
        return None;
    };
    let c = Counts {
        ut: u32_at(h, 20)?,
        std: u32_at(h, 24)?,
        leap: u32_at(h, 28)?,
        time: u32_at(h, 32)?,
        types: u32_at(h, 36)?,
        chars: u32_at(h, 40)?,
    };
    if c.time > 4096
        || !(1..=256).contains(&c.types)
        || !(1..=4096).contains(&c.chars)
        || c.leap != 0
        || !(c.std == 0 || c.std == c.types)
        || !(c.ut == 0 || c.ut == c.types)
    {
        return None;
    }
    Some((h[4], c))
}
fn block_len(c: Counts, w: usize) -> Option<usize> {
    c.time
        .checked_mul(w.checked_add(1)?)?
        .checked_add(c.types.checked_mul(6)?)?
        .checked_add(c.chars)?
        .checked_add(c.leap.checked_mul(w.checked_add(4)?)?)?
        .checked_add(c.std)?
        .checked_add(c.ut)
}
fn fixed_footer(b: &[u8]) -> Option<i32> {
    let s = std::str::from_utf8(b)
        .ok()?
        .strip_prefix('\n')?
        .strip_suffix('\n')?;
    let tail = if let Some(rest) = s.strip_prefix('<') {
        let end = rest.find('>')?;
        let abbr = &rest[..end];
        if abbr.len() < 3
            || !abbr
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-'))
        {
            return None;
        }
        &rest[end + 1..]
    } else {
        let n = s.bytes().take_while(|c| c.is_ascii_alphabetic()).count();
        if n < 3 {
            return None;
        }
        &s[n..]
    };
    let (sign, nums) = if let Some(n) = tail.strip_prefix('-') {
        (-1, n)
    } else {
        (1, tail.strip_prefix('+').unwrap_or(tail))
    };
    let p = nums.split(':').collect::<Vec<_>>();
    if !(1..=3).contains(&p.len())
        || p.iter()
            .any(|s| s.is_empty() || s.len() > 2 || !s.bytes().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    let hour = p[0].parse::<i32>().ok()?;
    let minute = p
        .get(1)
        .map(|s| s.parse::<i32>())
        .transpose()
        .ok()?
        .unwrap_or(0);
    let second = p
        .get(2)
        .map(|s| s.parse::<i32>())
        .transpose()
        .ok()?
        .unwrap_or(0);
    if hour > 24 || minute > 59 || second > 59 || (hour == 24 && (minute != 0 || second != 0)) {
        return None;
    }
    Some(-sign * (hour * 3600 + minute * 60 + second))
}
pub struct MoscowZone {
    transitions: Vec<(i64, usize)>,
    offsets: Vec<i32>,
    future_offset: i32,
}
impl MoscowZone {
    pub fn parse(b: &[u8]) -> Result<Self, InvalidZone> {
        Self::parse_inner(b).ok_or(InvalidZone)
    }
    fn parse_inner(b: &[u8]) -> Option<Self> {
        if b.len() > MAX_BYTES {
            return None;
        }
        let (version, a) = header(b, 0)?;
        let pos = 44usize.checked_add(block_len(a, 4)?)?;
        let (v, c) = header(b, pos)?;
        if v != version {
            return None;
        }
        let start = pos.checked_add(44)?;
        let end = start.checked_add(block_len(c, 8)?)?;
        let d = b.get(start..end)?;
        let times_end = c.time.checked_mul(8)?;
        let ids_end = times_end.checked_add(c.time)?;
        let types_end = ids_end.checked_add(c.types.checked_mul(6)?)?;
        let chars_end = types_end.checked_add(c.chars)?;
        let chars = d.get(types_end..chars_end)?;
        let mut offsets = Vec::with_capacity(c.types);
        for row in d.get(ids_end..types_end)?.chunks_exact(6) {
            let offset = i32::from_be_bytes(row[..4].try_into().ok()?);
            if !(-86400..=86400).contains(&offset)
                || row[4] > 1
                || !(chars.get(row[5] as usize..)?.contains(&0))
            {
                return None;
            }
            offsets.push(offset)
        }
        if d.get(chars_end..)?.iter().any(|&v| v > 1) {
            return None;
        }
        let mut transitions = Vec::with_capacity(c.time);
        for (t, &idx) in d
            .get(..times_end)?
            .chunks_exact(8)
            .zip(d.get(times_end..ids_end)?)
        {
            let when = i64::from_be_bytes(t.try_into().ok()?);
            let idx = idx as usize;
            if idx >= offsets.len() || transitions.last().is_some_and(|(prev, _)| *prev >= when) {
                return None;
            }
            transitions.push((when, idx));
        }
        let future_offset = fixed_footer(b.get(end..)?)?;
        if future_offset != offsets[transitions.last().map(|(_, i)| *i).unwrap_or(0)] {
            return None;
        }
        Some(Self {
            transitions,
            offsets,
            future_offset,
        })
    }
    fn offset_at(&self, seconds: i64) -> i32 {
        let i = self.transitions.partition_point(|(t, _)| *t <= seconds);
        if i == 0 {
            self.offsets[0]
        } else if i == self.transitions.len()
            && self.transitions.last().is_some_and(|(t, _)| seconds > *t)
        {
            self.future_offset
        } else {
            self.offsets[self.transitions[i - 1].1]
        }
    }
}
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(month <= 2), month, day)
}
fn format_minute(ms: i64, offset: i32) -> String {
    if ms <= 0 {
        return "—".into();
    }
    if ms > 8_640_000_000_000_000 {
        return "NaN-NaN-NaN NaN:NaN".into();
    }
    let local = ms.div_euclid(1000) + i64::from(offset);
    let (year, month, day) = civil(local.div_euclid(86_400));
    let sec = local.rem_euclid(86_400);
    let hour = sec / 3600;
    let minute = sec % 3600 / 60;
    format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02}")
}
pub fn format_utc_minute(ms: i64) -> String {
    format_minute(ms, 0)
}
impl MoscowZone {
    pub fn format_local_minute(&self, ms: i64) -> String {
        format_minute(ms, self.offset_at(ms.div_euclid(1000)))
    }
    pub fn format(&self, seconds: f64) -> String {
        let ms = seconds * 1000.0;
        if !ms.is_finite() || ms.abs() > 8_640_000_000_000_000.0 {
            return "Invalid Date".into();
        }
        let seconds = (ms.trunc() as i64).div_euclid(1000);
        let local = seconds + i64::from(self.offset_at(seconds));
        let (year, month, day) = civil(local.div_euclid(86_400));
        let sec = local.rem_euclid(86_400);
        let hour = sec / 3600;
        let minute = sec % 3600 / 60;
        let second = sec % 60;
        let year = if year <= 0 { 1 - year } else { year };
        format!("{day:02}.{month:02}.{year}, {hour:02}:{minute:02}:{second:02}")
    }
}
#[cfg(target_os = "linux")]
pub fn load_system_moscow() -> io::Result<MoscowZone> {
    use std::{
        fs::{canonicalize, OpenOptions},
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::Path,
    };
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid protected Europe/Moscow tzdata",
        )
    };
    let root = canonicalize("/usr/share/zoneinfo").map_err(|_| bad())?;
    let file = canonicalize(Path::new("/usr/share/zoneinfo/Europe/Moscow")).map_err(|_| bad())?;
    if !file.starts_with(&root) || file == root {
        return Err(bad());
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file)
        .map_err(|_| bad())?;
    let m = f.metadata().map_err(|_| bad())?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > MAX_BYTES as u64 {
        return Err(bad());
    }
    let mut b = Vec::new();
    f.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| bad())?;
    MoscowZone::parse(&b).map_err(|_| bad())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fake_zone() -> Vec<u8> {
        fn hdr(out: &mut Vec<u8>) {
            out.extend(b"TZif2");
            out.extend([0u8; 15]);
            for n in [0u32, 0, 0, 1, 2, 8] {
                out.extend(n.to_be_bytes())
            }
        }
        fn block(out: &mut Vec<u8>, wide: bool) {
            if wide {
                out.extend(0i64.to_be_bytes())
            } else {
                out.extend(0i32.to_be_bytes())
            }
            out.push(1);
            out.extend(9000i32.to_be_bytes());
            out.extend([0, 0]);
            out.extend(10800i32.to_be_bytes());
            out.extend([0, 4]);
            out.extend(b"LMT\0MSK\0")
        }
        let mut out = Vec::new();
        hdr(&mut out);
        block(&mut out, false);
        hdr(&mut out);
        block(&mut out, true);
        out.extend(b"\nMSK-3\n");
        out
    }
    #[test]
    fn historical_transition_and_timeclip() {
        let z = MoscowZone::parse(&fake_zone()).unwrap();
        assert_eq!(z.format(-1.0), "01.01.1970, 02:29:59");
        assert_eq!(z.format(0.0), "01.01.1970, 03:00:00");
        assert_eq!(z.format(-0.0009), "01.01.1970, 03:00:00");
        assert_eq!(z.format(-0.0011), "01.01.1970, 02:29:59");
        assert_eq!(z.format(1.0), "01.01.1970, 03:00:01");
        assert_eq!(z.format(f64::NAN), "Invalid Date");
        assert_eq!(z.format(8.64e12 + 1.0), "Invalid Date");
    }
    #[test]
    fn rejects_bad_file() {
        let base = fake_zone();
        for n in [0, 20, 43, 44, base.len() - 1] {
            assert!(MoscowZone::parse(&base[..n]).is_err());
        }
        let mut bad = base.clone();
        let at = 44
            + block_len(
                Counts {
                    ut: 0,
                    std: 0,
                    leap: 0,
                    time: 1,
                    types: 2,
                    chars: 8,
                },
                4,
            )
            .unwrap()
            + 44
            + 8;
        bad[at] = 2;
        assert!(MoscowZone::parse(&bad).is_err());
        let mut bad = base.clone();
        let idx = bad.len() - 2;
        bad[idx] = b'4';
        assert!(MoscowZone::parse(&bad).is_err());
    }
}
