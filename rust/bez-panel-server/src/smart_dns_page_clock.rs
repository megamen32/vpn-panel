//! Pure timestamp/HTTPS syntax for canonical restricted-status producer data.
//! Reject malformed/ambiguous non-ISO dates rather than invent a time.
use crate::smart_dns_restricted_status::RestrictedStatusSyntax;

#[derive(Clone, Copy)]
pub struct RuntimeRestrictedSyntax;
fn number(bytes: &[u8], start: usize, end: usize) -> Option<i64> {
    let s = bytes.get(start..end)?;
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    s.iter().try_fold(0i64, |acc, b| {
        acc.checked_mul(10)?.checked_add(i64::from(*b - b'0'))
    })
}
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let shifted = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * shifted + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
fn timestamp(value: &str) -> Option<i64> {
    let b = value.as_bytes();
    if !value.is_ascii() || b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year = number(b, 0, 4)?;
    let month = number(b, 5, 7)?;
    let day = number(b, 8, 10)?;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => return None,
    };
    if day < 1 || day > days {
        return None;
    }
    let date_ms = days_from_civil(year, month, day) * 86_400_000;
    if b.len() == 10 {
        return Some(date_ms);
    }
    if b.len() < 17 || !matches!(b[10], b'T' | b't') || b[13] != b':' {
        return None;
    }
    let hour = number(b, 11, 13)?;
    let minute = number(b, 14, 16)?;
    if hour > 23 || minute > 59 {
        return None;
    }
    let mut pos = 16;
    let mut second = 0;
    let mut millis = 0;
    if b.get(pos) == Some(&b':') {
        second = number(b, pos + 1, pos + 3)?;
        pos += 3;
        if second > 59 {
            return None;
        }
        if b.get(pos) == Some(&b'.') {
            pos += 1;
            let start = pos;
            while b.get(pos).is_some_and(u8::is_ascii_digit) {
                pos += 1
            }
            if start == pos {
                return None;
            }
            for offset in 0..3 {
                millis *= 10;
                if start + offset < pos {
                    millis += i64::from(b[start + offset] - b'0');
                }
            }
        }
    }
    let offset = match b.get(pos).copied()? {
        b'Z' | b'z' if pos + 1 == b.len() => 0,
        sign @ (b'+' | b'-') => {
            let h = number(b, pos + 1, pos + 3)?;
            let m = if b.get(pos + 3) == Some(&b':') && pos + 6 == b.len() {
                number(b, pos + 4, pos + 6)?
            } else if pos + 5 == b.len() {
                number(b, pos + 3, pos + 5)?
            } else {
                return None;
            };
            if h > 23 || m > 59 {
                return None;
            }
            (h * 60 + m) * 60_000 * if sign == b'+' { 1 } else { -1 }
        }
        _ => return None,
    };
    Some(date_ms + (hour * 3600 + minute * 60 + second) * 1000 + millis - offset)
}
impl RestrictedStatusSyntax for RuntimeRestrictedSyntax {
    fn timestamp_ms(&self, value: &str) -> Option<i64> {
        timestamp(value)
    }
    fn is_https_url(&self, value: &str) -> bool {
        url::Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https" && url.username().is_empty() && url.password().is_none()
        })
    }
}
