//! Pure limits of the client's own log files.
//!
//! The programs we start append to a file for months, nobody else shortens it.

use super::support_report::lists_opened_connection;

/// A file that has grown past this is shortened.
pub const LIMIT_BYTES: u64 = 10 * 1024 * 1024;
/// The newest part that stays.
pub const KEEP_BYTES: u64 = 1024 * 1024;

pub fn too_long(length: u64) -> bool {
    length > LIMIT_BYTES
}

/// What stays of the newest part: it begins in the middle of a line, and the
/// engine's old list of visited sites is nobody's business.
pub fn kept(newest: &str) -> String {
    newest
        .split_inclusive('\n')
        .skip(1)
        .filter(|line| !lists_opened_connection(line))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_file_past_the_limit_is_shortened() {
        assert!(!too_long(LIMIT_BYTES));
        assert!(too_long(LIMIT_BYTES + 1));
        const { assert!(KEEP_BYTES < LIMIT_BYTES) };
    }
    #[test]
    fn whole_lines_stay_without_visited_sites() {
        assert_eq!(
            kept(
                "half\n2026 [Error] dial\nfrom 1 accepted tcp:example.com:443 [a -> b]\nlast\nopen"
            ),
            "2026 [Error] dial\nlast\nopen"
        );
        assert_eq!(kept("one endless line"), "");
    }
}
