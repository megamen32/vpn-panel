//! Pure text of the support report a person saves and sends by themselves.
//!
//! The report must never carry a visited site, an address, an account key or a
//! user name, whatever a log line looks like. Everything recognisable is
//! replaced before the text leaves this module.

const SITE: &str = "<сайт>";
const ADDRESS: &str = "<адрес>";
const KEY: &str = "<ключ>";
const PERSON: &str = "<имя>";
const MAX_LINE: usize = 400;

pub struct Log {
    pub name: String,
    pub text: String,
}

/// `facts` are label and value pairs, `logs` are raw tails of log files.
pub fn compose(facts: &[(&str, String)], logs: &[Log], home: &str, lines: usize) -> String {
    let facts = facts
        .iter()
        .map(|(label, value)| format!("{label}: {}", redact(value, home)));
    let logs = logs.iter().flat_map(|log| {
        let kept = tail(&log.text, home, lines);
        let body = if kept.is_empty() {
            vec!["(записей нет)".to_owned()]
        } else {
            kept
        };
        [String::new(), format!("== {} ==", log.name)]
            .into_iter()
            .chain(body)
            .collect::<Vec<_>>()
    });
    std::iter::once(
        "Отчёт BezVPN. Адреса сайтов, серверов, ключи и имя пользователя убраны.".to_owned(),
    )
    .chain(facts)
    .chain(logs)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n"
}

/// The engine used to write down every connection, that is every visited site.
pub fn lists_opened_connection(line: &str) -> bool {
    line.contains(" accepted ")
}

/// The newest lines, without the engine's list of opened connections.
fn tail(text: &str, home: &str, limit: usize) -> Vec<String> {
    let mut kept = text
        .lines()
        .rev()
        .filter(|line| !line.trim().is_empty() && !lists_opened_connection(line))
        .take(limit)
        .map(|line| redact(&line.chars().take(MAX_LINE).collect::<String>(), home))
        .collect::<Vec<_>>();
    kept.reverse();
    kept
}

pub fn redact(line: &str, home: &str) -> String {
    let line = if home.is_empty() {
        line.to_owned()
    } else {
        line.replace(home, "~")
    };
    let chars = line.chars().collect::<Vec<_>>();
    let mut result = String::with_capacity(line.len());
    let mut position = 0;
    let mut previous = String::new();
    while position < chars.len() {
        if !word_char(chars[position]) {
            result.push(chars[position]);
            position += 1;
            continue;
        }
        let end = end_of(&chars, position, word_char);
        let network = end_of(&chars, position, |c| {
            c.is_ascii_hexdigit() || ":.".contains(c)
        });
        let word = chars[position..end].iter().collect::<String>();
        let numeric = chars[position..network].iter().collect::<String>();
        if network >= end && ipv6(&numeric) {
            result.push_str(ADDRESS);
            position = network;
        } else if chars.get(end) == Some(&'@') {
            result.push_str(PERSON);
            position = end;
        } else if hostname(&word) {
            result.push_str(SITE);
            position = skip_path(&chars, end);
        } else {
            let hidden = replacement(&previous, &word);
            result.push_str(hidden.unwrap_or(&word));
            position = if hidden == Some(KEY) {
                end_of_value(&chars, end)
            } else {
                end
            };
        }
        previous = word.to_lowercase();
    }
    result
}

fn end_of(chars: &[char], from: usize, accepts: impl Fn(char) -> bool) -> usize {
    chars[from..]
        .iter()
        .position(|c| !accepts(*c))
        .map_or(chars.len(), |length| from + length)
}
fn word_char(value: char) -> bool {
    value.is_alphanumeric() || matches!(value, '.' | '_' | '-')
}
/// A key may contain `/`, `+` or `=`: nothing of it may stay behind.
fn end_of_value(chars: &[char], from: usize) -> usize {
    end_of(chars, from, |c| {
        !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | ';' | '&' | ')' | ']' | '}' | '>')
    })
}
/// A path or query after a site can name a page or carry a key.
fn skip_path(chars: &[char], from: usize) -> usize {
    let port = if chars.get(from) == Some(&':') {
        end_of(chars, from + 1, |c| c.is_ascii_digit())
    } else {
        from
    };
    if matches!(chars.get(port), Some('/' | '?' | '#')) {
        end_of(chars, port, |c| {
            !c.is_whitespace() && !matches!(c, '"' | '\'' | '>' | ')' | ']')
        })
    } else {
        from
    }
}
fn replacement(previous: &str, word: &str) -> Option<&'static str> {
    const SECRET_NAMES: [&str; 14] = [
        "token",
        "password",
        "passwd",
        "pass",
        "secret",
        "key",
        "bearer",
        "authorization",
        "uuid",
        "pbk",
        "sid",
        "publickey",
        "shortid",
        "login",
    ];
    if ipv4(word) {
        Some(ADDRESS)
    } else if matches!(previous, "users" | "home" | "user") {
        Some(PERSON)
    } else if key_like(word) || SECRET_NAMES.iter().any(|name| previous.ends_with(name)) {
        Some(KEY)
    } else {
        None
    }
}
fn ipv4(word: &str) -> bool {
    word.trim_end_matches('.')
        .parse::<std::net::Ipv4Addr>()
        .is_ok()
}
fn ipv6(value: &str) -> bool {
    value
        .trim_end_matches([':', '.'])
        .parse::<std::net::Ipv6Addr>()
        .is_ok()
        || value.parse::<std::net::Ipv6Addr>().is_ok()
}
/// Any dotted name whose last part is letters, except names of our own files.
/// Extensions that are also country domains, like `.rs` or `.sh`, count as sites.
fn hostname(word: &str) -> bool {
    const FILES: [&str; 13] = [
        "log", "json", "exe", "dll", "go", "plist", "ps1", "txt", "sock", "conf", "dat", "tmp",
        "pac",
    ];
    let labels = word.trim_matches(['.', '-']).split('.').collect::<Vec<_>>();
    let last = labels.last().copied().unwrap_or_default().to_lowercase();
    labels.len() > 1
        && labels.iter().all(|label| !label.is_empty())
        && last.chars().count() > 1
        && (last.starts_with("xn--") || last.chars().all(char::is_alphabetic))
        && !FILES.contains(&last.as_str())
}
/// UUIDs, tokens, hashes and keys: long and mixed, unlike words or server tags.
fn key_like(word: &str) -> bool {
    let plain = word.chars().filter(|c| c.is_alphanumeric()).count();
    let digits = word.chars().filter(char::is_ascii_digit).count();
    let upper = word.chars().filter(|c| c.is_uppercase()).count();
    let date = word
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '-' | '.' | 'T'));
    plain >= 16 && !date && (digits >= 3 || upper >= 4)
}

#[cfg(test)]
mod tests {
    // Protects: a report sent to somebody else never reveals visited sites,
    // addresses, keys or who uses the computer.
    use super::*;

    #[test]
    fn removes_everything_that_identifies_a_person_or_a_site() {
        let home = "/Users/ivan";
        for (line, expected) in [
            (
                "open https://chat.example.com/c/secret?id=5 failed",
                "open https://<сайт> failed",
            ),
            (
                "dial tcp 203.0.113.7:443: timeout",
                "dial tcp <адрес>:443: timeout",
            ),
            ("dial [2001:db8::7]:443", "dial [<адрес>]:443"),
            (
                "lookup пример.рф: no such host",
                "lookup <сайт>: no such host",
            ),
            ("mail ivan.petrov@example.com", "mail <имя>@<сайт>"),
            ("user 01234567-89ab-4def-8123-456789abcdef", "user <имя>"),
            ("id 01234567-89ab-4def-8123-456789abcdef", "id <ключ>"),
            ("token=abc", "token=<ключ>"),
            ("token=abc/def+ghi= next", "token=<ключ> next"),
            (
                r#"{"password":"a/b+c","mode":"vpn"}"#,
                r#"{"password":"<ключ>","mode":"vpn"}"#,
            ),
            ("Bearer ab/cd+ef==", "Bearer <ключ>"),
            (
                "open https://private.sh/account?session=short failed",
                "open https://<сайт> failed",
            ),
            ("dial blog.rs:443", "dial <сайт>:443"),
            ("configToken: short", "configToken: <ключ>"),
            ("Authorization: Bearer abc", "Authorization: <ключ> <ключ>"),
            (
                "read /Users/ivan/Library/BezVPN/config.json",
                "read ~/Library/BezVPN/config.json",
            ),
            (
                r"read C:\Users\Olga\AppData\bez.log",
                r"read C:\Users\<имя>\AppData\bez.log",
            ),
        ] {
            assert_eq!(redact(line, home), expected, "{line}");
        }
    }

    #[test]
    fn keeps_what_explains_a_failure() {
        for line in [
            "2026/12/24 17:20:33 [Error] transport: connection refused",
            "2026-12-24T17:20:33Z xray-supervisor.stderr.log exit code 2",
            "endpoint us-relay-hysteria2 latency 120.5 ms",
            "Служба VPN не запустилась, режим smart-dns, версия 1.5.0",
        ] {
            assert_eq!(redact(line, "/Users/ivan"), line);
        }
    }

    #[test]
    fn drops_the_list_of_opened_connections_and_keeps_the_newest_lines() {
        let logs = [Log {
            name: "engine".into(),
            text: "first\nfrom 127.0.0.1 accepted tcp:example.com:443\nsecond\nthird\n".into(),
        }];
        let text = compose(&[("Версия", "1.5.0".into())], &logs, "", 2);
        assert!(text.contains("Версия: 1.5.0\n"));
        assert!(text.ends_with("== engine ==\nsecond\nthird\n"));
        assert!(!text.contains("accepted"));
    }
}
