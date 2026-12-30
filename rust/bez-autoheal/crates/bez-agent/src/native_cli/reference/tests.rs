use super::*;

/// The words that a form of a command stands for: every choice, with and
/// without the optional words.
fn samples(usage: &str) -> Vec<Vec<String>> {
    usage.split(' ').fold(vec![Vec::new()], |lines, token| {
        let optional = token.starts_with('[');
        let token = token.trim_matches(['[', ']']);
        let words = token.split('|').map(|word| match word {
            "<https://адрес>" => "https://example.com".to_owned(),
            word if optional && !word.starts_with("--") => "x".to_owned(),
            word if word.starts_with('<') || word.starts_with("{\"") => "x".to_owned(),
            word => word.to_owned(),
        });
        let words = words.collect::<Vec<_>>();
        lines
            .iter()
            .flat_map(|line| {
                let longer = words
                    .iter()
                    .map(|word| [line, &[word.clone()][..]].concat());
                optional
                    .then(|| line.clone())
                    .into_iter()
                    .chain(longer)
                    .collect::<Vec<_>>()
            })
            .collect()
    })
}
fn fits(usage: &str, line: &[&str]) -> bool {
    fn from(tokens: &[&str], line: &[&str]) -> bool {
        let Some((token, tokens)) = tokens.split_first() else {
            return line.is_empty();
        };
        let optional = token.starts_with('[');
        let bare = token.trim_matches(['[', ']']);
        let taken = line.split_first().is_some_and(|(word, line)| {
            let any = |form: &str| form.starts_with('<') || optional && !form.starts_with("--");
            (bare == *word || bare.split('|').any(|form| form == *word || any(form)))
                && from(tokens, line)
        });
        taken || optional && from(tokens, line)
    }
    from(&usage.split(' ').collect::<Vec<_>>(), line)
}

// Protects: the help names no command that the program does not have.
#[test]
fn every_described_command_exists() {
    let own = ["help", "codex", "version"];
    for command in all() {
        let words = [word(command).to_owned()];
        // `remove` is there on Linux and Windows only, and the text says so.
        let known = own.contains(&word(command))
            || is_command(&words)
            || crate::runtime_cli::supports(&words)
            || word(command) == "remove";
        assert!(known, "bezvpn {}", command.usage);
    }
}

// Protects: "changes nothing" in the guide is what the program does. An agent
// tries such commands without asking.
#[test]
fn reading_and_changing_are_told_apart_as_the_program_does() {
    let elsewhere = ["help", "codex", "version"];
    for command in all().filter(|command| !elsewhere.contains(&word(command))) {
        for line in samples(command.usage) {
            if crate::runtime_cli::supports(&line) || word(command) == "remove" {
                continue;
            }
            let words = line.iter().map(String::as_str).collect::<Vec<_>>();
            let words = &words[..without_json(&words)];
            // These two are answered before the client takes the words.
            let status = matches!(words, ["status", "--json"] | ["endpoint", _, "--json"]);
            assert_eq!(
                status || only_reads(words),
                command.effect == Reads,
                "bezvpn {}",
                line.join(" ")
            );
        }
    }
}

// Protects: every command in the texts can be typed as it is written.
#[test]
fn the_texts_use_only_described_commands() {
    let mut seen = 0;
    for text in [GUIDE, SKILL] {
        // Code stands between backquotes and on the lines of a code block.
        for code in text.split(['`', '\n']) {
            let code = code
                .trim()
                .trim_start_matches("eval \"$(")
                .trim_end_matches(")\"");
            let code = code.rsplit(" && ").next().unwrap_or_default();
            let Some(line) = code.strip_prefix("bezvpn ") else {
                continue;
            };
            let line = line.split(" > ").next().unwrap_or_default();
            let words = line.split_whitespace().collect::<Vec<_>>();
            // A command as a whole, without any of its forms.
            if matches!(words[..], ["connection" | "endpoint" | "mode" | "profile"]) {
                continue;
            }
            assert!(all().any(|command| fits(command.usage, &words)), "{line}");
            seen += 1;
        }
    }
    assert!(seen > 40, "only {seen} commands were found");
}

#[test]
fn a_form_fits_its_own_words_only() {
    assert!(fits("site <сайт> vpn|direct", &["site", "a.org", "vpn"]));
    assert!(!fits("site <сайт> vpn|direct", &["site", "a.org", "off"]));
    assert!(fits("status [--json]", &["status"]));
    assert!(!fits("status [--json]", &["status", "--yaml"]));
    assert_eq!(samples("a b|c [--json]").len(), 4);
}

#[test]
fn the_short_help_stays_short_and_leads_to_the_guide() {
    let text = short(Some(Path::new("/folder/README.md")));
    assert!(text.lines().count() <= 30, "{text}");
    assert!(text.ends_with("bezvpn help full\n  или файл /folder/README.md\n"));
    assert!(!short(None).contains("или файл"));
    let full = guide();
    assert!(!full.contains("{{"));
    assert!(all().all(|command| full.contains(command.usage)));
}

fn words(line: &str) -> Vec<String> {
    line.split(' ').map(str::to_owned).collect()
}

// Protects: an agent tries `--help` on everything, and that must never run
// the command.
#[test]
fn help_is_answered_instead_of_the_command() {
    let text = |line: &str| asked(&words(line)).map(|help| help.unwrap());
    assert!(text("off --help")
        .unwrap()
        .starts_with("bezvpn off\n    Меняет. "));
    assert!(text("endpoint list -h").unwrap().contains("endpoint auto"));
    assert_eq!(text("help site"), text("site --help"));
    assert!(asked(&words("codex --help")).is_none());
    assert!(asked(&words("site a.org")).is_none());
    assert!(asked(&words("help conection")).unwrap().is_err());
}

#[test]
fn a_mistake_is_answered_with_the_next_step() {
    let told = |line: &str, error: &str| explained(&words(line), error);
    let wrong = told("site a.org off", WRONG_WORDS);
    assert!(wrong.starts_with("так нельзя: bezvpn site a.org off\n"));
    assert!(wrong.contains("bezvpn site <сайт> vpn|direct"));
    assert!(told("endpoint nl", "unknown endpoint").contains("bezvpn endpoint list"));
    assert!(told("profile ru", "confirmation_required:profile-cache")
        .contains("bezvpn profile ru --offline"));
    assert_eq!(told("on", "сервер молчит"), "сервер молчит");
    for (typed, known) in [
        ("stauts", "status"),
        ("endpont", "endpoint"),
        ("sites", "site"),
    ] {
        assert!(
            unknown(&[typed]).contains(&format!("help {known}\n")),
            "{typed}"
        );
    }
    assert!(!unknown(&["probe"]).contains("Похожая"));
}
