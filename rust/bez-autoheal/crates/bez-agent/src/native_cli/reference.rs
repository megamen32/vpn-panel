//! What `bezvpn help` says. Every text about commands is made of `COMMANDS`,
//! and the tests compare them with what the program really understands.
//!
//! Programs and AI agents read it too: `help full` holds everything needed to
//! change a route by hand, and it belongs to exactly this version.
use super::*;

/// One form of a command. `<x>` stands for any word, `a|b` for one of several,
/// `[x]` for a word that may be left out.
pub(super) struct Command {
    pub(super) usage: &'static str,
    about: &'static str,
    effect: Effect,
    /// Named in the short help.
    daily: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Effect {
    Reads,
    Changes,
}
use Effect::{Changes, Reads};

const fn daily(usage: &'static str, effect: Effect, about: &'static str) -> Command {
    Command {
        usage,
        about,
        effect,
        daily: true,
    }
}
const fn rare(usage: &'static str, effect: Effect, about: &'static str) -> Command {
    Command {
        usage,
        about,
        effect,
        daily: false,
    }
}

#[rustfmt::skip]
pub(super) const COMMANDS: &[(&str, &[Command])] = &[
    ("Состояние", &[
        daily("status [--json]", Reads, "Включён ли BezVPN, каким способом, какие правила и сервер"),
        daily("check [--json]", Reads, "Открыть Telegram через BezVPN по его правилам: так видно, жив ли VPN"),
        rare("network [--brief]", Reads, "Физическая сеть под BezVPN"),
        rare("logs", Reads, "Последние 100 строк журнала движка"),
        rare("version", Reads, "Версия программы"),
    ]),
    ("Включить и выключить", &[
        daily("on", Changes, "Включить тем способом, который лучше всего подходит этой системе"),
        daily("off", Changes, "Выключить и вернуть прежние настройки сети"),
        rare("runtime quit", Changes, "Выключить и закрыть всё: движок, страницу, значок, обновления; открыть снова: bezvpn web"),
        rare("connection smart-dns", Changes, "Способ вручную, до следующего mode. Через VPN идут только сайты из правил, остальное BezVPN не трогает"),
        rare("connection vpn", Changes, "Весь трафик компьютера проходит через BezVPN, путь каждого сайта решают правила"),
        rare("connection global|http|socks", Changes, "Системный прокси: его слушаются браузеры и часть программ"),
        rare("connection local", Changes, "Работает только локальный прокси, система его не использует"),
        rare("vpn status", Reads, "Состояние туннеля полного VPN"),
        rare("vpn setup", Changes, "Один раз разрешить полный VPN, спросит пароль администратора"),
        rare("vpn kill-switch", Reads, "Включён ли запрет интернета без VPN"),
        rare("vpn kill-switch on|off", Changes, "Закрывать ли интернет, если полный VPN пропал"),
        rare("proxy-mode", Reads, "Вид системного прокси"),
        rare("proxy-mode http|socks", Changes, "Выбрать вид системного прокси"),
    ]),
    ("Один сайт", &[
        daily("why <сайт> [--json]", Reads, "Почему сайт идёт этим путём и что с ним не так"),
        daily("site <сайт> [--json]", Reads, "Как идёт сайт сейчас и кто это решил"),
        daily("site <сайт> vpn|direct", Changes, "Пустить сайт через VPN или напрямую"),
        daily("site <сайт> us|de|fi", Changes, "Открывать сайт только из этой страны, иначе не открывать"),
        rare("site <сайт> direct --real-country", Changes, "Напрямую мимо проверки страны: сайт увидит настоящую страну, спросите человека"),
        daily("site <сайт> default", Changes, "Забыть свой выбор для сайта"),
        rare("site [--json]", Reads, "Все сайты, для которых путь выбран лично"),
        rare("route-check <сайт>", Reads, "Какое правило движка сработает для сайта, JSON"),
        rare("heal test <https://адрес>", Changes, "Проверить сайт напрямую; если не открылся, на 24 часа пустить через VPN"),
        rare("heal status", Reads, "Временные правила, которые поставила проверка, JSON"),
        rare("heal drop <сайт>", Changes, "Убрать временное правило"),
        rare("heal on|off", Changes, "Разрешить временные правила или убрать их все"),
        rare("heal replay <файл.har>", Changes, "Проверить все сайты, которые не открылись в записи браузера"),
    ]),
    ("Правила для всех сайтов", &[
        daily("mode smart|except|except-ru|except-cn|except-ir|full", Changes, "Через VPN: нужные сайты | всё, кроме одной страны (Россия по умолчанию, Китай или Иран) | всё"),
        rare("mode proxy", Changes, "VPN выключен, BezVPN остаётся прокси для программ"),
        rare("profile smart|ru|except-cn|except-ir|full", Changes, "Сменить только правила, без способа подключения"),
        rare("profile <правила> --offline", Changes, "То же из сохранённой копии, если сервер настроек недоступен"),
        rare("update", Changes, "Скачать свежие правила и серверы"),
        rare("site-policy", Reads, "Личные правила и группы сайтов вместе с рекомендациями, JSON"),
        rare("site-policy --file <файл.json>", Changes, "Заменить их целиком; сначала сохраните вывод site-policy"),
        rare("follow", Reads, "На чьи правила вы подписаны, JSON"),
        rare("follow <ID>", Changes, "Подписаться на правила другого человека, ваши остаются главнее"),
        rare("follow off", Changes, "Отписаться"),
        rare("profile custom", Changes, "Только свои списки доменов из custom show, поверх умных правил"),
        rare("custom show", Reads, "Свои списки для profile custom, JSON"),
        rare("custom-policy <JSON>", Changes, "Заменить их: {\"direct\":[],\"proxy\":[],\"block\":[]}"),
    ]),
    ("Сервер и страна", &[
        daily("endpoint list [--json]", Reads, "Какие серверы есть"),
        daily("endpoint <сервер>", Changes, "Закрепить сервер за основной группой, то есть за сайтами без своей группы"),
        daily("endpoint auto", Changes, "Вернуть основной группе автовыбор по скорости"),
        rare("endpoint group <id> <сервер>|auto", Changes, "То же для одной группы; id групп: bezvpn status --json, поле endpoint.groups"),
        rare("endpoint status [--json]", Reads, "Какой сервер или автовыбор задан основной группе"),
        rare("endpoint auto maxspeed|leastping|balanced", Changes, "Автовыбор основной группы: по скорости, по задержке, вперемешку"),
        rare("exit-country [--json]", Reads, "Какая страна выбрана для сайтов без своей группы и какие есть"),
        rare("exit-country us|de|fi|auto", Changes, "Страна выхода для сайтов, у которых нет своей группы"),
        rare("routes", Reads, "Каталог серверов: вход, выход, реле, JSON"),
        rare("egress status", Reads, "Какую страну видят сайты групп с проверкой страны, JSON"),
        rare("egress check", Changes, "Проверить страну сейчас, не дожидаясь очереди, JSON"),
        rare("decisions check [файл]", Reads, "Повторить решения автовыбора из журнала"),
    ]),
    ("Подписки", &[
        rare("source list [--json]", Reads, "Подписки других VPN"),
        rare("source add <ссылка> [название]", Changes, "Добавить подписку или ссылку на сервер"),
        rare("source reserve <прокси> [название]", Changes, "Добавить запасной прокси, например socks5://127.0.0.1:1080"),
        rare("source refresh [id]", Changes, "Обновить подписки"),
        rare("source rename <id> <название>", Changes, "Переименовать подписку"),
        rare("source remove <id>", Changes, "Удалить подписку"),
        rare("source use all|own|<id>", Changes, "Чьими серверами пользоваться"),
    ]),
    ("Программы", &[
        rare("proxy", Reads, "Команды, которые пускают программы этого терминала через BezVPN"),
        rare("unproxy", Reads, "Команды, которые это отменяют"),
        rare("cline", Reads, "Настройки прокси для Cline и VS Code"),
        rare("codex [аргументы]", Changes, "Запустить установленный Codex через BezVPN"),
        rare("browser install|remove", Changes, "Подключить расширение Chrome к BezVPN или отключить"),
        rare("browser status", Reads, "Подключено ли расширение Chrome"),
    ]),
    ("Сама программа", &[
        daily("web", Changes, "Открыть страницу управления, http://127.0.0.1:28110/"),
        rare("tray start|stop", Changes, "Показать или скрыть значок"),
        rare("upgrade", Changes, "Обновить программу сейчас"),
        rare("auto-update status", Reads, "Включено ли автообновление, JSON"),
        rare("auto-update on|off|check|now", Changes, "Автообновление: включить, выключить, проверить, поставить"),
        rare("telemetry status", Reads, "Отправляется ли статистика"),
        rare("telemetry on|off", Changes, "Включить или выключить статистику"),
        rare("remove [--settings]", Changes, "Удалить программу, с ключом и настройки (Linux, Windows)"),
    ]),
    ("Для macOS", &[
        rare("network-services", Reads, "Сетевые службы и их DNS, JSON"),
        rare("hosts status", Reads, "Записи BezVPN в /etc/hosts"),
        rare("hosts sync|off", Changes, "Обновить эти записи или убрать"),
        rare("smart-dns-health get|verify", Reads, "Настройки проверок Smart DNS | проверить сейчас, JSON"),
        rare("smart-dns-health set <JSON>", Changes, "Изменить настройки проверок Smart DNS"),
        rare("tailscale-smart status|plan", Reads, "Связка с Tailscale, JSON"),
        rare("tailscale-smart apply|restore", Changes, "Включить связку с Tailscale или вернуть как было"),
    ]),
    ("Справка", &[
        rare("help", Reads, "Короткая подсказка"),
        rare("help full", Reads, "Всё руководство"),
        rare("help skill", Reads, "Навык для ИИ-агентов, файл SKILL.md"),
        rare("help <команда>", Reads, "Об одной команде; то же самое: bezvpn <команда> --help"),
    ]),
];

const GUIDE: &str = include_str!("reference/guide.md");
const SKILL: &str = include_str!("reference/skill.md");
/// Where the guide puts the list of commands.
const LIST_MARK: &str = "{{COMMANDS}}\n";
/// The guide in the folder of the settings: whoever looks there for the file of
/// the engine reads first that it is not to be edited.
#[cfg_attr(target_os = "android", allow(dead_code))]
const GUIDE_FILE: &str = "README.md";

fn all() -> impl Iterator<Item = &'static Command> {
    COMMANDS.iter().flat_map(|(_, commands)| *commands)
}
fn word(command: &Command) -> &'static str {
    command.usage.split(' ').next().unwrap_or_default()
}
fn line(command: &Command) -> String {
    let mark = match command.effect {
        Reads => ' ',
        Changes => '*',
    };
    format!("{mark} {:<27} {}\n", command.usage, command.about)
}

fn guide() -> String {
    let row = |command: &Command| {
        let mark = match command.effect {
            Reads => "",
            Changes => " **Меняет.**",
        };
        format!("- `bezvpn {}`:{mark} {}", command.usage, command.about)
    };
    let part = |(title, commands): &(&str, &[Command])| {
        let rows = commands.iter().map(row).collect::<Vec<_>>();
        format!("### {title}\n\n{}\n", rows.join("\n"))
    };
    let list = COMMANDS.iter().map(part).collect::<Vec<_>>();
    GUIDE.replace(LIST_MARK, &list.join("\n"))
}
fn short(file: Option<&Path>) -> String {
    let lines = all().filter(|command| command.daily).map(line);
    let lines = lines.collect::<Vec<_>>().concat();
    let file = file
        .map(|path| format!("  или файл {}\n", path.display()))
        .unwrap_or_default();
    format!(
        "BezVPN\nКоманды: bezvpn <команда>. Звёздочка: команда что-то меняет\n\n{lines}\n\
         Об одной команде: bezvpn help <команда>\n\
         Все команды и что делать, если сайт не открывается (людям и ИИ-агентам):\n  \
         bezvpn help full\n{file}"
    )
}
fn about(name: &str) -> Option<String> {
    let forms = all()
        .filter(|command| word(command) == name)
        .map(|command| {
            let mark = match command.effect {
                Reads => "",
                Changes => "Меняет. ",
            };
            format!("bezvpn {}\n    {mark}{}\n", command.usage, command.about)
        })
        .collect::<Vec<_>>()
        .concat();
    (!forms.is_empty()).then(|| format!("{forms}\nВсё руководство: bezvpn help full\n"))
}

/// What the program says without any words.
pub fn start() -> String {
    short(written().as_deref())
}
/// The answer when the words ask for help and not for a change.
pub fn asked(arguments: &[String]) -> Option<Result<String>> {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words[..] {
        ["help" | "--help" | "-h"] => Some(Ok(start())),
        ["help", "full"] => Some(Ok(guide())),
        ["help", "skill"] => Some(Ok(SKILL.into())),
        ["help", name, ..] => Some(about(name).ok_or_else(|| unknown(&words[1..]).into())),
        // Everything after `codex` belongs to Codex.
        ["codex", ..] => None,
        [name, .., "--help" | "-h"] => about(name).map(Ok),
        _ => None,
    }
}
pub fn unknown(words: &[&str]) -> String {
    let typed = words.first().copied().unwrap_or_default();
    let near = all()
        .map(word)
        .filter(|known| alike(known, typed))
        .map(|known| format!("Похожая команда: bezvpn help {known}\n"))
        .next()
        .unwrap_or_default();
    format!(
        "нет команды «{}»\n{near}Все команды: bezvpn help",
        words.join(" ")
    )
}
/// One letter more, less or another, or two that changed places.
fn alike(known: &str, typed: &str) -> bool {
    let (known, typed): (Vec<char>, Vec<char>) = (known.chars().collect(), typed.chars().collect());
    let (long, short) = if known.len() < typed.len() {
        (&typed, &known)
    } else {
        (&known, &typed)
    };
    if short.len() < 3 || long.len() - short.len() > 1 {
        return false;
    }
    let start = long.iter().zip(short).take_while(|(a, b)| a == b).count();
    let (long, short) = (&long[start..], &short[start..]);
    match (long, short) {
        ([], _) | ([_], []) => true,
        ([a, b, rest @ ..], [c, d, tail @ ..]) if a == d && b == c && rest == tail => true,
        _ if long.len() == short.len() => long[1..] == short[1..],
        _ => long[1..] == *short,
    }
}

/// What the command line has to say about the wrong words after a command.
pub(crate) const WRONG_WORDS: &str = "invalid native command arguments";

/// Errors of the shared code are also read by the page, so they stay as they
/// are. The command line adds what to do next.
pub fn explained(arguments: &[String], error: &str) -> String {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    if error == WRONG_WORDS {
        let name = words.first().copied().unwrap_or_default();
        return match about(name) {
            Some(forms) => format!("так нельзя: bezvpn {}\n\n{forms}", words.join(" ")),
            None => unknown(&words),
        }
        .trim_end()
        .into();
    }
    match advice(&words, error) {
        Some(advice) => format!("{error}\nЧто делать: {advice}"),
        None => error.into(),
    }
}
fn advice(words: &[&str], error: &str) -> Option<String> {
    let says = |part: &str| error.contains(part);
    let same = || words.join(" ");
    Some(if says("confirmation_required:profile-cache") {
        format!(
            "сервер настроек не ответил, но есть сохранённая копия. Взять её: bezvpn {} --offline",
            same()
        )
    } else if says("confirmation_required:hosts-unverified") {
        format!(
            "адреса не прошли проверку. Записать их всё равно: bezvpn {} --accept-unverified",
            same()
        )
    } else if says("(os error 2)") && words.contains(&"--file") {
        "такого файла нет, проверьте путь".into()
    } else if says("unsupported connection mode") {
        "способы: bezvpn connection smart-dns|vpn|global|local".into()
    } else if says("(os error 2)") {
        "серверов ещё нет. Добавьте подписку: bezvpn source add <ссылка>, или войдите на странице: bezvpn web"
            .into()
    } else if says("local Xray is not running") {
        "BezVPN выключен, включите: bezvpn on".into()
    } else if says("unknown endpoint") {
        "такого сервера нет, список: bezvpn endpoint list".into()
    } else if says("unknown group") {
        "id групп: bezvpn status --json, поле endpoint.groups; основная: main".into()
    } else if says("unknown routing profile") {
        "выберите правила: bezvpn mode smart|except|except-ru|except-cn|except-ir|full".into()
    } else if says("enable automatic endpoints before choosing a country") {
        "сейчас закреплён один сервер. Сначала верните автовыбор: bezvpn endpoint auto".into()
    } else if says("country is unavailable") {
        "сервера в этой стране нет, список серверов: bezvpn endpoint list".into()
    } else if says("policy_conflict") {
        "правила успели измениться. Прочитайте их снова: bezvpn site-policy".into()
    } else if says("invalid site host") {
        "нужен адрес сайта, например example.com".into()
    } else {
        return None;
    })
}

fn file() -> Result<PathBuf> {
    Ok(state_dir()?.join(GUIDE_FILE))
}
/// The file, if it is there and tells about this very version.
fn written() -> Option<PathBuf> {
    let path = file().ok()?;
    let same = fs::read(&path).is_ok_and(|bytes| bytes == guide().as_bytes());
    same.then_some(path)
}
/// Every version puts its own guide next to the settings.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub fn keep_file() -> Result<()> {
    if !set_up() || written().is_some() {
        return Ok(());
    }
    atomic_write(&file()?, guide().as_bytes())
}

#[cfg(test)]
mod tests;
