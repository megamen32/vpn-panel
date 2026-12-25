//! The list of folders where a system looks for the commands that people type.

fn same(left: &str, right: &str) -> bool {
    let plain = |folder: &str| folder.trim_end_matches('\\').to_lowercase();
    plain(left) == plain(right)
}

/// The list without the folder. Everything that belongs to others stays as it
/// was written.
pub fn without(list: &str, folder: &str) -> String {
    list.split(';')
        .filter(|entry| entry.is_empty() || !same(entry, folder))
        .collect::<Vec<_>>()
        .join(";")
}

/// The list with the folder in front, once.
pub fn with(list: &str, folder: &str) -> String {
    let rest = without(list, folder);
    if rest.is_empty() {
        folder.to_owned()
    } else {
        format!("{folder};{rest}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: a second installation adds nothing, a removal takes only our
    // folder, and the variables of others are not opened.
    #[test]
    fn our_folder_comes_and_goes_and_the_others_stay() {
        let ours = r"C:\Users\Тест\AppData\Local\BezVPN\bin";
        let others = r"%USERPROFILE%\go\bin;C:\Tools\;";
        let list = with(others, ours);
        assert_eq!(list, format!("{ours};{others}"));
        assert_eq!(with(&list, ours), list);
        let written_otherwise = list.replace("BezVPN\\bin", "bezvpn\\BIN\\");
        assert_eq!(without(&written_otherwise, ours), others);
        assert_eq!(with("", ours), ours);
        assert_eq!(without(ours, ours), "");
    }
}
