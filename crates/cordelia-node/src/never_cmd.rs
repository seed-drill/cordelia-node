//! `cordelia sync never`: the folders and names that this device never
//! syncs (cordelia-node#50, point 5). The list and the question of what it
//! holds are the node's ([`cordelia_api::never`]): this reads what was
//! typed, and says what the node answered.

use super::*;

use cordelia_api::never;
use cordelia_sync::claude::HOME_NAME;
use std::path::{Path, PathBuf};

/// Whether `word` is written as a folder is: from the root, from home, or
/// from here. Any other word is a name, as `sync map` takes one, whatever
/// this directory holds.
fn is_written_as_a_folder(word: &str) -> bool {
    word.starts_with('/')
        || ["~", ".", ".."].contains(&word)
        || ["~/", "./", "../"]
            .iter()
            .any(|from| word.starts_with(from))
}

/// `word`, a folder as it was typed in the directory `here`, by its whole
/// path.
fn whole(word: &str, here: &Path, home: &Path) -> String {
    let whole = match word.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => here.join(word),
    };
    whole.display().to_string()
}

/// What `word` is sent to the node as, typed in the directory `here`: a name
/// as it is, and a folder by its whole path, its real one where it is there.
/// And what to say of it, where that may surprise.
fn given(word: &str, here: &Path, home: &Path) -> (String, Option<String>) {
    if word == HOME_NAME {
        return (word.into(), None);
    }
    if !is_written_as_a_folder(word) {
        let note = here.join(word).is_dir().then(|| {
            let folder = shell_arg(&here.join(word).display().to_string());
            format!(
                "{word} was taken as a name. For the folder of that name here: cordelia sync \
                 never {folder}"
            )
        });
        return (word.into(), note);
    }
    let whole = whole(word, here, home);
    // Up to its last `/`, an entry that ends in a `*` is a folder.
    let (folder, rest) = match word.ends_with('*') {
        true => whole.rsplit_once('/').unwrap_or(("", &whole)),
        false => (whole.as_str(), ""),
    };
    match std::fs::canonicalize(format!("{folder}/")) {
        Ok(real) if rest.is_empty() => (real.display().to_string(), None),
        Ok(real) => (real.join(rest).display().to_string(), None),
        Err(_) if rest.is_empty() => {
            let folder = short_path(&whole);
            let note = "The list has it for when there is.";
            let note = format!("There is no folder {folder} now. {note}");
            (whole, Some(note))
        }
        Err(_) => (whole, None),
    }
}

/// An entry with what it covers, as a person reads it.
fn covers_says(entry: &str, home: &Path) -> String {
    let shown = history_cmd::printable(&never::shown(entry, Some(home)));
    match entry.strip_suffix('*') {
        Some("") => "everything".into(),
        Some(_) => format!("whatever starts with {}", shown.trim_end_matches('*')),
        None if entry == HOME_NAME => shown,
        None if entry.starts_with('/') => format!("{shown}, with every folder in it"),
        None => format!("{shown}, with every name under it"),
    }
}

/// The folders that the list holds, mapped or not, from the node's answer.
fn all_held(status: &serde_json::Value) -> impl Iterator<Item = &serde_json::Value> {
    status["never"]["held"].as_array().into_iter().flatten()
}

/// The mapped folders that the list holds, each with why.
fn held(status: &serde_json::Value) -> Vec<(&str, &str)> {
    let held = all_held(status).filter(|held| held["mapped"] == true);
    held.filter_map(|held| Some((held["folder"].as_str()?, held["says"].as_str()?)))
        .collect()
}

/// What is said of each folder that the list holds, by the node's answer,
/// where a command says that this device has sent what it has to send.
pub(crate) fn not_sent_lines(status: &serde_json::Value) -> Vec<String> {
    let each = all_held(status).map(|held| {
        let text = |of: &str| held[of].as_str().unwrap_or_default();
        let (folder, says) = (short_path(text("folder")), text("says"));
        history_cmd::printable(&format!("{folder} was not sent: {says}."))
    });
    each.collect()
}

/// Whether the list holds the mapped folder `folder`.
pub(crate) fn is_held(status: &serde_json::Value, folder: &str) -> bool {
    held(status).iter().any(|(held, _)| *held == folder)
}

/// What is said of a folder that the list holds, and that may have synced.
pub(crate) const SENT_BEFORE_STAYS: &str = "What it sent before stays on your other devices and at \
                                            the relays. No command takes that back.";

/// The lines of the list, from the node's answer: none where it is empty.
/// `cordelia sync status` prints them too.
pub(crate) fn list_lines(status: &serde_json::Value, home: &Path) -> Vec<String> {
    let mut lines = Vec::new();
    if status["never"]["read"] == false {
        lines.push(never::NOT_READ.to_string());
    }
    let entries = strings(&status["never"]["entries"]);
    if !entries.is_empty() {
        lines.push("Never synced on this device:".to_string());
        let each = entries.iter();
        lines.extend(each.map(|entry| format!("  {}", covers_says(entry, home))));
    }
    for held in all_held(status) {
        let text = |of: &str| held[of].as_str().unwrap_or_default();
        let (folder, name) = (short_path(text("folder")), sync_label(text("name")));
        let stands = match held["mapped"] == true {
            true => format!("{folder} is mapped, and does not sync"),
            false => format!(
                "{folder} is not mapped. This device still has {name}, and does not send it"
            ),
        };
        lines.push(history_cmd::printable(&format!(
            "{stands}: {}.",
            text("says")
        )));
    }
    lines
}

/// `cordelia sync never`: show the list, or change it.
///
/// **What loosens a guard of the person's asks a yes at a terminal, and what
/// tightens it does not.** So `--not` and `--clear` ask, and refuse without
/// a terminal before the node is asked anything. The node's route asks no
/// yes, as no route does.
pub(crate) fn never(
    config_path: &str,
    what: &[String],
    not: bool,
    clear: bool,
) -> anyhow::Result<()> {
    let home = real_home();
    let loosens = not || clear;
    if !loosens && what.is_empty() {
        note_another_version(config_path);
        let lines = list_lines(&never_status(config_path)?, &home);
        for line in &lines {
            println!("{line}");
        }
        if lines.is_empty() {
            println!(
                "Your never-sync list is empty. To add to it: cordelia sync never <folder or name>"
            );
        }
        return Ok(());
    }
    let at = loosens.then(terminal::Terminal::at).transpose();
    let at = at.map_err(|_| anyhow::anyhow!(at_a_terminal_says(what)))?;
    refuse_another_version(config_path)?;
    let before = never_status(config_path)?;
    match at {
        Some(at) => takes_off(config_path, &at, what, &before, &home),
        None => puts_on(config_path, what, &before, &home),
    }
}

/// Put each of `what` on the list, and name each mapped folder that this
/// stops, by its path: a person sees at once where an entry covers more than
/// they meant.
fn puts_on(
    config_path: &str,
    what: &[String],
    before: &serde_json::Value,
    home: &Path,
) -> anyhow::Result<()> {
    let here = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let given: Vec<_> = what.iter().map(|word| given(word, &here, home)).collect();
    let sent: Vec<&String> = given.iter().map(|(sent, _)| sent).collect();
    let after = changes(config_path, serde_json::json!({ "add": sent }))?;
    let had = strings(&before["never"]["entries"]);
    for (sent, note) in &given {
        let entry = never::entry(sent, Some(home)).unwrap_or_else(|_| sent.clone());
        let says = covers_says(&entry, home);
        match had.contains(&entry) {
            true => println!("Already on your never-sync list: {says}."),
            false => println!("Never synced on this device from now on: {says}."),
        }
        if let Some(note) = note {
            println!("{}", history_cmd::printable(note));
        }
    }
    let now = held(&after).into_iter();
    let stopped: Vec<_> = now.filter(|(folder, _)| !is_held(before, folder)).collect();
    for (folder, says) in &stopped {
        let folder = short_path(folder);
        let says = format!("{folder} does not sync from now on: {says}. It stays mapped.");
        println!("{}", history_cmd::printable(&says));
    }
    if !stopped.is_empty() {
        println!("The list is for this device alone. Your other devices go on.");
        println!("{SENT_BEFORE_STAYS}");
    }
    Ok(())
}

/// What `--not` and `--clear` are refused with where their input is no
/// terminal: the command to run at one.
fn at_a_terminal_says(what: &[String]) -> String {
    let command = match what {
        [] => "cordelia sync never --clear".to_string(),
        what => {
            let words: Vec<String> = what.iter().map(|word| shell_arg(word)).collect();
            format!("cordelia sync never --not {}", words.join(" "))
        }
    };
    format!(
        "Nothing changed. Only a person can take something off this list, with a yes at a \
         terminal. Run this at one: {}",
        history_cmd::printable(&command)
    )
}

/// `cordelia sync never --not`, and `--clear` where `what` is empty: take
/// entries off the list, after a yes to what is shown. **What goes is what
/// was shown:** an entry that came to the list while a person read stays on
/// it. A list that cannot be read is shown as it is stored, and emptied.
fn takes_off(
    config_path: &str,
    at: &terminal::Terminal,
    what: &[String],
    before: &serde_json::Value,
    home: &Path,
) -> anyhow::Result<()> {
    let had = strings(&before["never"]["entries"]);
    let (asks, change) = if before["never"]["read"] == false {
        if !what.is_empty() {
            anyhow::bail!("{}", never::NOT_READ);
        }
        let stored = before["never"]["stored"].as_str().unwrap_or_default();
        let asks = format!("{EMPTIES_UNREAD}\n  {}", history_cmd::printable(stored));
        (asks, serde_json::json!("clear"))
    } else {
        let entries = match what {
            [] if had.is_empty() => {
                println!("Your never-sync list is empty already. Nothing changed.");
                return Ok(());
            }
            [] => had,
            what => on_the_list(what, &had, home)?,
        };
        let asks = takes_off_says(&entries, &held_by(before, &entries), home);
        (asks, serde_json::json!({ "remove": entries }))
    };
    if !at.yes(&asks)? {
        anyhow::bail!("Nothing changed. Your never-sync list stays as it is.");
    }
    let after = changes(config_path, change)?;
    println!("Taken off your never-sync list.");
    let left = list_lines(&after, home);
    if left.is_empty() {
        println!("The list is empty now.");
    }
    for line in left {
        println!("{line}");
    }
    Ok(())
}

const EMPTIES_UNREAD: &str = "This version cannot read your never-sync list. If you say yes, the \
                              list is empty, and every folder that is mapped syncs. Write down \
                              what you need of it first. This is what it has:";

/// The entries that `what` names, as `had`, the list, has them: by their
/// spelling, in any case.
fn on_the_list(what: &[String], had: &[String], home: &Path) -> anyhow::Result<Vec<String>> {
    let here = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let mut entries: Vec<String> = Vec::new();
    for word in what {
        // As it was typed too: the folder may be there since, through a link.
        let typed = match is_written_as_a_folder(word) {
            true => whole(word, &here, home),
            false => word.clone(),
        };
        let ways = [given(word, &here, home).0, typed.clone()];
        let ways = ways
            .iter()
            .filter_map(|way| never::entry(way, Some(home)).ok());
        let ways: Vec<String> = ways.map(|way| way.to_lowercase()).collect();
        let is_it = |entry: &&String| ways.contains(&entry.to_lowercase());
        let Some(entry) = had.iter().find(is_it) else {
            anyhow::bail!(
                "Nothing changed. {} is not an entry of your never-sync list. To see the list: \
                 cordelia sync never",
                history_cmd::printable(&short_path(&typed))
            );
        };
        if !entries.contains(entry) {
            entries.push(entry.clone());
        }
    }
    Ok(entries)
}

/// The folders that one of `entries` holds, mapped or not.
fn held_by(status: &serde_json::Value, entries: &[String]) -> Vec<String> {
    let held = status["never"]["held"].as_array().into_iter().flatten();
    let by_one = held.filter(|held| {
        let by = held["why"]["by"][0].as_str();
        by.is_some_and(|by| entries.iter().any(|entry| entry == by))
    });
    by_one
        .filter_map(|held| Some(short_path(held["folder"].as_str()?)))
        .collect()
}

/// What a person says yes to where `entries` go from the list, with the
/// folders that they hold.
fn takes_off_says(entries: &[String], held: &[String], home: &Path) -> String {
    let each = entries.iter().map(|entry| covers_says(entry, home));
    let mut says = format!(
        "This takes off your never-sync list:\n  {}\nIf you say yes, a menu and an agent can map \
         them again. What is mapped goes to your other devices.",
        each.collect::<Vec<_>>().join("\n  ")
    );
    if !held.is_empty() {
        let held = held.iter().map(|folder| history_cmd::printable(folder));
        says.push_str(
            "\nThese do not sync now. What this device has of them goes to your other devices at \
             once:\n  ",
        );
        says.push_str(&held.collect::<Vec<_>>().join("\n  "));
    }
    says
}

/// What the node says of sync, the list in it.
pub(crate) fn never_status(config_path: &str) -> anyhow::Result<serde_json::Value> {
    api_post(config_path, "/api/v1/sync/status", serde_json::json!({}))
}

/// Change the list, and give back what the node then says. It returns once a
/// cycle ran under the change, as `unmap` does: what is asked next sees what
/// can be mapped now.
fn changes(config_path: &str, change: serde_json::Value) -> anyhow::Result<serde_json::Value> {
    let after = api_post(config_path, "/api/v1/sync/never", change)?;
    sync_status_since(config_path, after["generation"].as_u64())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A word is a folder where it is written as one, and a name
    /// otherwise, whatever this directory holds. A folder is sent by its
    /// real path where it is there.
    #[test]
    fn a_word_is_taken_as_sync_map_takes_it() {
        let top = tempfile::tempdir().unwrap();
        let home = top.path().canonicalize().unwrap();
        let at = |rel: &str| home.join(rel).display().to_string();
        std::fs::create_dir_all(home.join("client")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(home.join("client"), home.join("link")).unwrap();
        for (word, sent, noted) in [
            ("~", "~".to_string(), false),
            (
                "github.com/client-co/*",
                "github.com/client-co/*".into(),
                false,
            ),
            ("lab", "lab".into(), false),
            // A folder of that name is here: it is a name all the same.
            ("client", "client".into(), true),
            ("./client", at("client"), false),
            ("~/client", at("client"), false),
            (&at("client"), at("client"), false),
            ("~/link", at("client"), false),
            ("~/link/*", at("client/*"), false),
            ("~/cli*", at("cli*"), false),
            ("~/*", at("*"), false),
            ("~/gone", at("gone"), true),
        ] {
            let (given, note) = given(word, &home, &home);
            assert_eq!(given, sent, "{word}");
            assert_eq!(note.is_some(), noted, "{word}: {note:?}");
        }
        // To take one off: by what it leads to now, by what was typed, and in
        // any case.
        let had = [at("link"), at("client"), "github.com/client-co".into()];
        let found = |word: &str| on_the_list(&[word.into()], &had, &home).unwrap();
        assert_eq!(found("~/link"), [at("link")]);
        assert_eq!(found("~/Client"), [at("client")]);
        assert_eq!(found("GitHub.com/Client-Co"), ["github.com/client-co"]);
        assert!(on_the_list(&["lab".into()], &had, &home).is_err());
    }

    /// What the command is refused with away from a terminal is the command
    /// to run at one, as a shell reads it; and what a person says yes to is
    /// each entry, with all that it covers, and each folder that syncs again.
    #[test]
    fn what_loosens_the_list_is_named_and_shown() {
        for (what, command) in [
            (&[][..], "cordelia sync never --clear"),
            (&["lab"], "cordelia sync never --not lab"),
            (
                &["github.com/client-co/*", "~/Client Work", "~"],
                "cordelia sync never --not 'github.com/client-co/*' ~/'Client Work' ~",
            ),
        ] {
            let what: Vec<String> = what.iter().map(|word| word.to_string()).collect();
            let said = at_a_terminal_says(&what);
            assert!(
                said.ends_with(&format!("Run this at one: {command}")),
                "{said}"
            );
        }
        let entries = ["~".to_string(), "/home/sam/client".into()];
        let home = Path::new("/home/sam");
        let asks = takes_off_says(&entries, &["~/client/app".into()], home);
        assert!(
            asks.contains(
                ":\n  home memory\n  ~/client, with every folder in it\nIf you say yes, "
            ),
            "{asks}"
        );
        assert!(
            asks.ends_with("your other devices at once:\n  ~/client/app"),
            "{asks}"
        );
        assert!(!takes_off_says(&entries, &[], home).contains("at once"));
    }

    /// The list as `sync never` and `sync status` print it: each entry with
    /// what it covers, and each folder that it holds with why, in the node's
    /// words.
    #[test]
    fn the_list_says_what_each_entry_covers() {
        let home = Path::new("/home/sam");
        let entries = [
            "~",
            "/home/sam/client",
            "lab",
            "github.com/client-co/*",
            "*",
        ];
        let status = serde_json::json!({ "never": {
            "read": true, "entries": entries,
            "held": [
                { "folder": "/srv/client/a b", "name": "x", "mapped": true, "says": "it is so" },
                { "folder": "/srv/client/c", "name": "y", "mapped": false, "says": "it is so" },
            ],
        } });
        assert_eq!(
            list_lines(&status, home),
            [
                "Never synced on this device:",
                "  home memory",
                "  ~/client, with every folder in it",
                "  lab, with every name under it",
                "  whatever starts with github.com/client-co/",
                "  everything",
                "/srv/client/a b is mapped, and does not sync: it is so.",
                "/srv/client/c is not mapped. This device still has y, and does not send it: it \
                 is so.",
            ]
        );
        assert!(list_lines(&serde_json::json!({}), home).is_empty());
        let not_read = serde_json::json!({ "never": { "read": false } });
        assert_eq!(list_lines(&not_read, home), [never::NOT_READ]);
    }
}
