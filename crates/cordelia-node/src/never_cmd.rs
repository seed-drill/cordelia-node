//! `cordelia sync never`: the folders and names that this device never
//! syncs (cordelia-node#50, point 5). The list is the node's
//! ([`cordelia_api::never`]): this reads what was typed, and says what
//! changed.

use super::*;

use cordelia_api::never::{self, Never};
use cordelia_sync::claude::HOME_NAME;
use cordelia_sync::discover;
use std::path::{Path, PathBuf};

/// What a word that was typed is, for the list.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Given {
    /// What is sent to the node: a name as it was typed, or a folder by
    /// its whole path. A folder of a repository is the repository, as with
    /// `sync map`: Claude Code keeps one memory for it.
    sent: String,
    /// Each other way that the list may hold it.
    or: Vec<String>,
    /// What to say of how the word was taken, where that may surprise.
    note: Option<String>,
}

impl Given {
    fn plain(sent: String) -> Self {
        Self {
            sent,
            or: Vec::new(),
            note: None,
        }
    }
}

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

/// What `word` stands for, in the directory `here`, with git given until
/// `deadline`. A folder is taken by its real path where it is there, as
/// `sync map` takes one.
fn given(
    word: &str,
    here: &Path,
    home: &Path,
    deadline: std::time::Instant,
) -> anyhow::Result<Given> {
    if word == HOME_NAME {
        return Ok(Given::plain(word.into()));
    }
    if !is_written_as_a_folder(word) {
        let mut name = Given::plain(word.into());
        if here.join(word).is_dir() {
            name.note = Some(format!(
                "{word} was taken as a name. For the folder of that name here: cordelia sync \
                 never {}",
                shell_arg(&here.join(word).display().to_string())
            ));
        }
        return Ok(name);
    }
    let whole: PathBuf = match word.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => here.join(word),
    };
    let shown = |path: &Path| path.display().to_string();
    if word.ends_with('*') {
        // Up to its last `/` it is a folder, taken by its real path.
        let whole = shown(&whole);
        let (folder, name) = whole.rsplit_once('/').unwrap_or(("", &whole));
        let real = match std::fs::canonicalize(format!("{folder}/")) {
            Ok(real) => shown(&real),
            Err(_) => folder.to_string(),
        };
        let start = real.trim_end_matches('/');
        return Ok(Given::plain(format!("{start}/{name}")));
    }
    let Ok(real) = std::fs::canonicalize(&whole) else {
        let mut gone = Given::plain(shown(&whole));
        gone.note = Some(format!(
            "There is no folder {} now. The list has it for when there is.",
            short_path(&shown(&whole))
        ));
        return Ok(gone);
    };
    let Some(root) = discover::memory_root_by(&real, deadline) else {
        anyhow::bail!(
            "git did not answer in time, so Cordelia cannot find the folder with the memory of \
             {}. Nothing changed.",
            short_path(&shown(&real))
        );
    };
    // `sync map` never takes home memory for a folder inside it.
    if root == real || root == home {
        return Ok(Given {
            or: vec![shown(&whole)],
            ..Given::plain(shown(&real))
        });
    }
    Ok(Given {
        sent: shown(&root),
        or: vec![shown(&real), shown(&whole)],
        note: Some(format!(
            "Claude Code keeps one memory for a repository, so {} stands for {}.",
            short_path(&shown(&real)),
            short_path(&shown(&root))
        )),
    })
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

/// The lines of the list, from the node's answer: none where it is empty.
/// `cordelia sync status` prints them too.
pub(crate) fn list_lines(status: &serde_json::Value, home: &Path) -> Vec<String> {
    let mut lines = Vec::new();
    match Never::answered(status) {
        Never::NotRead => lines.push(never::NOT_READ.to_string()),
        Never::Read(entries) if entries.is_empty() => {}
        Never::Read(entries) => {
            lines.push("Never synced on this device:".to_string());
            let each = entries.iter();
            lines.extend(each.map(|entry| format!("  {}", covers_says(entry, home))));
        }
    }
    lines.extend(syncs_all_the_same(status));
    lines
}

/// Each folder that the list rules out and that syncs, with what stops it.
fn syncs_all_the_same(status: &serde_json::Value) -> Vec<String> {
    let folders = status["never"]["syncs"].as_array().into_iter().flatten();
    folders
        .filter_map(|mapping| mapping["folder"].as_str())
        .map(|folder| {
            let shown = history_cmd::printable(&short_path(folder));
            let stops = history_cmd::printable(&shell_arg(folder));
            format!(
                "{shown} is on that list, but it syncs. To stop it: cordelia sync unmap {stops}"
            )
        })
        .collect()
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
    if not || clear {
        let at = terminal::Terminal::at().map_err(|_| anyhow::anyhow!(at_a_terminal_says(what)))?;
        refuse_another_version(config_path)?;
        return match clear {
            true => empties(config_path, &at),
            false => takes_off(config_path, &at, what),
        };
    }
    let home = real_home();
    if what.is_empty() {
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
    refuse_another_version(config_path)?;
    let Never::Read(had) = Never::answered(&never_status(config_path)?) else {
        anyhow::bail!("{}", never::NOT_READ);
    };
    let given = given_here(what, &home)?;
    let sent: Vec<&String> = given.iter().map(|given| &given.sent).collect();
    let after = changes(config_path, serde_json::json!({ "add": sent }))?;
    for given in &given {
        let entry = as_listed(&given.sent, &home);
        let says = covers_says(&entry, &home);
        println!(
            "{}: {says}.",
            match had.contains(&entry) {
                true => "Already on your never-sync list",
                false => "Never synced on this device from now on",
            }
        );
        if let Some(note) = &given.note {
            println!("{}", history_cmd::printable(note));
        }
    }
    for line in syncs_all_the_same(&after) {
        println!("{line}");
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

/// `cordelia sync never --not`: take each entry that `what` names off the
/// list, after a yes. It says first what is not on the list, and asks
/// nothing then.
fn takes_off(config_path: &str, at: &terminal::Terminal, what: &[String]) -> anyhow::Result<()> {
    let home = real_home();
    let Never::Read(had) = Never::answered(&never_status(config_path)?) else {
        anyhow::bail!("{}", never::NOT_READ);
    };
    let mut entries: Vec<String> = Vec::new();
    for given in given_here(what, &home)? {
        // Whichever way the list has it.
        let ways = [&given.sent].into_iter().chain(&given.or);
        let listed = ways.map(|way| as_listed(way, &home));
        let Some(entry) = listed.into_iter().find(|entry| had.contains(entry)) else {
            let entry = as_listed(&given.sent, &home);
            anyhow::bail!(
                "Nothing changed. {} is not an entry of your never-sync list. To see the list: \
                 cordelia sync never",
                history_cmd::printable(&never::shown(&entry, Some(&home)))
            );
        };
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    asks_and_takes_off(config_path, at, &entries, &home)
}

/// `cordelia sync never --clear`: empty the list, after a yes. A list that
/// cannot be read is emptied as it is, and the question says so.
fn empties(config_path: &str, at: &terminal::Terminal) -> anyhow::Result<()> {
    let entries = match Never::answered(&never_status(config_path)?) {
        Never::Read(entries) if entries.is_empty() => {
            println!("Your never-sync list is empty already. Nothing changed.");
            return Ok(());
        }
        Never::Read(entries) => entries,
        Never::NotRead => {
            if !at.yes(EMPTIES_UNREAD)? {
                anyhow::bail!(STAYS_AS_IT_IS);
            }
            changes(config_path, serde_json::json!("clear"))?;
            println!("Your never-sync list is empty. Nothing was mapped.");
            return Ok(());
        }
    };
    asks_and_takes_off(config_path, at, &entries, &real_home())
}

const EMPTIES_UNREAD: &str = "This version cannot read your never-sync list, so it cannot say what \
                              is on it. If you say yes, the list is empty. Then any folder can be \
                              mapped, also one that you ruled out.";

const STAYS_AS_IT_IS: &str = "Nothing changed. Your never-sync list stays as it is.";

/// Ask for a yes to take `entries` off the list, and take them off. **What
/// goes is what was shown:** an entry that came to the list while a person
/// read stays on it.
fn asks_and_takes_off(
    config_path: &str,
    at: &terminal::Terminal,
    entries: &[String],
    home: &Path,
) -> anyhow::Result<()> {
    if !at.yes(&takes_off_says(entries, home))? {
        anyhow::bail!(STAYS_AS_IT_IS);
    }
    let after = changes(config_path, serde_json::json!({ "remove": entries }))?;
    println!("Taken off your never-sync list. Nothing was mapped.");
    let left = list_lines(&after, home);
    if left.is_empty() {
        println!("The list is empty now.");
    }
    for line in left {
        println!("{line}");
    }
    Ok(())
}

/// What a person says yes to where `entries` go from the list.
fn takes_off_says(entries: &[String], home: &Path) -> String {
    let each = entries.iter().map(|entry| covers_says(entry, home));
    format!(
        "This takes off your never-sync list:\n  {}\nIf you say yes, cordelia sync map takes them \
         again, from a menu and from an agent too. What is mapped goes to your other devices. \
         Nothing is mapped now.",
        each.collect::<Vec<_>>().join("\n  ")
    )
}

/// What the node says of sync, the list in it.
fn never_status(config_path: &str) -> anyhow::Result<serde_json::Value> {
    api_post(config_path, "/api/v1/sync/status", serde_json::json!({}))
}

/// Change the list, and give back what the node then says. It returns once
/// the node has looked under the change, as `unmap` does: what is asked next
/// sees what can be mapped now.
fn changes(config_path: &str, change: serde_json::Value) -> anyhow::Result<serde_json::Value> {
    let after = api_post(config_path, "/api/v1/sync/never", change)?;
    sync_status_since(config_path, after["generation"].as_u64())?;
    Ok(after)
}

/// What each of `what` stands for, typed in this directory.
fn given_here(what: &[String], home: &Path) -> anyhow::Result<Vec<Given>> {
    let here = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    what.iter()
        .map(|word| given(word, &here, home, discover::git_deadline()))
        .collect()
}

/// `sent` as the list has it; what can be no entry, as it is.
fn as_listed(sent: &str, home: &Path) -> String {
    never::entry(sent, Some(home)).unwrap_or_else(|_| sent.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A word is a folder where it is written as one, and a name
    /// otherwise, whatever this directory holds. A folder is taken by its
    /// real path, and a folder of a repository as the repository, as `sync
    /// map` takes them: or the list would have what no mapping has.
    #[test]
    fn a_word_is_taken_as_sync_map_takes_it() {
        let top = tempfile::tempdir().unwrap();
        let home = top.path().canonicalize().unwrap();
        let make = |rel: &str| {
            std::fs::create_dir_all(home.join(rel)).unwrap();
            home.join(rel).display().to_string()
        };
        let (client, repo, inside) = (make("client"), make("repo"), make("repo/src"));
        let git = std::process::Command::new("git")
            .args(["-C", &repo, "init", "-q"])
            .status();
        assert!(git.unwrap().success());
        #[cfg(unix)]
        std::os::unix::fs::symlink(&client, home.join("link")).unwrap();
        let of = |word: &str| given(word, &home, &home, discover::git_deadline()).unwrap();
        let at = |rel: &str| home.join(rel).display().to_string();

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
            ("./client", client.clone(), false),
            ("~/client", client.clone(), false),
            (client.as_str(), client.clone(), false),
            ("~/link", client.clone(), false),
            ("~/link/*", at("client/*"), false),
            ("~/cli*", at("cli*"), false),
            ("~/*", at("*"), false),
            ("~/gone", at("gone"), true),
            ("~/repo/src", repo.clone(), true),
        ] {
            let given = of(word);
            assert_eq!(given.sent, sent, "{word}");
            assert_eq!(given.note.is_some(), noted, "{word}: {given:?}");
        }
        // To take one off, each way that the list may have it.
        assert!(of("~/repo/src").or.contains(&inside));
        assert!(of("~/link").or.contains(&at("link")));
    }

    /// What the command is refused with away from a terminal is the command
    /// to run at one, as a shell reads it; and what a person says yes to is
    /// each entry, with all that it covers.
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
        let asks = takes_off_says(&entries, Path::new("/home/sam"));
        assert!(
            asks.contains(
                ":\n  home memory\n  ~/client, with every folder in it\nIf you say yes, "
            ),
            "{asks}"
        );
    }

    /// The list as `sync never` and `sync status` print it: each entry
    /// with what it covers, and what syncs all the same with what stops it.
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
            "syncs": [{ "folder": "/srv/client/a b", "name": "x" }],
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
                "/srv/client/a b is on that list, but it syncs. To stop it: cordelia sync unmap \
                 '/srv/client/a b'",
            ]
        );
        assert!(list_lines(&serde_json::json!({}), home).is_empty());
        let not_read = serde_json::json!({ "never": { "read": false } });
        assert_eq!(list_lines(&not_read, home), [never::NOT_READ]);
    }
}
