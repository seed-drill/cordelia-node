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
pub(crate) fn never(
    config_path: &str,
    what: &[String],
    not: bool,
    clear: bool,
) -> anyhow::Result<()> {
    let ask = |path: &str, body: serde_json::Value| api_post(config_path, path, body);
    let home = real_home();
    if clear {
        ask("/api/v1/sync/never", serde_json::json!("clear"))?;
        println!("Your never-sync list is empty.");
        return Ok(());
    }
    let before = ask("/api/v1/sync/status", serde_json::json!({}))?;
    if what.is_empty() {
        let lines = list_lines(&before, &home);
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
    let Never::Read(had) = Never::answered(&before) else {
        anyhow::bail!("{}", never::NOT_READ);
    };
    let here = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let given: Vec<Given> = what
        .iter()
        .map(|word| given(word, &here, &home, discover::git_deadline()))
        .collect::<Result<_, _>>()?;
    let as_listed = |sent: &String| never::entry(sent, Some(&home)).ok();
    let has = |sent: &String| as_listed(sent).is_some_and(|entry| had.contains(&entry));
    let sent: Vec<String> = given
        .iter()
        .map(|given| match not {
            // Whichever way the list has it.
            true => [&given.sent].into_iter().chain(&given.or).find(|s| has(s)),
            false => None,
        })
        .zip(&given)
        .map(|(listed, given)| listed.unwrap_or(&given.sent).clone())
        .collect();
    let change = match not {
        true => "remove",
        false => "add",
    };
    let after = ask("/api/v1/sync/never", serde_json::json!({ change: sent }))?;
    for (given, sent) in given.iter().zip(&sent) {
        let entry = as_listed(sent).unwrap_or_else(|| sent.clone());
        let says = covers_says(&entry, &home);
        match (not, has(sent)) {
            (true, _) => println!("Taken off your never-sync list: {says}. Nothing was mapped."),
            (false, true) => println!("Already on your never-sync list: {says}."),
            (false, false) => println!("Never synced on this device from now on: {says}."),
        }
        if let Some(note) = given.note.as_ref().filter(|_| !not) {
            println!("{}", history_cmd::printable(note));
        }
    }
    for line in syncs_all_the_same(&after) {
        println!("{line}");
    }
    // It returns once the node has looked under the change, as `unmap`
    // does: what is asked next sees what can be mapped now.
    sync_status_since(config_path, after["generation"].as_u64())?;
    Ok(())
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
