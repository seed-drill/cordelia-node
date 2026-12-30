//! The never-sync list: the folders and the names that this device never
//! syncs (cordelia-node#50, point 5 of its definition).
//!
//! A person puts them there with `cordelia sync never`. The one place that
//! a mapping is stored refuses what is on it
//! ([`crate::sync::add_mapping_looked`]), so a menu, a terminal and an
//! agent are refused alike. **The list unmaps nothing:** a folder on it
//! that syncs goes on, and the status is red until a person unmaps it.
//!
//! An entry is one of:
//!
//! - `~`: home memory, whatever name it syncs under;
//! - a folder by its whole path, with everything in it;
//! - a name, with every name under it (`github.com/client-co`);
//! - either with a `*` at its end, for whatever starts so; and `*` alone,
//!   for everything.
//!
//! **A list that cannot be read rules out everything,** so that no fault
//! in it lets a folder sync that a person ruled out.
//!
//! It has a place of its own in the database. The list of exclusions of
//! an earlier version is not used for it: `cordelia sync unmap` of those
//! versions put every folder that it unmapped there by itself, and any
//! request to `sync/claude` may write over it.

use std::path::Path;

use cordelia_storage::meta;

use crate::error::ApiError;
use crate::found::from_home;
use crate::shared_routes::shell_word;
use crate::sync::{HOME_NAME, clean_path, is_name_byte, valid_sync_name};
use crate::types::{NeverStatus, SyncMapping, SyncNeverRequest};

/// The entry that rules out everything.
const EVERYTHING: &str = "*";

/// The list, as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Never {
    /// Its entries, each as [`entry`] writes it, in the order they came.
    Read(Vec<String>),
    /// What is stored is no such list: it may be a later version's.
    NotRead,
}

/// Why a folder never syncs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuledOut {
    /// The entry that covers it.
    By(String),
    /// The list cannot be read.
    NotRead,
}

/// What a request is refused with where the list cannot be read.
pub const NOT_READ: &str = "This version cannot read your never-sync list, so nothing was \
    changed. Update Cordelia on this device. If that does not help, empty the list. Run this at a \
    terminal: cordelia sync never --clear";

/// `word` as it stands on the list, or why it cannot. A folder is given by
/// its whole path. `home` is the home directory, where it is known: an
/// entry for it is one for home memory.
pub fn entry(word: &str, home: Option<&Path>) -> Result<String, String> {
    let (start, any) = match word.strip_suffix('*') {
        Some(start) => (start, true),
        None => (word, false),
    };
    if start.contains('*') {
        return Err(format!("{word:?} has a * that is not at its end"));
    }
    if start.starts_with('/') {
        let folder = clean_path(start)
            .ok_or_else(|| format!("{word:?} is not the whole path of a folder"))?;
        let within = start.ends_with('/') && folder != "/";
        return Ok(match any {
            // The root itself is everything in it.
            false if folder == "/" => "/*".into(),
            false if home == Some(Path::new(&folder)) => HOME_NAME.into(),
            false => folder,
            true if within => format!("{folder}/*"),
            true => format!("{folder}*"),
        });
    }
    let name = cordelia_core::sync_name::tidy(word);
    let usable = match name.strip_suffix('*') {
        Some("") => true,
        Some(start) => {
            start.len() <= 200 && !start.starts_with(['-', '~']) && start.bytes().all(is_name_byte)
        }
        None => valid_sync_name(&name),
    };
    match usable {
        true => Ok(name),
        false => Err(format!(
            "{word:?} is not a name that a folder can sync under. Write a folder as ~/folder or \
             /folder"
        )),
    }
}

/// Whether `entry` covers the folder `folder`, or a folder under the name
/// `name`.
fn covers(entry: &str, folder: Option<&str>, name: Option<&str>, home: Option<&Path>) -> bool {
    let within = |value: &str| match entry.strip_suffix('*') {
        Some(start) => value.starts_with(start),
        None => value
            .strip_prefix(entry)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')),
    };
    match entry {
        EVERYTHING => true,
        HOME_NAME => name == Some(HOME_NAME) || folder.is_some_and(|f| home == Some(Path::new(f))),
        _ if entry.starts_with('/') => folder.is_some_and(within),
        _ => name.is_some_and(within),
    }
}

impl Default for Never {
    /// A device that was told nothing has an empty list.
    fn default() -> Self {
        Self::Read(Vec::new())
    }
}

impl Never {
    /// The list that this device stores. An error is the database's.
    pub fn stored(db: &rusqlite::Connection) -> Result<Self, cordelia_core::CordeliaError> {
        Ok(match meta::get(db, meta::SYNC_NEVER)? {
            None => Self::default(),
            Some(stored) => Self::from_stored(&stored),
        })
    }

    /// Read whole or not at all: an entry that this version would not
    /// write is one that it does not understand.
    fn from_stored(stored: &str) -> Self {
        let read: Option<Vec<String>> = serde_json::from_str(stored).ok();
        let whole = |list: &Vec<String>| {
            list.iter()
                .all(|stored| entry(stored, None).as_ref() == Ok(stored))
        };
        read.filter(whole).map_or(Self::NotRead, Self::Read)
    }

    /// The list as a node's answer carries it ([`NeverStatus`]). A node
    /// that says nothing of one has none.
    pub fn answered(status: &serde_json::Value) -> Self {
        let never = &status["never"];
        if never["read"] == false {
            return Self::NotRead;
        }
        let entries = never["entries"].as_array().into_iter().flatten();
        Self::Read(entries.filter_map(|e| Some(e.as_str()?.into())).collect())
    }

    /// Why the folder `folder`, or one under the name `name`, never syncs
    /// here, where it does not.
    pub fn rules_out(
        &self,
        folder: Option<&str>,
        name: Option<&str>,
        home: Option<&Path>,
    ) -> Option<RuledOut> {
        match self {
            Self::NotRead => Some(RuledOut::NotRead),
            Self::Read(entries) => entries
                .iter()
                .find(|entry| covers(entry, folder, name, home))
                .map(|entry| RuledOut::By(entry.clone())),
        }
    }

    /// Whether an entry is a name, or the start of one: a project is then
    /// asked for its own name too.
    pub fn has_names(&self) -> bool {
        match self {
            Self::NotRead => false,
            Self::Read(entries) => entries
                .iter()
                .any(|entry| !entry.starts_with('/') && entry != HOME_NAME),
        }
    }

    /// What a status says of the list: its entries, and each of `mappings`
    /// that it rules out.
    pub(crate) fn status(&self, mappings: &[SyncMapping], home: Option<&Path>) -> NeverStatus {
        let Self::Read(entries) = self else {
            return NeverStatus::default();
        };
        let syncs = mappings.iter().filter(|m| {
            self.rules_out(Some(&m.folder), Some(&m.name), home)
                .is_some()
        });
        NeverStatus {
            read: true,
            entries: entries.clone(),
            syncs: syncs.cloned().collect(),
        }
    }
}

impl RuledOut {
    /// What a mapping of `folder` is refused with.
    pub fn refuses(&self, folder: &str, home: Option<&Path>) -> String {
        match self {
            Self::NotRead => NOT_READ.into(),
            Self::By(entry) => format!(
                "Nothing was mapped. {} never syncs on this device, because your never-sync list \
                 has {}. If you want it to sync, a person has to take that off the list first. Run \
                 this at a terminal: cordelia sync never --not {}",
                from_home(Path::new(folder), home),
                shown(entry, home),
                as_an_argument(entry, home)
            ),
        }
    }
}

/// An entry as a person reads it: a folder from `~`.
pub fn shown(entry: &str, home: Option<&Path>) -> String {
    match entry {
        HOME_NAME => "home memory".into(),
        _ if entry.starts_with('/') => from_home(Path::new(entry), home),
        _ => entry.into(),
    }
}

/// An entry as a shell argument of `cordelia sync never`.
pub fn as_an_argument(entry: &str, home: Option<&Path>) -> String {
    if !entry.starts_with('/') {
        return shell_word(entry);
    }
    match from_home(Path::new(entry), home).strip_prefix("~/") {
        // The shell expands a `~/` that is outside the quotes.
        Some(rest) => format!("~/{}", shell_word(rest)),
        None => shell_word(entry),
    }
}

/// Change the list, with the database's lock held. **All of a request is
/// done or none of it,** so that a bar that hands over its own list knows
/// what the node has. Putting on it what is there changes nothing.
pub fn change(
    db: &rusqlite::Connection,
    change: &SyncNeverRequest,
    home: Option<&Path>,
) -> Result<(), ApiError> {
    let refused = |why: String| ApiError::BadRequest(format!("Nothing changed. {why}"));
    let words = match change {
        SyncNeverRequest::Clear => return Ok(meta::remove(db, meta::SYNC_NEVER)?),
        SyncNeverRequest::Add(words) | SyncNeverRequest::Remove(words) => words,
    };
    if words.is_empty() {
        return Err(refused("Give a folder or a name.".into()));
    }
    let Never::Read(mut list) = Never::stored(db)? else {
        return Err(ApiError::BadRequest(NOT_READ.into()));
    };
    let entries: Vec<String> = words
        .iter()
        .map(|word| entry(word, home))
        .collect::<Result<_, _>>()
        .map_err(refused)?;
    for entry in entries {
        let at = list.iter().position(|had| *had == entry);
        match (change, at) {
            (SyncNeverRequest::Remove(_), Some(at)) => {
                list.remove(at);
            }
            (SyncNeverRequest::Remove(_), None) => {
                let shown = shown(&entry, home);
                return Err(refused(format!(
                    "{shown} is not an entry of your never-sync list. To see the list: cordelia \
                     sync never"
                )));
            }
            (_, None) => list.push(entry),
            (_, Some(_)) => {}
        }
    }
    let json = serde_json::to_string(&list).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(meta::set(db, meta::SYNC_NEVER, &json)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "/home/sam";

    fn home() -> Option<&'static Path> {
        Some(Path::new(HOME))
    }

    fn list(entries: &[&str]) -> Never {
        Never::Read(entries.iter().map(|e| e.to_string()).collect())
    }

    fn add(db: &rusqlite::Connection, words: &[&str]) -> Result<(), ApiError> {
        let words = words.iter().map(|w| w.to_string()).collect();
        change(db, &SyncNeverRequest::Add(words), home())
    }

    /// Each word has one spelling on the list, and that spelling is an
    /// entry as it is. What could never match anything is refused: a
    /// person would take it for a promise.
    #[test]
    fn an_entry_has_one_spelling_and_can_match() {
        for (word, on_the_list) in [
            ("~", "~"),
            ("/home/sam", "~"),
            ("/home/sam/", "~"),
            ("/home/sam/client-work", "/home/sam/client-work"),
            ("/home/sam//client-work/", "/home/sam/client-work"),
            ("/home/sam/odd ", "/home/sam/odd "),
            ("/home/sam/client*", "/home/sam/client*"),
            ("/home/sam/client/*", "/home/sam/client/*"),
            ("/home/sam/*", "/home/sam/*"),
            ("/", "/*"),
            ("/*", "/*"),
            ("*", "*"),
            ("GitHub.com/Client-Co/App.git", "github.com/client-co/app"),
            ("github.com/Client-Co/*", "github.com/client-co/*"),
            ("client*", "client*"),
        ] {
            assert_eq!(entry(word, home()).as_deref(), Ok(on_the_list), "{word}");
            // As it is stored, it is read again.
            assert_eq!(entry(on_the_list, None).as_deref(), Ok(on_the_list));
        }
        for word in [
            "",
            "  ",
            "/home/sam/../other",
            "/home/*/secret",
            "~/client-work",
            "~*",
            "My Folder",
            "https://github.com/client-co/app",
            "git*hub",
            "--home",
            "-*",
            "a\u{1b}[2J",
        ] {
            assert!(entry(word, home()).is_err(), "{word:?}");
        }
    }

    /// What each kind of entry covers, and what it does not: a folder
    /// with what is in it, a name with what is under it, `~` for home
    /// memory alone, and a `*` for any ending.
    #[test]
    fn an_entry_covers_what_it_says_and_no_more() {
        let rules = |entry: &str, folder: &str, name: &str| {
            list(&[entry])
                .rules_out(Some(folder), Some(name), home())
                .is_some()
        };
        let app = "/home/sam/client-work/app";
        for (entry, folder, name, ruled_out) in [
            ("/home/sam/client-work", "/home/sam/client-work", "x", true),
            ("/home/sam/client-work", app, "x", true),
            (
                "/home/sam/client-work",
                "/home/sam/client-work-2",
                "x",
                false,
            ),
            (
                "/home/sam/client-work*",
                "/home/sam/client-work-2",
                "x",
                true,
            ),
            (
                "/home/sam/client-work/*",
                "/home/sam/client-work",
                "x",
                false,
            ),
            ("/home/sam/client-work/*", app, "x", true),
            (
                "github.com/client-co",
                app,
                "github.com/client-co/app",
                true,
            ),
            (
                "github.com/client-co",
                app,
                "github.com/client-co2/app",
                false,
            ),
            (
                "github.com/client-co*",
                app,
                "github.com/client-co2/app",
                true,
            ),
            ("lab", app, "lab", true),
            ("lab", app, "labour", false),
            // A folder's path is no name, and a name is no path.
            ("home", app, "x", false),
            // Home memory, whatever name it has, and no folder in it.
            ("~", HOME, "~", true),
            ("~", HOME, "work-home", true),
            ("~", app, "x", false),
            ("/home/sam/*", HOME, "~", false),
            ("/home", HOME, "~", true),
            ("*", HOME, "~", true),
            ("*", app, "x", true),
        ] {
            assert_eq!(
                rules(entry, folder, name),
                ruled_out,
                "{entry}: {folder}, {name}"
            );
        }
    }

    /// Whatever is stored that this version would not write rules out
    /// everything, and nothing can be added to it or taken off it. An
    /// empty one is where a person begins again.
    #[test]
    fn a_list_that_cannot_be_read_rules_out_everything() {
        let db = cordelia_storage::db::open_in_memory().unwrap();
        for stored in [
            "",
            "{",
            "{}",
            "[1]",
            r#"["a", 1]"#,
            r#"["A"]"#,
            r#"["a/**"]"#,
        ] {
            meta::set(&db, meta::SYNC_NEVER, stored).unwrap();
            let never = Never::stored(&db).unwrap();
            assert_eq!(never, Never::NotRead, "{stored}");
            let by = never.rules_out(Some("/home/sam/app"), Some("x"), home());
            assert_eq!(by, Some(RuledOut::NotRead));
            assert!(!never.status(&[], home()).read);
            assert!(add(&db, &["lab"]).is_err());
            let off = SyncNeverRequest::Remove(vec!["a".into()]);
            assert!(change(&db, &off, home()).is_err());
            let still = meta::get(&db, meta::SYNC_NEVER).unwrap();
            assert_eq!(still.as_deref(), Some(stored));
        }
        change(&db, &SyncNeverRequest::Clear, home()).unwrap();
        assert_eq!(Never::stored(&db).unwrap(), Never::default());
    }

    /// A request is done whole or not at all, and putting on the list what
    /// is there changes nothing: a bar can hand over its own list again.
    #[test]
    fn a_change_of_the_list_is_whole() {
        let db = cordelia_storage::db::open_in_memory().unwrap();
        let stored = || Never::stored(&db).unwrap();
        let handed = ["~", "github.com/Client-Co/*", "/home/sam/client-work/"];
        add(&db, &handed).unwrap();
        let now = list(&["~", "github.com/client-co/*", "/home/sam/client-work"]);
        assert_eq!(stored(), now);
        add(&db, &handed).unwrap();
        assert_eq!(stored(), now);

        for refused in [&["lab", "My Folder"][..], &[]] {
            assert!(add(&db, refused).is_err(), "{refused:?}");
            assert_eq!(stored(), now);
        }
        let off = |words: &[&str]| {
            let words = words.iter().map(|w| w.to_string()).collect();
            change(&db, &SyncNeverRequest::Remove(words), home())
        };
        assert!(off(&["~", "lab"]).is_err());
        assert_eq!(stored(), now);
        off(&["/home/sam", "github.com/client-co/*"]).unwrap();
        assert_eq!(stored(), list(&["/home/sam/client-work"]));
    }

    /// The status says which mappings the list rules out, and an answer
    /// that carries the list is read back as the list.
    #[test]
    fn a_status_says_which_mappings_the_list_rules_out() {
        let mapping = |folder: &str, name: &str| SyncMapping {
            folder: folder.into(),
            name: name.into(),
        };
        let mappings = [
            mapping(HOME, "~"),
            mapping("/home/sam/app", "github.com/client-co/app"),
            mapping("/home/sam/lab", "lab"),
        ];
        let never = list(&["~", "github.com/client-co"]);
        let status = never.status(&mappings, home());
        assert_eq!(status.syncs, mappings[..2]);
        let answer = |never: &Never| serde_json::json!({ "never": never.status(&[], home()) });
        assert_eq!(Never::answered(&answer(&never)), never);
        assert_eq!(Never::answered(&answer(&Never::NotRead)), Never::NotRead);
        // A node of a version before says nothing of a list: it has none.
        assert_eq!(Never::answered(&serde_json::json!({})), Never::default());
    }

    /// The words of a refusal name the entry, as the command takes it.
    #[test]
    fn a_refusal_names_the_entry_and_the_command_that_takes_it_off() {
        let by = |entry: &str| RuledOut::By(entry.into());
        for (entry, folder, says, command) in [
            ("~", HOME, "home memory", "--not ~"),
            (
                "/home/sam/Client Work",
                "/home/sam/Client Work/app",
                "~/Client Work",
                "--not ~/'Client Work'",
            ),
            (
                "github.com/client-co/*",
                "/home/sam/app",
                "github.com/client-co/*",
                "--not 'github.com/client-co/*'",
            ),
        ] {
            let said = by(entry).refuses(folder, home());
            assert!(said.contains(&format!("has {says}. ")), "{said}");
            assert!(said.ends_with(command), "{said}");
        }
    }
}
