//! The never-sync list: the folders and the names that this device never
//! syncs (cordelia-node#50, point 5 of its definition).
//!
//! A person puts them there with `cordelia sync never`. An entry is one of:
//!
//! - `~`: home memory, whatever name it syncs under;
//! - a folder by its whole path, with everything in it;
//! - a name, with every name under it (`github.com/client-co`);
//! - either with a `*` at its end, for whatever starts so; and `*` alone,
//!   for everything.
//!
//! **One function answers whether a folder may sync** ([`Asks::rules_out`]).
//! It goes by everything that the folder is: its place on the disk, its
//! repository, the name it is mapped under, each remote of the repository,
//! and each other directory whose memory Claude Code keeps in the same
//! folder. **The answer is no where the list covers any of these, or where
//! one cannot be told.** What a session talks about is no part of it.
//!
//! The disk and git are asked with the database's lock let go: at a map, and
//! of every mapped folder in each cycle, at a change of the list and at a
//! publish ([`looks`]). What was answered is kept in the database, and
//! whoever seals or sends something of a folder goes by that ([`held`]): a
//! cycle, a publish, and each pass at a relay. A folder with no answer under
//! the list as it stands is held until there is one.
//!
//! A folder that is held stays mapped. Nothing of it is sent, nothing comes
//! into it, and nothing is forgotten: it goes on from where it was once it
//! is off the list.
//!
//! The list has a place of its own in the database. The list of exclusions
//! of an earlier version is not used for it: `cordelia sync unmap` of those
//! versions put every folder that it unmapped there by itself, and any
//! request to `sync/claude` may write over it.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use cordelia_core::CordeliaError;
use cordelia_core::protocol::NEVER_ASKED_AGAIN_SECS;
use cordelia_storage::meta;

use crate::error::ApiError;
use crate::found::{self, NoAnswer, Repository, from_home};
use crate::shared_routes::shell_word;
use crate::state::AppState;
use crate::sync::{HOME_NAME, clean_path, is_name_byte, mappings, valid_sync_name};
use crate::types::{HeldFolder, NeverStatus, SyncMapping, SyncNeverRequest};

/// The entry that rules out everything.
const EVERYTHING: &str = "*";

/// The list, as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Never {
    /// Its entries, each as [`entry`] writes it, in the order they came.
    Read(Vec<String>),
    /// What is stored, where it is no such list: it may be a later version's.
    NotRead(String),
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

impl Default for Never {
    /// A device that was told nothing has an empty list.
    fn default() -> Self {
        Self::Read(Vec::new())
    }
}

impl Never {
    /// The list that this device stores. An error is the database's.
    pub fn stored(db: &Connection) -> Result<Self, CordeliaError> {
        Ok(match meta::get(db, meta::SYNC_NEVER)? {
            None => Self::default(),
            Some(stored) => Self::from_stored(stored),
        })
    }

    /// Read whole or not at all: an entry that this version would not
    /// write is one that it does not understand.
    fn from_stored(stored: String) -> Self {
        let read: Option<Vec<String>> = serde_json::from_str(&stored).ok();
        let whole = |list: &Vec<String>| {
            list.iter()
                .all(|stored| entry(stored, None).as_ref() == Ok(stored))
        };
        read.filter(whole).map_or(Self::NotRead(stored), Self::Read)
    }

    fn is_empty(&self) -> bool {
        matches!(self, Self::Read(entries) if entries.is_empty())
    }
}

// ── May this folder sync? ────────────────────────────────────────────

/// Why a folder does not sync here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuledOut {
    /// The entry covers the folder itself, or, in words, something else that
    /// the folder is.
    By(String, Option<String>),
    /// The list cannot be read.
    NotRead,
    /// Git does not say which project the repository at this folder is.
    NotTold(String, NoAnswer),
    /// It was not asked yet under the list as it stands.
    NotAsked,
}

impl RuledOut {
    /// Why it does not sync, in words that end a sentence.
    pub fn says(&self, home: Option<&Path>) -> String {
        match self {
            Self::By(entry, what) => {
                let what = what.as_ref().map(|what| format!(", and {what}"));
                let entry = shown(entry, home);
                format!(
                    "your never-sync list has {entry}{}",
                    what.unwrap_or_default()
                )
            }
            Self::NotRead => "this version cannot read your never-sync list".into(),
            Self::NotTold(at, why) => format!(
                "it may be on your never-sync list, and git does not say which project {} is \
                 ({why})",
                from_home(Path::new(at), home)
            ),
            Self::NotAsked => "Cordelia still checks it against your never-sync list".into(),
        }
    }

    /// What a mapping of `folder` is refused with.
    pub fn refuses(&self, folder: &str, home: Option<&Path>) -> String {
        let way_on = match self {
            Self::NotRead => return format!("{NOTHING_MAPPED} {NOT_READ}"),
            Self::By(entry, _) => format!(
                "If you want it to sync, a person has to take that off the list first. Run this at \
                 a terminal: cordelia sync never --not {}",
                as_an_argument(entry, home)
            ),
            Self::NotTold(at, _) => format!(
                "To see what git says, run git -C {} remote -v",
                as_an_argument(at, home)
            ),
            Self::NotAsked => "Try again in a moment.".into(),
        };
        format!(
            "{NOTHING_MAPPED} {} does not sync on this device: {}. {way_on}",
            from_home(Path::new(folder), home),
            self.says(home)
        )
    }
}

/// How each refusal of a mapping by the list begins.
pub const NOTHING_MAPPED: &str = "Nothing was mapped.";

/// `text` as two spellings of one name on a disk compare: in one case, and
/// with each accent apart from its letter. It is so on every system. *Its
/// cost:* on Linux an entry also covers a folder that differs only in case.
fn folded(text: &str) -> String {
    let apart = icu_normalizer::DecomposingNormalizerBorrowed::new_nfd();
    let text = apart.normalize(text);
    let upper = text.chars().flat_map(char::to_uppercase);
    let one_case: String = upper.flat_map(char::to_lowercase).collect();
    apart.normalize(&one_case).into_owned()
}

/// Whether `value` is what `entry` says or is under it, or, where the entry
/// ends in a `*`, starts so.
fn within(entry: &str, value: &str) -> bool {
    match entry.strip_suffix('*') {
        Some(start) => value.starts_with(start),
        None => value
            .strip_prefix(entry)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')),
    }
}

/// Whether the entry `entry` covers the name `name`: a name of a project
/// goes by its path, **whatever the host is,** as a clone through an ssh
/// alias has another. An entry that is a host alone goes by the host.
fn covers_name(entry: &str, name: &str) -> bool {
    if within(entry, name) {
        return true;
    }
    let (Some((_, path)), Some((_, of_entry))) = (name.split_once('/'), entry.split_once('/'))
    else {
        return false;
    };
    of_entry != EVERYTHING && (within(of_entry, path) || within(entry, path))
}

/// Which file a path leads to.
type OnDisk = Option<(u64, u64)>;

/// Which file `path` leads to, as the disk says: the same for each spelling
/// of it, and through a link. `None` where nothing is there.
fn on_disk(path: &Path) -> OnDisk {
    use std::os::unix::fs::MetadataExt;
    #[cfg(test)]
    tests::ASKED.with(|asked| asked.set(asked.get() + 1));
    let at = std::fs::metadata(path).ok()?;
    Some((at.dev(), at.ino()))
}

/// An entry that is a folder, with what the disk says of it. One that ends
/// in a `*` has only its text.
struct FolderEntry<'a> {
    entry: &'a str,
    folded: String,
    at: OnDisk,
    /// The repository that it is in: Claude Code keeps the memory of the
    /// folder with that one's.
    root: OnDisk,
}

impl<'a> FolderEntry<'a> {
    fn of(entry: &'a str, home: OnDisk) -> Self {
        let folder = Path::new(entry.trim_end_matches('*'));
        let root = found::repository_at(folder).and_then(|at| on_disk(&at.root));
        Self {
            entry,
            folded: folded(entry),
            at: on_disk(Path::new(entry)),
            // Home memory is ruled out by an entry of its own.
            root: root.filter(|root| Some(*root) != home),
        }
    }

    /// Whether it covers `dir`, whose memory is kept with `root`: by the
    /// text; and by the disk, which is asked of `dir` and of each folder
    /// above it.
    fn covers(&self, dir: &Path, root: OnDisk) -> bool {
        let is_it = |folder: &Path| on_disk(folder) == self.at;
        within(&self.folded, &folded(&dir.to_string_lossy()))
            || (self.at.is_some() && dir.ancestors().any(is_it))
            || (self.root.is_some() && self.root == root)
    }
}

/// What tells one state of a file from another.
type Stamp = Option<(SystemTime, u64)>;

fn stamp(file: &Path) -> Stamp {
    let at = std::fs::metadata(file).ok()?;
    Some((at.modified().ok()?, at.len()))
}

/// What was said of a file: as the file then was, and when it was asked.
type Said<T> = (Stamp, Instant, T);

/// What the disk and git said, kept from one look to the next, so that git
/// is not run in every cycle: a repository's remotes until its configuration
/// file changes, and what a Claude Code folder records. All of it goes where
/// the list changes.
#[derive(Debug, Default)]
pub struct Kept {
    list: Vec<String>,
    remotes: HashMap<PathBuf, Said<Result<Vec<String>, NoAnswer>>>,
    recorded: HashMap<PathBuf, Said<Vec<String>>>,
}

impl Kept {
    /// The names that the remotes of `repository` give it, with git given
    /// until `until`. Where git did not say, it is asked again only after a
    /// while: a git that hangs does not hang each cycle.
    fn remotes(&mut self, at: &Repository, until: Instant) -> Result<Vec<String>, NoAnswer> {
        let now = stamp(&at.config);
        let again = Duration::from_secs(NEVER_ASKED_AGAIN_SECS);
        if let Some((then, asked, said)) = self.remotes.get(&at.config)
            && *then == now
            && (said.is_ok() || asked.elapsed() < again)
        {
            return said.clone();
        }
        let said = found::remote_names_by(&at.top, until);
        let kept = (now, Instant::now(), said.clone());
        self.remotes.insert(at.config.clone(), kept);
        said
    }

    /// Each directory whose memory Claude Code keeps in `folder`, its own
    /// folder for one of them, as the transcripts there record. **A session
    /// that began elsewhere keeps its memory where it began:** a directory
    /// that it only moved to is none of these.
    fn recorded(&mut self, folder: &Path) -> Vec<String> {
        let now = stamp(folder);
        // A session that has just begun may not have written its directory.
        let again = Duration::from_secs(NEVER_ASKED_AGAIN_SECS);
        if let Some((then, read, said)) = self.recorded.get(folder)
            && *then == now
            && read.elapsed() < again
        {
            return said.clone();
        }
        let kept_there = |dir: &PathBuf| found::is_claude_folder_for(folder, dir);
        let said = found::recorded_cwds(folder).into_iter().filter(kept_there);
        let said: Vec<String> = said.map(|dir| dir.display().to_string()).collect();
        let kept = (now, Instant::now(), said.clone());
        self.recorded.insert(folder.to_path_buf(), kept);
        said
    }
}

/// Whoever asks whether a folder may sync: the list, and what the answer
/// goes by. It asks the disk and git, and is never used under the
/// database's lock.
pub struct Asks<'a> {
    names: Vec<&'a str>,
    folders: Vec<FolderEntry<'a>>,
    home: Option<&'a Path>,
    claude_dir: &'a Path,
    kept: &'a mut Kept,
    /// Git is given until then for every folder that is asked about.
    until: Instant,
}

impl<'a> Asks<'a> {
    pub fn new(
        list: &'a [String],
        home: Option<&'a Path>,
        claude_dir: &'a Path,
        kept: &'a mut Kept,
    ) -> Self {
        if kept.list != list {
            *kept = Kept {
                list: list.to_vec(),
                ..Kept::default()
            };
        }
        let (folders, names): (Vec<&str>, Vec<&str>) = list
            .iter()
            .map(String::as_str)
            .partition(|entry| entry.starts_with('/'));
        let at_home = home.filter(|_| !folders.is_empty()).and_then(on_disk);
        let folders = folders.into_iter();
        Self {
            names,
            folders: folders.map(|e| FolderEntry::of(e, at_home)).collect(),
            home,
            claude_dir,
            kept,
            until: found::git_deadline(),
        }
    }

    /// **May the folder `folder` sync, mapped under `name`?** `None` where it
    /// may: the list covers nothing that it is, and each could be told.
    /// `recorded` is every other directory that is known to have its memory
    /// in the same Claude Code folder, to which those known now are added.
    pub fn rules_out(
        &mut self,
        folder: &str,
        name: Option<&str>,
        recorded: &mut Vec<String>,
    ) -> Option<RuledOut> {
        // With no list there is nothing to ask of the disk or of git.
        if self.names.is_empty() && self.folders.is_empty() {
            return None;
        }
        let at = Path::new(folder);
        let is_home = self.home.is_some_and(|home| {
            at == home || (on_disk(at).is_some() && on_disk(at) == on_disk(home))
        });
        let by_name = |entry: &&&str| {
            **entry == EVERYTHING
                || (**entry == HOME_NAME && is_home)
                || name.is_some_and(|name| covers_name(entry, name))
        };
        if let Some(entry) = self.names.iter().find(by_name) {
            return Some(RuledOut::By(entry.to_string(), None));
        }
        if let Some(own) = found::claude_folder(self.claude_dir, at) {
            let now = self.kept.recorded(&own).into_iter();
            recorded.extend(now.filter(|dir| dir != folder));
            recorded.sort();
            recorded.dedup();
        }
        let mut not_told = None;
        for dir in std::iter::once(folder).chain(recorded.iter().map(String::as_str)) {
            let shared = (dir != folder).then(|| {
                let dir = from_home(Path::new(dir), self.home);
                format!("Claude Code keeps the memory of {dir} in the same folder")
            });
            let repository = found::repository_at(Path::new(dir));
            let root = repository.as_ref().and_then(|at| on_disk(&at.root));
            let covers = |entry: &&FolderEntry| entry.covers(Path::new(dir), root);
            if let Some(by) = self.folders.iter().find(covers) {
                return Some(RuledOut::By(by.entry.into(), shared));
            }
            // Only the name of a project on the list asks for the remotes, and
            // only of a repository: a plain folder needs no git.
            let asks = self.names.iter().any(|entry| *entry != HOME_NAME);
            let Some(repository) = repository.filter(|_| asks) else {
                continue;
            };
            match self.kept.remotes(&repository, self.until) {
                Ok(remotes) => {
                    let by = |remote: &String| self.names.iter().find(|e| covers_name(e, remote));
                    if let Some((by, remote)) = remotes.iter().find_map(|r| Some((by(r)?, r))) {
                        let says = shared.unwrap_or(format!("a remote of it is {remote}"));
                        return Some(RuledOut::By(by.to_string(), Some(says)));
                    }
                }
                Err(why) => {
                    let at = repository.top.display().to_string();
                    not_told = not_told.or(Some(RuledOut::NotTold(at, why)));
                }
            }
        }
        not_told
    }
}

// ── What was answered, kept ──────────────────────────────────────────

/// What was answered of each mapped folder, and of home memory, under the
/// list as it was then.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Told {
    list: Vec<String>,
    folders: BTreeMap<String, Answer>,
}

/// What was answered of one folder, under the name it had.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Answer {
    name: String,
    ruled_out: Option<RuledOut>,
    /// Since when, in seconds, by the wall clock.
    since: i64,
    /// Every other directory that had its memory in the same Claude Code
    /// folder while the list stood. Claude Code drops old transcripts, and
    /// a folder does not begin to sync again by that.
    recorded: Vec<String>,
}

impl Told {
    fn stored(db: &Connection) -> Result<Self, CordeliaError> {
        let stored = meta::get(db, meta::SYNC_NEVER_TOLD)?;
        let read = stored.and_then(|told| serde_json::from_str(&told).ok());
        Ok(read.unwrap_or_default())
    }

    /// What was answered of `mapping` under `list`.
    fn of(&self, list: &[String], mapping: &SyncMapping) -> Option<&Answer> {
        let answer = self.folders.get(&mapping.folder)?;
        (self.list == list && answer.name == mapping.name).then_some(answer)
    }
}

/// The mappings, for whoever answers with the database's error.
fn mapped(db: &Connection) -> Result<Vec<SyncMapping>, CordeliaError> {
    mappings(db).map_err(|e| CordeliaError::Storage(e.to_string()))
}

/// Each mapped folder that does not sync here, with why, as it was last
/// answered. With no list it reads that there is none, and nothing else.
pub fn held(db: &Connection) -> Result<Vec<HeldFolder>, CordeliaError> {
    let never = Never::stored(db)?;
    if never.is_empty() {
        return Ok(Vec::new());
    }
    let told = Told::stored(db)?;
    let home = crate::sync::home_dir().ok();
    let each = mapped(db)?.into_iter().filter_map(|mapping| {
        let (why, since) = match &never {
            Never::NotRead(_) => (RuledOut::NotRead, 0),
            Never::Read(list) => match told.of(list, &mapping) {
                Some(answer) => (answer.ruled_out.clone()?, answer.since),
                None => (RuledOut::NotAsked, 0),
            },
        };
        Some(HeldFolder {
            says: why.says(home.as_deref()),
            folder: mapping.folder,
            name: mapping.name,
            why,
            since,
        })
    });
    Ok(each.collect())
}

/// Ask of every mapped folder, and of home memory, whether it may sync, and
/// keep the answers ([`held`]). Says whether one changed: the passes at the
/// relays are then to be woken. With no list it reads that there is none, and
/// nothing is asked.
///
/// Where the list or a mapping changed meanwhile, nothing is kept, and what
/// has no answer stays held until the next look.
pub fn looks(state: &AppState, home: Option<&Path>) -> Result<bool, CordeliaError> {
    let lock = || {
        let db = state.db.lock();
        db.map_err(|e| CordeliaError::Storage(e.to_string()))
    };
    let (before, told, claude_dir, home_name) = {
        let db = lock()?;
        let never = Never::stored(&db)?;
        if never.is_empty() {
            return Ok(false);
        }
        let before = (never, mapped(&db)?);
        let dir = meta::get(&db, meta::SYNC_CLAUDE_DIR)?;
        let dir = dir.or(meta::get(&db, meta::SYNC_CLAUDE_LAST_DIR)?);
        let default = || home.unwrap_or(Path::new("/")).join(".claude");
        let home_name = meta::get(&db, meta::SYNC_CLAUDE_HOME_NAME)?;
        (
            before,
            Told::stored(&db)?,
            dir.map_or_else(default, PathBuf::from),
            home_name,
        )
    };
    let Never::Read(list) = &before.0 else {
        return Ok(false);
    };
    let mut asked = before.1.clone();
    if let Some(home) = home.map(|home| home.display().to_string())
        && !asked.iter().any(|mapping| mapping.folder == home)
    {
        let name = home_name.unwrap_or_else(|| HOME_NAME.into());
        asked.push(SyncMapping { folder: home, name });
    }
    let now = chrono::Utc::now().timestamp();
    let mut kept = state.sync_control.never_kept();
    let mut asks = Asks::new(list, home, &claude_dir, &mut kept);
    let mut answers = Told {
        list: list.clone(),
        ..Told::default()
    };
    for mapping in asked {
        let known = told.of(list, &mapping).map(|had| had.recorded.clone());
        let mut recorded = known.unwrap_or_default();
        let ruled_out = asks.rules_out(&mapping.folder, Some(&mapping.name), &mut recorded);
        // The same kind of answer as before stands since then.
        let kind = |of: &Option<RuledOut>| of.as_ref().map(std::mem::discriminant);
        let had = told.folders.get(&mapping.folder);
        let had = had.filter(|had| kind(&had.ruled_out) == kind(&ruled_out));
        let answer = Answer {
            since: had.map_or(now, |had| had.since),
            name: mapping.name,
            ruled_out,
            recorded,
        };
        answers.folders.insert(mapping.folder, answer);
    }
    drop(kept);
    let db = lock()?;
    if answers == told || (Never::stored(&db)?, mapped(&db)?) != before {
        return Ok(false);
    }
    let json =
        serde_json::to_string(&answers).map_err(|e| CordeliaError::Storage(e.to_string()))?;
    meta::set(&db, meta::SYNC_NEVER_TOLD, &json)?;
    Ok(true)
}

/// What a status says of the list. `elsewhere` is the names that only other
/// devices sync.
pub(crate) fn status<'a>(
    db: &Connection,
    home: Option<&Path>,
    elsewhere: impl Iterator<Item = &'a str>,
) -> Result<NeverStatus, CordeliaError> {
    let never = Never::stored(db)?;
    if never.is_empty() {
        return Ok(NeverStatus {
            read: true,
            ..NeverStatus::default()
        });
    }
    let held = held(db)?;
    Ok(match never {
        Never::NotRead(stored) => NeverStatus {
            stored: Some(stored),
            held,
            ..NeverStatus::default()
        },
        Never::Read(entries) => {
            let told = Told::stored(db)?;
            let home = home.and_then(|home| told.folders.get(&home.display().to_string()));
            let covered = |name: &&str| entries.iter().any(|entry| covers_name(entry, name));
            NeverStatus {
                read: true,
                stored: None,
                home: home.is_some_and(|home| home.ruled_out.is_some()),
                names: elsewhere.filter(covered).map(str::to_string).collect(),
                entries,
                held,
            }
        }
    })
}

// ── The list as a person reads and changes it ────────────────────────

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
    db: &Connection,
    change: &SyncNeverRequest,
    home: Option<&Path>,
) -> Result<(), ApiError> {
    let refused = |why: String| ApiError::BadRequest(format!("Nothing changed. {why}"));
    let words = match change {
        SyncNeverRequest::Clear => return emptied(db),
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
    if list.is_empty() {
        return emptied(db);
    }
    let json = serde_json::to_string(&list).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(meta::set(db, meta::SYNC_NEVER, &json)?)
}

/// No list, and nothing that was answered under one.
fn emptied(db: &Connection) -> Result<(), ApiError> {
    meta::remove(db, meta::SYNC_NEVER)?;
    Ok(meta::remove(db, meta::SYNC_NEVER_TOLD)?)
}

#[cfg(test)]
mod tests;
