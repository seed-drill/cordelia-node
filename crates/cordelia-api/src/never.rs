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
//! the list as it stands is held until there is one. **What cannot be asked now
//! stands as it was answered:** where git has no time left, and a hold of a
//! folder that is not there.
//!
//! An entry for a folder covers that folder, and no copy or clone of it.
//!
//! A folder that is held stays mapped. Nothing of it is sent, nothing comes
//! into it, and nothing is forgotten: it goes on from where it was once it
//! is off the list. **It is unmapped, and its name may stay on this device,**
//! with what a carry brought into it: the name is then held as before, until
//! it is let go here or by the list.
//!
//! The list has a place of its own in the database. The list of exclusions
//! of an earlier version is not used for it: `cordelia sync unmap` of those
//! versions put every folder that it unmapped there by itself, and any
//! request to `sync/claude` may write over it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use cordelia_core::CordeliaError;
use cordelia_core::protocol::{NEVER_ASKED_AGAIN_SECS, NEVER_REMOTES_STAND_SECS};
use cordelia_storage::{meta, person as held_rows};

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
        if *self == Self::NotRead {
            return format!("{NOTHING_MAPPED} {NOT_READ}");
        }
        format!(
            "{NOTHING_MAPPED} {} does not sync on this device: {}. {}",
            from_home(Path::new(folder), home),
            self.says(home),
            self.way_on(home)
        )
    }

    /// What to do where it is to sync.
    fn way_on(&self, home: Option<&Path>) -> String {
        match self {
            Self::By(entry, _) => format!(
                "If you want it to sync, a person has to take that off the list first. Run this at \
                 a terminal: cordelia sync never --not {}",
                as_an_argument(entry, home)
            ),
            Self::NotTold(at, _) => format!(
                "To see what git says, run git -C {} remote -v",
                as_an_argument(at, home)
            ),
            Self::NotRead | Self::NotAsked => "Try again in a moment.".into(),
        }
    }
}

/// What a mapping of another folder under the name of `held` is refused with:
/// a folder that is mapped no more, and of which this device still has
/// something under that name. It would go into the other folder, and out,
/// once the list lets it go.
pub fn refuses_its_name(held: &HeldFolder, home: Option<&Path>) -> String {
    let folder = from_home(Path::new(&held.folder), home);
    let still_has = still_has(&folder, &held.name, &held.says);
    format!("{NOTHING_MAPPED} {still_has} {}", held.why.way_on(home))
}

/// The same in two sentences, for whoever offers no mapping under the name
/// `name`: that this device has something of `folder` under it, why it is not
/// sent, as `says` has it, and how to remove it.
pub fn still_has(folder: &str, name: &str, says: &str) -> String {
    format!(
        "This device still has something of {folder} under the name {name}, and does not send it: \
         {says}. To remove it from this device, run cordelia sync unmap {}.",
        shell_word(name)
    )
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
pub fn covers_name(entry: &str, name: &str) -> bool {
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

    /// Whether it covers `place`: by the text, by the disk, or as a folder in
    /// the same repository.
    fn covers(&self, place: &Place) -> bool {
        place.spelt.iter().any(|at| within(&self.folded, at))
            || self.at.is_some_and(|at| place.at.contains(&at))
            || (self.root.is_some() && self.root == place.root)
    }
}

/// What a directory is asked about by: its path as written and its real one,
/// each folder of either as the disk says, and where its memory is kept.
struct Place {
    spelt: [String; 2],
    at: Vec<(u64, u64)>,
    root: OnDisk,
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
/// file changes, or an hour went by, since that may read other files; and what
/// a Claude Code folder records. All of it goes where the list changes.
#[derive(Debug, Default)]
pub struct Kept {
    list: Vec<String>,
    remotes: HashMap<PathBuf, Said<Result<Vec<String>, NoAnswer>>>,
    recorded: HashMap<PathBuf, Said<Vec<String>>>,
}

impl Kept {
    /// The names that the remotes of `at` give it, with git given until
    /// `until`: `None` where that is over, which is no answer. Where git did
    /// not say, it is asked again only after a while: a git that hangs does
    /// not hang each cycle.
    fn remotes(
        &mut self,
        at: &Repository,
        until: Instant,
    ) -> Option<Result<Vec<String>, NoAnswer>> {
        let now = stamp(&at.config);
        if let Some((then, asked, said)) = self.remotes.get(&at.config) {
            let stands = match said {
                Ok(_) => NEVER_REMOTES_STAND_SECS,
                Err(_) => NEVER_ASKED_AGAIN_SECS,
            };
            if *then == now && asked.elapsed() < Duration::from_secs(stands) {
                return Some(said.clone());
            }
        }
        if Instant::now() >= until {
            return None;
        }
        let said = found::remote_names_by(&at.top, until);
        let kept = (now, Instant::now(), said.clone());
        self.remotes.insert(at.config.clone(), kept);
        Some(said)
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
        let shares = |dir: &String| {
            let dir = from_home(Path::new(dir), self.home);
            Some(format!(
                "Claude Code keeps the memory of {dir} in the same folder"
            ))
        };
        // Each directory that the folder is, with what makes it so.
        let mut dirs: Vec<(String, Option<String>)> = vec![(folder.into(), None)];
        dirs.extend(recorded.iter().map(|dir| (dir.clone(), shares(dir))));
        let mut not_told = None;
        for (dir, says) in dirs {
            let dir = Path::new(&dir);
            let repository = found::repository_at(dir);
            let paths = [dir, &found::real(dir)].map(Path::to_path_buf);
            let place = Place {
                spelt: paths.each_ref().map(|at| folded(&at.to_string_lossy())),
                at: paths
                    .iter()
                    .flat_map(|at| at.ancestors())
                    .filter_map(on_disk)
                    .collect(),
                root: repository.as_ref().and_then(|at| on_disk(&at.root)),
            };
            if let Some(by) = self.folders.iter().find(|entry| entry.covers(&place)) {
                return Some(RuledOut::By(by.entry.into(), says));
            }
            // Only a repository has remotes: a plain folder needs no git.
            let Some(repository) = repository.filter(|_| self.asks_git()) else {
                continue;
            };
            let remotes = match self.kept.remotes(&repository, self.until) {
                Some(Ok(remotes)) => remotes,
                Some(Err(why)) => {
                    let at = repository.top.display().to_string();
                    not_told.get_or_insert(RuledOut::NotTold(at, why));
                    continue;
                }
                None => {
                    not_told.get_or_insert(RuledOut::NotAsked);
                    continue;
                }
            };
            let by = |remote: &String| self.names.iter().find(|entry| covers_name(entry, remote));
            if let Some((by, remote)) = remotes.iter().find_map(|r| Some((by(r)?, r))) {
                let says = says.unwrap_or(format!("a remote of it is {remote}"));
                return Some(RuledOut::By(by.to_string(), Some(says)));
            }
        }
        not_told
    }

    /// Whether git is asked of a repository: where the list has the name of a
    /// project, and a remote can be it.
    fn asks_git(&self) -> bool {
        self.names.iter().any(|entry| *entry != HOME_NAME)
    }

    /// Whether `hold`, which was answered before, stands where the folder
    /// cannot be asked about now.
    fn may_stand(&self, hold: &RuledOut) -> bool {
        match hold {
            RuledOut::By(entry, _) => self.kept.list.contains(entry),
            RuledOut::NotTold(..) => self.asks_git(),
            RuledOut::NotRead | RuledOut::NotAsked => false,
        }
    }
}

// ── What was answered, kept ──────────────────────────────────────────

/// What was answered under the list as it was then: of each mapped folder,
/// and of each that was mapped and whose name this device still has.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Told {
    list: Vec<String>,
    /// Whether it rules out home memory, mapped or not.
    home: bool,
    answers: Vec<Answer>,
}

/// What was answered of one folder, under the name it has or had.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Answer {
    mapping: SyncMapping,
    ruled_out: Option<RuledOut>,
    /// Since when, in seconds, by the wall clock.
    since: i64,
    /// Every other directory that ever had its memory in the same Claude Code
    /// folder. Claude Code drops old transcripts, and a folder does not begin
    /// to sync again by that.
    recorded: Vec<String>,
}

impl Told {
    fn stored(db: &Connection) -> Result<Self, CordeliaError> {
        let stored = meta::get(db, meta::SYNC_NEVER_TOLD)?;
        let read = stored.and_then(|told| serde_json::from_str(&told).ok());
        Ok(read.unwrap_or_default())
    }

    fn store(&self, db: &Connection) -> Result<(), CordeliaError> {
        let json = serde_json::to_string(self);
        let json = json.map_err(|e| CordeliaError::Storage(e.to_string()))?;
        meta::set(db, meta::SYNC_NEVER_TOLD, &json)
    }

    /// What was last answered of `mapping`, whatever the list was then.
    fn of(&self, mapping: &SyncMapping) -> Option<&Answer> {
        self.answers
            .iter()
            .find(|answer| answer.mapping == *mapping)
    }

    /// `mapped`, and then each other folder of which something was answered.
    fn with(&self, mapped: Vec<SyncMapping>) -> Vec<SyncMapping> {
        let others = self.answers.iter().map(|answer| answer.mapping.clone());
        let others = others.filter(|other| !mapped.contains(other));
        let others: Vec<SyncMapping> = others.collect();
        [mapped, others].concat()
    }
}

/// The mappings, for whoever answers with the database's error.
fn mapped(db: &Connection) -> Result<Vec<SyncMapping>, CordeliaError> {
    mappings(db).map_err(|e| CordeliaError::Storage(e.to_string()))
}

/// Each folder that does not sync here, with why, as it was last answered:
/// those that are mapped, and those that were and whose name is still here.
/// **Nothing is sealed or sent under any of their names.** With no list it
/// reads that there is none, and nothing else.
pub fn held(db: &Connection) -> Result<Vec<HeldFolder>, CordeliaError> {
    let never = Never::stored(db)?;
    if never.is_empty() {
        return Ok(Vec::new());
    }
    let told = Told::stored(db)?;
    let home = crate::sync::home_dir().ok();
    let mapped = mapped(db)?;
    let each = told.with(mapped.clone()).into_iter().filter_map(|mapping| {
        let (why, since) = match &never {
            Never::NotRead(_) => (RuledOut::NotRead, 0),
            Never::Read(list) => match told.of(&mapping).filter(|_| told.list == *list) {
                Some(answer) => (answer.ruled_out.clone()?, answer.since),
                None => (RuledOut::NotAsked, 0),
            },
        };
        Some(HeldFolder {
            says: why.says(home.as_deref()),
            mapped: mapped.contains(&mapping),
            folder: mapping.folder,
            name: mapping.name,
            why,
            since,
        })
    });
    Ok(each.collect())
}

/// This device has the name `name` no more: nothing that was answered of a
/// folder under it stands.
pub fn forget(db: &Connection, name: &str) -> Result<(), CordeliaError> {
    let mut told = Told::stored(db)?;
    let had = told.answers.len();
    told.answers.retain(|answer| answer.mapping.name != name);
    match told.answers.len() == had {
        true => Ok(()),
        false => told.store(db),
    }
}

/// Ask of every folder that [`held`] goes by, and of home memory, whether it
/// may sync, and keep the answers. Says whether one changed: the passes at the
/// relays are then to be woken. With no list it reads that there is none, and
/// nothing is asked.
///
/// Where the list or a mapping changed meanwhile, nothing is kept, and what
/// has no answer stays held until the next look.
pub fn looks(state: &AppState, home: Option<&Path>) -> Result<bool, CordeliaError> {
    looks_until(state, home, found::git_deadline())
}

/// [`looks`], with git given until `until` for all of them together.
fn looks_until(
    state: &AppState,
    home: Option<&Path>,
    until: Instant,
) -> Result<bool, CordeliaError> {
    let lock = || {
        let db = state.db.lock();
        db.map_err(|e| CordeliaError::Storage(e.to_string()))
    };
    let (before, told, mut asked, claude_dir, home_name) = {
        let db = lock()?;
        let never = Never::stored(&db)?;
        if never.is_empty() {
            return Ok(false);
        }
        let before = (never, mapped(&db)?);
        let told = Told::stored(&db)?;
        let mut asked = Vec::new();
        for mapping in told.with(before.1.clone()) {
            let is_here = || held_rows::channel_of_name(&db, &mapping.name);
            if before.1.contains(&mapping) || is_here()?.is_some() {
                asked.push(mapping);
            }
        }
        let dir = meta::get(&db, meta::SYNC_CLAUDE_DIR)?;
        let dir = dir.or(meta::get(&db, meta::SYNC_CLAUDE_LAST_DIR)?);
        let default = || home.unwrap_or(Path::new("/")).join(".claude");
        let home_name = meta::get(&db, meta::SYNC_CLAUDE_HOME_NAME)?;
        let dir = dir.map_or_else(default, PathBuf::from);
        (before, told, asked, dir, home_name)
    };
    let Never::Read(list) = &before.0 else {
        return Ok(false);
    };
    let had = |mapping: &SyncMapping| told.of(mapping).and_then(|had| had.ruled_out.as_ref());
    // Last those that git did not tell of the last time: one that hangs uses
    // up the time of nobody else.
    asked.sort_by_key(|mapping| matches!(had(mapping), Some(RuledOut::NotTold(..))));
    let now = chrono::Utc::now().timestamp();
    let mut kept = state.sync_control.never_kept();
    let mut asks = Asks::new(list, home, &claude_dir, &mut kept);
    asks.until = until;
    let home_is = home.map(|home| home.display().to_string()).map(|home| {
        let name = home_name.unwrap_or_else(|| HOME_NAME.into());
        asks.rules_out(&home, Some(&name), &mut Vec::new())
    });
    let mut answers = Told {
        list: list.clone(),
        home: home_is.flatten().is_some(),
        answers: Vec::new(),
    };
    for mapping in asked {
        let last = told.of(&mapping);
        let mut recorded = last.map_or(Vec::new(), |last| last.recorded.clone());
        let mut ruled_out = asks.rules_out(&mapping.folder, Some(&mapping.name), &mut recorded);
        // Where it cannot be asked now, a hold stands while the list has what
        // covered it; and that it may sync, while the list is the same.
        let is_gone = || on_disk(Path::new(&mapping.folder)).is_none();
        if ruled_out == Some(RuledOut::NotAsked) || ruled_out.is_none() && is_gone() {
            ruled_out = match last.map(|last| &last.ruled_out) {
                Some(Some(hold)) if asks.may_stand(hold) => Some(hold.clone()),
                Some(None) if told.list == *list => None,
                _ => ruled_out,
            };
        }
        // The same kind of answer as before stands since then.
        let kind = |of: Option<&RuledOut>| of.map(std::mem::discriminant);
        let same = last.filter(|_| kind(had(&mapping)) == kind(ruled_out.as_ref()));
        answers.answers.push(Answer {
            since: same.map_or(now, |last| last.since),
            mapping,
            ruled_out,
            recorded,
        });
    }
    drop(kept);
    let db = lock()?;
    if answers == told || (Never::stored(&db)?, mapped(&db)?) != before {
        return Ok(false);
    }
    answers.store(&db)?;
    Ok(true)
}

/// What a status says of the list. `elsewhere` is the names that only other
/// devices sync.
pub(crate) fn status<'a>(
    db: &Connection,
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
            let covered = |name: &&str| entries.iter().any(|entry| covers_name(entry, name));
            NeverStatus {
                read: true,
                stored: None,
                home: Told::stored(db)?.home,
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
    let (mut list, words) = match (change, Never::stored(db)?) {
        (SyncNeverRequest::Clear, _) => (Vec::new(), &Vec::new()),
        (_, Never::NotRead(_)) => return Err(ApiError::BadRequest(NOT_READ.into())),
        (SyncNeverRequest::Add(words) | SyncNeverRequest::Remove(words), Never::Read(list)) => {
            if words.is_empty() {
                return Err(refused("Give a folder or a name.".into()));
            }
            (list, words)
        }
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
    // What was answered was so under another list.
    let mut told = Told::stored(db)?;
    told.list.clear();
    told.store(db)?;
    let json = serde_json::to_string(&list).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(meta::set(db, meta::SYNC_NEVER, &json)?)
}

#[cfg(test)]
mod tests;
