//! The leak check of a node (decision 2026-12-22 (secrets), rule 7): what is
//! about to be sealed is checked for each value of a secret that ran here.
//!
//! **The node has no value.** It has a row of each ([`cordelia_crypto::leak`]),
//! which the run gives it that had the value ([`Leaks::given`]). A row of a
//! value under `SECRET_ROW_DISK_MIN_BYTES` is in this process alone, and a
//! restart forgets it until the next run.
//!
//! **Where text is sealed, it was checked first,** with the database's lock
//! let go: a check can take a second. There are three such places:
//!
//! - `publish.rs`, a memory file, which the sync adapter checks
//!   ([`Leaks::file`]) and the local API's own route ([`Leaks::texts`]);
//! - `sender.rs`, a message to the person's own agents ([`Leaks::texts`]);
//! - `shared_sender.rs`, a message in a shared channel (the same).
//!
//! The tests below read the program's source: each file that seals an entry,
//! and each that calls one of the three, is on a list with its reason.
//!
//! **A memory file that is stopped loses nothing.** It stays in its folder as
//! it is, and the other devices keep its last version. The node remembers it
//! across a restart, and it passes once a version of it was checked with that
//! value's row known. Where the row was forgotten, that is once the secret ran
//! again. Or a person lets the file go ([`Leaks::clear`]).
//!
//! What a device writes again that was sealed before is not checked, on
//! purpose: a carry, a message sent again, and a line of the index that is
//! put back. A check there could stop a removal's carry from finishing.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use actix_web::web;
use rusqlite::Connection;

use cordelia_core::CordeliaError;
use cordelia_core::lock::TimedLock;
use cordelia_core::protocol::{
    MAX_ENTRY_NAME_AND_VALUE_BYTES, SECRET_ROW_DAYS, SECRET_ROWS_PER_NAME,
};
use cordelia_crypto::leak::{Check, CheckKey, Found};
use cordelia_crypto::sha256;
use cordelia_storage::leaks::{self as kept, Known};
use cordelia_storage::meta;

pub use cordelia_crypto::leak::Row;
pub use cordelia_storage::leaks::{File, Refused, Whose, Why};

use crate::error::ApiError;
use crate::state::AppState;

/// The leak check of a node.
///
/// Its own lock is never held while a text is checked, nor while the
/// database's is waited for: whoever takes both takes the database's first.
#[derive(Default)]
pub struct Leaks(Mutex<Inner>);

#[derive(Default)]
struct Inner {
    /// The check's key. `None` where this device has none: then no run gives
    /// a row, and none is known.
    key: Option<Arc<CheckKey>>,
    known: Vec<Known>,
    /// Whose values ran since this node started.
    ran: BTreeSet<Whose>,
    /// How many times what is looked for changed: a value was added, or a
    /// person let a file go. What a text came to before is asked again after.
    change: u64,
    /// The memory files that are stopped. The hash of a row that is not on
    /// disk is here, for as long as this process has it.
    stopped: HashMap<File, Refused>,
    /// The rows that a person let go, each in one file.
    cleared: HashSet<(File, [u8; 32])>,
    /// What each file's text came to that was checked and not published yet:
    /// an unchanged text is not checked again.
    looked: HashMap<File, Looked>,
    /// The file that is checked now, and since when.
    checking: Option<(File, Instant)>,
    /// When the last check of a file ended.
    checked_at: Option<Instant>,
}

#[derive(Clone)]
struct Looked {
    text: [u8; 32],
    change: u64,
    came_to: Option<Refused>,
}

/// How long a check takes before the status says that one runs.
const LONG: Duration = Duration::from_millis(200);

/// What became of the rows that a run gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Given {
    Taken,
    /// They were made with another key than this node's, and would find
    /// nothing.
    OfAnotherKey,
}

impl Leaks {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Read what is kept, as the node starts. Rows that were made with
    /// another key than `key` find nothing, and are deleted.
    pub fn open(&self, conn: &Connection, key: Option<CheckKey>) -> Result<(), CordeliaError> {
        let mut known = Vec::new();
        if let Some(key) = &key {
            let id = hex::encode(key.id());
            if meta::get(conn, meta::SECRET_CHECK_KEY)?.as_deref() == Some(id.as_str()) {
                known = kept::rows(conn)?;
            } else {
                kept::forget_all(conn)?;
                kept::forget_what_stops(conn, None)?;
                meta::set(conn, meta::SECRET_CHECK_KEY, &id)?;
            }
        }
        let stopped = kept::refused(conn)?.into_iter().collect();
        let cleared = kept::cleared(conn)?.into_iter().collect();
        *self.inner() = Inner {
            key: key.map(Arc::new),
            known,
            stopped,
            cleared,
            ..Inner::default()
        };
        Ok(())
    }

    /// The values that `rows` are of run here at `now`: from now on no text
    /// that holds one is sealed. `key` is the [`CheckKey::id`] of the key that
    /// they were made with.
    ///
    /// Each secret keeps `SECRET_ROWS_PER_NAME` values: a new one pushes out
    /// the one of the same secret that ran longest ago, and never another's. One
    /// that stops a file goes last, since without it nobody knows whether the
    /// file still has it.
    pub fn given(
        &self,
        conn: &Connection,
        key: &[u8; 32],
        rows: &[(Whose, Row)],
        now: i64,
    ) -> Result<Given, CordeliaError> {
        let mut inner = self.inner();
        if inner.key.as_ref().is_none_or(|ours| ours.id() != *key) {
            return Ok(Given::OfAnotherKey);
        }
        for (whose, row) in rows {
            let of_it = |known: &Known| known.whose == *whose;
            let known = Known {
                whose: whose.clone(),
                row: row.clone(),
                ran_at: now,
            };
            kept::keep(conn, &known)?;
            // What a forgotten value of it stops is checked again.
            if inner.ran.insert(whose.clone()) {
                inner.change += 1;
            }
            let ran_before = |one: &&mut Known| of_it(one) && one.row == *row;
            if let Some(before) = inner.known.iter_mut().find(ran_before) {
                before.ran_at = now;
                continue;
            }
            while inner.known.iter().filter(|one| of_it(one)).count() >= SECRET_ROWS_PER_NAME {
                let stops = inner.stops();
                let ours = (0..inner.known.len()).filter(|at| of_it(&inner.known[*at]));
                let last = |at: &usize| {
                    let one = &inner.known[*at];
                    (stops.contains(&one.row.hash), one.ran_at)
                };
                let Some(oldest) = ours.min_by_key(last) else {
                    break;
                };
                let gone = inner.known.remove(oldest);
                kept::forget(conn, &gone.whose, &gone.row)?;
                inner.forget_what_stops(conn, &gone.row.hash)?;
            }
            inner.known.push(known);
            inner.change += 1;
        }
        inner.forget_cleared(conn)?;
        Ok(Given::Taken)
    }

    /// Whose value one of `texts` holds, or took too long to be checked for:
    /// all the text that an entry which is no memory file is to hold.
    ///
    /// It can take a second: not on an async thread, and with no lock held.
    /// Texts that are longer than an entry holds are never sealed, and are not
    /// looked in.
    pub fn texts(&self, texts: &[&[u8]]) -> Option<(Whose, Why)> {
        let long: usize = texts.iter().map(|text| text.len()).sum();
        if long > MAX_ENTRY_NAME_AND_VALUE_BYTES {
            return None;
        }
        let (key, known) = {
            let inner = self.inner();
            (inner.key.clone()?, inner.known.clone())
        };
        looks(&key, &known, texts).map(|(known, why)| (known.whose, why))
    }

    /// What stops the memory file `file` with the text `text` from being
    /// synced, or `None` where nothing does.
    ///
    /// It can take a second: not on an async thread. The database's lock is
    /// taken after, and only to note a file that is stopped now and was not,
    /// or the other way round. A file that cannot be noted is an error, and
    /// is not synced: after a restart nothing would remember it.
    pub fn file(
        &self,
        db: &TimedLock<Connection>,
        file: &File,
        text: &str,
    ) -> Result<Option<Refused>, CordeliaError> {
        let hash = sha256(text.as_bytes());
        // Where a value was added while the check ran, or a person let the
        // file go, it is made again.
        loop {
            if let Some(came_to) = self.file_once(db, file, text, hash)? {
                return Ok(came_to);
            }
        }
    }

    /// [`Self::file`], or `None` where what is looked for changed meanwhile.
    fn file_once(
        &self,
        db: &TimedLock<Connection>,
        file: &File,
        text: &str,
        hash: [u8; 32],
    ) -> Result<Option<Option<Refused>>, CordeliaError> {
        let (key, known, change, before, passes) = {
            let mut inner = self.inner();
            if let Some(looked) = inner.looked.get(file)
                && (looked.text, looked.change) == (hash, inner.change)
            {
                return Ok(Some(looked.came_to.clone()));
            }
            let known: Vec<Known> = match inner.key {
                Some(_) => inner.not_cleared_in(file).cloned().collect(),
                None => Vec::new(),
            };
            let before = inner.stopped.get(file).cloned();
            // It passes only where the value that stopped it is looked for.
            let passes = before.as_ref().is_none_or(|before| inner.is_known(before));
            if known.is_empty() && before.is_none() {
                return Ok(Some(None));
            }
            inner.checking = Some((file.clone(), Instant::now()));
            (inner.key.clone(), known, inner.change, before, passes)
        };
        let texts = [file.name.as_bytes(), text.as_bytes()];
        let found = key.and_then(|key| looks(&key, &known, &texts));
        {
            let mut inner = self.inner();
            inner.checking = None;
            inner.checked_at = Some(Instant::now());
        }

        let came_to = match &found {
            Some((known, why)) => Some(Refused {
                whose: known.whose.clone(),
                hash: Some(known.row.hash),
                why: *why,
            }),
            None => before.clone().filter(|_| !passes),
        };
        // Whoever changes what is looked for has the database's lock.
        let conn = (came_to != before).then(|| db.lock().unwrap_or_else(|e| e.into_inner()));
        let mut inner = self.inner();
        if inner.change != change {
            return Ok(None);
        }
        if let Some(conn) = conn {
            match (&found, &came_to) {
                (Some((known, why)), Some(refused)) => {
                    kept::refuse(&conn, file, &known.whose, &known.row, *why)?;
                    inner.stopped.insert(file.clone(), refused.clone());
                }
                _ => {
                    kept::let_go(&conn, file)?;
                    inner.stopped.remove(file);
                }
            }
        }
        let looked = Looked {
            text: hash,
            change,
            came_to: came_to.clone(),
        };
        inner.looked.insert(file.clone(), looked);
        Ok(Some(came_to))
    }

    /// `file` was published: what its text came to is not asked again.
    pub fn published(&self, file: &File) {
        self.inner().looked.remove(file);
    }

    /// A person lets the file at `path` go: it is checked again, and the value
    /// that stopped it is not looked for in it any more. What stopped it, or
    /// `None` where no value of `whose` did: what stops it now is not what the
    /// person was shown.
    ///
    /// That holds until the secret has another value. For a value whose row
    /// is not on disk, it holds until the node restarts.
    pub fn clear(
        &self,
        conn: &Connection,
        path: &str,
        whose: &Whose,
    ) -> Result<Option<Refused>, CordeliaError> {
        let mut inner = self.inner();
        let is_it = |file: &&File| file.path() == Path::new(path);
        let Some(file) = inner.stopped.keys().find(is_it).cloned() else {
            return Ok(None);
        };
        let stops = inner.stopped.get(&file).filter(|one| one.whose == *whose);
        let Some(refused) = stops.cloned() else {
            return Ok(None);
        };
        let of_it = |known: &&Known| Some(known.row.hash) == refused.hash;
        if let Some(known) = inner.known.iter().find(of_it) {
            kept::clear(conn, &file, &known.row)?;
            let hash = known.row.hash;
            inner.cleared.insert((file.clone(), hash));
        }
        kept::let_go(conn, &file)?;
        inner.stopped.remove(&file);
        inner.change += 1;
        Ok(Some(refused))
    }

    /// Every memory file that is stopped, in the order of their paths.
    pub fn stopped(&self) -> Vec<(File, Refused)> {
        let inner = self.inner();
        let each = inner.stopped.iter();
        let mut stopped: Vec<_> = each.map(|(f, r)| (f.clone(), r.clone())).collect();
        stopped.sort_by(|(one, _), (other, _)| one.cmp(other));
        stopped
    }

    /// The path of the memory file that is checked now, where the check has
    /// taken long enough for a person to notice.
    pub fn checking_long(&self) -> Option<String> {
        let inner = self.inner();
        let (file, since) = inner.checking.as_ref()?;
        (since.elapsed() >= LONG).then(|| file.path().display().to_string())
    }

    /// For how long no memory file was checked: none while one is, and `None`
    /// where none was since the node started. A cycle that checks many files
    /// takes its time, and has not stalled.
    pub fn since_a_check(&self) -> Option<Duration> {
        let inner = self.inner();
        match inner.checking {
            Some(_) => Some(Duration::ZERO),
            None => inner.checked_at.map(|at| at.elapsed()),
        }
    }

    /// Forget each value that last ran here over `SECRET_ROW_DAYS` ago, by the
    /// time `by_age` that another node agreed to (decision 2026-12-23
    /// (forgetting), rule 1), but for one that stops a file: without its row
    /// that file could not pass. And forget that a file is stopped which is
    /// not in its folder any more.
    pub fn sweep(&self, conn: &Connection, by_age: Option<i64>) -> Result<(), CordeliaError> {
        let mut inner = self.inner();
        inner.looked.clear();
        let gone: Vec<File> = inner
            .stopped
            .keys()
            .filter(|file| {
                let folder = Path::new(&file.folder);
                folder.is_dir() && matches!(file.path().try_exists(), Ok(false))
            })
            .cloned()
            .collect();
        for file in gone {
            kept::let_go(conn, &file)?;
            inner.stopped.remove(&file);
        }
        let Some(now) = by_age else {
            return Ok(());
        };
        let before = now - i64::from(SECRET_ROW_DAYS) * 24 * 60 * 60;
        let stops = inner.stops();
        let is_old = |one: &Known| one.ran_at < before && !stops.contains(&one.row.hash);
        for old in kept::rows(conn)?.iter().filter(|one| is_old(one)) {
            kept::forget(conn, &old.whose, &old.row)?;
        }
        inner.known.retain(|one| !is_old(one));
        inner.forget_cleared(conn)
    }
}

impl Inner {
    /// The values that are looked for in `file`.
    fn not_cleared_in<'a>(&'a self, file: &'a File) -> impl Iterator<Item = &'a Known> {
        self.known
            .iter()
            .filter(|known| !self.cleared.contains(&(file.clone(), known.row.hash)))
    }

    /// Whether the value that stopped a file is known: by its row, or, where
    /// that was forgotten, since the secret ran again. An older value of the
    /// secret that is still on disk says nothing of a forgotten one.
    fn is_known(&self, stopped: &Refused) -> bool {
        match stopped.hash {
            Some(hash) => self.known.iter().any(|one| one.row.hash == hash),
            None => self.ran.contains(&stopped.whose),
        }
    }

    /// The hash of each row that stops a file.
    fn stops(&self) -> HashSet<[u8; 32]> {
        self.stopped.values().filter_map(|r| r.hash).collect()
    }

    /// The row of `hash` is known no more: what it stops waits for the secret
    /// to run again.
    fn forget_what_stops(
        &mut self,
        conn: &Connection,
        hash: &[u8; 32],
    ) -> Result<(), CordeliaError> {
        for refused in self.stopped.values_mut() {
            refused.hash = refused.hash.filter(|stops| stops != hash);
        }
        kept::forget_what_stops(conn, Some(hash))
    }

    /// Forget what a person let go of each row that is known no more.
    fn forget_cleared(&mut self, conn: &Connection) -> Result<(), CordeliaError> {
        let known: HashSet<[u8; 32]> = self.known.iter().map(|one| one.row.hash).collect();
        self.cleared.retain(|(_, hash)| known.contains(hash));
        // With no key, the rows on disk are not among those known.
        kept::forget_cleared(conn)
    }
}

/// [`Leaks::texts`] for a route, off the async threads. The check ends by
/// itself: a text gets `SECRET_CHECK_SLOW_MAX` slow hashes and no more.
pub(crate) async fn holds_a_value(
    state: &web::Data<AppState>,
    texts: Vec<Vec<u8>>,
) -> Result<Option<(Whose, Why)>, ApiError> {
    if state.secrets.leaks.inner().known.is_empty() {
        return Ok(None);
    }
    let state = state.clone();
    web::block(move || {
        let texts: Vec<&[u8]> = texts.iter().map(Vec::as_slice).collect();
        state.secrets.leaks.texts(&texts)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))
}

/// The word of a send that the check stopped.
pub(crate) const HOLDS_A_SECRET: &str = "holds_a_secret";

/// What `msg send` says where the check stopped the message.
pub(crate) fn message_says(whose: &Whose, why: Why) -> String {
    match why {
        Why::Holds => format!(
            "This message has the value of {whose} in it, so it was not sent. Write the name in the \
             place of the value. Then send the message again."
        ),
        Why::TookTooLong => format!(
            "The check of this message for secrets took too long, so it was not sent. Most of \
             that time was for {whose}. Make the message shorter. Then send it again."
        ),
    }
}

/// What the local API says where the check stopped what a program publishes.
pub(crate) fn entry_says(whose: &Whose, why: Why) -> String {
    match why {
        Why::Holds => format!("This text has the value of {whose} in it, so it was not published."),
        Why::TookTooLong => format!(
            "The check of this text for secrets took too long, so it was not published. Most of \
             that time was for {whose}."
        ),
    }
}

/// Look in `texts` for the values of `known`: which one is there, or took the
/// most of a look that took too long.
fn looks(key: &CheckKey, known: &[Known], texts: &[&[u8]]) -> Option<(Known, Why)> {
    let rows: Vec<Row> = known.iter().map(|one| one.row.clone()).collect();
    match Check::of(key, &rows).look(texts) {
        Found::Nothing => None,
        Found::Value(at) => Some((known[at].clone(), Why::Holds)),
        Found::TooMuch(at) => Some((known[at].clone(), Why::TookTooLong)),
    }
}

#[cfg(test)]
mod tests;
