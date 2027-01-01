//! The leak check of a node (decision 2026-12-22 (secrets), rule 7): what is
//! about to be sealed is checked for each value of a secret that ran here.
//!
//! **The node has no value.** It has a row of each ([`cordelia_crypto::leak`]),
//! which the run gives it that had the value ([`Leaks::given`]). A row of a
//! value under `SECRET_ROW_DISK_MIN_BYTES` is in this process alone, and a
//! restart forgets it until the next run. So is that of a value that Cordelia
//! keeps itself, whatever its length (decision 2026-12-22 (native lock), rule 5):
//! [`Known::in_memory_alone`].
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
//! across a restart. It goes on in three ways only:
//!
//! 1. its text is checked while the row that stopped it is known, and holds
//!    no known value;
//! 2. it is as the channel has it, or is gone ([`Leaks::agrees`]);
//! 3. a person lets it go ([`Leaks::clear`]).
//!
//! **Where the row is forgotten, only the last two:** nobody can see then that
//! the value is out of the file. A row is forgotten by a restart, where it is
//! of a short value, or of one that Cordelia keeps itself; 30 days after its value
//! last ran; by a ninth value; and with the secret's name.
//!
//! What a device writes again that was sealed before is not checked, on
//! purpose: a carry, a message sent again, a line of the index that is put
//! back, and what a merge of the index takes from the channel's version. A
//! check there could stop a removal's carry from finishing.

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
use cordelia_storage::before_step;
use cordelia_storage::leaks as kept;
use cordelia_storage::meta;

pub use cordelia_crypto::leak::Row;
pub use cordelia_storage::leaks::{File, Known, Refused, Whose, Why};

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
    /// How many times what is looked for changed: a value was added or
    /// forgotten, or a person let a file go. What a text came to before is
    /// asked again after.
    change: u64,
    /// The memory files that are stopped. Each hash here is that of a row in
    /// `known`, also of one that is not on disk.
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
                kept::forget(conn, |_| true)?;
                meta::set(conn, meta::SECRET_CHECK_KEY, &id)?;
            }
        }
        let mut inner = Inner {
            key: key.map(Arc::new),
            known,
            stopped: kept::refused(conn)?.into_iter().collect(),
            cleared: kept::cleared(conn)?.into_iter().collect(),
            ..Inner::default()
        };
        inner.keep_known_alone();
        *self.inner() = inner;
        Ok(())
    }

    /// Whether this node looks for nothing though it should: it has rows or
    /// stopped files, and no key.
    pub fn has_no_key(&self, conn: &Connection) -> Result<bool, CordeliaError> {
        let (no_key, stops) = {
            let inner = self.inner();
            (inner.key.is_none(), !inner.stopped.is_empty())
        };
        Ok(no_key && (stops || kept::any(conn)?))
    }

    /// The values of `rows` run here, or a person sets them: from now on no text
    /// that holds one is sealed. `key` is the [`CheckKey::id`] of the key that
    /// they were made with.
    ///
    /// Each secret keeps `SECRET_ROWS_PER_NAME` values: a new one pushes out
    /// the one of the same secret that ran longest ago, and never another's.
    ///
    /// **Of a name whose value Cordelia keeps itself, nothing stays on the disk:**
    /// also not what was known of it before, as a vault's. That can be the very
    /// same value. It is still looked for, until the node starts again.
    pub fn given(
        &self,
        conn: &Connection,
        key: &[u8; 32],
        rows: &[Known],
    ) -> Result<Given, CordeliaError> {
        let mut inner = self.inner();
        if inner.key.as_ref().is_none_or(|ours| ours.id() != *key) {
            return Ok(Given::OfAnotherKey);
        }
        let alone = rows.iter().filter(|known| known.in_memory_alone);
        inner.take_off_the_disk(conn, &alone.map(|known| &known.whose).collect())?;
        for known in rows {
            kept::keep(conn, known)?;
            let of_it = |one: &Known| one.whose == known.whose;
            let ran_before = |one: &&mut Known| of_it(one) && one.row == known.row;
            if let Some(before) = inner.known.iter_mut().find(ran_before) {
                *before = known.clone();
                continue;
            }
            let others: Vec<&Known> = inner.known.iter().filter(|one| of_it(one)).collect();
            if others.len() >= SECRET_ROWS_PER_NAME
                && let Some(oldest) = others.into_iter().min_by_key(|one| one.ran_at).cloned()
            {
                inner.forget(conn, |one| of_it(one) && one.row == oldest.row)?;
            }
            inner.known.push(known.clone());
            inner.change += 1;
        }
        Ok(Given::Taken)
    }

    /// Cordelia keeps a value of `whose` itself from now on: what is known of that name
    /// is in memory alone, as [`Self::given`] says. It is so also where the value is too
    /// short to have a row.
    pub fn is_kept(&self, conn: &Connection, whose: &Whose) -> Result<(), CordeliaError> {
        self.inner()
            .take_off_the_disk(conn, &BTreeSet::from([whose]))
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
        let (key, known, change, before) = {
            let mut inner = self.inner();
            let before = inner.stopped.get(file).cloned();
            // Its value is forgotten: no check can say that it is out.
            if before.as_ref().is_some_and(|before| before.hash.is_none()) {
                return Ok(Some(before));
            }
            if let Some(looked) = inner.looked.get(file)
                && (looked.text, looked.change) == (hash, inner.change)
            {
                return Ok(Some(looked.came_to.clone()));
            }
            let known: Vec<Known> = inner.not_cleared_in(file).cloned().collect();
            if known.is_empty() && before.is_none() {
                return Ok(Some(None));
            }
            inner.checking = Some((file.clone(), Instant::now()));
            (inner.key.clone(), known, inner.change, before)
        };
        let texts = [file.name.as_bytes(), text.as_bytes()];
        let found = key.and_then(|key| looks(&key, &known, &texts));
        {
            let mut inner = self.inner();
            inner.checking = None;
            inner.checked_at = Some(Instant::now());
        }

        let came_to = found.as_ref().map(|(known, why)| Refused {
            whose: known.whose.clone(),
            hash: Some(known.row.hash),
            why: *why,
        });
        // Whoever changes what is looked for has the database's lock.
        let conn = (came_to != before).then(|| db.lock().unwrap_or_else(|e| e.into_inner()));
        let mut inner = self.inner();
        if inner.change != change {
            return Ok(None);
        }
        if let Some(conn) = conn {
            match (&found, &came_to) {
                (Some((known, why)), Some(refused)) => {
                    kept::refuse(&conn, file, known, *why)?;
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

    /// `file` is as the channel has it now, or is in neither: nothing stops it
    /// any more.
    pub fn agrees(&self, db: &TimedLock<Connection>, file: &File) -> Result<(), CordeliaError> {
        {
            let mut inner = self.inner();
            inner.looked.remove(file);
            if !inner.stopped.contains_key(file) {
                return Ok(());
            }
        }
        let conn = db.lock().unwrap_or_else(|e| e.into_inner());
        kept::let_go(&conn, file)?;
        self.inner().stopped.remove(file);
        Ok(())
    }

    /// The node is about to write the text of `file` beside it, as `copy`: what
    /// stops the one stops the other too.
    pub fn copied(&self, conn: &Connection, file: &File, copy: &str) -> Result<(), CordeliaError> {
        let mut inner = self.inner();
        let Some(refused) = inner.stopped.get(file).cloned() else {
            return Ok(());
        };
        kept::refuse_copy(conn, file, copy)?;
        inner.stopped.insert(File::of(&file.folder, copy), refused);
        Ok(())
    }

    /// A person lets the file at `path` go: it is checked again, and the value
    /// that stopped it is not looked for in it any more. Where the check took
    /// too long, that is each value of the secret: any of them could be next.
    /// What stopped it, or `None` where no value of `whose` did: what stops it
    /// now is not what the person was shown.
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
        let goes = |known: &&Known| match refused.why {
            Why::Holds => Some(known.row.hash) == refused.hash,
            Why::TookTooLong => known.whose == refused.whose,
        };
        let go: Vec<Known> = inner.known.iter().filter(goes).cloned().collect();
        for known in go {
            kept::clear(conn, &file, &known)?;
            inner.cleared.insert((file.clone(), known.row.hash));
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

    /// What an answer to a status reads of this that is in no row: whether
    /// there is no key, and [`Self::checking_long`]. How long ago a file was
    /// checked is the clock's.
    pub(crate) fn said_now(&self) -> (bool, Option<String>) {
        let no_key = self.inner().key.is_none();
        (no_key, self.checking_long())
    }

    /// The check of `file` began a while ago, and goes on.
    #[cfg(test)]
    pub(crate) fn checks_for_long(&self, file: &File) {
        self.inner().checking = Some((file.clone(), Instant::now() - LONG));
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
    /// (forgetting), rule 1), whatever it stopped.
    pub fn sweep(&self, conn: &Connection, by_age: Option<i64>) -> Result<(), CordeliaError> {
        let mut inner = self.inner();
        inner.looked.clear();
        let Some(now) = by_age else {
            return Ok(());
        };
        let before = now - i64::from(SECRET_ROW_DAYS) * 24 * 60 * 60;
        inner.forget(conn, |one| one.ran_at < before)
    }

    /// Whose values are looked for, each once, in order.
    pub fn looks_for(&self) -> Vec<Whose> {
        let inner = self.inner();
        let mut all: Vec<Whose> = inner.known.iter().map(|one| one.whose.clone()).collect();
        all.sort_by_key(Whose::kept);
        all.dedup();
        all
    }

    /// The values of `whose` are not looked for any more: a person removed the
    /// secret. **A name that goes by itself, since another device deleted it,
    /// takes no value with it** (rule 8): whoever holds one of the person's
    /// devices could else have this check forget what an agent here still has.
    pub fn forget(&self, conn: &Connection, whose: &Whose) -> Result<(), CordeliaError> {
        self.inner().forget(conn, |one| one.whose == *whose)
    }
}

impl Inner {
    /// Of each of `names`, whose values are known in memory alone from now on, take
    /// every row off the disk, each with its hash. So does the copy of the database from
    /// before an upgrade go, which has them too (decision 2026-12-24 (a copy before a
    /// step), rule 3).
    fn take_off_the_disk(
        &mut self,
        conn: &Connection,
        names: &BTreeSet<&Whose>,
    ) -> Result<(), CordeliaError> {
        if names.is_empty() {
            return Ok(());
        }
        let is_alone = |one: &Known| names.contains(&one.whose);
        if kept::rows(conn)?.iter().any(is_alone) {
            before_step::taken_away(conn);
            kept::forget(conn, is_alone)?;
        }
        for known in self.known.iter_mut().filter(|one| is_alone(one)) {
            known.in_memory_alone = true;
        }
        Ok(())
    }

    /// The values that are looked for in `file`.
    fn not_cleared_in<'a>(&'a self, file: &'a File) -> impl Iterator<Item = &'a Known> {
        self.known
            .iter()
            .filter(|known| !self.cleared.contains(&(file.clone(), known.row.hash)))
    }

    /// Forget the rows that are `gone`, on disk too: with no key, those are not
    /// among the known.
    fn forget(
        &mut self,
        conn: &Connection,
        gone: impl Fn(&Known) -> bool,
    ) -> Result<(), CordeliaError> {
        kept::forget(conn, &gone)?;
        self.known.retain(|one| !gone(one));
        self.keep_known_alone();
        self.change += 1;
        Ok(())
    }

    /// Of a row that is not known, no hash is kept: not where it stops a file,
    /// and not where a person let one go.
    fn keep_known_alone(&mut self) {
        let known: HashSet<[u8; 32]> = self.known.iter().map(|one| one.row.hash).collect();
        self.cleared.retain(|(_, hash)| known.contains(hash));
        for refused in self.stopped.values_mut() {
            refused.hash = refused.hash.filter(|hash| known.contains(hash));
        }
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
