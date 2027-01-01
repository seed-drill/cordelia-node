//! What is to be changed after the person removed a device that could open the secrets that
//! Cordelia keeps itself (decision 2026-12-22 (native lock), rule 6).
//!
//! **Whoever has that device can have read each of them.** So each is to be changed where it is
//! from, and set again, and the device where the removal was made reminds of it until a person
//! says there that it is done.
//!
//! - **What is noted** ([`removed`], [`taken`]) is when the last such device was removed, which
//!   ones, the keys of their openers, the names whose value did not come along, and those that
//!   these devices removed. It is one value in `node_meta`, and no more.
//! - **The list is read when it is asked for** ([`list`]), since what a person is to change can come
//!   here later: from a device that was off, or by the look of a recovery.
//! - **Only what another device than those set since takes a name off it.** Who set a value is in
//!   its record, which nobody can forge. So a thief who dates a value ahead takes nothing off.
//!
//! Plain functions over the node's database. Nothing here sends anything, and no other device
//! hears of the note.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use cordelia_core::secrets::SecretName;
use cordelia_crypto::native_lock::Native;
use cordelia_storage::meta;

use super::values::{Seen, Under, seen};
use super::{GoneOpener, Takes, Then};
use crate::person::PersonError;

/// The note, as [`meta::SECRETS_TO_CHANGE`] has it. Each key is in hex.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Note {
    /// When the last of them was removed, in seconds. No two removals have one time: a person
    /// says yes to the list of one.
    since: i64,
    /// Each device by its key, and when it was removed.
    devices: BTreeMap<String, i64>,
    /// The keys of their openers.
    openers: BTreeSet<String>,
    /// The names whose value did not come along.
    gone: BTreeSet<String>,
    /// The names that one of them removed.
    removed_there: BTreeSet<String>,
}

/// What can be read of the note. One that cannot be is said in the log, and reminds of nothing.
fn read(conn: &Connection) -> Result<Option<Note>, PersonError> {
    let Some(note) = meta::get(conn, meta::SECRETS_TO_CHANGE)? else {
        return Ok(None);
    };
    Ok(serde_json::from_str(&note)
        .inspect_err(
            |e| tracing::warn!(error = %e, "secrets: the note of what to change cannot be read"),
        )
        .ok())
}

fn write(conn: &Connection, note: &Note) -> Result<(), PersonError> {
    let note = serde_json::to_string(note)
        .map_err(|e| PersonError::Held(format!("the note of the secrets to change: {e}")))?;
    Ok(meta::set(conn, meta::SECRETS_TO_CHANGE, &note)?)
}

/// The person removed `openers` on this device at `now`. **What is noted already stays,** and the
/// time is that of the last one: what was set between two removals, the second device could open.
pub(crate) fn removed(
    conn: &Connection,
    openers: &[GoneOpener],
    now: i64,
) -> Result<(), PersonError> {
    if openers.is_empty() {
        return Ok(());
    }
    let mut note = match read(conn)? {
        Some(note) => Note {
            since: now.max(note.since.saturating_add(1)),
            ..note
        },
        None => Note {
            since: now,
            ..Note::default()
        },
    };
    for opener in openers {
        let device = hex::encode(opener.device);
        note.devices.entry(device).or_insert(note.since);
        note.openers.extend(opener.key.map(hex::encode));
    }
    write(conn, &note)
}

/// What a change took of the secrets, and what the devices that are noted had removed, where
/// anything is noted: also at a change that removes no opener, and at one of another device.
pub(crate) fn taken(conn: &Connection, takes: &Takes, is_own: bool) -> Result<(), PersonError> {
    // Those of a change that another device made are for that one to say.
    let removed_there = takes.removed_there.iter().filter(|_| is_own).cloned();
    left_out(conn, gone_by(takes), removed_there)
}

/// The names of what `takes` takes: no value is under them after the change.
fn gone_by(takes: &Takes) -> impl Iterator<Item = SecretName> + '_ {
    let back = takes.back.iter();
    let back = back.filter(|one| matches!(one.then, Then::Nothing | Then::ThatItWasRemoved));
    let past = takes.past.iter().map(|(name, _)| name);
    back.map(|one| &one.name).chain(past).cloned()
}

/// No value is there under the names of `gone`, after a change or the look of a recovery, and the
/// names of `removed_there` were removed by a device that is gone. Where nothing is noted, as where
/// no such device could open any, this notes nothing.
pub(crate) fn left_out(
    conn: &Connection,
    gone: impl IntoIterator<Item = SecretName>,
    removed_there: impl IntoIterator<Item = SecretName>,
) -> Result<(), PersonError> {
    let Some(mut note) = read(conn)? else {
        return Ok(());
    };
    let text = |name: SecretName| name.to_string();
    note.gone.extend(gone.into_iter().map(text));
    note.removed_there
        .extend(removed_there.into_iter().map(text));
    write(conn, &note)
}

/// Each removed device that could open the secrets, with when it was removed: none once the
/// person said that it is done. Every status asks it, and nearly always there is no note.
pub fn devices(conn: &Connection) -> Result<Vec<([u8; 32], i64)>, PersonError> {
    Ok(read(conn)?.map_or(Vec::new(), |note| note.keys()))
}

impl Note {
    fn keys(&self) -> Vec<([u8; 32], i64)> {
        let key = |(key, at): (&String, &i64)| {
            Some((<[u8; 32]>::try_from(hex::decode(key).ok()?).ok()?, *at))
        };
        self.devices.iter().filter_map(key).collect()
    }
}

/// The person says that all of it is done, as they were shown it: `since` is what [`ToChange`]
/// said. `false` where another such device was removed after that, or where a recovery still reads
/// what there is, and nothing is changed then.
pub fn done(conn: &Connection, since: i64) -> Result<bool, PersonError> {
    let as_shown = read(conn)?.is_some_and(|note| note.since == since) && !is_reading(conn)?;
    if as_shown {
        meta::remove(conn, meta::SECRETS_TO_CHANGE)?;
    }
    Ok(as_shown)
}

/// Whether the look of a recovery has not ended: names can still come.
fn is_reading(conn: &Connection) -> Result<bool, PersonError> {
    Ok(meta::get(conn, meta::PERSON_LOOK_PENDING)?.is_some())
}

/// What a person is to change, and set again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToChange {
    /// What tells this list from one that another removal changed.
    pub since: i64,
    pub devices: Vec<([u8; 32], i64)>,
    /// Each name, and whether it has a value here now.
    pub names: BTreeMap<SecretName, bool>,
    /// The names that one of the removed devices removed: it had their values too.
    pub removed_there: BTreeSet<SecretName>,
    /// Whether a recovery still reads what there is.
    pub is_reading: bool,
}

/// The list, as the channel is now, on the device whose key is `own`: `None` where nothing is
/// noted.
pub fn list(conn: &Connection, own: &[u8; 32]) -> Result<Option<ToChange>, PersonError> {
    let Some(note) = read(conn)? else {
        return Ok(None);
    };
    let seen = seen(conn, own)?;
    let mut names: BTreeMap<SecretName, bool> = BTreeMap::new();
    let values = seen.iter().flat_map(|seen| seen.values_done(&note));
    names.extend(
        values
            .filter(|(_, is_done)| !is_done)
            .map(|(name, _)| (name, true)),
    );
    let under = |name: &SecretName| seen.as_ref().and_then(|seen| seen.under(name));
    // One that has a value is on the list by that, or is done. Where the person removed the name
    // since, there is nothing to set.
    for name in names_in(&note.gone) {
        if under(&name).is_none_or(|it| it.is_removed && !note.is_since(&it)) {
            names.entry(name).or_insert(false);
        }
    }
    // Those that are noted, and those that came here since.
    let by_one_of_them = |under: &Under| under.is_removed && note.has(&under.set_by);
    let noted = names_in(&note.removed_there);
    let noted = noted.filter(|name| under(name).is_none_or(|it| by_one_of_them(&it)));
    let here = seen.iter().flat_map(Seen::removed_names);
    let here = here
        .filter(|(_, it)| by_one_of_them(it))
        .map(|(name, _)| name);
    let removed_there: BTreeSet<SecretName> = noted.chain(here).collect();
    Ok(Some(ToChange {
        since: note.since,
        devices: note.keys(),
        removed_there: removed_there
            .into_iter()
            .filter(|name| !names.contains_key(name))
            .collect(),
        is_reading: is_reading(conn)?,
        names,
    }))
}

fn names_in(all: &BTreeSet<String>) -> impl Iterator<Item = SecretName> + '_ {
    all.iter().filter_map(|name| SecretName::of(name).ok())
}

impl Note {
    /// Whether `device` is one of those removed.
    fn has(&self, device: &[u8; 32]) -> bool {
        self.devices.contains_key(&hex::encode(device))
    }

    /// Whether what is `under` a name was set, or removed, since, and by none of them. **Only they
    /// are left out, and no other device that is gone:** one that is removed later did set it.
    fn is_since(&self, under: &Under) -> bool {
        let is_later = u64::try_from(self.since).is_ok_and(|since| under.date > since);
        is_later && !self.has(&under.set_by)
    }
}

impl Seen {
    /// Every value, each with whether it was set since, and has no copy for an opener of theirs.
    /// **A device that had not heard of the removal yet seals to the removed one too,** and so
    /// that value is to be changed.
    fn values_done(&self, note: &Note) -> impl Iterator<Item = (SecretName, bool)> {
        self.values().map(move |(name, under, held)| {
            let record = held.version.value.bytes();
            let value = Native::read(&self.phrase_key, &held.version.name, record);
            let is_theirs = |to: &[u8; 32]| note.openers.contains(&hex::encode(to));
            let has_no_copy = value.is_some_and(|value| !value.sealed_to().any(is_theirs));
            (name, has_no_copy && note.is_since(&under))
        })
    }
}
