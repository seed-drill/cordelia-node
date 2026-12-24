//! The resets that this device saw in a shared channel and could not read
//! (decision 2026-12-24 (no clean break), rule 6): each a record in its
//! signer's own `anew/` slot, whose signatures hold, that a later version
//! wrote in a form that this one does not know.
//!
//! - **It pauses the channel as a reset that was read does** (decision
//!   2026-10-24 (removal), rule 26), and by the same test of whose it is
//!   ([`super::Judging::by_another`]). What such a record says is not known,
//!   so nothing is said of whom it leaves out, or where it leads.
//! - **What is kept is which records they were,** and nothing of what they
//!   hold: no schema step keeps them, but one value of `node_meta`
//!   ([`meta::SHARED_RESETS_UNREAD`]). At most [`SHARED_MAX_KEYS`] of a
//!   channel, as of the offers read, and the bound ends no pause.
//! - **A reset that its maker wrote again is one reset.** A device writes its
//!   record again, with the same value at a later revision, where a relay holds
//!   another of its entries. It is told by a hash of the value, so a stay holds
//!   for it, and it is said once.
//! - **It is read once this device can read it.** The door may not have
//!   stored it, and the device's place at each relay is past it. So each is
//!   kept with the version that could not read it, and a device that runs
//!   another has the channel read again from its start at its next whole pass
//!   ([`read_again_after_an_update`]).
//! - **Reading it ends it,** beside what the person says, and so does reading
//!   a later reset by the same maker: a relay keeps one record of a device, the
//!   last, so the one before is handed no more. The later reset then pauses the
//!   channel in its place. Nothing else that its maker writes takes it back, as
//!   of an offer that was read: not an empty record.
//! - **What is kept is read by a later version, and by this one after it**
//!   (the same record, rule 5): a field that this version does not know is
//!   ignored, and one that is not there is as if it said nothing.

use std::collections::BTreeSet;

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use cordelia_core::protocol::SHARED_MAX_KEYS;
use cordelia_crypto::entry::{CheckedEntry, Link, Value};
use cordelia_crypto::shared::Anew;
use cordelia_storage::meta;
use cordelia_storage::shared as kept;

use super::{Judging, each_once, st};
use crate::person::PersonError;

/// The version of this node, which could not read what it notes.
const THIS_VERSION: &str = env!("CARGO_PKG_VERSION");

/// A reset that this device saw and could not read, as it is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Unread {
    /// The channel it is of, in hex.
    channel: String,
    /// The key that wrote it, in hex.
    maker: String,
    /// What the entry is named by, in hex: the last that says this.
    #[serde(default)]
    id: String,
    /// The revision of that entry.
    #[serde(default)]
    rev: u64,
    /// The first bytes of the hash of what the entry holds, in hex: what tells
    /// the same reset written again. Empty where the entry does not open.
    #[serde(default)]
    says: String,
    /// Whether a person said, at a terminal, to go on in the channel after
    /// this device saw it.
    #[serde(default)]
    stayed: bool,
    /// The last version that could not read it.
    #[serde(default)]
    version: String,
    /// The last version that had the channel read again for it: the one that
    /// saw it first, before any did.
    #[serde(default)]
    asked: String,
}

/// The resets that a device could not read and that pause a channel, or were
/// seen there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnreadResets {
    /// Who wrote them, each maker once, in the order this device first saw
    /// them.
    pub by: Vec<[u8; 32]>,
    /// Whether this very version could not read one of them, so that an
    /// update is what reads it. Otherwise an earlier version could not, and
    /// this one has the channel read again.
    pub needs_an_update: bool,
}

impl UnreadResets {
    pub fn is_empty(&self) -> bool {
        self.by.is_empty()
    }
}

/// Every one kept, in the order this device first saw them.
fn all(conn: &Connection) -> Result<Vec<Unread>, PersonError> {
    let Some(kept) = meta::get(conn, meta::SHARED_RESETS_UNREAD)? else {
        return Ok(Vec::new());
    };
    serde_json::from_str(&kept)
        .map_err(|e| PersonError::Held(format!("the resets that could not be read: {e}")))
}

fn keep(conn: &Connection, unread: &[Unread]) -> Result<(), PersonError> {
    if unread.is_empty() {
        meta::remove(conn, meta::SHARED_RESETS_UNREAD)?;
        return Ok(());
    }
    let written = serde_json::to_string(unread)
        .map_err(|e| PersonError::Held(format!("the resets that could not be read: {e}")))?;
    meta::set(conn, meta::SHARED_RESETS_UNREAD, &written)?;
    Ok(())
}

fn key_of(hex: &str) -> Option<[u8; 32]> {
    hex::decode(hex).ok()?.try_into().ok()
}

/// What `value` is told by ([`Unread::says`]).
fn told_by(value: &Value) -> String {
    hex::encode(Link::of(value, [0; 32]).hash)
}

impl Unread {
    /// Whether it is by the maker of `entry`, in its channel.
    fn is_by_the_maker_of(&self, entry: &CheckedEntry) -> bool {
        self.channel == hex::encode(entry.channel) && self.maker == hex::encode(entry.author)
    }

    /// Whether it is the reset in `entry`, whose value is told by `says`: that
    /// very entry, or the same written again.
    fn is_the_one_in(&self, entry: &CheckedEntry, says: &str) -> bool {
        self.is_by_the_maker_of(entry)
            && (self.id == hex::encode(entry.id()) || (!says.is_empty() && self.says == says))
    }

    /// Whether it pauses the channel, by whose it is and whether the person
    /// stayed after it.
    fn pauses(&self, judging: &Judging) -> bool {
        !self.stayed && key_of(&self.maker).is_some_and(|maker| judging.by_another(&maker))
    }
}

/// The record `entry`, in its signer's own `anew/` slot of the channel it is
/// of, could not be read: it is noted, once, with this version as the last
/// that could not. `value` is what it holds, where it opens: the same written
/// again is the one noted, and whether the person stayed after it stands. In
/// the door's write. Past the bound, one that pauses nothing goes first, and
/// then the last seen: so the bound ends no pause.
pub(super) fn note(
    conn: &Connection,
    own: &[u8; 32],
    entry: &CheckedEntry,
    value: Option<&Value>,
) -> Result<(), PersonError> {
    let mut unread = all(conn)?;
    let (channel, id) = (hex::encode(entry.channel), hex::encode(entry.id()));
    let says = value.map(told_by).unwrap_or_default();
    let known = |one: &&mut Unread| one.is_the_one_in(entry, &says);
    if let Some(one) = unread.iter_mut().find(known) {
        let before = one.clone();
        one.version = THIS_VERSION.into();
        if entry.rev > one.rev {
            (one.id, one.rev, one.says) = (id, entry.rev, says);
        }
        return match *one == before {
            true => Ok(()),
            false => keep(conn, &unread),
        };
    }
    unread.push(Unread {
        channel: channel.clone(),
        maker: hex::encode(entry.author),
        id,
        rev: entry.rev,
        says,
        stayed: false,
        version: THIS_VERSION.into(),
        asked: THIS_VERSION.into(),
    });
    let here = |one: &Unread| one.channel == channel;
    if unread.iter().filter(|one| here(one)).count() > SHARED_MAX_KEYS {
        let judging = Judging::of(conn, own, None)?;
        let pauses_nothing =
            |one: &Unread| here(one) && judging.as_ref().is_some_and(|by| !one.pauses(by));
        let goes = unread
            .iter()
            .position(pauses_nothing)
            .or_else(|| unread.iter().rposition(here));
        if let Some(goes) = goes {
            unread.remove(goes);
        }
    }
    keep(conn, &unread)
}

/// The record in `entry` was read, and is `record`. Where an earlier version
/// could not read that very one, what was noted of it goes: an offer kept says
/// the rest, and an empty record was no reset. **A reset takes each older one
/// that this maker wrote and that could not be read with it:** no relay hands
/// them any more, and this one pauses the channel in their place. An empty
/// record takes none, as it takes back no offer. Says whether the person had
/// stayed after this very one.
pub(super) fn was_read(
    conn: &Connection,
    entry: &CheckedEntry,
    record: &Anew,
) -> Result<bool, PersonError> {
    if !any(conn)? {
        return Ok(false);
    }
    let mut unread = all(conn)?;
    let value = record.to_value().map(Value::Other);
    let says = value.as_ref().map(told_by).unwrap_or_default();
    let is_a_reset = matches!(record, Anew::Offer(_));
    let (before, mut stayed) = (unread.len(), false);
    unread.retain(|one| {
        let this_one = one.is_the_one_in(entry, &says);
        stayed |= this_one && one.stayed;
        let older = is_a_reset && one.is_by_the_maker_of(entry) && one.rev <= entry.rev;
        !this_one && !older
    });
    if unread.len() != before {
        keep(conn, &unread)?;
    }
    Ok(stayed)
}

/// The ones that pause `channel`.
pub(super) fn that_pause(
    conn: &Connection,
    judging: &Judging,
    channel: &[u8; 32],
) -> Result<UnreadResets, PersonError> {
    of_channel(conn, channel, |one| one.pauses(judging))
}

/// Whether any is kept, of any channel: most devices keep none, and ask no
/// more.
pub(super) fn any(conn: &Connection) -> Result<bool, PersonError> {
    Ok(meta::get(conn, meta::SHARED_RESETS_UNREAD)?.is_some())
}

/// [`seen`], as the device whose key is `own` judges whose each is. None on a
/// device that follows no phrase.
pub(crate) fn seen_by(
    conn: &Connection,
    own: &[u8; 32],
    channel: &[u8; 32],
) -> Result<UnreadResets, PersonError> {
    match any(conn)? {
        true => match Judging::of(conn, own, None)? {
            Some(judging) => seen(conn, &judging, channel),
            None => Ok(UnreadResets::default()),
        },
        false => Ok(UnreadResets::default()),
    }
}

/// Each seen in `channel`, whether or not the person stayed after it.
pub(super) fn seen(
    conn: &Connection,
    judging: &Judging,
    channel: &[u8; 32],
) -> Result<UnreadResets, PersonError> {
    of_channel(conn, channel, |one| {
        key_of(&one.maker).is_some_and(|maker| judging.by_another(&maker))
    })
}

fn of_channel(
    conn: &Connection,
    channel: &[u8; 32],
    counts: impl Fn(&Unread) -> bool,
) -> Result<UnreadResets, PersonError> {
    let channel = hex::encode(channel);
    let mut there = all(conn)?;
    there.retain(|one| one.channel == channel && counts(one));
    let makers: Vec<[u8; 32]> = there.iter().filter_map(|one| key_of(&one.maker)).collect();
    Ok(UnreadResets {
        by: each_once(makers.iter()),
        needs_an_update: there.iter().any(|one| one.version == THIS_VERSION),
    })
}

/// A person said to go on in `channel`: each seen there so far is stayed
/// after. One seen later pauses it again.
pub(super) fn stay(conn: &Connection, channel: &[u8; 32]) -> Result<(), PersonError> {
    let mut unread = all(conn)?;
    let channel = hex::encode(channel);
    let mut changed = false;
    for one in unread.iter_mut().filter(|one| one.channel == channel) {
        changed |= !std::mem::replace(&mut one.stayed, true);
    }
    match changed {
        true => keep(conn, &unread),
        false => Ok(()),
    }
}

/// Everything noted of `channel` goes, as the offers read there go: it was
/// dropped, or is forgotten.
pub(crate) fn forget_in(conn: &Connection, channel: &[u8; 32]) -> Result<(), PersonError> {
    let mut unread = all(conn)?;
    let (channel, before) = (hex::encode(channel), unread.len());
    unread.retain(|one| one.channel != channel);
    match unread.len() == before {
        true => Ok(()),
        false => keep(conn, &unread),
    }
}

/// Have each channel read again from its start in which another version than
/// this one could not read a reset: once for each version. Until a relay hands
/// the reset again, the channel stays paused.
pub(crate) fn read_again_after_an_update(conn: &Connection) -> Result<(), PersonError> {
    let mut unread = all(conn)?;
    let mut again = BTreeSet::new();
    for one in unread.iter_mut().filter(|one| one.asked != THIS_VERSION) {
        one.asked = THIS_VERSION.into();
        again.extend(key_of(&one.channel));
    }
    if again.is_empty() {
        return Ok(());
    }
    for channel in again {
        if let Some(row) = st(kept::channel(conn, &channel))? {
            st(kept::read_again_now(conn, row.id))?;
        }
    }
    keep(conn, &unread)
}
