//! Entries of a channel from its secret, as a node stores them (decision
//! 2026-10-04 §2.3, §2.4).
//!
//! They are in a table of their own, `entries`, beside `items`. A channel
//! is known here by its ID alone: a relay stores an entry with no list of
//! members and no state of the channel.
//!
//! The store's rule (§2.4, item 2): **it keeps the newest revision for
//! each author in each slot.** An entry at the revision of one it holds
//! from that author in that slot is not stored, and neither is a lower
//! one. Nothing here compares one author's entries with another's, so no
//! author can hide or displace what another stored.
//!
//! **A relay keeps every head besides** (decision 2026-10-24 (removal),
//! rule 14): an entry with a lineage is kept in a row of its own, whose
//! `head` is the entry's ID, beside the others of that author in that slot.
//! Which heads a relay keeps is the relay's rule (`crate::relay`), and
//! [`store_head`] and [`remove_author_row`] are its. The store's rule here
//! is for the row whose `head` is empty: every row a device keeps.
//!
//! The rule is in the statement that writes: a row is replaced only by a
//! higher revision, whoever else is writing to the database. What became
//! of an entry is read from what that statement did.
//!
//! [`store`] takes only an entry that passed the check
//! ([`cordelia_crypto::entry::Entry::check`]), so nothing unchecked is
//! stored. What is read from a slot is checked again as it is read, and
//! handed out as checked ([`slot_entries`]). What is read to be sent is
//! handed out as it is stored ([`channel_entries_after`]): whoever
//! receives it checks it.
//!
//! An entry has two places. One is in the order in which this node stored
//! all of its entries, whatever their channel. The other is its channel's
//! own: a count of the entries stored in that channel, which says nothing
//! of any other channel. What is handed to a holder of one channel's key
//! is paged by the channel's own ([`channel_entries_after_place`]), so
//! that the places it is given do not tell it how much the node stored
//! for anyone else in between.

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::Prepared;

use cordelia_core::CordeliaError;
use cordelia_core::protocol::{ENTRY_OVERHEAD_BYTES, entry_cost};
use cordelia_crypto::entry::{CheckedEntry, Entry};

/// What became of an entry that the store was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It was stored: the store held none from its author in its slot, or
    /// one at a lower revision, which it replaces.
    Stored,
    /// The store holds one at that revision from that author in that slot:
    /// this entry, or another that its author signed at that revision. It
    /// was not stored.
    AlreadyHeld,
    /// The store holds one at a higher revision from that author in that
    /// slot. It was not stored.
    OlderThanHeld,
}

/// An entry as the store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEntry {
    pub entry: Entry,
    /// Its place in the order in which this node stored its entries.
    pub seq: i64,
    /// Its place in the order in which this node stored the entries of
    /// its channel: a count of the channel's own, from 1.
    pub channel_place: i64,
    /// When this node stored it, in seconds, in UTC.
    pub stored_at: i64,
}

fn storage(e: rusqlite::Error) -> CordeliaError {
    CordeliaError::Storage(e.to_string())
}

/// The columns that [`stored_entry_from_row`] reads, in its order.
const ENTRY_COLUMNS: &str = "channel_id, slot, author, rev, is_delete, content,
    author_sig, channel_sig, seq, stored_at, channel_place";

/// Store an entry, by the store's rule, and say what became of it. `now`
/// is this node's time, in seconds, in UTC.
///
/// An entry that is stored takes the next place in this node's order of
/// storing, also where it replaces a lower revision: a peer that pages by
/// that order is handed the newer entry after the place it has reached.
/// It takes the next place in its channel's own order as well, in the
/// same write.
pub fn store(conn: &Connection, entry: &CheckedEntry, now: i64) -> Result<Outcome, CordeliaError> {
    conn.execute_batch("SAVEPOINT store_entry")
        .map_err(storage)?;
    let stored = stored(conn, entry, now);
    crate::db::end_savepoint(conn, "store_entry", stored.is_ok()).map_err(storage)?;
    stored
}

fn stored(conn: &Connection, entry: &CheckedEntry, now: i64) -> Result<Outcome, CordeliaError> {
    let rev = rev_to_sql(entry.rev);
    // One statement stores the entry or leaves what is held, by the
    // store's own rule: a row from that author in that slot is replaced
    // only by a higher revision. Nothing is read first and decided on, so
    // no other writer can come between the reading and the writing. The
    // entry's place is the next in this node's order, and the next in its
    // channel's own: one above the highest that the channel has, the row
    // that it replaces among them.
    //
    // What a sweep took of that author's in that slot stands as the entry
    // that the store held there (decision 2026-10-04 §2.3, "What a sweep
    // keeps"): what is below it is older, and so is what is at it and no
    // delete. The delete itself may come back, as it may come back to a
    // store that never swept it.
    let changed = conn
        .execute(
            "INSERT INTO entries (channel_id, slot, author, rev, is_delete, content,
                                  author_sig, channel_sig, seq, stored_at, channel_place)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                    (SELECT value + 1 FROM counters WHERE name = 'entry_seq'), ?9,
                    (SELECT COALESCE(MAX(channel_place), 0) + 1 FROM entries
                     WHERE channel_id = ?1)
             WHERE NOT EXISTS (
                 SELECT 1 FROM swept_revisions
                 WHERE channel_id = ?1 AND slot = ?2 AND author = ?3
                   AND (?4 < rev OR (?4 = rev AND NOT ?5)))
             ON CONFLICT(channel_id, slot, author, head) DO UPDATE SET
                 rev = excluded.rev, is_delete = excluded.is_delete,
                 content = excluded.content, author_sig = excluded.author_sig,
                 channel_sig = excluded.channel_sig, seq = excluded.seq,
                 stored_at = excluded.stored_at, channel_place = excluded.channel_place
             WHERE excluded.rev > entries.rev",
            params![
                entry.channel.as_slice(),
                entry.slot.as_slice(),
                entry.author.as_slice(),
                rev,
                entry.delete,
                entry.content,
                entry.author_signature.as_slice(),
                entry.channel_signature.as_slice(),
                now,
            ],
        )
        .map_err(storage)?;
    if changed == 1 {
        // The place is taken: the next entry that is stored has the next.
        conn.execute(
            "UPDATE counters SET value = value + 1 WHERE name = 'entry_seq'",
            [],
        )
        .map_err(storage)?;
        return Ok(Outcome::Stored);
    }

    // It was not stored: the store holds one from that author in that
    // slot, at this revision or at a higher one, or a sweep took one above
    // it. Which, is read from the row that the statement left, and that no
    // other writer has changed since: the statement took the database for
    // writing.
    let held: Option<i64> = conn
        .one_row(
            "SELECT rev FROM entries
             WHERE channel_id = ?1 AND slot = ?2 AND author = ?3 AND head = x''",
            params![
                entry.channel.as_slice(),
                entry.slot.as_slice(),
                entry.author.as_slice()
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage)?;
    Ok(if held == Some(rev) {
        Outcome::AlreadyHeld
    } else {
        Outcome::OlderThanHeld
    })
}

/// Every entry that the store holds in one slot of a channel, in the
/// order they were stored: at most one for each author.
///
/// Each is checked again as it is read, and handed out as checked. Only
/// checked entries are stored, so one that does not pass was changed
/// where it lay. It is left out, with a warning: it is no entry.
pub fn slot_entries(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
) -> Result<Vec<CheckedEntry>, CordeliaError> {
    let mut entries = Vec::new();
    for held in slot_stored(conn, channel, slot)? {
        match held.entry.check() {
            Ok(entry) => entries.push(entry),
            Err(e) => tracing::warn!(
                seq = held.seq,
                "a stored entry does not pass the check, and is left out: {e}"
            ),
        }
    }
    Ok(entries)
}

/// Every entry that the store holds in a channel, as it is stored and
/// unchecked, in the order this node stored them. Whoever reads them
/// checks each, as [`slot_entries`] does: one that does not pass is no
/// entry.
pub fn channel_stored(
    conn: &Connection,
    channel: &[u8; 32],
) -> Result<Vec<StoredEntry>, CordeliaError> {
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {ENTRY_COLUMNS} FROM entries
             WHERE channel_id = ?1
             ORDER BY seq ASC"
        ))
        .map_err(storage)?;
    let rows = stmt
        .query_map(params![channel.as_slice()], stored_entry_from_row)
        .map_err(storage)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(storage)
}

/// Every slot of a channel in which the store holds an entry, in the order
/// in which each slot's oldest entry was stored. A device reads a whole
/// channel of its own by its slots, to carry what it holds of it (decision
/// 2026-10-04 §7.3).
pub fn channel_slots(
    conn: &Connection,
    channel: &[u8; 32],
) -> Result<Vec<[u8; 32]>, CordeliaError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT slot FROM entries WHERE channel_id = ?1
             GROUP BY slot
             ORDER BY MIN(seq)",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map(params![channel.as_slice()], |row| row.get(0))
        .map_err(storage)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(storage)
}

/// How many slots of a channel this node holds an entry in.
pub fn slots_held(conn: &Connection, channel: &[u8; 32]) -> Result<usize, CordeliaError> {
    conn.query_row(
        "SELECT COUNT(DISTINCT slot) FROM entries WHERE channel_id = ?1",
        params![channel.as_slice()],
        |row| row.get(0),
    )
    .map_err(storage)
}

/// How many files this node holds of a channel of memory: the slots whose
/// entry at the highest revision is no delete. So it is how many came so far
/// of a channel that is read for the first time (#489). The entries are not
/// checked: it is a number to show.
pub fn files_held(conn: &Connection, channel: &[u8; 32]) -> Result<usize, CordeliaError> {
    conn.one_row(
        "SELECT COUNT(*) FROM (
             SELECT is_delete, MAX(rev) FROM entries WHERE channel_id = ?1 GROUP BY slot
         ) WHERE is_delete = 0",
        params![channel.as_slice()],
        |row| row.get(0),
    )
    .map_err(storage)
}

/// Whether this node holds an entry in `slot` of a channel.
pub fn slot_is_held(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
) -> Result<bool, CordeliaError> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM entries WHERE channel_id = ?1 AND slot = ?2)",
        params![channel.as_slice(), slot.as_slice()],
        |row| row.get(0),
    )
    .map_err(storage)
}

/// The entries of a channel that this node stored after the place
/// `after_seq`, in the order it stored them, and at most `limit` of them:
/// one page of the channel, for sending. The place of the last one is
/// where the next page starts, and 0 is before the first.
///
/// The order is this node's own. An entry that replaced a lower revision
/// has a later place than the one it replaced, so a peer that pages with
/// it never misses the newest revision.
pub fn channel_entries_after(
    conn: &Connection,
    channel: &[u8; 32],
    after_seq: i64,
    limit: u32,
) -> Result<Vec<StoredEntry>, CordeliaError> {
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {ENTRY_COLUMNS} FROM entries
             WHERE channel_id = ?1 AND seq > ?2
             ORDER BY seq ASC
             LIMIT ?3"
        ))
        .map_err(storage)?;
    let rows = stmt
        .query_map(
            params![channel.as_slice(), after_seq, limit],
            stored_entry_from_row,
        )
        .map_err(storage)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(storage)
}

/// Where the store holds entries of `channel` and every one is a delete,
/// the place of the last one in this node's own order; otherwise `None`.
/// It counts no entries, so it holds however many deletes there are.
pub fn only_deletes_up_to(
    conn: &Connection,
    channel: &[u8; 32],
) -> Result<Option<i64>, CordeliaError> {
    conn.one_row(
        "SELECT CASE WHEN COUNT(*) > 0 AND MIN(is_delete = 1) THEN MAX(seq) END
         FROM entries WHERE channel_id = ?1",
        params![channel.as_slice()],
        |row| row.get(0),
    )
    .map_err(storage)
}

/// Whether the store still holds, of `channel`, the entry that it took at
/// the place `seq` in its own order. An entry that was replaced by a
/// higher revision has gone from that place: the one that replaced it has
/// a later one.
pub fn holds_at(conn: &Connection, channel: &[u8; 32], seq: i64) -> Result<bool, CordeliaError> {
    conn.one_row(
        "SELECT 1 FROM entries WHERE channel_id = ?1 AND seq = ?2",
        params![channel.as_slice(), seq],
        |_| Ok(()),
    )
    .optional()
    .map(|found| found.is_some())
    .map_err(storage)
}

/// The entries of a channel that this node stored after the place
/// `after_place` in the channel's own order, in that order, and at most
/// `limit` of them: one page of the channel, for a holder of its key. The
/// place of the last one is where the next page starts, and 0 is before
/// the first.
///
/// The places are the channel's own count, so they say nothing of what
/// the node stored in any other channel. An entry that replaced a lower
/// revision has a later place than the one it replaced. A channel whose
/// entries were all removed counts from the start again.
pub fn channel_entries_after_place(
    conn: &Connection,
    channel: &[u8; 32],
    after_place: i64,
    limit: u32,
) -> Result<Vec<StoredEntry>, CordeliaError> {
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {ENTRY_COLUMNS} FROM entries
             WHERE channel_id = ?1 AND channel_place > ?2
             ORDER BY channel_place ASC
             LIMIT ?3"
        ))
        .map_err(storage)?;
    let rows = stmt
        .query_map(
            params![channel.as_slice(), after_place, limit],
            stored_entry_from_row,
        )
        .map_err(storage)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(storage)
}

/// The highest place that an entry of a channel has here, in the
/// channel's own order, and 0 where the store holds nothing of it. The
/// next entry that is stored of the channel takes the place above it
/// ([`store`]).
pub fn highest_place(conn: &Connection, channel: &[u8; 32]) -> Result<i64, CordeliaError> {
    conn.one_row(
        "SELECT COALESCE(MAX(channel_place), 0) FROM entries WHERE channel_id = ?1",
        params![channel.as_slice()],
        |row| row.get(0),
    )
    .map_err(storage)
}

/// What says which entry one is, with nothing of its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    /// Its place in the store's own order.
    pub seq: i64,
    pub slot: [u8; 32],
    pub rev: u64,
    pub delete: bool,
    /// The highest revision of an entry that another signed in that slot,
    /// where the store holds one.
    pub anothers: Option<u64>,
}

/// Every entry of a channel that `author` signed, in the store's own order:
/// what a device goes through once it has read the channel at a relay from
/// its start (decision 2026-10-04 §16). No content is read, and nothing is
/// checked: the whole channel is gone through under one hold of the lock.
pub fn named_by(
    conn: &Connection,
    channel: &[u8; 32],
    author: &[u8; 32],
) -> Result<Vec<Named>, CordeliaError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT seq, slot, rev, is_delete, (
                 SELECT MAX(others.rev) FROM entries AS others
                 WHERE others.channel_id = held.channel_id AND others.slot = held.slot
                   AND others.author != held.author)
             FROM entries AS held
             WHERE channel_id = ?1 AND author = ?2 ORDER BY seq",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map(params![channel.as_slice(), author.as_slice()], |row| {
            Ok(Named {
                seq: row.get(0)?,
                slot: row.get(1)?,
                rev: row.get::<_, i64>(2)?.max(0) as u64,
                delete: row.get(3)?,
                anothers: row.get::<_, Option<i64>>(4)?.map(|rev| rev.max(0) as u64),
            })
        })
        .map_err(storage)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(storage)
}

/// The entry that has the highest place of a channel takes the place
/// `place`, where that is above its own. Returns whether it did.
///
/// A relay's sweep does this where it removed the entries that had the
/// channel's highest places (decision 2026-10-04 §2.4 item 3): `place` is
/// the highest that there was. The next entry that is stored then takes
/// the place above it, and not one that was given before. Whoever kept a
/// place below `place` is handed the entry once more, and nothing else
/// changes: it is the last of the channel's entries before and after.
pub fn move_last_to(
    conn: &Connection,
    channel: &[u8; 32],
    place: i64,
) -> Result<bool, CordeliaError> {
    conn.execute(
        "UPDATE entries SET channel_place = ?2
         WHERE channel_id = ?1 AND channel_place < ?2
           AND channel_place = (SELECT MAX(channel_place) FROM entries
                                WHERE channel_id = ?1)",
        params![channel.as_slice(), place],
    )
    .map(|moved| moved > 0)
    .map_err(storage)
}

/// Remove every entry of a channel, and what a device kept of its files'
/// arrivals (decision 2026-10-24 (removal), rule 7): a carry moves those it
/// keeps first. Returns how many entries there were.
pub fn remove_channel(conn: &Connection, channel: &[u8; 32]) -> Result<usize, CordeliaError> {
    crate::arrivals::forget_channel(conn, channel)?;
    conn.execute(
        "DELETE FROM entries WHERE channel_id = ?1",
        params![channel.as_slice()],
    )
    .map_err(storage)
}

/// Every entry that the store holds in one slot of a channel, as it is
/// stored, in the order they were stored: each with when the store took
/// it. Whoever reads one checks it.
pub fn slot_stored(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
) -> Result<Vec<StoredEntry>, CordeliaError> {
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {ENTRY_COLUMNS} FROM entries
             WHERE channel_id = ?1 AND slot = ?2
             ORDER BY seq ASC"
        ))
        .map_err(storage)?;
    let rows = stmt
        .query_map(
            params![channel.as_slice(), slot.as_slice()],
            stored_entry_from_row,
        )
        .map_err(storage)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(storage)
}

/// A slot of a channel: the channel's ID, and the slot.
pub type SlotOf = ([u8; 32], [u8; 32]);

/// The slots, of every channel, in which the store holds a delete that it
/// stored at `by` or before, in seconds: where a sweep of old deletes
/// looks (decision 2026-10-04 §2.3). Each as its channel and its slot, in
/// order. An entry says in clear whether it is a delete, so nothing is
/// opened to find them.
pub fn slots_with_a_delete_stored(
    conn: &Connection,
    by: i64,
) -> Result<Vec<SlotOf>, CordeliaError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT DISTINCT channel_id, slot FROM entries
             WHERE is_delete = 1 AND stored_at <= ?1
             ORDER BY channel_id, slot",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map(params![by], |row| Ok((row.get(0)?, row.get(1)?)))
        .map_err(storage)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(storage)
}

/// Whether every entry that the store holds in one slot of a channel is a
/// delete that it stored at `by` or before. A slot that holds nothing is
/// none.
///
/// It is what a node that reads no entry goes by (decision 2026-09-30
/// §4.4): a slot is deleted for it only where every author's entry there
/// is a delete. One author's delete never takes another author's text
/// with it.
pub fn holds_only_deletes_stored(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
    by: i64,
) -> Result<bool, CordeliaError> {
    conn.one_row(
        "SELECT COUNT(*) > 0 AND COALESCE(MIN(is_delete = 1 AND stored_at <= ?3), 0)
         FROM entries WHERE channel_id = ?1 AND slot = ?2",
        params![channel.as_slice(), slot.as_slice(), by],
        |row| row.get(0),
    )
    .map_err(storage)
}

/// Remove every entry of one slot of a channel. Returns how many there
/// were. A relay's sweep takes a slot so, where every entry in it is an
/// old delete: were a delete to go from a slot that holds more, a lower
/// revision by another author would be the slot's version again.
pub fn remove_slot(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
) -> Result<usize, CordeliaError> {
    conn.execute(
        "DELETE FROM entries WHERE channel_id = ?1 AND slot = ?2",
        params![channel.as_slice(), slot.as_slice()],
    )
    .map_err(storage)
}

/// Remove from one slot of a channel each delete that the store took at
/// `by` or before, in seconds: what a device's sweep of old deletes takes
/// of a slot (decision 2026-10-04 §16). An entry that is no delete stays,
/// and so does a delete that the store took since. Returns how many went.
///
/// **What goes is kept, in a row for each author** (decision 2026-10-04
/// §2.3, "What a sweep keeps"): the slot, the author and the highest
/// revision of its that went. The store then takes no entry of that author
/// in that slot below it, nor one at it that is no delete ([`store`]). A
/// file made again starts above it ([`swept_up_to`]). Each row is of the
/// generation applied until the device leaves it
/// ([`crate::person::apply_secret`]), and goes with that generation's
/// secret.
pub fn remove_deletes_stored(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
    by: i64,
) -> Result<usize, CordeliaError> {
    conn.execute(
        "INSERT INTO swept_revisions (channel_id, slot, author, rev)
         SELECT channel_id, slot, author, MAX(rev) FROM entries
         WHERE channel_id = ?1 AND slot = ?2 AND is_delete = 1 AND stored_at <= ?3
         GROUP BY author
         ON CONFLICT (channel_id, slot, author) DO UPDATE SET
             rev = MAX(swept_revisions.rev, excluded.rev), left_at = NULL",
        params![channel.as_slice(), slot.as_slice(), by],
    )
    .map_err(storage)?;
    conn.execute(
        "DELETE FROM entries
         WHERE channel_id = ?1 AND slot = ?2 AND is_delete = 1 AND stored_at <= ?3",
        params![channel.as_slice(), slot.as_slice(), by],
    )
    .map_err(storage)
}

/// The highest revision of `author`'s that a sweep took from one slot of
/// a channel, where it took one (decision 2026-10-04 §2.3, "What a sweep
/// keeps").
pub fn swept_rev(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
    author: &[u8; 32],
) -> Result<Option<u64>, CordeliaError> {
    conn.prepare_cached(
        "SELECT rev FROM swept_revisions
         WHERE channel_id = ?1 AND slot = ?2 AND author = ?3",
    )
    .map_err(storage)?
    .query_row(
        params![channel.as_slice(), slot.as_slice(), author.as_slice()],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .map(|rev| rev.map(|rev| u64::try_from(rev).unwrap_or(0)))
    .map_err(storage)
}

/// The highest revision that a sweep took from one slot of a channel, of
/// any author: the next revision written there is above it (decision
/// 2026-10-04 §2.3, "What a sweep keeps"). A file made again starts so
/// above the delete that went, and above every older text of it that a
/// device which was off may still hold.
pub fn swept_up_to(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
) -> Result<Option<u64>, CordeliaError> {
    conn.one_row(
        "SELECT MAX(rev) FROM swept_revisions WHERE channel_id = ?1 AND slot = ?2",
        params![channel.as_slice(), slot.as_slice()],
        |row| row.get::<_, Option<i64>>(0),
    )
    .map(|rev| rev.map(|rev| u64::try_from(rev).unwrap_or(0)))
    .map_err(storage)
}

/// Whether the store would refuse `entry` for a revision that a sweep
/// took ([`swept_rev`]): below it, or at it and no delete ([`store`]).
/// What a carry reads of a generation that the device left is judged by
/// it, as an entry at the door is.
pub fn refused_as_swept(conn: &Connection, entry: &CheckedEntry) -> Result<bool, CordeliaError> {
    Ok(swept_rev(conn, &entry.channel, &entry.slot, &entry.author)?
        .is_some_and(|swept| entry.rev < swept || (entry.rev == swept && !entry.delete)))
}

/// Forget what the sweeps kept of each generation that the device left at
/// `by` or before: its secret goes then too, and nothing reads that
/// generation any more ([`crate::person::forget_left_secrets`]).
pub fn forget_swept_left(conn: &Connection, by: i64) -> Result<usize, CordeliaError> {
    conn.execute(
        "DELETE FROM swept_revisions WHERE left_at IS NOT NULL AND left_at <= ?1",
        params![by],
    )
    .map_err(storage)
}

/// Forget everything the sweeps kept: the device leaves the phrase it
/// followed ([`crate::person::forget_secrets`]).
pub fn forget_all_swept(conn: &Connection) -> Result<usize, CordeliaError> {
    conn.execute("DELETE FROM swept_revisions", [])
        .map_err(storage)
}

/// The bytes that a channel holds here: each entry counted at its
/// content's size and what an entry takes beyond it
/// ([`cordelia_core::protocol::entry_cost`]). A relay counts its room by
/// this, so that an entry which replaces one of its size changes nothing
/// (decision 2026-10-04 §16).
pub fn channel_cost(conn: &Connection, channel: &[u8; 32]) -> Result<u64, CordeliaError> {
    conn.one_row(
        "SELECT COALESCE(SUM(length(content)), 0) + COUNT(*) * ?2 FROM entries
         WHERE channel_id = ?1",
        params![channel.as_slice(), ENTRY_OVERHEAD_BYTES as i64],
        |row| row.get::<_, i64>(0),
    )
    .map(|bytes| bytes.max(0) as u64)
    .map_err(storage)
}

/// The entry that the store holds from one author in one slot of a
/// channel by the store's rule, as it is stored: whoever is handed it
/// checks it. `None` where it holds none from that author there. A head
/// that a relay keeps beside it ([`author_rows`]) is not this one.
pub fn author_entry(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
    author: &[u8; 32],
) -> Result<Option<StoredEntry>, CordeliaError> {
    conn.one_row(
        &format!(
            "SELECT {ENTRY_COLUMNS} FROM entries
             WHERE channel_id = ?1 AND slot = ?2 AND author = ?3 AND head = x''"
        ),
        params![channel.as_slice(), slot.as_slice(), author.as_slice()],
        stored_entry_from_row,
    )
    .optional()
    .map_err(storage)
}

/// Whether the store holds an entry from `author` in a channel that it took
/// after the place `after_seq`.
pub fn author_wrote_after(
    conn: &Connection,
    channel: &[u8; 32],
    author: &[u8; 32],
    after_seq: i64,
) -> Result<bool, CordeliaError> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM entries
                        WHERE channel_id = ?1 AND seq > ?2 AND author = ?3)",
        params![channel.as_slice(), after_seq, author.as_slice()],
        |row| row.get(0),
    )
    .map_err(storage)
}

/// Every entry that the store holds from `author` in a channel, as it is
/// stored, in the order the store took them: whoever is handed one checks
/// it.
pub fn author_entries(
    conn: &Connection,
    channel: &[u8; 32],
    author: &[u8; 32],
) -> Result<Vec<StoredEntry>, CordeliaError> {
    let rows = conn
        .prepare_cached(&format!(
            "SELECT {ENTRY_COLUMNS} FROM entries
             WHERE channel_id = ?1 AND author = ?2 ORDER BY seq"
        ))
        .map_err(storage)?
        .query_map(
            params![channel.as_slice(), author.as_slice()],
            stored_entry_from_row,
        )
        .map_err(storage)?
        .collect::<Result<_, _>>()
        .map_err(storage)?;
    Ok(rows)
}

/// The revision of the entry that the store holds from one author in one
/// slot of a channel by the store's rule, and what that entry is counted
/// at ([`cordelia_core::protocol::entry_cost`]): what an entry that
/// replaces it gives back. `None` where it holds none from that author
/// there.
pub fn author_cost(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
    author: &[u8; 32],
) -> Result<Option<(u64, u64)>, CordeliaError> {
    conn.one_row(
        "SELECT rev, length(content) FROM entries
         WHERE channel_id = ?1 AND slot = ?2 AND author = ?3 AND head = x''",
        params![channel.as_slice(), slot.as_slice(), author.as_slice()],
        |row| {
            let rev = row.get::<_, i64>(0)?.max(0) as u64;
            let content = row.get::<_, i64>(1)?.max(0) as usize;
            Ok((rev, entry_cost(content)))
        },
    )
    .optional()
    .map_err(storage)
}

/// A row that the store holds from one author in one slot of a channel:
/// the entry, and the row's `head`, which is empty for the row kept by the
/// store's rule and the entry's ID for a head that a relay keeps beside it
/// (decision 2026-10-24 (removal), rule 14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorRow {
    pub stored: StoredEntry,
    pub head: Vec<u8>,
}

/// Every row that the store holds from one author in one slot of a
/// channel, as it is stored, in the order they were stored. Whoever reads
/// one checks it.
pub fn author_rows(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
    author: &[u8; 32],
) -> Result<Vec<AuthorRow>, CordeliaError> {
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {ENTRY_COLUMNS}, head FROM entries
             WHERE channel_id = ?1 AND slot = ?2 AND author = ?3
             ORDER BY seq ASC"
        ))
        .map_err(storage)?;
    let rows = stmt
        .query_map(
            params![channel.as_slice(), slot.as_slice(), author.as_slice()],
            |row| {
                Ok(AuthorRow {
                    stored: stored_entry_from_row(row)?,
                    head: row.get(11)?,
                })
            },
        )
        .map_err(storage)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(storage)
}

/// Store `entry` as a head that a relay keeps beside the other rows of its
/// author in its slot (decision 2026-10-24 (removal), rule 14), in a row
/// whose `head` is the entry's ID. `now` is this node's time, in seconds.
/// It takes the next place in this node's order and in its channel's own,
/// as [`store`] does. Which heads are kept is the caller's to say: this
/// stores, and replaces nothing. Refused where that very entry is held.
pub fn store_head(conn: &Connection, entry: &CheckedEntry, now: i64) -> Result<(), CordeliaError> {
    conn.execute_batch("SAVEPOINT store_head")
        .map_err(storage)?;
    let stored = conn
        .execute(
            "INSERT INTO entries (channel_id, slot, author, rev, is_delete, content,
                                  author_sig, channel_sig, seq, stored_at, channel_place, head)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                     (SELECT value + 1 FROM counters WHERE name = 'entry_seq'), ?9,
                     (SELECT COALESCE(MAX(channel_place), 0) + 1 FROM entries
                      WHERE channel_id = ?1), ?10)",
            params![
                entry.channel.as_slice(),
                entry.slot.as_slice(),
                entry.author.as_slice(),
                rev_to_sql(entry.rev),
                entry.delete,
                entry.content,
                entry.author_signature.as_slice(),
                entry.channel_signature.as_slice(),
                now,
                entry.id().as_slice(),
            ],
        )
        .and_then(|_| {
            conn.execute(
                "UPDATE counters SET value = value + 1 WHERE name = 'entry_seq'",
                [],
            )
        })
        .map_err(storage);
    crate::db::end_savepoint(conn, "store_head", stored.is_ok()).map_err(storage)?;
    stored.map(|_| ())
}

/// Remove the row of one author in one slot of a channel whose `head` is
/// `head`: empty for the row kept by the store's rule, an entry's ID for a
/// head. Returns whether there was one.
pub fn remove_author_row(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
    author: &[u8; 32],
    head: &[u8],
) -> Result<bool, CordeliaError> {
    conn.execute(
        "DELETE FROM entries WHERE channel_id = ?1 AND slot = ?2 AND author = ?3 AND head = ?4",
        params![channel.as_slice(), slot.as_slice(), author.as_slice(), head],
    )
    .map(|removed| removed > 0)
    .map_err(storage)
}

/// Give the row of one author in one slot of a channel whose `head` is
/// `from` the `head` `to`, and nothing else of it: its places stay. A
/// relay does this to a row kept by the store's rule whose entry carries a
/// lineage, which it keeps as a head from then (decision 2026-10-24
/// (removal), rule 14). Returns whether there was one.
pub fn rekey_author_row(
    conn: &Connection,
    channel: &[u8; 32],
    slot: &[u8; 32],
    author: &[u8; 32],
    (from, to): (&[u8], &[u8]),
) -> Result<bool, CordeliaError> {
    conn.execute(
        "UPDATE entries SET head = ?5
         WHERE channel_id = ?1 AND slot = ?2 AND author = ?3 AND head = ?4",
        params![
            channel.as_slice(),
            slot.as_slice(),
            author.as_slice(),
            from,
            to
        ],
    )
    .map(|changed| changed > 0)
    .map_err(storage)
}

/// A revision is a number below 2^53, on the wire and here: a checked
/// entry's always fits.
fn rev_to_sql(rev: u64) -> i64 {
    i64::try_from(rev).unwrap_or(i64::MAX)
}

/// Map a row selected with [`ENTRY_COLUMNS`] to a [`StoredEntry`].
fn stored_entry_from_row(row: &rusqlite::Row) -> rusqlite::Result<StoredEntry> {
    Ok(StoredEntry {
        entry: Entry {
            channel: row.get(0)?,
            slot: row.get(1)?,
            author: row.get(2)?,
            rev: row.get::<_, i64>(3)?.max(0) as u64,
            delete: row.get(4)?,
            content: row.get(5)?,
            author_signature: row.get(6)?,
            channel_signature: row.get(7)?,
        },
        seq: row.get(8)?,
        stored_at: row.get(9)?,
        channel_place: row.get(10)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;
    use cordelia_core::protocol::entry_cost;
    use cordelia_crypto::derive;
    use cordelia_crypto::entry::{Inside, Link, Value};
    use cordelia_crypto::identity::NodeIdentity;
    use cordelia_crypto::slots::slot_id;

    const SECRET: [u8; 32] = [0x11; 32];
    const OTHER_SECRET: [u8; 32] = [0x12; 32];
    const NOW: i64 = 1_800_000_000;

    fn device(n: u8) -> NodeIdentity {
        NodeIdentity::from_seed([n; 32]).unwrap()
    }

    fn key(n: u8) -> [u8; 32] {
        device(n).public_key()
    }

    fn channel() -> [u8; 32] {
        derive::channel_id(&SECRET).unwrap()
    }

    fn other_channel() -> [u8; 32] {
        derive::channel_id(&OTHER_SECRET).unwrap()
    }

    fn slot(name: &str) -> [u8; 32] {
        slot_id(&derive::slot_key(&SECRET).unwrap(), name)
    }

    /// An entry of the channel whose secret is `secret`, that device `n`
    /// made of `value` under `name` at `rev`, checked.
    fn made(secret: &[u8; 32], n: u8, rev: u64, name: &str, value: Value) -> CheckedEntry {
        let inside = Inside {
            name: name.to_string(),
            value,
            chain: Some(Vec::new()),
        };
        Entry::seal(secret, &device(n), rev, &inside)
            .unwrap()
            .check()
            .unwrap()
    }

    /// A text of [`SECRET`]'s channel.
    fn text(n: u8, rev: u64, name: &str, said: &str) -> CheckedEntry {
        made(&SECRET, n, rev, name, Value::Text(said.to_string()))
    }

    /// Every entry of [`SECRET`]'s channel, in the order it was stored.
    fn held(conn: &Connection) -> Vec<StoredEntry> {
        channel_entries_after(conn, &channel(), 0, 1000).unwrap()
    }

    /// The names by which the held entries of [`SECRET`]'s channel are
    /// known, in the order they were stored.
    fn ids(conn: &Connection) -> Vec<[u8; 32]> {
        held(conn).iter().map(|held| held.entry.id()).collect()
    }

    #[test]
    fn test_an_entry_is_stored_and_read_back_as_it_was() {
        let conn = db::open_in_memory().unwrap();
        let inside = Inside {
            name: "notes.md".to_string(),
            value: Value::Text("what the file holds".to_string()),
            chain: Some(vec![
                Link {
                    hash: [0x7e; 16],
                    signer: Link::signer_of(&key(3)),
                },
                Link {
                    hash: [0; 16],
                    signer: Link::signer_of(&key(2)),
                },
            ]),
        };
        // One with a chain of two links, one of a new name, and a delete.
        let saying = Entry::seal(&SECRET, &device(1), 5, &inside)
            .unwrap()
            .check()
            .unwrap();
        let own = text(2, 4, "notes.md", "another text");
        let delete = made(&SECRET, 4, 3, "notes.md", Value::Delete);
        for (place, entry) in [&saying, &own, &delete].into_iter().enumerate() {
            assert_eq!(
                store(&conn, entry, NOW + place as i64).unwrap(),
                Outcome::Stored
            );
        }

        let read = slot_entries(&conn, &channel(), &slot("notes.md")).unwrap();
        assert_eq!(read, [saying.clone(), own.clone(), delete.clone()]);
        assert_eq!(read[0].author, key(1));
        assert_eq!(read[0].open(&SECRET).unwrap(), inside);
        assert_eq!((read[1].rev, read[1].delete), (4, false));
        assert!(read[2].delete);

        // For sending: as it is stored, with its place and its time.
        let stored = held(&conn);
        let entries: Vec<&Entry> = stored.iter().map(|held| &held.entry).collect();
        assert_eq!(entries, [&*saying, &*own, &*delete]);
        let places: Vec<(i64, i64)> = stored
            .iter()
            .map(|held| (held.seq, held.stored_at))
            .collect();
        assert_eq!(places, [(1, NOW), (2, NOW + 1), (3, NOW + 2)]);
    }

    /// Stored, already held, older than held: the store's three answers,
    /// for one author in one slot.
    #[test]
    fn test_the_store_gives_one_of_three_answers() {
        let conn = db::open_in_memory().unwrap();
        let first = text(1, 5, "notes.md", "at five");

        // It holds none from that author in that slot: stored.
        assert_eq!(store(&conn, &first, NOW).unwrap(), Outcome::Stored);
        assert_eq!(ids(&conn), [first.id()]);

        // The entry it holds, given again: already held.
        assert_eq!(store(&conn, &first, NOW + 1).unwrap(), Outcome::AlreadyHeld);
        // Another entry that its author signed at that revision: not
        // stored, and the one it holds stays, with its place and time.
        let another = text(1, 5, "notes.md", "also at five");
        assert_ne!(another.id(), first.id());
        assert_eq!(
            store(&conn, &another, NOW + 1).unwrap(),
            Outcome::AlreadyHeld
        );
        assert_eq!(ids(&conn), [first.id()]);
        assert_eq!((held(&conn)[0].seq, held(&conn)[0].stored_at), (1, NOW));

        // A lower one: older than held, by one revision or by many.
        for rev in [4, 1] {
            let lower = text(1, rev, "notes.md", "lower");
            assert_eq!(
                store(&conn, &lower, NOW + 1).unwrap(),
                Outcome::OlderThanHeld
            );
            assert_eq!(ids(&conn), [first.id()]);
        }

        // A higher one: stored, in the place of the one it held.
        let newer = text(1, 6, "notes.md", "at six");
        assert_eq!(store(&conn, &newer, NOW + 2).unwrap(), Outcome::Stored);
        assert_eq!(ids(&conn), [newer.id()]);
        assert_eq!(held(&conn)[0].stored_at, NOW + 2);
        // And then the first is the older one.
        assert_eq!(
            store(&conn, &first, NOW + 3).unwrap(),
            Outcome::OlderThanHeld
        );
        assert_eq!(store(&conn, &newer, NOW + 3).unwrap(), Outcome::AlreadyHeld);
        assert_eq!(ids(&conn), [newer.id()]);
    }

    /// Two connections on one database file, as a node and a command have.
    /// A lower revision never takes the place of a higher, whichever is
    /// written last and by whichever connection, and each writer is given
    /// one of the three answers.
    #[test]
    fn test_a_lower_revision_never_takes_the_place_of_a_higher_whichever_writes_last() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let (one, other) = (db::open(&path).unwrap(), db::open(&path).unwrap());
        let at = |rev: u64, name: &str| text(1, rev, name, &format!("at {rev}"));
        // The revision that each connection reads in the slot of `name`.
        let held_rev = |name: &str| -> u64 {
            let revs: Vec<u64> = [&one, &other]
                .iter()
                .map(|conn| {
                    let read = slot_entries(conn, &channel(), &slot(name)).unwrap();
                    assert_eq!(read.len(), 1, "{name}");
                    read[0].rev
                })
                .collect();
            assert_eq!(revs[0], revs[1], "{name}");
            revs[0]
        };

        // The higher is written first, and the lower last.
        assert_eq!(store(&one, &at(7, "a.md"), NOW).unwrap(), Outcome::Stored);
        assert_eq!(
            store(&other, &at(5, "a.md"), NOW).unwrap(),
            Outcome::OlderThanHeld
        );
        assert_eq!(held_rev("a.md"), 7);
        // The lower first, and the higher last.
        assert_eq!(store(&other, &at(5, "b.md"), NOW).unwrap(), Outcome::Stored);
        assert_eq!(store(&one, &at(7, "b.md"), NOW).unwrap(), Outcome::Stored);
        assert_eq!(held_rev("b.md"), 7);
        // And the lower again, from each: it is the older one to both.
        for conn in [&one, &other] {
            assert_eq!(
                store(conn, &at(5, "b.md"), NOW).unwrap(),
                Outcome::OlderThanHeld
            );
        }
        assert_eq!(held_rev("b.md"), 7);

        // One revision from each: the one written first stays, and the
        // other is told that one is held.
        let (first, second) = (at(9, "c.md"), text(1, 9, "c.md", "also at 9"));
        assert_ne!(first.id(), second.id());
        assert_eq!(store(&one, &first, NOW).unwrap(), Outcome::Stored);
        assert_eq!(store(&other, &second, NOW).unwrap(), Outcome::AlreadyHeld);
        assert_eq!(store(&other, &first, NOW).unwrap(), Outcome::AlreadyHeld);
        assert_eq!(
            slot_entries(&other, &channel(), &slot("c.md")).unwrap(),
            [first]
        );

        // The two write in one order: an entry that was not stored took no
        // place, and no place was given twice.
        for conn in [&one, &other] {
            let places: Vec<(i64, u64)> = channel_entries_after(conn, &channel(), 0, 100)
                .unwrap()
                .iter()
                .map(|held| (held.seq, held.entry.rev))
                .collect();
            assert_eq!(places, [(1, 7), (3, 7), (4, 9)]);
        }
    }

    /// Two writers at once, each with a connection of its own, offer the
    /// same author's revisions of one slot: one from the lowest up, and
    /// one from the highest down. Neither is ever refused for the other's
    /// writing: each offer is given one of the three answers. What the
    /// store holds never goes down, and ends at the highest.
    ///
    /// Each writer waits for the other's lock for as long as the other
    /// writes. On a slow disk each commit holds the lock through its sync,
    /// and SQLite's wait polls: it can miss every gap between the other's
    /// commits until its usual 5 s run out. On CI's runners the whole test
    /// has taken 37 s, where a quiet machine takes 0.2 s. A write refused
    /// for a read made before it is refused at once, whatever the wait, so
    /// the test still finds that.
    #[test]
    fn test_two_writers_at_once_are_each_given_one_of_the_three_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        // The database is made before either writes.
        drop(db::open(&path).unwrap());
        let offers: Vec<CheckedEntry> = (1..=60)
            .map(|rev| text(1, rev, "notes.md", &format!("at {rev}")))
            .collect();

        let writer = |order: Vec<CheckedEntry>| {
            let path = path.clone();
            std::thread::spawn(move || {
                let conn = db::open(&path).unwrap();
                // Longer than the slowest whole test that CI has seen.
                conn.busy_timeout(std::time::Duration::from_secs(60))
                    .unwrap();
                let mut answers = Vec::new();
                let mut seen = 0;
                for entry in order {
                    let answer = store(&conn, &entry, NOW).expect("one of the three answers");
                    let held = slot_entries(&conn, &channel(), &entry.slot).unwrap();
                    assert_eq!(held.len(), 1);
                    // What is held is at least what was offered, and at
                    // least what this writer saw held before.
                    assert!(
                        held[0].rev >= entry.rev,
                        "{} below {}",
                        held[0].rev,
                        entry.rev
                    );
                    assert!(held[0].rev >= seen, "{} after {seen}", held[0].rev);
                    seen = held[0].rev;
                    answers.push((entry.rev, answer));
                }
                answers
            })
        };
        let up = writer(offers.clone());
        let down = writer(offers.iter().rev().cloned().collect());
        let (up, down) = (up.join().unwrap(), down.join().unwrap());
        assert_eq!((up.len(), down.len()), (60, 60));

        let conn = db::open(&path).unwrap();
        let held = slot_entries(&conn, &channel(), &slot("notes.md")).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].rev, 60);
        // The highest was stored once, by whichever offered it first, and
        // no revision was stored by both.
        for rev in 1..=60u64 {
            let stored = up
                .iter()
                .chain(&down)
                .filter(|(offered, answer)| *offered == rev && *answer == Outcome::Stored)
                .count();
            assert!(stored <= 1, "revision {rev} stored {stored} times");
            if rev == 60 {
                assert_eq!(stored, 1);
            }
        }
        // The writer that went down stored its first offer or found it
        // held, and nothing it offered after that was stored.
        assert!(
            down[1..]
                .iter()
                .all(|(_, answer)| *answer == Outcome::OlderThanHeld)
        );
        // Each entry that was stored took the next place: the counter is
        // at the number of entries stored, and the row has the last.
        let stored = up
            .iter()
            .chain(&down)
            .filter(|(_, answer)| *answer == Outcome::Stored)
            .count() as i64;
        let (counter, place): (i64, i64) = conn
            .query_row(
                "SELECT (SELECT value FROM counters WHERE name = 'entry_seq'),
                        (SELECT seq FROM entries)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((counter, place), (stored, stored));
    }

    /// One row for each author in each slot of each channel. Nothing
    /// compares one author's entries with another's: none displaces
    /// another's, whatever its revision.
    #[test]
    fn test_the_store_keeps_the_newest_revision_for_each_author_in_each_slot() {
        let conn = db::open_in_memory().unwrap();
        let one = text(1, 5, "notes.md", "by one");
        assert_eq!(store(&conn, &one, NOW).unwrap(), Outcome::Stored);

        // Another author in that slot: below, at and above its revision.
        let lower = text(2, 3, "notes.md", "by another, lower");
        assert_eq!(store(&conn, &lower, NOW).unwrap(), Outcome::Stored);
        let same = text(3, 5, "notes.md", "by a third, at the same");
        assert_eq!(store(&conn, &same, NOW).unwrap(), Outcome::Stored);
        let higher = text(4, 9, "notes.md", "by a fourth, higher");
        assert_eq!(store(&conn, &higher, NOW).unwrap(), Outcome::Stored);
        assert_eq!(ids(&conn), [one.id(), lower.id(), same.id(), higher.id()]);

        // That author in another slot, at a lower revision: it is that
        // slot's first.
        let elsewhere = text(1, 2, "other.md", "by one, elsewhere");
        assert_eq!(store(&conn, &elsewhere, NOW).unwrap(), Outcome::Stored);
        // And in another channel.
        let another_channels = made(&OTHER_SECRET, 1, 2, "notes.md", Value::Delete);
        assert_eq!(
            store(&conn, &another_channels, NOW).unwrap(),
            Outcome::Stored
        );
        assert_eq!(held(&conn).len(), 5);

        // What became of an entry that is not stored is said by its own
        // author's row in its own slot: not by another author's higher
        // revision there, nor by that author's higher revision elsewhere.
        assert_eq!(store(&conn, &one, NOW).unwrap(), Outcome::AlreadyHeld);
        assert_eq!(store(&conn, &elsewhere, NOW).unwrap(), Outcome::AlreadyHeld);
        assert_eq!(held(&conn).len(), 5);

        // A newer revision by one author replaces that author's alone.
        let newer = text(2, 4, "notes.md", "by another, newer");
        assert_eq!(store(&conn, &newer, NOW).unwrap(), Outcome::Stored);
        assert_eq!(
            ids(&conn),
            [one.id(), same.id(), higher.id(), elsewhere.id(), newer.id()]
        );
        let in_slot = slot_entries(&conn, &channel(), &slot("notes.md")).unwrap();
        assert_eq!(
            in_slot,
            [one.clone(), same.clone(), higher.clone(), newer.clone()]
        );
    }

    #[test]
    fn test_one_slots_entries_are_read_alone() {
        let conn = db::open_in_memory().unwrap();
        let (a1, a2) = (text(1, 5, "a.md", "one"), text(2, 5, "a.md", "two"));
        let b1 = text(1, 7, "b.md", "three");
        let others = made(&OTHER_SECRET, 1, 5, "a.md", Value::Text("four".into()));
        for entry in [&a1, &b1, &a2, &others] {
            store(&conn, entry, NOW).unwrap();
        }
        assert_eq!(
            slot_entries(&conn, &channel(), &slot("a.md")).unwrap(),
            [a1, a2]
        );
        assert_eq!(
            slot_entries(&conn, &channel(), &slot("b.md")).unwrap(),
            [b1]
        );
        // A slot with nothing in it, and this channel's slot in another
        // channel.
        assert!(
            slot_entries(&conn, &channel(), &slot("c.md"))
                .unwrap()
                .is_empty()
        );
        assert!(
            slot_entries(&conn, &other_channel(), &slot("a.md"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            slot_entries(&conn, &other_channel(), &others.slot).unwrap(),
            [others]
        );
    }

    /// A channel is paged in the order this node stored its entries, with
    /// a page size and the place of the last entry of the page before.
    #[test]
    fn test_a_channels_entries_are_paged_in_the_order_they_were_stored() {
        let conn = db::open_in_memory().unwrap();
        let entries: Vec<CheckedEntry> = (1..=5u8)
            .map(|n| text(n, 5, &format!("{n}.md"), "a text"))
            .collect();
        for entry in &entries {
            store(&conn, entry, NOW).unwrap();
        }
        // Another channel's entries are in no page of this one.
        let others = made(&OTHER_SECRET, 1, 5, "1.md", Value::Delete);
        store(&conn, &others, NOW).unwrap();

        let page = |after: i64, limit: u32| -> Vec<(i64, [u8; 32])> {
            channel_entries_after(&conn, &channel(), after, limit)
                .unwrap()
                .iter()
                .map(|held| (held.seq, held.entry.id()))
                .collect()
        };
        let id = |n: usize| entries[n - 1].id();
        assert_eq!(page(0, 2), [(1, id(1)), (2, id(2))]);
        assert_eq!(page(2, 2), [(3, id(3)), (4, id(4))]);
        assert_eq!(page(4, 2), [(5, id(5))]);
        assert!(page(5, 2).is_empty());
        assert!(page(0, 0).is_empty());
        assert_eq!(page(0, 100).len(), 5);
        assert_eq!(
            channel_entries_after(&conn, &other_channel(), 0, 100)
                .unwrap()
                .len(),
            1
        );

        // An entry that is not stored takes no place.
        assert_eq!(
            store(&conn, &entries[0], NOW).unwrap(),
            Outcome::AlreadyHeld
        );
        // A newer revision takes a new place, after every place handed out
        // so far: a peer that had paged past the one it replaces is handed
        // it on its next page.
        let newer = text(2, 6, "2.md", "a newer text");
        assert_eq!(store(&conn, &newer, NOW).unwrap(), Outcome::Stored);
        assert_eq!(page(5, 2), [(7, newer.id())]);
        assert_eq!(
            page(0, 100),
            [
                (1, id(1)),
                (3, id(3)),
                (4, id(4)),
                (5, id(5)),
                (7, newer.id())
            ]
        );

        // A place is never given twice, also not once its entry is gone.
        assert_eq!(remove_channel(&conn, &channel()).unwrap(), 5);
        store(&conn, &entries[0], NOW).unwrap();
        assert_eq!(page(0, 100), [(8, id(1))]);
    }

    /// Each channel counts its own entries, in the order this node stored
    /// them, and is paged by that count. The places of one channel say
    /// nothing of what was stored in another between them.
    #[test]
    fn test_a_channel_counts_its_own_entries_and_is_paged_by_that_count() {
        let conn = db::open_in_memory().unwrap();
        // Each entry of a channel: its place in the channel's own order,
        // and its place in this node's.
        let places = |channel: &[u8; 32]| -> Vec<(i64, i64)> {
            channel_entries_after_place(&conn, channel, 0, 1000)
                .unwrap()
                .iter()
                .map(|held| (held.channel_place, held.seq))
                .collect()
        };
        let others = |n: u8| {
            made(
                &OTHER_SECRET,
                n,
                5,
                "a.md",
                Value::Text("of another".into()),
            )
        };

        // One entry of this channel, four of another, and two more of
        // this one.
        store(&conn, &text(1, 5, "a.md", "one"), NOW).unwrap();
        for n in 1..=4 {
            store(&conn, &others(n), NOW).unwrap();
        }
        store(&conn, &text(2, 5, "a.md", "two"), NOW).unwrap();
        store(&conn, &text(1, 5, "b.md", "three"), NOW).unwrap();
        // This channel's places are one, two, three: the four that the
        // node stored between its first and its second are not in them.
        assert_eq!(places(&channel()), [(1, 1), (2, 6), (3, 7)]);
        assert_eq!(places(&other_channel()), [(1, 2), (2, 3), (3, 4), (4, 5)]);

        // Paged by the channel's own places.
        let page = |after: i64, limit: u32| -> Vec<i64> {
            channel_entries_after_place(&conn, &channel(), after, limit)
                .unwrap()
                .iter()
                .map(|held| held.channel_place)
                .collect()
        };
        assert_eq!(page(0, 2), [1, 2]);
        assert_eq!(page(2, 2), [3]);
        assert!(page(3, 2).is_empty());
        assert!(page(0, 0).is_empty());
        assert!(page(i64::MAX, 100).is_empty());
        // The same entries, paged by this node's order, are at its places.
        let by_node: Vec<(i64, i64)> = channel_entries_after(&conn, &channel(), 1, 100)
            .unwrap()
            .iter()
            .map(|held| (held.channel_place, held.seq))
            .collect();
        assert_eq!(by_node, [(2, 6), (3, 7)]);

        // An entry that is not stored takes no place.
        assert_eq!(
            store(&conn, &text(1, 5, "a.md", "one again"), NOW).unwrap(),
            Outcome::AlreadyHeld
        );
        assert_eq!(places(&channel()), [(1, 1), (2, 6), (3, 7)]);
        // A newer revision takes the channel's next place, after every
        // place handed out so far: whoever has paged past the one it
        // replaces is handed it next.
        store(&conn, &text(1, 6, "a.md", "one, newer"), NOW).unwrap();
        assert_eq!(places(&channel()), [(2, 6), (3, 7), (4, 8)]);
        assert_eq!(page(3, 100), [4]);
        store(&conn, &text(2, 6, "a.md", "two, newer"), NOW).unwrap();
        assert_eq!(places(&channel()), [(3, 7), (4, 8), (5, 9)]);
        // The newest of all replaced: its place is the next again.
        store(&conn, &text(2, 7, "a.md", "two, newer still"), NOW).unwrap();
        assert_eq!(places(&channel()), [(3, 7), (4, 8), (6, 10)]);
        // The other channel's count did not move, and goes on from its
        // own.
        store(&conn, &others(5), NOW).unwrap();
        assert_eq!(
            places(&other_channel()),
            [(1, 2), (2, 3), (3, 4), (4, 5), (5, 11)]
        );

        // A channel whose entries were all removed counts from the start
        // again, where this node's own order goes on.
        remove_channel(&conn, &channel()).unwrap();
        store(&conn, &text(1, 1, "a.md", "a first one"), NOW).unwrap();
        assert_eq!(places(&channel()), [(1, 12)]);
    }

    /// A channel's slots are each given once, in the order in which the
    /// first of their entries was stored, and no other channel's.
    #[test]
    fn test_a_channels_slots_are_each_given_once() {
        let conn = db::open_in_memory().unwrap();
        assert!(channel_slots(&conn, &channel()).unwrap().is_empty());

        for entry in [
            text(1, 5, "b.md", "one"),
            text(2, 5, "a.md", "two"),
            text(2, 7, "b.md", "three"),
            text(3, 1, "c.md", "four"),
        ] {
            store(&conn, &entry, NOW).unwrap();
        }
        let others = made(&OTHER_SECRET, 1, 5, "d.md", Value::Delete);
        store(&conn, &others, NOW).unwrap();
        assert_eq!(
            channel_slots(&conn, &channel()).unwrap(),
            [slot("b.md"), slot("a.md"), slot("c.md")]
        );
        assert_eq!(
            channel_slots(&conn, &other_channel()).unwrap(),
            [others.slot]
        );

        // A newer revision by one author moves no slot: its other entry is
        // where it was. Once every entry of a slot is replaced, the slot's
        // oldest entry is a later one.
        store(&conn, &text(1, 6, "b.md", "five"), NOW).unwrap();
        assert_eq!(
            channel_slots(&conn, &channel()).unwrap(),
            [slot("a.md"), slot("b.md"), slot("c.md")]
        );

        // A channel that was removed has none.
        remove_channel(&conn, &channel()).unwrap();
        assert!(channel_slots(&conn, &channel()).unwrap().is_empty());
        assert_eq!(channel_slots(&conn, &other_channel()).unwrap().len(), 1);
    }

    /// The slots in which the store holds an old delete are found with
    /// nothing opened, by the mark that an entry carries in clear and by
    /// when the store took it (decision 2026-10-04 §2.3): each slot once,
    /// whatever else it holds. Whether a slot holds old deletes alone is
    /// asked of that slot. A slot is removed whole, and no other with it.
    #[test]
    fn test_old_deletes_are_found_by_slot_and_a_slot_is_removed_whole() {
        let conn = db::open_in_memory().unwrap();
        let delete = |n: u8, rev: u64, name: &str| made(&SECRET, n, rev, name, Value::Delete);
        // One slot with a text and a delete, one with two deletes of
        // which one is stored later, one with a text alone, and a delete
        // in another channel.
        for (entry, at) in [
            (text(1, 3, "mixed.md", "a text"), NOW),
            (delete(2, 4, "mixed.md"), NOW),
            (delete(1, 2, "gone.md"), NOW),
            (delete(2, 2, "gone.md"), NOW + 100),
            (text(1, 1, "kept.md", "a text"), NOW),
            (
                made(&OTHER_SECRET, 1, 1, "gone.md", Value::Delete),
                NOW + 50,
            ),
        ] {
            assert_eq!(store(&conn, &entry, at).unwrap(), Outcome::Stored);
        }
        let other_slot = slot_id(&derive::slot_key(&OTHER_SECRET).unwrap(), "gone.md");
        let mut ours = vec![(channel(), slot("mixed.md")), (channel(), slot("gone.md"))];
        ours.sort();

        // Before any delete was stored there is none; then those stored
        // by then, each slot once, in order.
        assert!(
            slots_with_a_delete_stored(&conn, NOW - 1)
                .unwrap()
                .is_empty()
        );
        assert_eq!(slots_with_a_delete_stored(&conn, NOW).unwrap(), ours);
        let mut all = ours.clone();
        all.push((other_channel(), other_slot));
        all.sort();
        assert_eq!(slots_with_a_delete_stored(&conn, NOW + 50).unwrap(), all);
        // A slot with two old deletes is given once.
        assert_eq!(slots_with_a_delete_stored(&conn, NOW + 100).unwrap(), all);

        // A slot with a text holds no deletes alone, however old. One
        // with two deletes does once both are old, and not while one is
        // younger. A slot that holds nothing does not.
        let only = |name: &str, by: i64| {
            holds_only_deletes_stored(&conn, &channel(), &slot(name), by).unwrap()
        };
        assert!(!only("mixed.md", NOW + 1000));
        assert!(!only("kept.md", NOW + 1000));
        assert!(!only("gone.md", NOW + 99));
        assert!(only("gone.md", NOW + 100));
        assert!(!only("no-such.md", NOW + 1000));
        assert!(holds_only_deletes_stored(&conn, &other_channel(), &other_slot, NOW + 50).unwrap());
        assert!(
            !holds_only_deletes_stored(&conn, &other_channel(), &other_slot, NOW + 49).unwrap()
        );

        // Each entry of a slot is given with when the store took it.
        let stored: Vec<(u64, i64)> = slot_stored(&conn, &channel(), &slot("gone.md"))
            .unwrap()
            .iter()
            .map(|held| (held.entry.rev, held.stored_at))
            .collect();
        assert_eq!(stored, [(2, NOW), (2, NOW + 100)]);

        // A slot goes whole, and no other slot or channel with it.
        assert_eq!(remove_slot(&conn, &channel(), &slot("gone.md")).unwrap(), 2);
        assert_eq!(remove_slot(&conn, &channel(), &slot("gone.md")).unwrap(), 0);
        assert_eq!(held(&conn).len(), 3);
        assert!(
            slot_entries(&conn, &channel(), &slot("gone.md"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            slot_entries(&conn, &channel(), &slot("mixed.md"))
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            channel_entries_after(&conn, &other_channel(), 0, 10)
                .unwrap()
                .len(),
            1
        );
    }

    /// A channel's files are counted by slot: one with two entries is one
    /// file, and another channel's are not counted (#489). One that was
    /// deleted is no file, though the text of another author still stands
    /// there under the delete.
    #[test]
    fn test_the_files_held_of_a_channel_are_counted_without_its_deletes() {
        let conn = db::open_in_memory().unwrap();
        let count = || files_held(&conn, &channel()).unwrap();
        let keep = |entry: &CheckedEntry| {
            assert_eq!(store(&conn, entry, NOW).unwrap(), Outcome::Stored);
        };
        assert_eq!(count(), 0);
        keep(&text(1, 1, "a.md", "a text"));
        keep(&text(1, 1, "b.md", "a text"));
        keep(&text(2, 1, "b.md", "another text"));
        assert_eq!(count(), 2);
        keep(&made(&SECRET, 1, 1, "gone.md", Value::Delete));
        keep(&made(&OTHER_SECRET, 1, 1, "c.md", Value::Text("x".into())));
        assert_eq!(count(), 2);
        keep(&made(&SECRET, 2, 2, "a.md", Value::Delete));
        assert_eq!(count(), 1);
        // Written again after the delete.
        keep(&text(1, 3, "a.md", "a text again"));
        assert_eq!(count(), 2);
    }

    /// A device's sweep takes of a slot only its old deletes (decision
    /// 2026-10-04 §16): a text in the slot stays, a delete that the store
    /// took since stays, and so does every other slot and channel.
    /// A channel holds only deletes however many there are: eight, more
    /// than the deletes over one hand-over and its parts (decision
    /// 2026-12-16 (post-quantum seals), rule 16). One text, or nothing
    /// stored, is not only deletes.
    #[test]
    fn test_a_channel_of_only_deletes_is_found_however_many_there_are() {
        let conn = db::open_in_memory().unwrap();
        assert_eq!(only_deletes_up_to(&conn, &channel()).unwrap(), None);
        for n in 0..8u8 {
            let name = format!("part-{n}");
            let entry = made(&SECRET, 1, 1, &name, Value::Delete);
            assert_eq!(store(&conn, &entry, NOW).unwrap(), Outcome::Stored);
        }
        let last = channel_entries_after(&conn, &channel(), 0, 100)
            .unwrap()
            .iter()
            .map(|held| held.seq)
            .max();
        assert!(last.is_some());
        assert_eq!(only_deletes_up_to(&conn, &channel()).unwrap(), last);
        assert_eq!(only_deletes_up_to(&conn, &other_channel()).unwrap(), None);
        let text = text(1, 1, "kept.md", "a text");
        assert_eq!(store(&conn, &text, NOW).unwrap(), Outcome::Stored);
        assert_eq!(only_deletes_up_to(&conn, &channel()).unwrap(), None);
    }

    #[test]
    fn test_only_the_old_deletes_of_a_slot_are_removed() {
        let conn = db::open_in_memory().unwrap();
        let delete = |n: u8, rev: u64, name: &str| made(&SECRET, n, rev, name, Value::Delete);
        let mixed = text(1, 3, "mixed.md", "a text");
        let younger = delete(3, 2, "mixed.md");
        let elsewhere = delete(2, 4, "other.md");
        let other_channel_delete = made(&OTHER_SECRET, 2, 4, "mixed.md", Value::Delete);
        for (entry, at) in [
            (mixed.clone(), NOW),
            (delete(2, 4, "mixed.md"), NOW),
            (younger.clone(), NOW + 100),
            (elsewhere.clone(), NOW),
            (other_channel_delete, NOW),
        ] {
            assert_eq!(store(&conn, &entry, at).unwrap(), Outcome::Stored);
        }
        let removed =
            |name: &str, by: i64| remove_deletes_stored(&conn, &channel(), &slot(name), by);
        // Before any of them was stored, none goes.
        assert_eq!(removed("mixed.md", NOW - 1).unwrap(), 0);
        assert_eq!(held(&conn).len(), 4);
        // The old delete goes: the text stays, and the younger delete.
        assert_eq!(removed("mixed.md", NOW).unwrap(), 1);
        assert_eq!(ids(&conn), [mixed.id(), younger.id(), elsewhere.id()]);
        assert_eq!(removed("mixed.md", NOW).unwrap(), 0);
        // Once the younger one is old it goes too, and the text is left.
        assert_eq!(removed("mixed.md", NOW + 100).unwrap(), 1);
        assert_eq!(ids(&conn), [mixed.id(), elsewhere.id()]);
        // The other channel holds what it held.
        assert_eq!(
            channel_entries_after(&conn, &other_channel(), 0, 10)
                .unwrap()
                .len(),
            1
        );
    }

    /// What a sweep takes is kept, for each author, at its highest
    /// revision (decision 2026-10-04 §2.3, "What a sweep keeps"). The store
    /// then takes no entry of that author in that slot below it, nor one
    /// at it that is no delete. It takes the delete itself back, one above
    /// it, and another author's. Nothing is kept of a delete that did not
    /// go, of a text, or of another slot. The rows go with the generation
    /// they are of: 90 days after the device leaves it, or when it leaves
    /// the phrase.
    #[test]
    fn test_what_a_sweep_takes_is_kept_and_nothing_below_it_is_stored_again() {
        let conn = db::open_in_memory().unwrap();
        let delete = |n: u8, rev: u64, name: &str| made(&SECRET, n, rev, name, Value::Delete);
        let first = text(1, 1, "gone.md", "a first text");
        let later = text(1, 2, "gone.md", "a later text");
        let deleted = delete(1, 3, "gone.md");
        let beside = delete(2, 2, "gone.md");
        let young = delete(3, 1, "gone.md");
        for entry in [&first, &later, &deleted, &beside] {
            assert_eq!(store(&conn, entry, NOW).unwrap(), Outcome::Stored);
        }
        assert_eq!(store(&conn, &young, NOW + 100).unwrap(), Outcome::Stored);
        let gone = slot("gone.md");
        assert_eq!(swept_up_to(&conn, &channel(), &gone).unwrap(), None);
        // The sweep takes the two old deletes, and not the young one.
        assert_eq!(
            remove_deletes_stored(&conn, &channel(), &gone, NOW).unwrap(),
            2
        );
        assert_eq!(ids(&conn), [young.id()]);
        let kept = |n: u8| swept_rev(&conn, &channel(), &gone, &device(n).public_key()).unwrap();
        assert_eq!((kept(1), kept(2), kept(3)), (Some(3), Some(2), None));
        assert_eq!(swept_up_to(&conn, &channel(), &gone).unwrap(), Some(3));
        assert_eq!(
            swept_up_to(&conn, &channel(), &slot("other.md")).unwrap(),
            None
        );

        // Each older revision of those authors is refused, and so is a
        // text at the revision that went. The young delete's author is
        // not held back.
        let at_it = text(1, 3, "gone.md", "a text at the delete's revision");
        for entry in [&first, &later, &at_it] {
            assert!(refused_as_swept(&conn, entry).unwrap());
            assert_eq!(
                store(&conn, entry, NOW + 200).unwrap(),
                Outcome::OlderThanHeld
            );
        }
        assert_eq!(ids(&conn), [young.id()]);
        // The deletes themselves come back, as to a store that never
        // swept them, and are held for 90 days more.
        for entry in [&deleted, &beside] {
            assert!(!refused_as_swept(&conn, entry).unwrap());
            assert_eq!(store(&conn, entry, NOW + 200).unwrap(), Outcome::Stored);
        }
        assert_eq!(ids(&conn), [young.id(), deleted.id(), beside.id()]);
        let above = text(1, 4, "gone.md", "made again");
        let by_another = text(4, 1, "gone.md", "by a device that never wrote it");
        assert!(!refused_as_swept(&conn, &above).unwrap());
        assert_eq!(store(&conn, &above, NOW + 200).unwrap(), Outcome::Stored);
        assert_eq!(
            store(&conn, &by_another, NOW + 200).unwrap(),
            Outcome::Stored
        );
        // A second sweep keeps the higher revision.
        let again = delete(1, 5, "gone.md");
        assert_eq!(store(&conn, &again, NOW + 300).unwrap(), Outcome::Stored);
        remove_deletes_stored(&conn, &channel(), &gone, NOW + 300).unwrap();
        assert_eq!((kept(1), kept(3)), (Some(5), Some(1)));
        assert_eq!(
            store(&conn, &above, NOW + 400).unwrap(),
            Outcome::OlderThanHeld
        );

        // The device leaves the generation: the rows stay with its secret
        // for 90 days, and go with it, when nothing reads it any more.
        const DAY: i64 = 24 * 60 * 60;
        let left = NOW + 1000;
        crate::person::apply_secret(&conn, 2, &[0x22; 32], left).unwrap();
        crate::person::forget_left_secrets(&conn, left + 90 * DAY - 1).unwrap();
        assert_eq!((kept(1), kept(2), kept(3)), (Some(5), Some(2), Some(1)));
        crate::person::forget_left_secrets(&conn, left + 90 * DAY).unwrap();
        assert_eq!((kept(1), kept(2), kept(3)), (None, None, None));
        assert_eq!(store(&conn, &first, left).unwrap(), Outcome::Stored);

        // A row of the generation applied is not forgotten with those it
        // left; and every row goes where the device leaves the phrase.
        let newer = delete(5, 1, "gone.md");
        assert_eq!(store(&conn, &newer, left).unwrap(), Outcome::Stored);
        remove_deletes_stored(&conn, &channel(), &gone, left).unwrap();
        assert_eq!(kept(5), Some(1));
        crate::person::forget_left_secrets(&conn, left + 9000 * DAY).unwrap();
        assert_eq!(kept(5), Some(1));
        crate::person::forget_secrets(&conn).unwrap();
        assert_eq!(swept_up_to(&conn, &channel(), &gone).unwrap(), None);
    }

    #[test]
    fn test_removing_a_channel_removes_its_entries_and_no_others() {
        let conn = db::open_in_memory().unwrap();
        for n in 1..=3u8 {
            store(&conn, &text(n, 5, "notes.md", "a text"), NOW).unwrap();
        }
        store(&conn, &text(1, 5, "other.md", "a text"), NOW).unwrap();
        let others = made(&OTHER_SECRET, 1, 5, "notes.md", Value::Delete);
        store(&conn, &others, NOW).unwrap();

        assert_eq!(remove_channel(&conn, &channel()).unwrap(), 4);
        assert!(held(&conn).is_empty());
        assert!(
            slot_entries(&conn, &channel(), &slot("notes.md"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(channel_cost(&conn, &channel()).unwrap(), 0);
        // The other channel's entry is where it was.
        assert_eq!(
            slot_entries(&conn, &other_channel(), &others.slot).unwrap(),
            [others]
        );
        // A channel with nothing to remove.
        assert_eq!(remove_channel(&conn, &channel()).unwrap(), 0);
        // What was removed can be stored again: nothing of it is held.
        let again = text(1, 1, "notes.md", "a text");
        assert_eq!(store(&conn, &again, NOW).unwrap(), Outcome::Stored);
    }

    /// A channel's bytes are each entry's content and what an entry takes
    /// beyond it, so that many small entries count for what they take, and
    /// an entry that replaces one of its size changes nothing.
    #[test]
    fn test_a_channel_holds_each_entrys_content_and_what_it_takes_beyond_it() {
        let conn = db::open_in_memory().unwrap();
        assert_eq!(channel_cost(&conn, &channel()).unwrap(), 0);

        let small = text(1, 5, "a.md", "a small text");
        let large = text(2, 5, "a.md", &"x".repeat(3000));
        let delete = made(&SECRET, 3, 5, "b.md", Value::Delete);
        assert_eq!(
            (small.content.len(), large.content.len()),
            (256, 4096),
            "each a size class"
        );
        for entry in [&small, &large, &delete] {
            store(&conn, entry, NOW).unwrap();
        }
        assert_eq!(
            channel_cost(&conn, &channel()).unwrap(),
            (256 + 1024) + (4096 + 1024) + (256 + 1024)
        );
        let by_entry: u64 = held(&conn)
            .iter()
            .map(|held| entry_cost(held.entry.content.len()))
            .sum();
        assert_eq!(channel_cost(&conn, &channel()).unwrap(), by_entry);

        // Another channel's entries are that channel's.
        let others = made(&OTHER_SECRET, 1, 5, "a.md", Value::Delete);
        store(&conn, &others, NOW).unwrap();
        assert_eq!(channel_cost(&conn, &channel()).unwrap(), by_entry);
        assert_eq!(channel_cost(&conn, &other_channel()).unwrap(), 256 + 1024);

        // A newer revision of the same size takes the room of the one it
        // replaces, and one that is not stored takes none.
        store(&conn, &text(1, 6, "a.md", "another small text"), NOW).unwrap();
        store(&conn, &text(1, 4, "a.md", &"x".repeat(3000)), NOW).unwrap();
        assert_eq!(channel_cost(&conn, &channel()).unwrap(), by_entry);
        // A larger one takes the difference.
        store(&conn, &text(1, 7, "a.md", &"x".repeat(300)), NOW).unwrap();
        assert_eq!(channel_cost(&conn, &channel()).unwrap(), by_entry + 256);
    }

    /// One author's entry in one slot is read alone, as it is stored, with
    /// its revision and what it is counted at.
    #[test]
    fn test_one_authors_entry_in_a_slot_is_read_with_its_revision_and_its_cost() {
        let conn = db::open_in_memory().unwrap();
        let read = |n: u8, name: &str| {
            let (of, cost) = (
                author_entry(&conn, &channel(), &slot(name), &key(n)).unwrap(),
                author_cost(&conn, &channel(), &slot(name), &key(n)).unwrap(),
            );
            // The two say the same of whether one is held, and at which
            // revision.
            assert_eq!(
                of.as_ref().map(|held| held.entry.rev),
                cost.map(|(rev, _)| rev)
            );
            (of.map(|held| held.entry), cost)
        };
        assert_eq!(read(1, "a.md"), (None, None));

        let small = text(1, 5, "a.md", "a small text");
        let large = text(2, 7, "a.md", &"x".repeat(3000));
        let elsewhere = text(1, 9, "b.md", "another slot");
        let others = made(&OTHER_SECRET, 1, 11, "a.md", Value::Delete);
        for entry in [&small, &large, &elsewhere, &others] {
            store(&conn, entry, NOW).unwrap();
        }
        assert_eq!(
            read(1, "a.md"),
            (Some((*small).clone()), Some((5, 256 + 1024)))
        );
        assert_eq!(
            read(2, "a.md"),
            (Some((*large).clone()), Some((7, 4096 + 1024)))
        );
        assert_eq!(
            read(1, "b.md"),
            (Some((*elsewhere).clone()), Some((9, 256 + 1024)))
        );
        // An author with no entry in the slot, and this slot in another
        // channel.
        assert_eq!(read(3, "a.md"), (None, None));
        assert_eq!(
            author_cost(&conn, &other_channel(), &others.slot, &key(1)).unwrap(),
            Some((11, 256 + 1024))
        );
        assert_eq!(
            author_entry(&conn, &other_channel(), &slot("a.md"), &key(2)).unwrap(),
            None
        );

        // A newer revision is what is read from then, with its place.
        let newer = text(1, 6, "a.md", &"y".repeat(300));
        store(&conn, &newer, NOW + 1).unwrap();
        assert_eq!(
            read(1, "a.md"),
            (Some((*newer).clone()), Some((6, 512 + 1024)))
        );
        let held = author_entry(&conn, &channel(), &slot("a.md"), &key(1))
            .unwrap()
            .unwrap();
        assert_eq!((held.seq, held.stored_at), (5, NOW + 1));
    }

    /// Only a checked entry is stored, and what a slot hands out is
    /// checked again as it is read. A row that was changed where it lay
    /// passes no check, and is no entry of the slot.
    #[test]
    fn test_a_row_that_was_changed_where_it_lay_is_not_read_from_a_slot() {
        let conn = db::open_in_memory().unwrap();
        let (one, other) = (text(1, 5, "a.md", "one"), text(2, 5, "a.md", "two"));
        store(&conn, &one, NOW).unwrap();
        store(&conn, &other, NOW).unwrap();

        // Its revision is raised, under the signatures it had.
        let changed = conn
            .execute(
                "UPDATE entries SET rev = 9 WHERE author = ?1",
                params![key(1).as_slice()],
            )
            .unwrap();
        assert_eq!(changed, 1);
        assert_eq!(
            slot_entries(&conn, &channel(), &slot("a.md")).unwrap(),
            [other]
        );

        // So is one whose content was changed.
        conn.execute(
            "UPDATE entries SET content = zeroblob(256) WHERE author = ?1",
            params![key(2).as_slice()],
        )
        .unwrap();
        assert!(
            slot_entries(&conn, &channel(), &slot("a.md"))
                .unwrap()
                .is_empty()
        );
        // For sending, a row is handed out as it is: whoever receives it
        // checks it, and refuses these.
        let stored = held(&conn);
        assert_eq!(stored.len(), 2);
        for held in stored {
            assert!(held.entry.check().is_err());
        }
    }

    /// The table takes no row that cannot be an entry: a key, a slot or a
    /// signature of another length, a revision of 0, a second row for one
    /// author in one slot, and a second row at one place in a channel.
    #[test]
    fn test_the_table_refuses_a_row_that_is_no_entry() {
        let conn = db::open_in_memory().unwrap();
        // A row with a channel, an author, a revision, the two signatures
        // and its two places, and the rest as an entry has it.
        type Row<'a> = (&'a [u8], &'a [u8], i64, &'a [u8], &'a [u8], i64, i64);
        let insert = |(channel, author, rev, by_author, by_channel, seq, place): Row| {
            conn.execute(
                "INSERT INTO entries (channel_id, slot, author, rev, is_delete, content,
                                      author_sig, channel_sig, seq, stored_at, channel_place)
                 VALUES (?1, X'0202020202020202020202020202020202020202020202020202020202020202',
                         ?2, ?3, 0, X'00', ?4, ?5, ?6, 0, ?7)",
                params![channel, author, rev, by_author, by_channel, seq, place],
            )
        };
        let (key, other_key, signed) = ([1u8; 32], [3u8; 32], [4u8; 64]);

        assert!(insert((&key[..31], &other_key, 1, &signed, &signed, 1, 1)).is_err());
        assert!(insert((&[1u8; 33], &other_key, 1, &signed, &signed, 1, 1)).is_err());
        assert!(insert((&key, &other_key[..31], 1, &signed, &signed, 1, 1)).is_err());
        assert!(insert((&key, &other_key, 0, &signed, &signed, 1, 1)).is_err());
        assert!(insert((&key, &other_key, 1, &signed[..63], &signed, 1, 1)).is_err());
        assert!(insert((&key, &other_key, 1, &signed, &signed[..63], 1, 1)).is_err());

        // The control. Then a second row for that author in that slot, a
        // second row at one place in this node's order in that channel,
        // and a second row at one place in the channel's own order.
        assert_eq!(insert((&key, &other_key, 1, &signed, &signed, 1, 1)), Ok(1));
        assert!(insert((&key, &other_key, 2, &signed, &signed, 2, 2)).is_err());
        assert!(insert((&key, &key, 2, &signed, &signed, 1, 2)).is_err());
        assert!(insert((&key, &key, 2, &signed, &signed, 2, 1)).is_err());
        assert_eq!(insert((&key, &key, 2, &signed, &signed, 2, 2)), Ok(1));
        // A channel's own places are its own: another channel has a row
        // at the first of its own.
        assert_eq!(insert((&other_key, &key, 1, &signed, &signed, 3, 1)), Ok(1));
        conn.execute(
            "DELETE FROM entries WHERE channel_id = ?1",
            params![other_key],
        )
        .unwrap();

        // Whether a row is a delete is yes or no.
        assert!(
            conn.execute("UPDATE entries SET is_delete = 2", [])
                .is_err()
        );
        assert_eq!(conn.execute("UPDATE entries SET is_delete = 1", []), Ok(2));
        // A slot is 32 bytes.
        assert!(conn.execute("UPDATE entries SET slot = X'02'", []).is_err());
    }
}
