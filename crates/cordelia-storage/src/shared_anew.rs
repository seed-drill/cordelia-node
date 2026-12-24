//! What a device keeps of channels made anew (decision 2026-10-10 §3.5,
//! §7; decision 2026-10-24, rules 23 to 26): the tables of schema step 32,
//! and of step 40.
//!
//! - **The offers read** (`shared_anew_offers`): for each channel, each key
//!   that wrote an offer there that this device read, and each new channel
//!   that it offered, what the offer says. It is kept apart from the store,
//!   so that an offer outlives its entry (§6.3), and a channel moved from
//!   keeps the keys its offer sealed to ("not moved yet"). **A row is
//!   written once, and nothing that a key writes later changes it or takes
//!   it away** ([`keep_offer`]): it is the fact that this device read a
//!   reset, which pauses the channel (rule 26). The seal for this device's
//!   own key is kept with it, where the offer seals to it, until the device
//!   has moved ([`forget_seals_in`]).
//! - **The channels this device made anew** (`shared_anew_made`): the old
//!   channel, the new one, the offer's revision, and whether the old
//!   channel's entries wait for the offer to be at each relay of its card.
//! - **The channels not yet clean** (`shared_anew_not_clean`): each shared
//!   channel this device held when it applied a statement that removed a
//!   key, or came to hold after one, with when; and whether this device
//!   owes the channel its making anew itself, once it has read it (a
//!   recovery).
//! - **The channels owed a reset after the switch** (`shared_switch_owed`,
//!   schema step 36; decision 2026-12-16 (post-quantum seals), rule 13):
//!   each held, or past a bound, when this version took the database over,
//!   and when a device of the maker first found its reset waiting.
//!
//! Nothing here judges an offer: that is done where these are read
//! (`cordelia_api::shared_anew`). Every time here is the node's.

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::Prepared;

use cordelia_core::CordeliaError;

fn storage(e: rusqlite::Error) -> CordeliaError {
    CordeliaError::Storage(e.to_string())
}

// ── Offers read ──────────────────────────────────────────────────────

/// An offer that this device read in a shared channel (§7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferRow {
    /// The channel it makes anew: the old one.
    pub channel: [u8; 32],
    /// The key that wrote it, in whose slot it is.
    pub maker: [u8; 32],
    /// The time it says it was made, by its maker's clock.
    pub made: u64,
    /// The new channel's ID.
    pub new_channel: [u8; 32],
    /// The new card's relays, as a card holds them.
    pub relays: Vec<u8>,
    /// Each key it seals to, in the order of their bytes, whatever the
    /// offer's is (decision 2026-10-10 §7).
    pub sealed_to: Vec<[u8; 32]>,
    /// The seal for this device's key, where it seals to it.
    pub own_seal: Option<Vec<u8>>,
    /// When this device first read it.
    pub first_held: i64,
    /// Whether a person said, at a terminal, to stay in the old channel
    /// after this device read it (decision 2026-10-24, rule 26).
    pub stayed: bool,
}

/// `keys` in the order of their bytes.
fn in_order(keys: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut keys = keys.to_vec();
    keys.sort_unstable();
    keys
}

fn offer_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<OfferRow> {
    let sealed: Vec<u8> = row.get(5)?;
    Ok(OfferRow {
        channel: row.get(0)?,
        maker: row.get(1)?,
        made: row.get::<_, i64>(2)? as u64,
        new_channel: row.get(3)?,
        relays: row.get(4)?,
        sealed_to: in_order(sealed.as_chunks::<32>().0),
        own_seal: row.get(6)?,
        first_held: row.get(7)?,
        stayed: row.get::<_, i64>(8)? == 1,
    })
}

/// The columns of an offer read, as [`offer_of`] reads them.
const OFFER_COLUMNS: &str =
    "channel, maker, made, new_channel, relays, sealed_to, own_seal, first_held, stayed";

/// Keep `offer`, where none of its maker into its new channel is kept in
/// that channel. One that is stays as it was read first, with whether a
/// person stayed after it: so a record written again changes nothing, and
/// neither does one that says less. Returns whether it is new.
pub fn keep_offer(conn: &Connection, offer: &OfferRow) -> Result<bool, CordeliaError> {
    let sealed: Vec<u8> = in_order(&offer.sealed_to)
        .iter()
        .flatten()
        .copied()
        .collect();
    let kept = conn
        .execute(
            "INSERT INTO shared_anew_offers (channel, maker, made, new_channel, relays, sealed_to,
                     own_seal, first_held, stayed)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT (channel, maker, new_channel) DO NOTHING",
            params![
                &offer.channel[..],
                &offer.maker[..],
                offer.made as i64,
                &offer.new_channel[..],
                offer.relays,
                sealed,
                offer.own_seal,
                offer.first_held,
                offer.stayed as i64,
            ],
        )
        .map_err(storage)?;
    Ok(kept == 1)
}

/// The offer of `maker` in `channel` that this device read last.
pub fn offer_from(
    conn: &Connection,
    channel: &[u8; 32],
    maker: &[u8; 32],
) -> Result<Option<OfferRow>, CordeliaError> {
    conn.one_row(
        &format!(
            "SELECT {OFFER_COLUMNS} FROM shared_anew_offers WHERE channel = ?1 AND maker = ?2
                 ORDER BY first_held DESC, rowid DESC LIMIT 1"
        ),
        params![&channel[..], &maker[..]],
        offer_of,
    )
    .optional()
    .map_err(storage)
}

/// The row of `offer` goes, for the bound on what is kept of a channel. An
/// offer never goes for what its maker writes later.
pub fn forget_offer(conn: &Connection, offer: &OfferRow) -> Result<(), CordeliaError> {
    conn.execute(
        "DELETE FROM shared_anew_offers WHERE channel = ?1 AND maker = ?2 AND new_channel = ?3",
        params![&offer.channel[..], &offer.maker[..], &offer.new_channel[..]],
    )
    .map_err(storage)?;
    Ok(())
}

/// Every offer read in `channel`, in the order this device first held them.
pub fn offers_in(conn: &Connection, channel: &[u8; 32]) -> Result<Vec<OfferRow>, CordeliaError> {
    conn.prepare_cached(&format!(
        "SELECT {OFFER_COLUMNS} FROM shared_anew_offers WHERE channel = ?1
             ORDER BY first_held, maker, new_channel"
    ))
    .map_err(storage)?
    .query_map([&channel[..]], offer_of)
    .map_err(storage)?
    .collect::<Result<_, _>>()
    .map_err(storage)
}

/// Every offer read anywhere whose new channel is `new_channel`.
pub fn offers_into(
    conn: &Connection,
    new_channel: &[u8; 32],
) -> Result<Vec<OfferRow>, CordeliaError> {
    conn.prepare_cached(&format!(
        "SELECT {OFFER_COLUMNS} FROM shared_anew_offers WHERE new_channel = ?1
             ORDER BY first_held, maker, new_channel"
    ))
    .map_err(storage)?
    .query_map([&new_channel[..]], offer_of)
    .map_err(storage)?
    .collect::<Result<_, _>>()
    .map_err(storage)
}

/// A person said, at a terminal, to stay in `channel`: every offer read
/// there so far is stayed after (decision 2026-10-24, rule 26). Returns
/// how many.
pub fn stay(conn: &Connection, channel: &[u8; 32]) -> Result<usize, CordeliaError> {
    conn.execute(
        "UPDATE shared_anew_offers SET stayed = 1 WHERE channel = ?1",
        [&channel[..]],
    )
    .map_err(storage)
}

/// Every offer read in `channel` goes: the channel is dropped, or forgotten.
pub fn forget_offers_in(conn: &Connection, channel: &[u8; 32]) -> Result<(), CordeliaError> {
    conn.execute(
        "DELETE FROM shared_anew_offers WHERE channel = ?1",
        [&channel[..]],
    )
    .map_err(storage)?;
    Ok(())
}

/// The seal for this device goes from every offer read in `channel`: the
/// device has moved from it (decision 2026-12-23 (forgetting), rule 3). A
/// seal opens to the new channel's seed with the device's own key, which is
/// on the same disk. Everything else an offer says stays: who made it, and
/// the keys it sealed to, which say who has not moved yet (decision
/// 2026-10-10 §7).
pub fn forget_seals_in(conn: &Connection, channel: &[u8; 32]) -> Result<(), CordeliaError> {
    conn.execute(
        "UPDATE shared_anew_offers SET own_seal = NULL WHERE channel = ?1 AND own_seal IS NOT NULL",
        [&channel[..]],
    )
    .map_err(storage)?;
    Ok(())
}

// ── Channels made anew here ──────────────────────────────────────────

/// A channel this device made anew (§7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MadeRow {
    /// The old channel, in which the offer is written.
    pub channel: [u8; 32],
    /// The new channel.
    pub new_channel: [u8; 32],
    /// The offer's revision in the old channel.
    pub rev: u64,
    /// When it was made, by this device's clock.
    pub made_at: i64,
    /// Whether a removal made it (decision 2026-10-24, rule 24).
    pub at_removal: bool,
    /// Whether the old channel's entries wait in the store for the offer
    /// to be at each relay of its card.
    pub delivering: bool,
    /// At a removal, how many keys of the table it left out past the 64
    /// that stay (decision 2026-10-10, property 7).
    pub past_64: u64,
    /// At a removal, how many rows the table had let go, left out.
    pub let_go: u64,
    /// Whether the old channel was past a bound when a removal made it
    /// anew, so that the new channel is not filed (decision 2026-10-10
    /// §3.5).
    pub past_bound: bool,
}

fn made_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<MadeRow> {
    Ok(MadeRow {
        channel: row.get(0)?,
        new_channel: row.get(1)?,
        rev: row.get::<_, i64>(2)? as u64,
        made_at: row.get(3)?,
        at_removal: row.get::<_, i64>(4)? == 1,
        delivering: row.get::<_, i64>(5)? == 1,
        past_64: row.get::<_, i64>(6)?.max(0) as u64,
        let_go: row.get::<_, i64>(7)?.max(0) as u64,
        past_bound: row.get::<_, i64>(8)? == 1,
    })
}

/// This device made `channel` anew: the offer waits to be delivered.
pub fn made(conn: &Connection, made: &MadeRow) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT OR REPLACE INTO shared_anew_made
             (channel, new_channel, rev, made_at, at_removal, delivering, past_64, let_go,
              past_bound)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            &made.channel[..],
            &made.new_channel[..],
            made.rev as i64,
            made.made_at,
            made.at_removal as i64,
            made.delivering as i64,
            i64::try_from(made.past_64).unwrap_or(i64::MAX),
            i64::try_from(made.let_go).unwrap_or(i64::MAX),
            made.past_bound as i64,
        ],
    )
    .map_err(storage)?;
    Ok(())
}

/// What this device made of `channel` anew, where it did.
pub fn made_of_channel(
    conn: &Connection,
    channel: &[u8; 32],
) -> Result<Option<MadeRow>, CordeliaError> {
    conn.one_row(
        "SELECT channel, new_channel, rev, made_at, at_removal, delivering, past_64, let_go,
                    past_bound
             FROM shared_anew_made WHERE channel = ?1",
        [&channel[..]],
        made_of,
    )
    .optional()
    .map_err(storage)
}

/// Every channel this device made anew, oldest first.
pub fn made_all(conn: &Connection) -> Result<Vec<MadeRow>, CordeliaError> {
    conn.prepare_cached(
        "SELECT channel, new_channel, rev, made_at, at_removal, delivering, past_64, let_go,
                    past_bound
             FROM shared_anew_made ORDER BY made_at, channel",
    )
    .map_err(storage)?
    .query_map([], made_of)
    .map_err(storage)?
    .collect::<Result<_, _>>()
    .map_err(storage)
}

/// The offer in `channel` is delivered, or waits no more.
pub fn delivered(conn: &Connection, channel: &[u8; 32]) -> Result<(), CordeliaError> {
    conn.execute(
        "UPDATE shared_anew_made SET delivering = 0 WHERE channel = ?1",
        [&channel[..]],
    )
    .map_err(storage)?;
    Ok(())
}

/// What this device made of `channel` anew goes.
pub fn forget_made(conn: &Connection, channel: &[u8; 32]) -> Result<(), CordeliaError> {
    conn.execute(
        "DELETE FROM shared_anew_made WHERE channel = ?1",
        [&channel[..]],
    )
    .map_err(storage)?;
    Ok(())
}

// ── Channels not yet clean ───────────────────────────────────────────

/// A channel not yet clean (decision 2026-10-24, rules 23 and 25).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotClean {
    pub channel: [u8; 32],
    /// When this device applied the statement that removed a key that held
    /// it, or came to hold it after a removal.
    pub since: i64,
    /// Whether this device makes it anew itself once it has read it: the
    /// machine of a recovery (decision 2026-10-10 §3.5).
    pub owed: bool,
    /// Whether the removal on this device left it not clean because this
    /// device does not reach its relays: it is made anew on one that does.
    pub unreached: bool,
}

fn not_clean_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NotClean> {
    Ok(NotClean {
        channel: row.get(0)?,
        since: row.get(1)?,
        owed: row.get::<_, i64>(2)? == 1,
        unreached: row.get::<_, i64>(3)? == 1,
    })
}

/// `channel` is not clean from `since`: a mark kept already takes the later
/// of the two times, since a later removal that leaves it not clean counts
/// its seven days again (decision 2026-10-10 §9), and is owed where either
/// says so.
pub fn not_clean(
    conn: &Connection,
    channel: &[u8; 32],
    since: i64,
    owed: bool,
) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT INTO shared_anew_not_clean (channel, since, owed) VALUES (?1, ?2, ?3)
             ON CONFLICT (channel) DO UPDATE SET
                 since = MAX(since, excluded.since), owed = MAX(owed, excluded.owed)",
        params![&channel[..], since, owed as i64],
    )
    .map_err(storage)?;
    Ok(())
}

/// The mark of `channel`, where it is not clean.
pub fn not_clean_of(
    conn: &Connection,
    channel: &[u8; 32],
) -> Result<Option<NotClean>, CordeliaError> {
    conn.one_row(
        "SELECT channel, since, owed, unreached FROM shared_anew_not_clean WHERE channel = ?1",
        [&channel[..]],
        not_clean_row,
    )
    .optional()
    .map_err(storage)
}

/// Every channel marked not clean.
pub fn not_clean_all(conn: &Connection) -> Result<Vec<NotClean>, CordeliaError> {
    conn.prepare_cached(
        "SELECT channel, since, owed, unreached FROM shared_anew_not_clean
             ORDER BY since, channel",
    )
    .map_err(storage)?
    .query_map([], not_clean_row)
    .map_err(storage)?
    .collect::<Result<_, _>>()
    .map_err(storage)
}

/// The removal on this device left `channel` not clean, since it does not
/// reach its relays (decision 2026-10-24, rule 24): it is made anew on a
/// device that does. Nothing sets it back while the mark stands, not a
/// later removal nor the relays reached since: it says only which line
/// names the channel, never whether anything is written there (the review
/// of #281, low 12).
pub fn unreached(conn: &Connection, channel: &[u8; 32]) -> Result<(), CordeliaError> {
    conn.execute(
        "UPDATE shared_anew_not_clean SET unreached = 1 WHERE channel = ?1",
        [&channel[..]],
    )
    .map_err(storage)?;
    Ok(())
}

/// `channel` is clean, or held no more: its mark goes.
pub fn clean(conn: &Connection, channel: &[u8; 32]) -> Result<(), CordeliaError> {
    conn.execute(
        "DELETE FROM shared_anew_not_clean WHERE channel = ?1",
        [&channel[..]],
    )
    .map_err(storage)?;
    Ok(())
}

/// `channel` is not clean from `since`, where it is clean now: a mark kept
/// already stays as it is (decision 2026-10-24, rule 25, amended 13
/// November: a device whose change stops being clear marks each channel it
/// holds, as often as it moves or closes, and its seven days are not
/// counted again for it).
pub fn not_clean_where_clean(
    conn: &Connection,
    channel: &[u8; 32],
    since: i64,
) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT INTO shared_anew_not_clean (channel, since, owed) VALUES (?1, ?2, 0)
             ON CONFLICT (channel) DO NOTHING",
        params![&channel[..], since],
    )
    .map_err(storage)?;
    Ok(())
}

/// The channels owed a reset after the switch (rule 13), in order of
/// their IDs.
pub fn switch_owed(conn: &Connection) -> Result<Vec<[u8; 32]>, CordeliaError> {
    let mut stmt = conn
        .prepare_cached("SELECT channel FROM shared_switch_owed ORDER BY channel")
        .map_err(storage)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, [u8; 32]>(0))
        .map_err(storage)?;
    rows.collect::<Result<_, _>>().map_err(storage)
}

/// A device of the maker found the reset of `channel`, owed after the
/// switch, waiting for an ML-KEM key at `now` (rule 13): says whether it
/// is the first time, when the keys it waits for are asked for.
pub fn switch_waits(
    conn: &Connection,
    channel: &[u8; 32],
    now: i64,
) -> Result<bool, CordeliaError> {
    let first = conn
        .execute(
            "UPDATE shared_switch_owed SET asked_at = ?2 WHERE channel = ?1 AND asked_at IS NULL",
            params![&channel[..], now],
        )
        .map_err(storage)?;
    Ok(first == 1)
}

/// `channel` is owed no reset after the switch any more: it was reset, or
/// was dropped, moved from or forgotten here.
pub fn switch_done(conn: &Connection, channel: &[u8; 32]) -> Result<(), CordeliaError> {
    conn.execute(
        "DELETE FROM shared_switch_owed WHERE channel = ?1",
        [&channel[..]],
    )
    .map_err(storage)?;
    Ok(())
}

/// Everything of step 26 goes: the device leaves its person. So does what
/// it kept of the channels it first held after a removal, of those owed a
/// reset after the switch, and of the resets that it could not read.
pub fn forget_all(conn: &Connection) -> Result<(), CordeliaError> {
    conn.execute_batch(
        "DELETE FROM shared_anew_offers; DELETE FROM shared_anew_made;
         DELETE FROM shared_anew_not_clean; DELETE FROM shared_switch_owed;",
    )
    .map_err(storage)?;
    crate::meta::remove(conn, crate::meta::SHARED_RESETS_UNREAD)?;
    crate::meta::remove(conn, crate::meta::SHARED_FIRST_HELD)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        crate::schema::init_db(&conn).unwrap();
        conn
    }

    /// An offer of `maker` into the channel `new`, read at `at`.
    fn offer(maker: u8, new: u8, at: i64) -> OfferRow {
        OfferRow {
            channel: [1; 32],
            maker: [maker; 32],
            made: 9,
            new_channel: [new; 32],
            relays: vec![1; 33],
            sealed_to: vec![[4; 32], [3; 32]],
            own_seal: None,
            first_held: at,
            stayed: false,
        }
    }

    /// An offer is kept as it was read first, whatever its maker writes
    /// later into the same channel, with its first reading and a stay. One
    /// into another channel is another offer, and stands beside it. The keys
    /// are kept in the order of their bytes, whatever order the maker wrote
    /// (decision 2026-10-10 §7).
    #[test]
    fn an_offer_is_kept_as_it_was_read_first() {
        let conn = conn();
        assert!(keep_offer(&conn, &offer(5, 2, 11)).unwrap());
        assert_eq!(stay(&conn, &[1; 32]).unwrap(), 1);
        let says_less = OfferRow {
            sealed_to: vec![[9; 32]],
            own_seal: None,
            ..offer(5, 2, 12)
        };
        for again in [offer(5, 2, 12), says_less] {
            assert!(!keep_offer(&conn, &again).unwrap());
            let kept = offer_from(&conn, &[1; 32], &[5; 32]).unwrap().unwrap();
            assert_eq!((kept.first_held, kept.stayed), (11, true));
            assert_eq!(kept.sealed_to, [[3; 32], [4; 32]]);
        }
        assert!(keep_offer(&conn, &offer(5, 6, 13)).unwrap());
        assert!(keep_offer(&conn, &offer(7, 6, 14)).unwrap());
        let last = offer_from(&conn, &[1; 32], &[5; 32]).unwrap().unwrap();
        assert_eq!((last.new_channel, last.stayed), ([6; 32], false));
        assert_eq!(offers_into(&conn, &[6; 32]).unwrap().len(), 2);
        forget_offer(&conn, &last).unwrap();
        let left: Vec<([u8; 32], bool)> = offers_in(&conn, &[1; 32])
            .unwrap()
            .into_iter()
            .map(|offer| (offer.maker, offer.stayed))
            .collect();
        assert_eq!(left, [([5; 32], true), ([7; 32], false)]);
    }

    /// A mark of not clean takes the later time, as a later removal counts
    /// its seven days again, and never an earlier one; owed once, it stays
    /// owed.
    #[test]
    fn a_mark_of_not_clean_takes_the_later_time() {
        let conn = conn();
        not_clean(&conn, &[1; 32], 5, true).unwrap();
        not_clean(&conn, &[1; 32], 9, false).unwrap();
        let mark = not_clean_of(&conn, &[1; 32]).unwrap().unwrap();
        assert_eq!((mark.since, mark.owed, mark.unreached), (9, true, false));
        not_clean(&conn, &[1; 32], 7, false).unwrap();
        assert_eq!(not_clean_of(&conn, &[1; 32]).unwrap().unwrap().since, 9);
        unreached(&conn, &[1; 32]).unwrap();
        not_clean(&conn, &[1; 32], 9, false).unwrap();
        assert!(not_clean_of(&conn, &[1; 32]).unwrap().unwrap().unreached);
        clean(&conn, &[1; 32]).unwrap();
        assert!(not_clean_all(&conn).unwrap().is_empty());
    }
}
