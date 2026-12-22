//! Aggregate usage counts for whoever runs this node as a relay: how many
//! distinct peers it has seen lately, how many channels are active, and how
//! much it stores. Counts only.
//!
//! A peer is remembered as a keyed hash of its public key, made with a
//! secret that never leaves this node, with the times it was first and last
//! seen. The row is dropped once the peer has not been seen for
//! `SIGHTING_RETENTION_DAYS`, so nothing here outlives the weekly count.

use cordelia_core::CordeliaError;
use rusqlite::{Connection, params};

fn storage(e: rusqlite::Error) -> CordeliaError {
    CordeliaError::Storage(e.to_string())
}

/// Note that each peer of `seen`, by its hash and whether it is a relay,
/// is connected at `now` (unix seconds), and, with `prune_before`, forget
/// those not seen since then: all of it in one transaction, so one write
/// to disk however many peers there are (issue #221). Each note on its own
/// was a write of its own, and a relay that noted every peer it holds at
/// once held its lock for as many writes. What one call notes is bounded
/// by the peers the node holds connections to.
pub fn record_sightings(
    conn: &Connection,
    seen: &[([u8; 32], bool)],
    now: i64,
    prune_before: Option<i64>,
) -> Result<(), CordeliaError> {
    if seen.is_empty() && prune_before.is_none() {
        return Ok(());
    }
    let batch = conn.unchecked_transaction().map_err(storage)?;
    for (hash, is_relay) in seen {
        record_sighting(conn, hash, *is_relay, now)?;
    }
    if let Some(before) = prune_before {
        prune_sightings(conn, before)?;
    }
    batch.commit().map_err(storage)
}

/// Note that the peer with this hash is connected at `now` (unix seconds).
pub fn record_sighting(
    conn: &Connection,
    peer_hash: &[u8; 32],
    is_relay: bool,
    now: i64,
) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT INTO peer_sightings (peer_hash, is_relay, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?3)
         ON CONFLICT(peer_hash) DO UPDATE SET last_seen = ?3, is_relay = ?2",
        params![peer_hash.as_slice(), is_relay, now],
    )
    .map_err(storage)?;
    Ok(())
}

/// Distinct peers seen since `since` (unix seconds): `(relays, others)`.
pub fn peers_seen(conn: &Connection, since: i64) -> Result<(u64, u64), CordeliaError> {
    conn.query_row(
        "SELECT COALESCE(SUM(is_relay), 0), COALESCE(SUM(1 - is_relay), 0)
         FROM peer_sightings WHERE last_seen >= ?1",
        params![since],
        |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
    )
    .map_err(storage)
}

/// Of the peers that are no relay seen since `since` (unix seconds), how
/// many were first seen before it, and how many since it: `(returning,
/// new)`, counts only (issue #39).
///
/// A peer's row is dropped once it has not been seen for
/// `SIGHTING_RETENTION_DAYS`. So a returning peer was seen before
/// `since`, and was never away longer than that since. One that comes
/// back after longer away is counted as new.
pub fn returning_and_new(conn: &Connection, since: i64) -> Result<(u64, u64), CordeliaError> {
    conn.query_row(
        "SELECT COALESCE(SUM(first_seen < ?1), 0), COALESCE(SUM(first_seen >= ?1), 0)
         FROM peer_sightings WHERE is_relay = 0 AND last_seen >= ?1",
        params![since],
        |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
    )
    .map_err(storage)
}

/// Forget peers not seen since `before` (unix seconds). Returns how many.
pub fn prune_sightings(conn: &Connection, before: i64) -> Result<usize, CordeliaError> {
    conn.execute(
        "DELETE FROM peer_sightings WHERE last_seen < ?1",
        params![before],
    )
    .map_err(storage)
}

/// The usage counts at `now` (unix seconds). Peers exclude relays.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub peers_1d: u64,
    pub relays_1d: u64,
    pub peers_7d: u64,
    pub relays_7d: u64,
    /// Of `peers_7d`, those seen before the week, and those first seen in
    /// it (issue #39): together they are `peers_7d`.
    pub peers_7d_returning: u64,
    pub peers_7d_new: u64,
    pub channels_active_1d: u64,
    pub channels_active_7d: u64,
    pub items_stored: u64,
    pub bytes_stored: u64,
}

/// What a device stores of the channels of its own, from their secrets:
/// `(entries, bytes of their content)`.
pub fn stored_of_own(conn: &Connection) -> Result<(u64, u64), CordeliaError> {
    conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(length(content)), 0) FROM entries",
        [],
        |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
    )
    .map_err(storage)
}

/// The channels of a device's own in which it stored an entry since
/// `since` (unix seconds).
pub fn own_channels_active(conn: &Connection, since: i64) -> Result<u64, CordeliaError> {
    conn.query_row(
        "SELECT COUNT(DISTINCT channel_id) FROM entries WHERE stored_at >= ?1",
        params![since],
        |row| row.get::<_, i64>(0),
    )
    .map(|n| n as u64)
    .map_err(storage)
}

/// What a device stores of one channel of its own: how many entries, and
/// when it stored the last of them (unix seconds), where it holds any.
pub fn stored_of_channel(
    conn: &Connection,
    channel: &[u8; 32],
) -> Result<(u64, Option<i64>), CordeliaError> {
    conn.query_row(
        "SELECT COUNT(*), MAX(stored_at) FROM entries WHERE channel_id = ?1",
        params![channel.as_slice()],
        |row| Ok((row.get::<_, i64>(0)? as u64, row.get(1)?)),
    )
    .map_err(storage)
}

/// The usage counts of a node at `now` (unix seconds): the peers it has
/// seen, and what it stores of channels from their secrets, as a device
/// counts it. A relay counts so too (decision 2026-11-10 (older kind),
/// rule 3).
pub fn snapshot_of_a_device(conn: &Connection, now: i64) -> Result<Usage, CordeliaError> {
    let (relays_1d, peers_1d) = peers_seen(conn, now - 86_400)?;
    let (relays_7d, peers_7d) = peers_seen(conn, now - 7 * 86_400)?;
    let (peers_7d_returning, peers_7d_new) = returning_and_new(conn, now - 7 * 86_400)?;
    let (items_stored, bytes_stored) = stored_of_own(conn)?;
    Ok(Usage {
        peers_1d,
        relays_1d,
        peers_7d,
        relays_7d,
        peers_7d_returning,
        peers_7d_new,
        channels_active_1d: own_channels_active(conn, now - 86_400)?,
        channels_active_7d: own_channels_active(conn, now - 7 * 86_400)?,
        items_stored,
        bytes_stored,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    const DAY: i64 = 86_400;

    #[test]
    fn test_distinct_peers_are_counted_by_window_and_role() {
        let conn = db::open_in_memory().unwrap();
        let now = 1_800_000_000;
        let (a, b, relay) = ([1u8; 32], [2u8; 32], [3u8; 32]);

        record_sighting(&conn, &a, false, now - 3 * DAY).unwrap();
        record_sighting(&conn, &b, false, now - 100).unwrap();
        record_sighting(&conn, &relay, true, now - 50).unwrap();
        // Seen again: still one peer, with a later last_seen.
        record_sighting(&conn, &b, false, now).unwrap();

        assert_eq!(peers_seen(&conn, now - DAY).unwrap(), (1, 1));
        assert_eq!(peers_seen(&conn, now - 7 * DAY).unwrap(), (1, 2));
        let usage = snapshot_of_a_device(&conn, now).unwrap();
        assert_eq!((usage.peers_1d, usage.peers_7d), (1, 2));
        assert_eq!((usage.relays_1d, usage.relays_7d), (1, 1));

        // A peer not seen for the retention period is forgotten.
        assert_eq!(prune_sightings(&conn, now - 2 * DAY).unwrap(), 1);
        assert_eq!(peers_seen(&conn, 0).unwrap(), (1, 1));
    }

    /// A device's usage counts are of the channels of its own: the
    /// entries it stores and the bytes of their content, and the channels
    /// in which it stored one lately.
    #[test]
    fn test_a_device_counts_the_entries_of_its_own_channels() {
        let conn = db::open_in_memory().unwrap();
        let now = 1_800_000_000;
        assert_eq!(stored_of_own(&conn).unwrap(), (0, 0));
        let none = snapshot_of_a_device(&conn, now).unwrap();
        assert_eq!((none.items_stored, none.bytes_stored), (0, 0));
        assert_eq!((none.channels_active_1d, none.channels_active_7d), (0, 0));

        // Three entries in two channels of its own: one stored today,
        // one three days ago, one long ago.
        let entry = |channel: u8, slot: u8, content: &[u8], stored_at: i64| {
            conn.execute(
                "INSERT INTO entries (channel_id, slot, author, rev, is_delete, content,
                                      author_sig, channel_sig, seq, stored_at, channel_place)
                 VALUES (?1, ?2, zeroblob(32), 1, 0, ?3, zeroblob(64), zeroblob(64), ?4, ?5, ?4)",
                params![
                    [channel; 32].as_slice(),
                    [slot; 32].as_slice(),
                    content,
                    i64::from(slot),
                    stored_at
                ],
            )
            .unwrap();
        };
        entry(1, 1, b"12345", now - 100);
        entry(2, 2, b"123", now - 3 * 86_400);
        entry(2, 3, b"1", now - 30 * 86_400);
        assert_eq!(stored_of_own(&conn).unwrap(), (3, 9));
        assert_eq!(own_channels_active(&conn, now - 86_400).unwrap(), 1);
        assert_eq!(own_channels_active(&conn, now - 7 * 86_400).unwrap(), 2);
        assert_eq!(
            stored_of_channel(&conn, &[2; 32]).unwrap(),
            (2, Some(now - 3 * 86_400))
        );
        assert_eq!(stored_of_channel(&conn, &[9; 32]).unwrap(), (0, None));
        let own = snapshot_of_a_device(&conn, now).unwrap();
        assert_eq!((own.items_stored, own.bytes_stored), (3, 9));
        assert_eq!((own.channels_active_1d, own.channels_active_7d), (1, 2));
        // It counts the peers that were seen.
        record_sighting(&conn, &[4; 32], true, now - 50).unwrap();
        assert_eq!(snapshot_of_a_device(&conn, now).unwrap().relays_1d, 1);
    }

    /// Of the week's peers that are no relay, those first seen before the
    /// week are returning and the others are new (issue #39). A relay is
    /// in neither count, nor is a peer last seen before the week. A peer
    /// away longer than the retention is forgotten, and is new when it
    /// comes back. The two counts add up to the week's peers.
    #[test]
    fn the_weeks_peers_are_returning_or_new() {
        let conn = db::open_in_memory().unwrap();
        let now = 1_800_000_000;
        let week = now - 7 * DAY;
        let seen = |hash: u8, is_relay: bool, at: &[i64]| {
            for t in at {
                record_sighting(&conn, &[hash; 32], is_relay, *t).unwrap();
            }
        };
        // Seen the week before, and in this one.
        seen(1, false, &[now - 10 * DAY, now - 4 * DAY, now - DAY]);
        // Seen just before the week, and in it.
        seen(2, false, &[week - 60, now - 100]);
        // First seen in the week.
        seen(3, false, &[week + 60, now]);
        seen(4, false, &[now - DAY]);
        // A relay seen in both weeks: in neither count.
        seen(5, true, &[now - 10 * DAY, now - DAY]);
        // Seen the week before and not since: not a peer of the week.
        seen(6, false, &[now - 9 * DAY]);
        assert_eq!(returning_and_new(&conn, week).unwrap(), (2, 2));
        let usage = snapshot_of_a_device(&conn, now).unwrap();
        assert_eq!((usage.peers_7d_returning, usage.peers_7d_new), (2, 2));
        assert_eq!(
            usage.peers_7d_returning + usage.peers_7d_new,
            usage.peers_7d
        );

        // Away longer than the retention: forgotten at the prune, and new
        // when it comes back.
        seen(7, false, &[now - 12 * DAY]);
        let retention = cordelia_core::protocol::SIGHTING_RETENTION_DAYS * DAY;
        prune_sightings(&conn, now - DAY - retention).unwrap();
        seen(7, false, &[now - 100]);
        assert_eq!(returning_and_new(&conn, week).unwrap(), (2, 3));
    }

    /// The edges of the week (issue #39). A peer first seen at its very
    /// start is new, and one first seen a second before is returning. A
    /// peer last seen at its very start is one of the week's, and one last
    /// seen a second before is in neither count. The week's peers and its
    /// two counts agree at each edge.
    #[test]
    fn the_weeks_edges_are_counted_as_its_peers_are() {
        let conn = db::open_in_memory().unwrap();
        let now = 1_800_000_000;
        let week = now - 7 * DAY;
        let seen = |hash: u8, at: &[i64]| {
            for t in at {
                record_sighting(&conn, &[hash; 32], false, *t).unwrap();
            }
        };
        // First seen at the week's start: new.
        seen(1, &[week, now]);
        // First and last seen at the week's start: one of the week's, new.
        seen(2, &[week]);
        // First seen a second before the week: returning.
        seen(3, &[week - 1, now]);
        // Last seen at the week's start, first seen before: returning.
        seen(4, &[week - DAY, week]);
        // Last seen a second before the week: in neither count.
        seen(5, &[week - DAY, week - 1]);
        assert_eq!(returning_and_new(&conn, week).unwrap(), (2, 2));
        assert_eq!(peers_seen(&conn, week).unwrap(), (0, 4));
    }

    #[test]
    fn test_empty_node_counts_nothing() {
        let conn = db::open_in_memory().unwrap();
        assert_eq!(peers_seen(&conn, 0).unwrap(), (0, 0));
        assert_eq!(returning_and_new(&conn, 0).unwrap(), (0, 0));
        assert_eq!(own_channels_active(&conn, 0).unwrap(), 0);
        assert_eq!(stored_of_own(&conn).unwrap(), (0, 0));
    }

    /// The peers due at one note are written in one transaction, with the
    /// prune (issue #221): the log holds a few frames for a hundred peers,
    /// and not one for each. Each note on its own was a write to disk of
    /// its own, under the node's lock.
    #[test]
    fn the_peers_of_one_note_are_one_write() {
        let dir = tempfile::tempdir().unwrap();
        let conn = db::open(&dir.path().join("cordelia.db")).unwrap();
        let now = 1_800_000_000;
        record_sighting(&conn, &[200; 32], false, now - 9 * DAY).unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        let seen: Vec<([u8; 32], bool)> = (0..100u8).map(|i| ([i; 32], i < 2)).collect();
        record_sightings(&conn, &seen, now, Some(now - 8 * DAY)).unwrap();
        let frames: i64 = conn
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| row.get(1))
            .unwrap();
        assert!(frames < 10, "{frames} frames for one note of 100 peers");
        assert_eq!(peers_seen(&conn, now).unwrap(), (2, 98));
        assert_eq!(peers_seen(&conn, now - 10 * DAY).unwrap(), (2, 98));
        // Nothing due and no prune: nothing is begun.
        record_sightings(&conn, &[], now, None).unwrap();
    }
}
