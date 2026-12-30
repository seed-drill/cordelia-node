//! The ML-KEM keys of other devices that a device holds, or wants
//! (decision 2026-12-16 (post-quantum seals), rules 7 and 9): schema step
//! 35's table `kem_keys`.
//!
//! A device seals nothing to a key whose ML-KEM key it does not hold. It
//! reads one from the key's key channel at its relays, or from the
//! personal channel for the person's own devices, and keeps it here, as
//! the key travels, signed: whoever uses it checks the signature again.
//! Nothing here checks it. A key that is wanted has a row with nothing
//! signed: a command typed it and waits for it, or the node wants it for a
//! shared channel or a repository's list.

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::Prepared;

use cordelia_core::CordeliaError;
use cordelia_core::protocol::{KEM_KEY_READ_AGAIN_SECS, KEM_KEY_WANTED_SECS, PAIR_KEY_TYPED_SECS};

fn storage(e: rusqlite::Error) -> CordeliaError {
    CordeliaError::Storage(e.to_string())
}

/// The signed ML-KEM key of `key`, as it was kept: `None` where none is.
pub fn signed(conn: &Connection, key: &[u8; 32]) -> Result<Option<Vec<u8>>, CordeliaError> {
    conn.one_row(
        "SELECT signed FROM kem_keys WHERE key = ?1",
        params![key.as_slice()],
        |row| row.get::<_, Option<Vec<u8>>>(0),
    )
    .optional()
    .map(Option::flatten)
    .map_err(storage)
}

/// Keep `signed` as the ML-KEM key of `key`, as it travels. It is kept as
/// it was read: the caller checked it.
pub fn keep(conn: &Connection, key: &[u8; 32], signed: &[u8]) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT INTO kem_keys (key, signed) VALUES (?1, ?2)
         ON CONFLICT (key) DO UPDATE SET signed = excluded.signed, tried_at = NULL",
        params![key.as_slice(), signed],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Want the ML-KEM key of `key` at `now`: for a command that asks for it
/// where `by_a_command`, and for the node alone where not. A key held is
/// not wanted.
pub fn ask(
    conn: &Connection,
    key: &[u8; 32],
    by_a_command: bool,
    now: i64,
) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT INTO kem_keys (key, asked_at, wanted_at) VALUES (?1, ?2, ?3)
         ON CONFLICT (key) DO UPDATE SET asked_at = MAX(asked_at, excluded.asked_at),
             wanted_at = MAX(wanted_at, excluded.wanted_at)",
        params![key.as_slice(), if by_a_command { now } else { 0 }, now],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Want the ML-KEM key of `key`, listed by a repository's list that was
/// just read (decision 2026-12-16 (post-quantum seals), rule 9: a list's
/// key waits a read): its key channel is read from the next pass, however
/// lately a read found none. A list is read every
/// `MEMBERS_READ_INTERVAL_SECS`, so the key's channel is read no more
/// often than [`ask`] reads it. `now` is when the list was read.
pub fn ask_at_a_list_read(
    conn: &Connection,
    key: &[u8; 32],
    now: i64,
) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT INTO kem_keys (key, asked_at, wanted_at) VALUES (?1, 0, ?2)
         ON CONFLICT (key) DO UPDATE SET tried_at = NULL,
             wanted_at = MAX(wanted_at, excluded.wanted_at)
         WHERE kem_keys.signed IS NULL",
        params![key.as_slice(), now],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Forget each key that is not held and that nothing has asked for in the
/// `KEM_KEY_WANTED_SECS` before `now`: it is wanted no more. Returns how
/// many went.
pub fn forget_unasked(conn: &Connection, now: i64) -> Result<usize, CordeliaError> {
    conn.execute(
        "DELETE FROM kem_keys WHERE signed IS NULL AND wanted_at <= ?1",
        params![now - KEM_KEY_WANTED_SECS],
    )
    .map_err(storage)
}

/// Say that the key channel of `key` was read at `now` and held no ML-KEM
/// key of it.
pub fn tried(conn: &Connection, key: &[u8; 32], now: i64) -> Result<(), CordeliaError> {
    conn.execute(
        "UPDATE kem_keys SET tried_at = ?2 WHERE key = ?1 AND signed IS NULL",
        params![key.as_slice(), now],
    )
    .map(|_| ())
    .map_err(storage)
}

/// The keys whose key channels are to be read at `now`, at most `most`:
/// each wanted and not held, that a command asked for within the hour,
/// those first and the latest asked first; or that the node wants, and
/// whose key channel was not read in the last `KEM_KEY_READ_AGAIN_SECS`,
/// in the order they were last read, a key never read first, then by key.
/// So a key read and found with nothing goes behind every other: no
/// number of keys whose channels hold nothing keeps one from its read.
pub fn wanted(conn: &Connection, now: i64, most: usize) -> Result<Vec<[u8; 32]>, CordeliaError> {
    let mut statement = conn
        .prepare_cached(
            "SELECT key FROM kem_keys
             WHERE signed IS NULL
               AND (asked_at > ?1 OR tried_at IS NULL OR tried_at <= ?2)
             ORDER BY CASE WHEN asked_at > ?1 THEN asked_at ELSE 0 END DESC,
                      tried_at IS NOT NULL, tried_at, key
             LIMIT ?3",
        )
        .map_err(storage)?;
    let keys = statement
        .query_map(
            params![
                now - PAIR_KEY_TYPED_SECS,
                now - KEM_KEY_READ_AGAIN_SECS,
                i64::try_from(most).unwrap_or(i64::MAX)
            ],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .map_err(storage)?
        .filter_map(|key| key.ok()?.try_into().ok())
        .collect();
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        crate::schema::init_db(&conn).unwrap();
        conn
    }

    /// A key read is kept and wanted no more; a key a command asked for is
    /// read at every pass for its hour, the latest first; a key the node
    /// wants is read again only after ten minutes.
    #[test]
    fn a_key_is_wanted_until_it_is_read() {
        let conn = db();
        let now = 1_800_000_000;
        assert_eq!(wanted(&conn, now, 8).unwrap(), Vec::<[u8; 32]>::new());
        ask(&conn, &[1; 32], false, now).unwrap();
        ask(&conn, &[2; 32], true, now - 10).unwrap();
        ask(&conn, &[3; 32], true, now - 5).unwrap();
        assert_eq!(wanted(&conn, now, 8).unwrap(), [[3; 32], [2; 32], [1; 32]]);
        assert_eq!(wanted(&conn, now, 2).unwrap(), [[3; 32], [2; 32]]);
        for key in [[1; 32], [2; 32], [3; 32]] {
            tried(&conn, &key, now).unwrap();
        }
        // The node's is not read again for ten minutes; a command's is.
        assert_eq!(wanted(&conn, now + 1, 8).unwrap(), [[3; 32], [2; 32]]);
        assert_eq!(
            wanted(&conn, now + KEM_KEY_READ_AGAIN_SECS, 8).unwrap(),
            [[3; 32], [2; 32], [1; 32]]
        );
        // After the command's hour, as the node's.
        let later = now + PAIR_KEY_TYPED_SECS + 1;
        tried(&conn, &[1; 32], later).unwrap();
        tried(&conn, &[2; 32], later).unwrap();
        assert_eq!(wanted(&conn, later, 8).unwrap(), [[3; 32]]);
        // Read: kept, and wanted no more.
        keep(&conn, &[3; 32], b"signed").unwrap();
        assert_eq!(signed(&conn, &[3; 32]).unwrap(), Some(b"signed".to_vec()));
        assert_eq!(signed(&conn, &[2; 32]).unwrap(), None);
        assert_eq!(signed(&conn, &[9; 32]).unwrap(), None);
        assert_eq!(wanted(&conn, later + 1, 8).unwrap(), Vec::<[u8; 32]>::new());
        // Asked again, a key held stays held.
        ask(&conn, &[3; 32], true, later).unwrap();
        assert_eq!(signed(&conn, &[3; 32]).unwrap(), Some(b"signed".to_vec()));
        // A list read just now asks for a key again from the next pass,
        // however lately a read found none: one read for each read of the
        // list. A key held stays held, and wanted no more.
        tried(&conn, &[2; 32], later + 1).unwrap();
        assert_eq!(wanted(&conn, later + 2, 8).unwrap(), Vec::<[u8; 32]>::new());
        ask_at_a_list_read(&conn, &[2; 32], later + 2).unwrap();
        ask_at_a_list_read(&conn, &[3; 32], later + 2).unwrap();
        ask_at_a_list_read(&conn, &[4; 32], later + 2).unwrap();
        assert_eq!(wanted(&conn, later + 2, 8).unwrap(), [[2; 32], [4; 32]]);
        assert_eq!(signed(&conn, &[3; 32]).unwrap(), Some(b"signed".to_vec()));
    }

    /// The keys the node wants are read in turn: a key never read first,
    /// then the one read longest ago, whatever its bytes, so that keys of
    /// low bytes whose channels hold nothing keep no other from its read
    /// (decision 2026-12-16 (post-quantum seals), rule 9). A key that
    /// nothing has asked for in an hour is forgotten; one held never is.
    #[test]
    fn keys_are_read_in_turn_and_forgotten_when_no_longer_asked_for() {
        let conn = db();
        let now = 1_800_000_000;
        for low in 1..=4u8 {
            ask(&conn, &[low; 32], false, now).unwrap();
        }
        ask(&conn, &[0xee; 32], false, now).unwrap();
        assert_eq!(wanted(&conn, now, 2).unwrap(), [[1; 32], [2; 32]]);
        tried(&conn, &[1; 32], now).unwrap();
        tried(&conn, &[2; 32], now).unwrap();
        assert_eq!(wanted(&conn, now, 2).unwrap(), [[3; 32], [4; 32]]);
        tried(&conn, &[3; 32], now + 1).unwrap();
        tried(&conn, &[4; 32], now + 1).unwrap();
        assert_eq!(wanted(&conn, now + 1, 2).unwrap(), [[0xee; 32]]);
        tried(&conn, &[0xee; 32], now + 2).unwrap();
        // Ten minutes on, each is read again, the one read longest ago first.
        let again = now + KEM_KEY_READ_AGAIN_SECS + 2;
        assert_eq!(wanted(&conn, again, 2).unwrap(), [[1; 32], [2; 32]]);
        tried(&conn, &[1; 32], again).unwrap();
        tried(&conn, &[2; 32], again).unwrap();
        assert_eq!(
            wanted(&conn, again, 3).unwrap(),
            [[3; 32], [4; 32], [0xee; 32]]
        );

        // An hour after its last ask a key is forgotten; one asked again
        // stays, and one held is never forgotten.
        keep(&conn, &[9; 32], b"signed").unwrap();
        let hour = now + KEM_KEY_WANTED_SECS;
        ask(&conn, &[3; 32], false, hour).unwrap();
        ask_at_a_list_read(&conn, &[4; 32], hour).unwrap();
        assert_eq!(forget_unasked(&conn, hour).unwrap(), 3);
        assert_eq!(signed(&conn, &[9; 32]).unwrap(), Some(b"signed".to_vec()));
        assert_eq!(wanted(&conn, hour, 8).unwrap(), [[4; 32], [3; 32]]);
        assert_eq!(
            forget_unasked(&conn, hour + KEM_KEY_WANTED_SECS).unwrap(),
            2
        );
        assert_eq!(
            wanted(&conn, hour + KEM_KEY_WANTED_SECS, 8).unwrap(),
            Vec::<[u8; 32]>::new()
        );
        assert_eq!(signed(&conn, &[9; 32]).unwrap(), Some(b"signed".to_vec()));
    }
}
