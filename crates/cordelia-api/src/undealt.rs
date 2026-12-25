//! The changes to a person's devices that a relay handed this device and that
//! it has not dealt with (decision 2026-12-24 (no clean break), rule 9): until
//! it has, it sends nothing anywhere, in a channel of its own or a shared one.
//!
//! - **Two kinds:** a change that this version cannot read, as a later version
//!   may write one ([`cannot_be_read`]); and one that this device read and
//!   could not apply, as where its store took no write (decision 2026-10-04
//!   §4.2). What either says can be that somebody was removed.
//! - **Only the person's own count.** The entry was signed with the key that
//!   only the recovery phrase gives, and is in that phrase's one slot. So
//!   nobody else can stop a device by one.
//! - **An older change, given again, does not count** ([`waits`]): its lineage
//!   is in the clear and signed, and says that the change this device follows
//!   was made after it. A relay can hand such an entry as often as it likes.
//! - **Each is kept whole** ([`note`]), and outlives a restart: a device that
//!   starts again while the relay which holds the change is out of reach still
//!   sends nothing. And it is what an updated device reads first, with no relay
//!   to hand it again. Of a line of changes the last is kept, and at most
//!   MAX_CHANGE_HEADS lines that were made apart: any one is enough.
//! - **A store that takes no write keeps none** ([`takes_a_write`]): a device on
//!   one sends nothing, since it could not keep a removal either. Such a change
//!   is given to each relay the device reaches (decision 2026-12-25 (full
//!   disk), rule 1), and is tried in the room that the store's log has (rule 2).
//! - **It is dealt with** once this device takes the change, or a later one
//!   that was made after it. No other answer of a relay ends it.

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use cordelia_core::CordeliaError;
use cordelia_core::protocol::{CHANGE_ENTRY_BYTES, MAX_CHANGE_HEADS};
use cordelia_crypto::change_entry::{self, ChangeEntryError, Lineage};
use cordelia_crypto::entry::{CheckedEntry, Entry};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::statement::{Statement, StatementError};
use cordelia_storage::meta;

use crate::person::{PersonError, held, set_aside_heads};

/// A change that a relay handed this device and that it has not dealt with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undealt {
    /// The relay that handed it, by the name this device dials it at.
    pub relay: String,
    pub entry: CheckedEntry,
}

/// [`Undealt`], as it is kept: the entry on the wire, in hex. Another version
/// reads it too (the same record, rule 5): a field that it does not know is
/// ignored, and a change is kept though it does not say from which relay.
#[derive(Serialize, Deserialize)]
struct Kept {
    #[serde(default)]
    relay: String,
    entry: String,
}

/// Whether `entry`, which this device refused as no change entry for `why`, is
/// a change of its person's that this version cannot read. Not one that it read
/// and refuses: one that undoes a removal, or names the secret of the change
/// followed (decision 2026-10-04 §4.2). Not one that anybody else wrote. And
/// not one that this device is past ([`waits`]).
pub fn cannot_be_read(
    conn: &Connection,
    identity: &NodeIdentity,
    entry: &CheckedEntry,
    why: &ChangeEntryError,
) -> Result<bool, PersonError> {
    let was_read = matches!(
        why,
        ChangeEntryError::Statement(StatementError::UndoesARemoval | StatementError::SameSecret)
    );
    Ok(!was_read && waits(conn, identity, entry)?)
}

/// Whether `entry` is still for this device to deal with: it is a change entry
/// of the phrase that the device follows, and neither the change followed nor a
/// change kept beside it is that change, or was made after it.
///
/// Which was made after which is read from the entry's lineage. One with no
/// lineage that this version reads is not known to be behind, so it waits.
pub fn waits(
    conn: &Connection,
    identity: &NodeIdentity,
    entry: &CheckedEntry,
) -> Result<bool, PersonError> {
    let Some(held) = held(conn)? else {
        return Ok(false);
    };
    let following = &held.following;
    if !change_entry::is_the_phrases(entry, &following.phrase_key, &following.phrase_channel) {
        return Ok(false);
    }
    let Ok(Some(lineage)) = change_entry::lineage(&entry.content) else {
        return Ok(true);
    };
    let behind = |statement: &Statement| {
        let ours = Lineage::of(statement, 0)
            .map_err(|e| PersonError::Held(format!("the lineage of a change kept: {e}")))?;
        Ok::<bool, PersonError>(
            ours.statement == lineage.statement || ours.chain.contains(&lineage.statement),
        )
    };
    if behind(&held.statement.statement)? {
        return Ok(false);
    }
    for head in set_aside_heads(conn, identity, following)? {
        if behind(&head.statement.statement)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Every one kept, in the order the relays handed them. A value that does not
/// read is an error: a device that kept one does not go on as if it kept none.
pub fn all(conn: &Connection) -> Result<Vec<Undealt>, PersonError> {
    let Some(kept) = meta::get(conn, meta::PERSON_CHANGES_NOT_DEALT_WITH)? else {
        return Ok(Vec::new());
    };
    let not = |e: String| PersonError::Held(format!("the changes not dealt with: {e}"));
    let kept: Vec<Kept> = serde_json::from_str(&kept).map_err(|e| not(e.to_string()))?;
    kept.into_iter()
        .map(|one| {
            let wire = hex::decode(&one.entry).map_err(|e| not(e.to_string()))?;
            let entry = Entry::from_wire(&wire).map_err(|e| not(e.to_string()))?;
            Ok(Undealt {
                relay: one.relay,
                entry: entry.check().map_err(|e| not(e.to_string()))?,
            })
        })
        .collect()
}

/// Keep `each`, and no other.
fn set(conn: &Connection, each: &[Undealt]) -> Result<(), PersonError> {
    if each.is_empty() {
        return Ok(meta::remove(conn, meta::PERSON_CHANGES_NOT_DEALT_WITH)?);
    }
    let kept: Vec<Kept> = each
        .iter()
        .map(|one| Kept {
            relay: one.relay.clone(),
            entry: hex::encode(one.entry.to_wire()),
        })
        .collect();
    let kept = serde_json::to_string(&kept).map_err(|e| PersonError::Held(e.to_string()))?;
    Ok(meta::set(conn, meta::PERSON_CHANGES_NOT_DEALT_WITH, &kept)?)
}

/// Whether the change in `older` is on the chain of the one in `newer`, by the
/// lineages of the two: `newer` was made after it. So dealing with `newer` deals
/// with it too. Not known, and so not said, where a lineage does not read.
pub fn is_before(older: &CheckedEntry, newer: &CheckedEntry) -> bool {
    let lineage = |entry: &CheckedEntry| change_entry::lineage(&entry.content).ok().flatten();
    match (lineage(older), lineage(newer)) {
        (Some(older), Some(newer)) => newer.chain.contains(&older.statement),
        _ => false,
    }
}

/// Keep `entry`, which the relay called `relay` handed, once. **Of a line of
/// changes the last is kept, and no other:** each that `entry` was made after
/// goes, and where one kept was made after `entry`, that one is enough. So the
/// bound drops none of a line, and least of all the newest.
pub fn note(conn: &Connection, relay: &str, entry: &CheckedEntry) -> Result<(), PersonError> {
    let mut each = all(conn)?;
    if each
        .iter()
        .any(|one| one.entry.id() == entry.id() || is_before(entry, &one.entry))
    {
        return Ok(());
    }
    each.retain(|one| !is_before(&one.entry, entry));
    if each.len() >= MAX_CHANGE_HEADS {
        return Ok(());
    }
    each.push(Undealt {
        relay: relay.to_string(),
        entry: entry.clone(),
    });
    set(conn, &each)
}

/// Try whether the store takes a write of the size of a change, and take it away
/// again: a device that could not keep a change that it is answered with could
/// not keep a removal either. **It leaves the log room for one change,** and the
/// database as much: the log is written back, and is not cut, so what is written
/// next goes over it (decision 2026-12-25 (full disk), rule 2).
pub fn takes_a_write(conn: &Connection) -> Result<(), PersonError> {
    let as_large = "0".repeat(2 * CHANGE_ENTRY_BYTES);
    meta::set(conn, meta::PERSON_STORE_TRIED, &as_large)?;
    let taken_away = meta::remove(conn, meta::PERSON_STORE_TRIED);
    // Also where that failed: the log is not left full on a full disk.
    let written_back = cordelia_storage::db::checkpoint_passive(conn);
    taken_away?;
    written_back.map_err(|e| CordeliaError::Storage(e.to_string()))?;
    Ok(())
}

/// Whether `why`, for which something failed here, is that the disk took no
/// write, in SQLite's own words: it is full, it failed, or it is read-only. What
/// a person does then is to make room on it (decision 2026-12-25 (full disk),
/// rule 3).
pub fn is_of_the_disk(why: &str) -> bool {
    ["disk is full", "disk I/O error", "readonly database"]
        .iter()
        .any(|said| why.contains(said))
}

/// The change whose entry is named `id` was dealt with: it is kept no more.
pub fn dealt_with(conn: &Connection, id: &[u8; 32]) -> Result<(), PersonError> {
    let mut each = all(conn)?;
    let before = each.len();
    each.retain(|one| one.entry.id() != *id);
    match each.len() == before {
        true => Ok(()),
        false => set(conn, &each),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::person::{Refused, Shown, shown};
    use crate::several::Several;
    use cordelia_core::protocol::{LABEL_ENTRY_AUTHOR, LABEL_ENTRY_CHANNEL};
    use cordelia_crypto::derive;
    use cordelia_crypto::phrase::Phrase;

    /// `entry` with `edit` made to it, signed by `phrase` and by its channel.
    fn signed_again(
        phrase: &Phrase,
        entry: &CheckedEntry,
        edit: impl FnOnce(&mut Entry),
    ) -> CheckedEntry {
        let author = phrase.signing_key().unwrap();
        let channel = derive::signing_key(&phrase.channel_secret().unwrap()).unwrap();
        let mut entry = Entry::from_wire(&entry.to_wire()).unwrap();
        edit(&mut entry);
        let form = entry.signed_bytes();
        entry.author_signature = author.sign(&[LABEL_ENTRY_AUTHOR, &form[..]].concat());
        entry.channel_signature = channel.sign(&[LABEL_ENTRY_CHANNEL, &form[..]].concat());
        entry.check().unwrap()
    }

    /// Whether `entry`, shown to device `n`, is refused as one that it cannot
    /// read, and stops it.
    fn stops(s: &Several, n: usize, entry: &CheckedEntry) -> bool {
        let on = &s[n];
        match shown(&on.conn, &on.identity, entry, s.now).unwrap() {
            Shown::Refused(Refused::NotAChangeEntry(why)) => {
                cannot_be_read(&on.conn, &on.identity, entry, &why).unwrap()
            }
            _ => false,
        }
    }

    /// A change of the phrase's that this version cannot read stops a device,
    /// whatever of it a later version made another way: a part, its lineage, or
    /// its size. Once the device follows a change made after it, as the lineage
    /// says, it does not: a relay can give it again as often as it likes. One
    /// with no lineage that this version reads is not known to be behind.
    #[test]
    fn a_change_that_cannot_be_read_waits_until_a_later_one_is_followed() {
        let mut s = Several::of_one_person(3);
        let change = s.change(0, &[0, 1], &[2]);
        let phrase = Phrase::parse(&s.phrase.words().unwrap()).unwrap();
        let last = change.content.len() - 1;
        let a_part = signed_again(&phrase, &change, |entry| entry.content[100] ^= 1);
        let its_lineage = signed_again(&phrase, &change, |entry| entry.content[last] = 1);
        let its_size = signed_again(&phrase, &change, |entry| entry.content.truncate(16_384));
        for later in [&a_part, &its_lineage, &its_size] {
            assert!(stops(&s, 1, later));
        }
        // The device takes the change itself, and one after it.
        let on = &s[1];
        let taken = shown(&on.conn, &on.identity, &change, s.now).unwrap();
        assert!(matches!(taken, Shown::Applied(_)), "{taken:?}");
        assert!(!stops(&s, 1, &a_part), "the one it follows");
        let next = s.change(0, &[0, 1], &[]);
        let on = &s[1];
        let taken = shown(&on.conn, &on.identity, &next, s.now).unwrap();
        assert!(matches!(taken, Shown::Applied(_)), "{taken:?}");
        assert!(!stops(&s, 1, &a_part), "one that it is past");
        for no_lineage in [&its_lineage, &its_size] {
            assert!(stops(&s, 1, no_lineage));
        }
    }

    /// What is no change of the person's, or was read, stops nothing: an entry
    /// by another phrase, or in another slot; a delete; a genuine older change;
    /// one that undoes a removal, which this version reads and refuses.
    #[test]
    fn what_anybody_else_writes_stops_nothing() {
        let mut s = Several::of_one_person(3);
        let first = s[0].latest();
        let change = s.change(0, &[0, 1], &[2]);
        let on = &s[1];
        shown(&on.conn, &on.identity, &change, s.now).unwrap();
        assert!(!stops(&s, 1, &first), "an older one");
        let phrase = Phrase::parse(&s.phrase.words().unwrap()).unwrap();
        let next = s.change(0, &[0, 1], &[]);
        for (what, edit) in [
            (
                "another slot",
                (|entry: &mut Entry| entry.slot[0] ^= 1) as fn(&mut Entry),
            ),
            ("a delete", |entry| entry.delete = true),
        ] {
            let entry = signed_again(&phrase, &next, edit);
            assert!(!stops(&s, 1, &entry), "{what}");
        }
        let other = Several::new(1);
        let their_phrase = Phrase::generate().unwrap();
        let (conn, identity) = (&other[0].conn, &other[0].identity);
        crate::person::first_statement(conn, identity, &their_phrase, "laptop", s.now).unwrap();
        let theirs = other[0].latest();
        assert_ne!(theirs.author, next.author);
        assert!(!stops(&s, 1, &theirs), "another phrase's");
        let undoes = ChangeEntryError::Statement(StatementError::UndoesARemoval);
        let on = &s[1];
        assert!(!cannot_be_read(&on.conn, &on.identity, &next, &undoes).unwrap());
    }

    /// Of a line of changes, each made after the one before, the last is kept
    /// and no other, in whichever order they come: it can be the removal, and
    /// dealing with it deals with those before it. So a line of any length leaves
    /// the bound to changes that were made apart.
    #[test]
    fn of_a_line_of_changes_the_last_is_kept() {
        let mut s = Several::of_one_person(3);
        let phrase = Phrase::parse(&s.phrase.words().unwrap()).unwrap();
        let line: Vec<CheckedEntry> = (0..12)
            .map(|n| {
                let change = match n {
                    11 => s.change(0, &[0, 1], &[2]),
                    _ => s.change(0, &[0, 1, 2], &[]),
                };
                signed_again(&phrase, &change, |entry| entry.content[100] ^= 1)
            })
            .collect();
        let conn = &s[1].conn;
        for (n, entry) in line.iter().enumerate() {
            note(conn, "one.example:1", entry).unwrap();
            let kept = all(conn).unwrap();
            assert_eq!(kept.len(), 1, "{n}");
            assert_eq!(kept[0].entry, *entry, "{n}");
        }
        for entry in &line {
            note(conn, "two.example:2", entry).unwrap();
        }
        let kept = all(conn).unwrap();
        assert_eq!((kept.len(), &kept[0].entry), (1, line.last().unwrap()));
        assert!(is_before(&line[0], &line[11]) && !is_before(&line[11], &line[0]));
    }

    /// A store that takes a write is left as it was. One that takes none says so.
    #[test]
    fn whether_the_store_takes_a_write_is_tried_and_leaves_nothing() {
        let s = Several::of_one_person(1);
        let conn = &s[0].conn;
        takes_a_write(conn).unwrap();
        assert_eq!(meta::get(conn, meta::PERSON_STORE_TRIED).unwrap(), None);
        conn.execute_batch("PRAGMA query_only = ON").unwrap();
        assert!(takes_a_write(conn).is_err());
    }

    /// A store in a file, as a node opens its own, and the sizes of the database
    /// and of its log.
    fn in_a_file() -> (tempfile::TempDir, Connection, impl Fn() -> (u64, u64)) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let conn = cordelia_storage::db::open_as(&path, true).unwrap();
        let size = |path: &std::path::Path| std::fs::metadata(path).unwrap().len();
        let sizes = move || (size(&path), size(&path.with_extension("db-wal")));
        (dir, conn, sizes)
    }

    /// **The trial leaves room for one change** (decision 2026-12-25 (full
    /// disk), rule 2): with the log cut, as each hour, and tried again, a change
    /// is kept and no file grows. Nothing of what was tried is left to read.
    #[test]
    fn a_trial_leaves_the_log_and_the_database_room_for_a_change() {
        let mut s = Several::of_one_person(2);
        let change = s.change(0, &[0, 1], &[]);
        let (_dir, conn, sizes) = in_a_file();
        cordelia_storage::db::checkpoint_truncating(&conn).unwrap();
        assert_eq!(sizes().1, 0);
        takes_a_write(&conn).unwrap();
        let before = sizes();
        note(&conn, "one.example:1", &change).unwrap();
        assert!(cordelia_storage::db::checkpoint_passive(&conn).unwrap());
        assert_eq!(sizes(), before);
        assert_eq!(all(&conn).unwrap().len(), 1);
    }

    /// What says that a person must make room on the disk is what SQLite says
    /// of a disk, and nothing else that can fail (decision 2026-12-25 (full
    /// disk), rule 3).
    #[test]
    fn only_what_the_disk_refuses_says_to_make_room() {
        let (_dir, conn, _) = in_a_file();
        // More than the pages that a new database has free.
        let large = "0".repeat(4 << 20);
        let why = |conn: &Connection| {
            let refused = meta::set(conn, meta::PERSON_STORE_TRIED, &large);
            PersonError::from(refused.unwrap_err()).to_string()
        };
        let pages: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        conn.query_row(&format!("PRAGMA max_page_count = {pages}"), [], |_| Ok(()))
            .unwrap();
        assert!(is_of_the_disk(&why(&conn)), "{}", why(&conn));
        conn.execute_batch("PRAGMA query_only = ON").unwrap();
        assert!(is_of_the_disk(&why(&conn)), "{}", why(&conn));
        conn.execute_batch("PRAGMA query_only = OFF; ALTER TABLE node_meta RENAME TO elsewhere")
            .unwrap();
        assert!(!is_of_the_disk(&why(&conn)), "{}", why(&conn));
    }

    /// Each is kept once, eight at most, and is read as it was kept. One that
    /// was dealt with goes, and all of them go when the device leaves its
    /// phrase. A value that does not read is an error, and not none.
    #[test]
    fn what_was_not_dealt_with_is_kept_until_it_is() {
        let mut s = Several::of_one_person(2);
        let change = s.change(0, &[0, 1], &[]);
        let phrase = Phrase::parse(&s.phrase.words().unwrap()).unwrap();
        let each: Vec<CheckedEntry> = (0..10)
            .map(|n| signed_again(&phrase, &change, |entry| entry.content[100] = n))
            .collect();
        let conn = &s[1].conn;
        for entry in each.iter().chain(&each) {
            note(conn, "relay.example.org:9474", entry).unwrap();
        }
        let kept = all(conn).unwrap();
        let entries: Vec<&CheckedEntry> = kept.iter().map(|one| &one.entry).collect();
        assert_eq!(entries, each[..8].iter().collect::<Vec<_>>());
        assert_eq!(kept[0].relay, "relay.example.org:9474");
        dealt_with(conn, &each[0].id()).unwrap();
        assert_eq!(all(conn).unwrap(), kept[1..]);

        crate::leaving::forget(conn, &s[1].identity, false, s.now).unwrap();
        assert_eq!(all(conn).unwrap(), []);
        // What a later version kept, with a field more and one that is missing.
        let later = serde_json::json!([{ "entry": hex::encode(each[0].to_wire()), "seen": 7 }]);
        meta::set(
            conn,
            meta::PERSON_CHANGES_NOT_DEALT_WITH,
            &later.to_string(),
        )
        .unwrap();
        assert_eq!(all(conn).unwrap()[0].entry, each[0]);
        meta::set(conn, meta::PERSON_CHANGES_NOT_DEALT_WITH, "[{}]").unwrap();
        assert!(all(conn).is_err());
    }
}
