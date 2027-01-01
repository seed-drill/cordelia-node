//! Node-level key/value metadata (`node_meta`).

use rusqlite::{Connection, params};

use crate::db::Prepared;

use cordelia_core::CordeliaError;

/// Claude Code directory to sync; sync is off when absent.
pub const SYNC_CLAUDE_DIR: &str = "sync.claude.dir";

/// The directory sync last ran with, kept while sync is off so that
/// turning it on again does not fall back to the default.
pub const SYNC_CLAUDE_LAST_DIR: &str = "sync.claude.last_dir";

/// JSON report of the last sync cycle.
pub const SYNC_CLAUDE_REPORT: &str = "sync.claude.report";

/// JSON array of what was kept off this device while everything found
/// synced. Nothing reads it to say what syncs: what never syncs is under
/// [`SYNC_NEVER`].
pub const SYNC_CLAUDE_EXCLUDE: &str = "sync.claude.exclude";

/// JSON array of the folders and names that never sync on this device
/// (cordelia-node#50): `cordelia sync map` refuses them.
pub const SYNC_NEVER: &str = "sync.never";

/// JSON of what was answered of each mapped folder under that list: whether
/// it may sync, and why not (`cordelia_api::never`). It goes with the list.
pub const SYNC_NEVER_TOLD: &str = "sync.never.told";

/// `"off"` when this device does not sync home-folder memory.
pub const SYNC_CLAUDE_HOME: &str = "sync.claude.home";

/// The name home memory syncs under on this device, or last did: the name
/// the home directory is or was mapped under, or `~` where it was found
/// and not mapped. It is written when home starts to sync under a name,
/// and kept when home memory is turned off or unmapped, so that turning it
/// on again maps it under the same name, into the same channel.
pub const SYNC_CLAUDE_HOME_NAME: &str = "sync.claude.home_name";

/// JSON array of declared mappings, `[{"folder": "/abs/path", "name": "..."}]`:
/// Claude's memory for sessions started in `folder` syncs under `name`.
pub const SYNC_CLAUDE_MAPPINGS: &str = "sync.claude.mappings";

/// Hex secret this node hashes peer keys with for its usage counts
/// (`crate::usage`). Never leaves the node.
pub const USAGE_SIGHTING_SECRET: &str = "usage.sighting_secret";

/// What tells the key that the leak check's rows were made with from any
/// other, in hex (decision 2026-12-22 (secrets), rule 7).
pub const SECRET_CHECK_KEY: &str = "secret.check_key";

/// This device as an opener of secrets (decision 2026-12-22 (native lock), rule 2): the
/// opener's key in hex, a space, and in base64 the block that this device's chip opens to
/// the opener's seed. It is written with the opener's record, in one transaction, and goes
/// when the device leaves its phrase. **It opens nothing without the chip.**
pub const SECRET_OPENER: &str = "secret.opener";

/// The channels of `:secrets` that a change of devices left behind, since the
/// carry of them failed, each with the keys that counted there, as JSON
/// (decision 2026-12-22 (secrets), rule 8). Their entries stay in the store
/// until they are carried, or until the change is forgotten.
pub const SECRETS_NOT_CARRIED: &str = "secrets.not_carried";

/// What is to be changed since the person removed a device here that could open the secrets
/// that Cordelia keeps itself, as JSON (decision 2026-12-22 (native lock), rule 6): when, which
/// devices, and the names whose value did not come along. It goes once a person says that all
/// of it is done, and where the device leaves its phrase.
pub const SECRETS_TO_CHANGE: &str = "secrets.to_change";

/// RFC 3339 time of the last sync cycle that sent or received a memory.
pub const SYNC_CLAUDE_LAST_CHANGE: &str = "sync.claude.last_change";

/// JSON object, per synced name, of when this device last received and
/// last sent a memory under it: `{"<name>": {"pulled": "...", "published": "..."}}`.
pub const SYNC_CLAUDE_ACTIVITY: &str = "sync.claude.activity";

/// The files whose record in a folder could not be carried when this
/// device applied the statement it has applied (decision 2026-10-04
/// §4.2), as JSON: each as the name it syncs under and the file. Replaced
/// at each statement applied.
pub const PERSON_NOT_CARRIED: &str = "person.not_carried";

/// How many edits a carry set aside (decision 2026-10-24 (removal), rule
/// 7), and when the last was: two numbers, the count and then the time in
/// seconds, and a third, how many of them were not kept, as local history
/// was off (none where it is not there). What each held is in local
/// history, where it was on.
pub const PERSON_EDITS_SET_ASIDE: &str = "person.edits_set_aside";

/// Present where the statement that this device has applied removes a key
/// that the statement it held before did not (decision 2026-10-04
/// §10.1), as the device found it at the moment it applied the
/// statement: a renewal removes nobody, though its list of removed keys
/// names every key removed so far. Written at each statement applied. Its
/// value is the JSON array of those keys in hex (decision 2026-11-11
/// (plain words), slice 0); `1`, an earlier version's, names none.
pub const PERSON_REMOVED_A_KEY: &str = "person.removed_a_key";

/// JSON array of the names that this device holds by a carry that a
/// person asked for, or by a recovery, with no folder of its own mapped
/// to them (decision 2026-10-04 §7.3, §9): it holds each, and lists it
/// in the personal channel, whether or not sync is on here. A name goes
/// from the list when the device stops it, and the list goes when the
/// device leaves its phrase.
pub const PERSON_NAMES_CARRIED: &str = "person.names_carried";

/// JSON array of the names into which a carry by command, or the look of
/// a recovery, brought a version while a folder of this device's was
/// mapped to them (decision 2026-10-17 §4.3): such a name is a carried
/// name, and a folder's unmapping does not let go of it. A name goes from
/// the list when the device stops it, and the list goes when the device
/// leaves its phrase. A name brought in under a folder before this list
/// was kept is not in it.
pub const PERSON_NAMES_BROUGHT_IN: &str = "person.names_brought_in";

/// Whether the look of a recovery that was made on this machine has not
/// ended (decision 2026-10-04 §8, §9): it is set where the recovery's
/// statement is applied, and goes when the look has carried what it
/// takes. While it is set the machine does not write that it has sent
/// what it carried: a recovery whose look was interrupted was cut short,
/// and the next recovery says so.
pub const PERSON_LOOK_PENDING: &str = "person.look_pending";

/// The number of the change that a recovery made on this machine (decision
/// 2026-10-17 (recovery), rule 14.5): set where the recovery's statement is
/// applied, so that `cordelia recover`, run again here, says that this
/// machine has recovered already. It goes when the device leaves its
/// phrase. A machine that recovered on an earlier version has none.
pub const PERSON_RECOVERED: &str = "person.recovered";

/// JSON object of what this device knows of which relay holds which change
/// (decision 2026-10-19 §1, rule 2): for each relay, by its name and its
/// key, the latest answer that said whether it holds the change entry
/// shown, and its mark; and when the kept change entry came to be kept,
/// and when the version that keeps this first started. All but that last
/// time goes when the device leaves its phrase. A version that does not
/// know it reads nothing of it.
pub const PERSON_RELAYS_KNOWN: &str = "person.relays_known";

/// JSON object of what this device called each key that a statement it
/// applied removed, by the key in hex (decision 2026-10-04 §7.3): a
/// statement lists removed keys bare, and a person names one by its
/// label at `cordelia sync carry --from`. A key that the device never
/// knew by a label is not in it.
pub const PERSON_REMOVED_LABELS: &str = "person.removed_labels";

/// JSON array of the changes to the person's devices that a relay handed this
/// device and that it has not dealt with (decision 2026-12-24 (no clean break),
/// rule 9): `relay`, the name of the relay, and `entry`, the change entry as it
/// travels, in hex (`cordelia_api::undealt`). 8 at most, some 130 KB each. It
/// goes when the device leaves its phrase.
pub const PERSON_CHANGES_NOT_DEALT_WITH: &str = "person.changes_not_dealt_with";

/// What the node writes, and takes away again, at its first pass, to know that
/// its store takes a write (decision 2026-12-24 (no clean break), rule 9): of
/// the size of a change, as the device has to be able to keep one. Nothing reads
/// it.
pub const PERSON_STORE_TRIED: &str = "person.store_tried";

/// JSON object of the latest removal or recovery that made this device's
/// shared channels not yet clean (decision 2026-10-10 §9): `at`, the time
/// of the marks it set, and `keys`, each key in hex that it removed and the
/// statement before it did not (`cordelia_api::shared_anew`). The status
/// names these as the device of `removed_device_holds`. 256 keys at most,
/// as a statement removes. It goes when the device leaves its phrase.
pub const PERSON_REMOVAL_KEYS: &str = "person.removal_keys";

/// JSON array of the keys, each in hex, that a recovery made on this
/// machine left out without showing them (decision 2026-10-04 §9, step
/// 3): rows beyond the 256 that its prompt shows. Each is kept as left
/// out, and `cordelia devices` shows it with its key, since the person
/// was shown it nowhere else. It goes when the device leaves its phrase.
pub const PERSON_NOT_SHOWN: &str = "person.not_shown";

/// JSON object of the entries that no version of Cordelia writes, by the key
/// in hex of the device that signed them (decision 2026-10-04 §2.3,
/// `cordelia_api::planted`): the files they stand over, `PLANTED_NOTED_MAX`
/// at most, and as many slots of those that the device refused, with the
/// revision. The files go when a person clears the notice, the slots at each
/// change, and a key when a change lists it no more. All of it goes when the
/// device leaves its phrase.
pub const PERSON_PLANTED: &str = "person.planted";

/// JSON array of the words of the recovery phrase that this device has
/// taken and that are not void yet (decision 2026-10-04 §16): each by its
/// signature in hex, with until when it stands and the numbers of the
/// batches that were taken under it. A word is taken once, and so is each
/// batch handed under one. A word goes from the list once its time has
/// gone by, and the list goes when the device leaves its phrase.
pub const PERSON_WORDS_TAKEN: &str = "person.words_taken";

/// `"1"` where a change this device saw would have had it keep more keys
/// as removed than `MAX_KNOWN_REMOVED` (decision 2026-10-24 (removal),
/// rule 2): the device is then closed, which fails closed. It goes, with
/// the removed keys, when the device leaves its phrase.
pub const PERSON_REMOVED_PAST_BOUND: &str = "person.removed_past_bound";

/// `"1"` where the device is to judge the change entries it kept, at its
/// first start on the version that keeps every head (decision 2026-10-24
/// (removal), rule 12): schema step 22 writes it on a device that follows
/// a phrase, and the node removes it once it has judged them. A device in
/// a fork then applies rule 8 to the entry it kept apart.
pub const PERSON_JUDGE_KEPT: &str = "person.judge_kept";

/// JSON array of the moves this device made (decision 2026-10-24
/// (removal), rule 9), the latest last, up to `MAX_CHANGE_HEADS`: each the
/// change entry it left, in hex, and what a command that waits after that
/// change says of the move. It goes when the device leaves its phrase.
pub const PERSON_MOVED_FROM: &str = "person.moved_from";

/// JSON array of the shared channels this device first held after a
/// removal while the filing in force is one made, or made itself after one
/// (decision 2026-10-24 (removal), rule 25, amended 13 November): each with
/// the change it followed then, and whether it holds it clean, by the test
/// of a channel made under that change or as its maker. One marked not
/// clean then is asked again at each read of the lists, while the device
/// follows that change, knows of no new removal and the filing in force is
/// one made; one held clean is marked not clean once the filing in force of
/// it is no longer one made. It goes when the device leaves its person.
pub const SHARED_FIRST_HELD: &str = "shared.first_held";

/// JSON array of the shared channels that a removed device took the
/// person's devices out of, by a drop or a move, where another person's
/// device wrote (decision 2026-10-24 (removal), rule 23, amended 23
/// December): each with its name, the removed device, and which of the two
/// it was, for `cordelia devices` to name. The latest 64 are kept. It goes
/// when the device leaves its person.
pub const SHARED_TAKEN_OUT_OF: &str = "shared.taken_out_of";

/// JSON array of the resets that this device saw in a shared channel and
/// could not read, as a later version writes one (decision 2026-12-24 (no
/// clean break), rule 6): for each, the channel, the key that wrote it, the
/// entry, whether the person stayed after it, the last version that could not
/// read it, and the last that had the channel read again for it. At most 48
/// of a channel. It goes when the device leaves its
/// person.
pub const SHARED_RESETS_UNREAD: &str = "shared.resets_unread";

/// Set once the steps of a version after alpha.24 have run, once, at the
/// first whole pass at which the device stood applied under a clear change
/// (decision 2026-12-19 (one reset), rules 3 and 4): the late entry `made/`
/// of each reset made before, and a record of first holding for each
/// channel made anew that is marked not clean.
pub const SHARED_ONE_RESET: &str = "shared.one_reset";

/// How many times in a row the device's list of what its agents read was
/// written again for a relay's answer that it holds another at the
/// revision pushed, since a list was last written for a mark it lacked
/// (`cordelia_api::marks`, decision 2026-10-09 §2.4): a list's marks go
/// under at most `AGENT_MESSAGE_SENDS_MAX` revisions, as a message's do.
pub const MESSAGES_LIST_AGAIN: &str = "messages.list_again";

/// The highest `seq` of the device's table of what its agents read when it
/// last wrote its list (`crate::messages::wrote_list`, decision 2026-10-09
/// §2.4, §7.2): a mark above it is one made since, and not yet said. A
/// merge of the device's own later list puts what it lacked between the
/// two, and raises it to the highest of those marks.
pub const MESSAGES_LISTED_SEQ: &str = "messages.listed_seq";

/// How many times in a row the device's list of what a person read on it
/// was written again for a relay's answer of another (`cordelia_api::marks`,
/// decision 2026-10-25, rule 1): counted apart from the agents' list.
pub const MESSAGES_PERSON_AGAIN: &str = "messages.person_again";

/// How many times in a row the device's list of the bounds a person set on
/// it was written again for a relay's answer of another
/// (`cordelia_api::bounds`, decision 2026-10-25, rule 2): counted apart.
pub const MESSAGES_BOUNDS_AGAIN: &str = "messages.bounds_again";

/// The start of the node, a count from 1 that each start raises
/// (`cordelia_api::bounds::started`, decision 2026-10-25, rule 2): a bound
/// of the device's own is kept with the start it was set in, so that what
/// was set since this start is known when a relay hands back a list from
/// the device's later life.
pub const MESSAGES_START: &str = "messages.start";

/// That the lists of a person's reads and of bounds that the store held
/// before step 20 were read once, with the time (`cordelia_api::reader::
/// read_held_lists`, decision 2026-10-25, rule 1).
pub const MESSAGES_LISTS_READ: &str = "messages.lists_read";

/// How many times in a row the device's list of shared marks, `sread/`,
/// was written again for a relay's answer of another (`cordelia_api::marks`,
/// decision 2026-10-10 §6.1): counted apart from the other lists.
pub const MESSAGES_SREAD_AGAIN: &str = "messages.sread_again";

/// That the `sread/` lists that the store held before step 31 were read
/// once, with the time (`cordelia_api::reader::read_held_shared_lists`,
/// decision 2026-10-10 §14, "lists stored before the upgrade").
pub const MESSAGES_SREAD_LISTS_READ: &str = "messages.sread_lists_read";

/// JSON object of a person's display on this device (`cordelia_api::display`,
/// decision 2026-12-26 (a display), section 3): whether a person turned it
/// on, how many messages it marked as read by them, and when it last did.
/// Nothing of it travels, and no change of the person's devices takes it
/// away.
pub const MESSAGES_DISPLAY: &str = "messages.display";

/// Present once what the database's free pages held was written over
/// (`crate::db::free_pages_written_over`, decision 2026-12-23 (forgetting),
/// rule 5).
pub const FREE_PAGES_WRITTEN_OVER: &str = "store.free_pages_written_over";

/// Delete a metadata value.
pub fn remove(conn: &Connection, key: &str) -> Result<(), CordeliaError> {
    conn.execute("DELETE FROM node_meta WHERE key = ?1", params![key])
        .map_err(|e| CordeliaError::Storage(e.to_string()))?;
    Ok(())
}

/// Read a metadata value.
pub fn get(conn: &Connection, key: &str) -> Result<Option<String>, CordeliaError> {
    match conn.one_row(
        "SELECT value FROM node_meta WHERE key = ?1",
        params![key],
        |row| row.get(0),
    ) {
        Ok(v) => Ok(Some(v)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(CordeliaError::Storage(e.to_string())),
    }
}

/// Write a metadata value.
pub fn set(conn: &Connection, key: &str, value: &str) -> Result<(), CordeliaError> {
    conn.execute(
        "INSERT INTO node_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .map_err(|e| CordeliaError::Storage(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    #[test]
    fn test_get_set() {
        let conn = db::open_in_memory().unwrap();
        assert_eq!(get(&conn, SYNC_CLAUDE_DIR).unwrap(), None);
        set(&conn, SYNC_CLAUDE_DIR, "/a").unwrap();
        set(&conn, SYNC_CLAUDE_DIR, "/b").unwrap();
        assert_eq!(get(&conn, SYNC_CLAUDE_DIR).unwrap().as_deref(), Some("/b"));
    }
}
