//! The schema: one baseline, and the steps after it (decision 2026-11-10
//! (older kind), rule 5).
//!
//! **The baseline is alpha.19's schema, exactly** ([`BASELINE`], made from
//! that release's own database): what its 33 steps left, at step 33. What
//! each of its tables holds is said where those steps made them:
//! <https://github.com/seed-drill/cordelia-node/blob/c3cc5756/crates/cordelia-storage/src/schema.rs>.
//! **Step 34 drops the older kind of channel** ([`STEP_34`]). **Step 35
//! keeps the ML-KEM keys of other devices** ([`step_35`], decision
//! 2026-12-16 (post-quantum seals), rules 7 and 9). **Step 36 notes each
//! shared channel held, or past a bound, when this version took the
//! database over** ([`STEP_36`], rule 13): each is reset once after the
//! switch. **Step 37 keeps the own channel of each repository followed**
//! ([`STEP_37`], decision 2026-11-06 (joining), rule 2.8). **Step 38 keeps
//! what a device's sweep of old deletes took** ([`STEP_38`], decision
//! 2026-10-04 §2.3, "What a sweep keeps"). **Step 39 notes when a device
//! last began to read each channel at a relay from its start**
//! ([`STEP_39`], decision 2026-10-04 §16). **Step 40 keeps each offer that a
//! device read in a shared channel** ([`STEP_40`], decision 2026-10-24
//! (removal), rule 26). **Step 41 keeps the names of this device's
//! secrets** ([`STEP_41`], decision 2026-12-22 (secrets), rule 1). **Step 42
//! keeps what the leak check knows a value by, and the files that it stops**
//! ([`STEP_42`], the same, rule 7). **Step 43 keeps what this device last ran
//! or added under each secret's name** ([`STEP_43`], the same, rule 8). **Step
//! 44 keeps what each of the person's devices used at a vault** ([`STEP_44`],
//! the same, rule 9). A new database runs the baseline, then the steps after
//! it, and owes no reset.
//!
//! **Only alpha.19's to alpha.23's database or a new one is taken** (rules
//! 4 and 6; decision 2026-12-16 (post-quantum seals), rule 10): one at
//! steps 1 to 32 is refused, as one from a later version is, before any
//! pragma is set, and nothing of it is changed. alpha.23's, at step 34, is
//! the one the switch takes over in place.
//!
//! **The steps that a database lacks are one transaction** ([`in_one`]), and
//! the node copies the database before it commits them
//! ([`crate::before_step`], decision 2026-12-24 (a copy before a step)).
//!
//! Spec: seed-drill/specs/data-formats.md §3, §5

use std::time::Instant;

use rusqlite::Connection;

use crate::StorageError;

/// The schema's version: the last step's number.
pub const SCHEMA_VERSION: u32 = 44;

/// The step that alpha.19's schema, the baseline, is at.
pub const ALPHA_19_VERSION: u32 = 33;

/// The step that alpha.20 to alpha.23 left a database at: the baseline
/// and step 34. This version takes it over in place (decision 2026-12-16
/// (post-quantum seals), rules 10 and 12).
pub const ALPHA_23_VERSION: u32 = 34;

/// alpha.19's schema, and the rows its steps put in an empty database
/// (decision 2026-11-10 (older kind), rule 5). It was made from alpha.19's
/// own `cordelia init`, as the file's head says how; a test checks it
/// against what that binary makes. Never edited: a change is a step.
pub const BASELINE: &str = include_str!("baseline.sql");

/// Step 34: the older kind of channel goes (decision 2026-11-10 (older
/// kind), rules 1 and 5). Its tables are dropped, children first and
/// `channels` last, as they refer to it with foreign keys on; each
/// table's triggers and indexes go with it, the guard that a personal
/// node's first start set on `channels` among them. Then the counters of
/// `items`, and the keys of `node_meta` that only the older kind and the
/// first start read. `sync.claude.last_change` and `sync.claude.activity`
/// stay: the sync loop uses them.
const STEP_34: &str = r#"
DROP TABLE channel_members;
DROP TABLE channel_keys;
DROP TABLE dm_peers;
DROP TABLE items;
DROP TABLE search_content;
DROP TABLE search_fts;
DROP TABLE invites;
DROP TABLE state_offers;
DROP TABLE trusted_keys;
DROP TABLE channels;

DELETE FROM counters WHERE name GLOB 'item_*';

DELETE FROM node_meta WHERE key IN (
    'personal_channel_id',
    'membership.accepted_personal_from',
    'first_start.done',
    'sync.claude.all',
    'sync.claude.notice'
);
"#;

/// Step 35, decision 2026-12-16 (post-quantum seals):
///
/// - **The ML-KEM keys of other devices** (rules 7 and 9). A row for each
///   key whose ML-KEM key the device holds, or wants: `signed` is the key
///   as it travels, signed by its device, once read and checked, and empty
///   while it is wanted; `asked_at` is when a command typed the key last
///   asked for it (0 where only the node wants it, for a shared channel or
///   a list); `wanted_at` when anything last asked for it, so that a key
///   nothing asks for any more is forgotten; and `tried_at` when its key
///   channel was last read and held none. A key is derived from its
///   device's seed, so one read is the key for good.
/// - **An offer's seal for this device is a hybrid seal** of 1,180 bytes
///   (rules 1 and 15), kept in a column of its own, `hybrid_seal`, beside
///   `own_seal`, whose check holds it to the 92 bytes of the old seal: a
///   row kept before keeps that. SQLite changes no check of a column in
///   place, and a column added changes no page but the schema's.
/// - **A hand-over names the change entry beside it** (rule 16): the hash
///   that names its parts, in `person_hand_overs.parts_of`, so that the
///   delete written over a hand-over that has gone is written over its
///   parts too. A row kept before has none: it had no parts.
/// - **A relay counts a head's room at the change entry of 64 KiB** (rule
///   15): each channel it holds with room kept for heads is counted again,
///   its entries and the heads its slots lack, as `held_cost` counts it
///   from now; alpha.19 counted each lacking head at 32 KiB.
fn step_35() -> String {
    use cordelia_core::protocol::{
        CHANGE_ENTRY_BYTES, CHANGE_HEADS_ROOM, ENTRY_OVERHEAD_BYTES, entry_cost,
    };
    format!(
        r#"
CREATE TABLE kem_keys (
    key BLOB PRIMARY KEY NOT NULL,
    signed BLOB,
    asked_at INTEGER NOT NULL DEFAULT 0,
    wanted_at INTEGER NOT NULL DEFAULT 0,
    tried_at INTEGER
);

ALTER TABLE shared_anew_offers ADD COLUMN hybrid_seal BLOB
    CHECK(hybrid_seal IS NULL OR (typeof(hybrid_seal) = 'blob' AND length(hybrid_seal) = 1180));

ALTER TABLE person_hand_overs ADD COLUMN parts_of BLOB
    CHECK(parts_of IS NULL OR (typeof(parts_of) = 'blob' AND length(parts_of) = 32));

UPDATE relay_channels SET bytes =
    (SELECT COALESCE(SUM(length(content)), 0) + COUNT(*) * {overhead} FROM entries
     WHERE entries.channel_id = relay_channels.channel_id)
    + {head} * (SELECT COALESCE(SUM(MAX(0, {room} - heads)), 0) FROM (
        SELECT (SELECT COUNT(*) FROM entries AS held
                WHERE held.channel_id = room.channel_id AND held.slot = room.slot
                  AND held.author = room.author AND length(held.head) = 32) AS heads
        FROM relay_head_rooms AS room WHERE room.channel_id = relay_channels.channel_id)
      WHERE heads >= 1)
WHERE channel_id IN (SELECT channel_id FROM relay_head_rooms);
"#,
        overhead = ENTRY_OVERHEAD_BYTES,
        head = entry_cost(CHANGE_ENTRY_BYTES),
        room = CHANGE_HEADS_ROOM,
    )
}

/// Step 36, decision 2026-12-16 (post-quantum seals), rule 13: **each
/// shared channel held when this version takes the database over**, or
/// past a bound, which may come back into force, is owed one reset after
/// the switch, a row each: its seed was sealed to X25519 alone. The person
/// who made it resets it, from a device on a hybrid change, once every key
/// that stays has an ML-KEM key; a row goes once the channel is dropped,
/// moved from or forgotten here. `asked_at` is when a device of the maker
/// first found it waiting for such a key, and asked for each as a command
/// asks. A new database holds no channel, and so owes none.
pub const STEP_36: &str = r#"
CREATE TABLE shared_switch_owed (
    channel  BLOB PRIMARY KEY NOT NULL CHECK(typeof(channel) = 'blob' AND length(channel) = 32),
    asked_at INTEGER CHECK(asked_at IS NULL OR typeof(asked_at) = 'integer')
) WITHOUT ROWID;

INSERT INTO shared_switch_owed (channel) SELECT channel FROM shared_channels WHERE state IN (1, 4);
"#;

/// Step 37, decision 2026-11-06 (joining), rule 2.8: beside each repository
/// followed, the follow's own channel, which the person's yes named, and
/// the only channel this device hands over or takes for its list. **A
/// follow kept from before takes the channel held under its repository's
/// `owner/name`:** so `subscribe --new` files the channel it makes, and so
/// the node files one it takes for a list. Only where one follow, and one
/// channel held, have that name. Any other follow has none, whatever its
/// list names: this device hands over and takes nothing for it, and says
/// so, until the person says yes in a clone. And the devices whose moves
/// took the follow on since its yes, each a key of 32 bytes: none is known
/// of a follow kept from before.
pub const STEP_37: &str = r#"
ALTER TABLE shared_follows ADD COLUMN channel BLOB
    CHECK(channel IS NULL OR (typeof(channel) = 'blob' AND length(channel) = 32));

ALTER TABLE shared_follows ADD COLUMN moved_by BLOB
    CHECK(moved_by IS NULL OR (typeof(moved_by) = 'blob' AND length(moved_by) % 32 = 0));

UPDATE shared_follows SET channel =
    (SELECT channel FROM shared_channels AS held
     WHERE held.state = 1
       AND held.name = substr(shared_follows.identity, instr(shared_follows.identity, '/') + 1))
WHERE (SELECT COUNT(*) FROM shared_channels AS held
       WHERE held.state = 1
         AND held.name = substr(shared_follows.identity, instr(shared_follows.identity, '/') + 1))
      = 1
  AND (SELECT COUNT(*) FROM shared_follows AS other
       WHERE substr(other.identity, instr(other.identity, '/') + 1)
             = substr(shared_follows.identity, instr(shared_follows.identity, '/') + 1))
      = 1;
"#;

/// Step 38, decision 2026-10-04 §2.3, "What a sweep keeps": **for each
/// author whose delete a device's sweep took from a slot, the slot, the
/// author and the highest revision that went.** The store takes no entry
/// of that author in that slot below it, nor one at it that is no delete,
/// and a file made again starts above it. `left_at` is when the device
/// left the generation the channel is of, by its own clock: the rows go
/// with that generation's secret. A database before this step swept nothing
/// that it kept, and starts with none.
pub const STEP_38: &str = r#"
CREATE TABLE swept_revisions (
    channel_id BLOB NOT NULL CHECK(typeof(channel_id) = 'blob' AND length(channel_id) = 32),
    slot       BLOB NOT NULL CHECK(typeof(slot) = 'blob' AND length(slot) = 32),
    author     BLOB NOT NULL CHECK(typeof(author) = 'blob' AND length(author) = 32),
    rev        INTEGER NOT NULL CHECK(typeof(rev) = 'integer'),
    left_at    INTEGER CHECK(left_at IS NULL OR typeof(left_at) = 'integer'),
    PRIMARY KEY (channel_id, slot, author)
) WITHOUT ROWID;
"#;

/// Step 39, decision 2026-10-04 §16: beside a device's place in a channel
/// at a relay, when it last began to read the channel there from its start,
/// in seconds. A week later it does so again.
///
/// **Each place kept from before is given a moment of its own in the week
/// before the step, at random.** Were none given, each device would read
/// every channel again at once after the update, and the devices of every
/// person at a relay with it, in that week and in step in each week after.
/// (The bits taken of `random()` leave out its sign: `abs` of the lowest
/// integer is an error.)
pub const STEP_39: &str = r#"
ALTER TABLE at_relays ADD COLUMN from_start_at INTEGER NOT NULL DEFAULT 0
    CHECK(typeof(from_start_at) = 'integer');

UPDATE at_relays SET from_start_at = CAST(strftime('%s', 'now') AS INTEGER)
    - (random() & 0x7fffffffffffffff) % 604800;
"#;

/// Step 40, decision 2026-10-24 (removal), rule 26: **an offer read in a
/// shared channel is kept for its maker and its new channel**, and not for
/// its maker alone, so that nothing the maker writes later takes its place.
/// It keeps no revision, which said which record took another's place; and
/// one column for the seal of this device, of either length, since step 35
/// had put the second beside the first.
///
/// **A channel is read again from its start** where an entry of it was
/// stored and never opened, was refused for room, or was let go: an offer
/// can be among them, and from this version on the door reads each.
pub const STEP_40: &str = r#"
CREATE TABLE shared_anew_offers_of_each (
    channel      BLOB NOT NULL CHECK(typeof(channel) = 'blob' AND length(channel) = 32),
    maker        BLOB NOT NULL CHECK(typeof(maker) = 'blob' AND length(maker) = 32),
    new_channel  BLOB NOT NULL CHECK(typeof(new_channel) = 'blob' AND length(new_channel) = 32),
    made         INTEGER NOT NULL CHECK(typeof(made) = 'integer' AND made >= 0),
    relays       BLOB NOT NULL CHECK(typeof(relays) = 'blob'
                                     AND length(relays) IN (33, 65)),
    sealed_to    BLOB NOT NULL CHECK(typeof(sealed_to) = 'blob'
                                     AND length(sealed_to) >= 32
                                     AND length(sealed_to) <= 2048
                                     AND length(sealed_to) % 32 = 0),
    own_seal     BLOB CHECK(own_seal IS NULL
                            OR (typeof(own_seal) = 'blob' AND length(own_seal) IN (92, 1180))),
    first_held   INTEGER NOT NULL CHECK(typeof(first_held) = 'integer'),
    stayed       INTEGER NOT NULL DEFAULT 0 CHECK(stayed IN (0, 1)),
    PRIMARY KEY (channel, maker, new_channel)
);

INSERT INTO shared_anew_offers_of_each
    SELECT channel, maker, new_channel, made, relays, sealed_to,
           COALESCE(hybrid_seal, own_seal), first_held, stayed
    FROM shared_anew_offers ORDER BY first_held, maker;

DROP TABLE shared_anew_offers;

ALTER TABLE shared_anew_offers_of_each RENAME TO shared_anew_offers;

CREATE INDEX idx_shared_anew_offers_new ON shared_anew_offers(new_channel);

UPDATE shared_channels SET read_begun = NULL,
    read_asked = COALESCE(read_asked, CAST(strftime('%s', 'now') AS INTEGER))
WHERE state = 1
  AND (id IN (SELECT channel FROM shared_unopened)
       OR id IN (SELECT channel FROM shared_keys
                 WHERE kept_anew_rev IS NOT NULL OR bytes_refused > 0));
"#;

/// Step 41, decision 2026-12-22 (secrets), rule 1: the secrets of this
/// device, each a name and what its entry holds, one form byte and a
/// reference. **No value is ever in it,** and one thing about a value alone:
/// `short`, whether it was too short to be looked for in a program's output
/// when it was last read (rule 5), which `secret list` marks. `set_at` is
/// when the name was last added here, and `ran_at` when it last ran here, in
/// seconds. The names moved into a channel since ([`STEP_43`]).
pub const STEP_41: &str = r#"
CREATE TABLE secrets (
    name    TEXT PRIMARY KEY NOT NULL
            CHECK(typeof(name) = 'text' AND length(name) >= 1 AND length(name) <= 64),
    entry   BLOB NOT NULL CHECK(typeof(entry) = 'blob' AND length(entry) >= 1),
    set_at  INTEGER NOT NULL CHECK(typeof(set_at) = 'integer'),
    ran_at  INTEGER CHECK(ran_at IS NULL OR typeof(ran_at) = 'integer'),
    short   INTEGER NOT NULL DEFAULT 0 CHECK(short IN (0, 1))
) WITHOUT ROWID;
"#;

/// Step 42, decision 2026-12-22 (secrets), rule 7: the leak check.
///
/// `secret_rows` has a row of each value of 24 bytes or more that ran here:
/// whose it is (a secret's name, or `login/` and a vault's), its length, 16
/// bits of its last 8 bytes, its slow hash, and when it last ran, in
/// seconds. **No value is in it, and no row of a shorter one can be**: the
/// table itself refuses it.
///
/// `secret_refused` has the memory files that are not synced since the check
/// stopped them: the folder, the file, whose value it was, and the hash of
/// its row, or null where that row is not on disk. `why` is 0 where the file
/// holds the value, and 1 where the check of it took too long.
///
/// `secret_cleared` has each file and row that a person let go: that value
/// is not looked for in that file.
pub const STEP_42: &str = r#"
CREATE TABLE secret_rows (
    whose       TEXT NOT NULL CHECK(typeof(whose) = 'text' AND length(whose) >= 1),
    hash        BLOB NOT NULL CHECK(typeof(hash) = 'blob' AND length(hash) = 32),
    value_bytes INTEGER NOT NULL
                CHECK(typeof(value_bytes) = 'integer' AND value_bytes >= 24),
    last_bits   INTEGER NOT NULL
                CHECK(typeof(last_bits) = 'integer' AND last_bits BETWEEN 0 AND 65535),
    ran_at      INTEGER NOT NULL CHECK(typeof(ran_at) = 'integer'),
    PRIMARY KEY (whose, hash)
) WITHOUT ROWID;

CREATE TABLE secret_refused (
    folder      TEXT NOT NULL CHECK(typeof(folder) = 'text'),
    file        TEXT NOT NULL CHECK(typeof(file) = 'text'),
    whose       TEXT NOT NULL CHECK(typeof(whose) = 'text' AND length(whose) >= 1),
    hash        BLOB CHECK(hash IS NULL OR typeof(hash) = 'blob' AND length(hash) = 32),
    why         INTEGER NOT NULL CHECK(why IN (0, 1)),
    PRIMARY KEY (folder, file)
) WITHOUT ROWID;

CREATE TABLE secret_cleared (
    folder      TEXT NOT NULL CHECK(typeof(folder) = 'text'),
    file        TEXT NOT NULL CHECK(typeof(file) = 'text'),
    hash        BLOB NOT NULL CHECK(typeof(hash) = 'blob' AND length(hash) = 32),
    PRIMARY KEY (folder, file, hash)
) WITHOUT ROWID;
"#;

/// Step 43, decision 2026-12-22 (secrets), rule 8: the names sync.
///
/// `secrets` keeps a name only while it is in no channel: on a device that
/// follows no phrase, and until a device that does has read `:secrets` at a
/// relay.
///
/// `secrets_here` is what this device alone knows of a name, and no other
/// device is told: `entry`, what the name stood for when it last ran or was
/// last added here; when it last ran here; and whether its value was then too
/// short to be looked for. **A name that stands for another entry than this one
/// waits for a person's yes.** `new_entry` is that other one, with the key that
/// this device first saw it under, whether that key brought it along from
/// another entry, and when. No value is in it.
pub const STEP_43: &str = r#"
CREATE TABLE secrets_here (
    name      TEXT PRIMARY KEY NOT NULL
              CHECK(typeof(name) = 'text' AND length(name) >= 1 AND length(name) <= 64),
    entry     BLOB NOT NULL CHECK(typeof(entry) = 'blob' AND length(entry) >= 1),
    ran_at    INTEGER CHECK(ran_at IS NULL OR typeof(ran_at) = 'integer'),
    short     INTEGER NOT NULL DEFAULT 0 CHECK(short IN (0, 1)),
    new_entry BLOB CHECK(new_entry IS NULL
                         OR typeof(new_entry) = 'blob' AND length(new_entry) >= 1),
    new_by    BLOB CHECK(new_by IS NULL OR typeof(new_by) = 'blob' AND length(new_by) = 32),
    new_brought INTEGER CHECK(new_brought IS NULL OR new_brought IN (0, 1)),
    new_at    INTEGER CHECK(new_at IS NULL OR typeof(new_at) = 'integer'),
    CHECK((new_entry IS NULL) = (new_by IS NULL) AND (new_entry IS NULL) = (new_at IS NULL)
          AND (new_entry IS NULL) = (new_brought IS NULL))
) WITHOUT ROWID;

INSERT INTO secrets_here (name, entry, ran_at, short)
    SELECT name, entry, ran_at, short FROM secrets;

ALTER TABLE secrets DROP COLUMN ran_at;
ALTER TABLE secrets DROP COLUMN short;
"#;

/// Step 44, decision 2026-12-22 (secrets), rule 9: what a device keeps for when
/// another one of its person's is removed.
///
/// `secret_devices` has what each of them used at a vault, as this one first saw
/// it. `device` is its key, or no bytes for this device. `kind` says what `part`
/// is: the accessor of a login, with when it `ends`; a name that ran there; or a
/// name that a recovery did not copy in, with its `entry`. `secret_words` has the
/// latest word of each other device, as it is. `secret_places` has each place
/// that a name was seen to stand for: its `entry`, a form byte and a reference,
/// the key that signed that, and whom it came `through`, 16 bytes for each. No
/// token and no value is in any of them.
pub const STEP_44: &str = r#"
CREATE TABLE secret_devices (
    device   BLOB NOT NULL CHECK(typeof(device) = 'blob' AND length(device) IN (0, 32)),
    vault    TEXT NOT NULL CHECK(typeof(vault) = 'text'),
    kind     TEXT NOT NULL
             CHECK(kind IN ('login', 'ran', 'not_copied')),
    part     TEXT NOT NULL CHECK(typeof(part) = 'text'),
    ends     INTEGER CHECK(ends IS NULL OR typeof(ends) = 'integer'),
    entry    BLOB CHECK(entry IS NULL OR typeof(entry) = 'blob'),
    seen_at  INTEGER NOT NULL CHECK(typeof(seen_at) = 'integer'),
    PRIMARY KEY (device, vault, kind, part),
    CHECK((ends IS NOT NULL) = (kind = 'login')),
    CHECK((entry IS NOT NULL) = (kind = 'not_copied'))
);

CREATE TABLE secret_words (
    device   BLOB PRIMARY KEY NOT NULL
             CHECK(typeof(device) = 'blob' AND length(device) = 32)
) WITHOUT ROWID;

CREATE TABLE secret_places (
    id       INTEGER PRIMARY KEY,
    name     TEXT NOT NULL CHECK(typeof(name) = 'text'),
    signer   BLOB NOT NULL CHECK(typeof(signer) = 'blob' AND length(signer) = 32),
    entry    BLOB NOT NULL CHECK(typeof(entry) = 'blob'),
    through  BLOB NOT NULL CHECK(typeof(through) = 'blob' AND length(through) % 16 = 0),
    UNIQUE (name, signer, entry)
);

CREATE TABLE secret_reminders (
    device   BLOB PRIMARY KEY NOT NULL
             CHECK(typeof(device) = 'blob' AND length(device) = 32),
    taken    INTEGER NOT NULL CHECK(taken IN (0, 1)),
    done_at  INTEGER CHECK(done_at IS NULL OR typeof(done_at) = 'integer')
) WITHOUT ROWID;
CREATE INDEX secret_places_by_signer ON secret_places(signer);
"#;

/// Run `sql` and set the schema version to `version` as one transaction:
/// both happen, or neither. So a start cut short between the two leaves
/// it to be run again from the beginning.
///
/// The transaction is the caller's ([`in_one`]), and has every other step to
/// come in it. Nothing is run where the database is at `version` already.
fn migrate_in_one(conn: &Connection, sql: &str, version: u32) -> Result<(), StorageError> {
    if version_of(conn)? < version {
        conn.execute_batch(sql)?;
        conn.pragma_update(None, "user_version", version)?;
    }
    Ok(())
}

/// Run `steps` as one transaction: all of them happen, or none. So a start
/// cut short leaves the database as the version before had it, and never
/// between two steps, where neither version nor a copy of it is of use
/// (decision 2026-12-24 (a copy before a step), rule 1).
///
/// It takes the database for writing before the steps read its version. Two
/// that open it at one moment, a new file among them, would otherwise both
/// read the version from before, and the second would run each step again.
fn in_one(
    conn: &Connection,
    steps: impl FnOnce() -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let done = steps().and_then(|()| Ok(conn.execute_batch("COMMIT;")?));
    if done.is_err() {
        // Where the disk is full, SQLite can have undone all of it by itself.
        let _ = conn.execute_batch("ROLLBACK;");
    }
    done
}

/// The schema's version that the database says it is at.
pub(crate) fn version_of(conn: &Connection) -> rusqlite::Result<u32> {
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
}

/// Initialise the database: set pragmas and run the steps it has not had.
///
/// **A database from a later version is refused** (decision 2026-10-04
/// §10.1): one whose version is above this schema's was written by a
/// later version of the program, which may keep in it what this one
/// would not know to keep. **So is one from before alpha.19** (decision
/// 2026-11-10 (older kind), rule 6): this version takes over only
/// alpha.19's ([`refuse_an_earlier_version`]). The version is read before
/// anything else is done, and nothing is changed: no pragma is set, and
/// no step is run. Whoever opens the database is told the versions
/// ([`StorageError::LaterVersion`], [`StorageError::EarlierVersion`]).
pub fn init_db(conn: &Connection) -> Result<(), StorageError> {
    init_db_with(conn, &|_| {})
}

/// [`init_db`], with `before_commit` called where steps were taken on a
/// database that was there, before they are committed: with the step that it
/// was at, and that every other connection still sees it at.
pub(crate) fn init_db_with(
    conn: &Connection,
    before_commit: &dyn Fn(u32),
) -> Result<(), StorageError> {
    refuse_a_later_version(conn, SCHEMA_VERSION)?;
    refuse_an_earlier_version(conn)?;
    pragmas(conn)?;
    if version_of(conn)? >= SCHEMA_VERSION {
        return Ok(());
    }
    // The last step stands for the whole, where it is the begin or the
    // commit that has no room.
    let taken = in_one(conn, || {
        let was = step_to_come(conn)?;
        steps(conn)?;
        was.into_iter().for_each(before_commit);
        Ok(())
    });
    taken.map_err(|e| failed(SCHEMA_VERSION, e))
}

/// The step that the database is at, where this version takes it over and has
/// steps for it. `None` for a new one, for one that is at this version's step
/// already, and for one that is refused.
pub(crate) fn step_to_come(conn: &Connection) -> Result<Option<u32>, StorageError> {
    let found = version_of(conn)?;
    Ok((ALPHA_19_VERSION..SCHEMA_VERSION)
        .contains(&found)
        .then_some(found))
}

/// The steps that the database has not had, in the caller's transaction.
fn steps(conn: &Connection) -> Result<(), StorageError> {
    let current = version_of(conn)?;
    if current < ALPHA_19_VERSION {
        tracing::info!("making a new database: alpha.19's schema, then the steps after it");
        migrate_in_one(conn, BASELINE, ALPHA_19_VERSION)
            .map_err(|e| failed(ALPHA_19_VERSION, e))?;
    }
    if current < 34 {
        // Timed, so that the step can be timed on a copy of a relay's
        // database before a release (decision 2026-11-10 (older kind), §8).
        let began = Instant::now();
        migrate_in_one(conn, STEP_34, 34).map_err(|e| failed(34, e))?;
        tracing::info!(
            ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX),
            "applied schema step 34 (the older kind of channel dropped)"
        );
    }
    if current < 35 {
        migrate_in_one(conn, &step_35(), 35).map_err(|e| failed(35, e))?;
        tracing::info!("applied schema step 35 (the ML-KEM keys of other devices)");
    }
    if current < 36 {
        migrate_in_one(conn, STEP_36, 36).map_err(|e| failed(36, e))?;
        tracing::info!("applied schema step 36 (the shared channels owed a reset)");
    }
    if current < 37 {
        migrate_in_one(conn, STEP_37, 37).map_err(|e| failed(37, e))?;
        tracing::info!("applied schema step 37 (the own channel of each repository followed)");
    }
    if current < 38 {
        migrate_in_one(conn, STEP_38, 38).map_err(|e| failed(38, e))?;
        tracing::info!("applied schema step 38 (what a sweep of old deletes took)");
    }
    if current < 39 {
        migrate_in_one(conn, STEP_39, 39).map_err(|e| failed(39, e))?;
        tracing::info!("applied schema step 39 (when a channel was last read from its start)");
    }
    if current < 40 {
        migrate_in_one(conn, STEP_40, 40).map_err(|e| failed(40, e))?;
        tracing::info!("applied schema step 40 (each offer that a device read)");
    }
    if current < 41 {
        migrate_in_one(conn, STEP_41, 41).map_err(|e| failed(41, e))?;
        tracing::info!("applied schema step 41 (the names of this device's secrets)");
    }
    if current < 42 {
        migrate_in_one(conn, STEP_42, 42).map_err(|e| failed(42, e))?;
        tracing::info!("applied schema step 42 (what the leak check knows a value by)");
    }
    if current < 43 {
        migrate_in_one(conn, STEP_43, 43).map_err(|e| failed(43, e))?;
        tracing::info!("applied schema step 43 (what this device ran under each secret's name)");
    }
    if current < 44 {
        migrate_in_one(conn, STEP_44, 44).map_err(|e| failed(44, e))?;
        tracing::info!("applied schema step 44 (what each device used at a vault)");
    }
    Ok(())
}

/// What is said of step `step` that did not finish, with why, where the
/// disk is full or could not be written (decision 2026-11-10 (older kind),
/// rule 9): SQLite's `SQLITE_FULL` and `SQLITE_IOERR`, with their extended
/// codes. A node is held for these until its next start. Any other error,
/// a busy lock among them, goes on as it is: the node stops, and a service
/// starts it again.
fn failed(step: u32, e: StorageError) -> StorageError {
    use rusqlite::ErrorCode::{DiskFull, SystemIoFailure};
    match e {
        StorageError::Sqlite(rusqlite::Error::SqliteFailure(found, ref said))
            if matches!(found.code, DiskFull | SystemIoFailure) =>
        {
            let why = said.clone().unwrap_or_else(|| found.to_string());
            StorageError::StepFailed { step, why }
        }
        e => e,
    }
}

/// The pragmas of every connection to the database: write-ahead logging,
/// and foreign keys checked.
fn pragmas(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;",
    )?;
    Ok(())
}

/// Refuse a database whose version is above `own`, as a schema at version
/// `own` refuses it.
fn refuse_a_later_version(conn: &Connection, own: u32) -> Result<(), StorageError> {
    let found = version_of(conn)?;
    if found > own {
        return Err(StorageError::LaterVersion { found, own });
    }
    Ok(())
}

/// Refuse a database from a Cordelia before alpha.19 (decision 2026-11-10
/// (older kind), rules 4 and 6): one at steps 1 to 32, or at no step with
/// anything in it. Only alpha.19's, at step 33, and alpha.20's to
/// alpha.23's, at step 34, are taken over, and a new one made: a file with
/// nothing in it, at no step, is new.
///
/// The version and whether the file holds anything are read in one
/// statement, so in one snapshot: another process that makes a new file
/// at the same moment is seen whole, or not at all.
fn refuse_an_earlier_version(conn: &Connection) -> Result<(), StorageError> {
    let (found, holds_something): (u32, bool) = conn.query_row(
        "SELECT user_version, EXISTS (SELECT 1 FROM sqlite_master) FROM pragma_user_version",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let earlier = match found {
        0 => holds_something,
        found => found < ALPHA_19_VERSION,
    };
    if earlier {
        return Err(StorageError::EarlierVersion { found });
    }
    Ok(())
}

/// Make `conn`, a database with nothing in it, one as alpha.19 left it:
/// the pragmas, and the baseline, at step 33, and no step after. For a
/// test of what this version does with alpha.19's database.
pub fn init_db_as_alpha_19(conn: &Connection) -> Result<(), StorageError> {
    pragmas(conn)?;
    in_one(conn, || migrate_in_one(conn, BASELINE, ALPHA_19_VERSION))
}

/// Make `conn`, a database with nothing in it, one as alpha.23 made a new
/// one: the pragmas, the baseline and step 34, at step 34, and no step
/// after. For a test of what this version does with alpha.23's database.
pub fn init_db_as_alpha_23(conn: &Connection) -> Result<(), StorageError> {
    init_db_as_alpha_19(conn)?;
    in_one(conn, || migrate_in_one(conn, STEP_34, ALPHA_23_VERSION))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(conn: &Connection) -> u32 {
        version_of(conn).unwrap()
    }

    /// The tables of the older kind of channel, which step 34 drops, in
    /// its order.
    const OLDER_TABLES: [&str; 10] = [
        "channel_members",
        "channel_keys",
        "dm_peers",
        "items",
        "search_content",
        "search_fts",
        "invites",
        "state_offers",
        "trusted_keys",
        "channels",
    ];

    /// The keys of `node_meta` that step 34 removes.
    const OLDER_KEYS: [&str; 5] = [
        "personal_channel_id",
        "membership.accepted_personal_from",
        "first_start.done",
        "sync.claude.all",
        "sync.claude.notice",
    ];

    /// Each definition a database holds, as type, name, table and text,
    /// sorted.
    fn definitions(conn: &Connection) -> Vec<String> {
        let mut found: Vec<String> = conn
            .prepare("SELECT type, name, tbl_name, sql FROM sqlite_master")
            .unwrap()
            .query_map([], |row| {
                Ok(format!(
                    "{}|{}|{}|{}",
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?.unwrap_or_default()
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        found.sort();
        found
    }

    /// Each row of each of the tables named, as text, by table.
    fn rows_of(conn: &Connection, tables: &[String]) -> Vec<String> {
        let mut found = Vec::new();
        for table in tables {
            let mut rows: Vec<String> = conn
                .prepare(&format!("SELECT * FROM \"{table}\""))
                .unwrap()
                .query_map([], |row| {
                    use rusqlite::types::ValueRef;
                    let mut cells = Vec::new();
                    for at in 0..row.as_ref().column_count() {
                        cells.push(match row.get_ref(at)? {
                            ValueRef::Text(text) => format!("{:?}", String::from_utf8_lossy(text)),
                            other => format!("{other:?}"),
                        });
                    }
                    Ok(format!("{table}: {}", cells.join(", ")))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            rows.sort();
            found.extend(rows);
        }
        found
    }

    /// The ordinary tables a database holds, but those named.
    fn tables_but(conn: &Connection, left_out: &[&str]) -> Vec<String> {
        conn.prepare(
            "SELECT name FROM pragma_table_list WHERE schema = 'main' AND type = 'table' \
             AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .filter(|name| !left_out.contains(&name.as_str()))
        .collect()
    }

    #[test]
    fn test_init_fresh_db() {
        let conn = Connection::open_in_memory().unwrap();
        init_db(&conn).unwrap();
        assert_eq!(version(&conn), SCHEMA_VERSION);
    }

    #[test]
    fn test_init_idempotent() {
        let conn = Connection::open_in_memory().unwrap();
        init_db(&conn).unwrap();
        init_db(&conn).unwrap(); // second call should be a no-op
        assert_eq!(version(&conn), SCHEMA_VERSION);
    }

    /// The tables that gain a column after the baseline: two at step 35
    /// (decision 2026-12-16 (post-quantum seals)), one at step 37 (decision
    /// 2026-11-06 (joining), rule 2.8), and one at step 39 (decision
    /// 2026-10-04 §16). Step 40 makes the first of them again.
    const GAINS_A_COLUMN: [&str; 4] = [
        "table|shared_anew_offers|",
        "table|person_hand_overs|",
        "table|shared_follows|",
        "table|at_relays|",
    ];

    /// The definitions the steps after 34 add or change: the table of
    /// other devices' ML-KEM keys, the table of the shared channels owed a
    /// reset (decision 2026-12-16 (post-quantum seals)), the table of what
    /// a sweep took (decision 2026-10-04 §2.3), the table of this device's
    /// secrets and those of the leak check (decision 2026-12-22 (secrets)), and
    /// the tables that gain a column.
    fn kem_keys_table(conn: &Connection) -> Vec<String> {
        definitions(conn)
            .into_iter()
            .filter(|definition| {
                matches!(
                    definition.split('|').nth(2),
                    Some(
                        "kem_keys"
                            | "shared_switch_owed"
                            | "swept_revisions"
                            | "secrets"
                            | "secrets_here"
                            | "secret_devices"
                            | "secret_words"
                            | "secret_places"
                            | "secret_reminders"
                            | "secret_rows"
                            | "secret_refused"
                            | "secret_cleared"
                    )
                ) || GAINS_A_COLUMN
                    .iter()
                    .any(|table| definition.starts_with(table))
            })
            .collect()
    }

    /// `definitions` but those of the tables that gain a column.
    fn but_those_that_gain_a_column(definitions: Vec<String>) -> Vec<String> {
        definitions
            .into_iter()
            .filter(|definition| {
                !GAINS_A_COLUMN
                    .iter()
                    .any(|table| definition.starts_with(table))
            })
            .collect()
    }

    /// Step 40 keeps every offer that was read, with the seal of either
    /// length and whether a person stayed after it, in the order they were
    /// read; and has a channel held read again from its start, where an entry
    /// of it was never opened, was refused, or was let go: at the first pass,
    /// also where it was read so within the day. One that is held and read
    /// whole, and one that is not held, are not read again. Cut short, the step
    /// leaves the database as it was; and run again, it does nothing.
    #[test]
    fn step_40_keeps_each_offer_and_has_what_was_not_read_read_again() {
        let conn = Connection::open_in_memory().unwrap();
        init_db_as_alpha_19(&conn).unwrap();
        for (version, step) in [
            (34, STEP_34.to_string()),
            (35, step_35()),
            (36, STEP_36.to_string()),
            (37, STEP_37.to_string()),
            (38, STEP_38.to_string()),
            (39, STEP_39.to_string()),
        ] {
            migrate_in_one(&conn, &step, version).unwrap();
        }
        for (n, state) in [(1u8, 1), (2, 1), (3, 1), (4, 1), (5, 3)] {
            conn.execute(
                "INSERT INTO shared_channels (id, channel, card, name, came, state, first_held,
                                              read_begun)
                     VALUES (?1, ?2, zeroblob(65), ?3, 1, ?4, 1, 7)",
                rusqlite::params![n, vec![n; 32], format!("c{n}"), state],
            )
            .unwrap();
        }
        // Never opened in 1 and in 5, refused in 2, let go in 3.
        for channel in [1, 5] {
            conn.execute(
                "INSERT INTO shared_unopened (channel, key, slot)
                     VALUES (?1, zeroblob(32), zeroblob(32))",
                [channel],
            )
            .unwrap();
        }
        for (channel, refused, let_go) in [(2, 9, None), (3, 0, Some(2)), (4, 0, None)] {
            conn.execute(
                "INSERT INTO shared_keys (channel, key, known, held_order, first_held,
                                          last_held, last_seq, bytes_stored, bytes_refused,
                                          kept_anew_rev)
                     VALUES (?1, zeroblob(32), 0, 1, 1, 1, 1, 0, ?2, ?3)",
                rusqlite::params![channel, refused, let_go],
            )
            .unwrap();
        }
        for (maker, old, hybrid, stayed) in [
            (7u8, Some(92), None, 0),
            (6, None, Some(1180), 1),
            (8, None, None, 0),
        ] {
            conn.execute(
                "INSERT INTO shared_anew_offers (channel, maker, rev, made, new_channel, relays,
                         sealed_to, own_seal, hybrid_seal, first_held, stayed)
                     VALUES (?1, ?2, 3, 9, ?3, zeroblob(33), zeroblob(64), CASE WHEN ?4 THEN zeroblob(?4) END,
                             CASE WHEN ?5 THEN zeroblob(?5) END, 11, ?6)",
                rusqlite::params![
                    vec![1u8; 32],
                    vec![maker; 32],
                    vec![2u8; 32],
                    old,
                    hybrid,
                    stayed
                ],
            )
            .unwrap();
        }
        let fails = STEP_40.replace("bytes_refused > 0", "no_such_column > 0");
        assert_ne!(fails, STEP_40);
        assert!(in_one(&conn, || migrate_in_one(&conn, &fails, 40)).is_err());
        assert_eq!(version(&conn), 39);
        let offers: i64 = conn
            .query_row(
                "SELECT count(*) FROM shared_anew_offers WHERE rev = 3",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(offers, 3);
        init_db(&conn).unwrap();
        init_db(&conn).unwrap();
        assert_eq!(version(&conn), SCHEMA_VERSION);
        let kept: Vec<(u8, Option<i64>, i64)> = conn
            .prepare(
                "SELECT maker, length(own_seal), stayed FROM shared_anew_offers ORDER BY rowid",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?[0], row.get(1)?, row.get(2)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(kept, [(6, Some(1180), 1), (7, Some(92), 0), (8, None, 0)]);
        let again: Vec<i64> = conn
            .prepare(
                "SELECT id FROM shared_channels WHERE read_asked IS NOT NULL
                     AND read_begun IS NULL ORDER BY id",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(again, [1, 2, 3]);
        let as_before: Vec<i64> = conn
            .prepare(
                "SELECT id FROM shared_channels WHERE read_asked IS NULL AND read_begun = 7
                     ORDER BY id",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(as_before, [4, 5]);
    }

    /// Step 36 notes each shared channel held when this version takes a
    /// database over (decision 2026-12-16 (post-quantum seals), rule 13):
    /// one held or past a bound, and none dropped or moved from. A new
    /// database owes none.
    #[test]
    fn step_36_notes_each_shared_channel_held() {
        let conn = Connection::open_in_memory().unwrap();
        init_db_as_alpha_19(&conn).unwrap();
        migrate_in_one(&conn, STEP_34, 34).unwrap();
        migrate_in_one(&conn, &step_35(), 35).unwrap();
        for (n, state) in [(1u8, 1), (2, 2), (3, 3), (4, 4), (5, 1)] {
            conn.execute(
                "INSERT INTO shared_channels (channel, card, name, came, state, first_held)
                     VALUES (?1, zeroblob(65), ?2, 1, ?3, 1)",
                rusqlite::params![vec![n; 32], format!("c{n}"), state],
            )
            .unwrap();
        }
        init_db(&conn).unwrap();
        assert_eq!(version(&conn), SCHEMA_VERSION);
        let owed: Vec<Vec<u8>> = conn
            .prepare("SELECT channel FROM shared_switch_owed ORDER BY channel")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(owed, [vec![1u8; 32], vec![4u8; 32], vec![5u8; 32]]);

        let new = Connection::open_in_memory().unwrap();
        init_db(&new).unwrap();
        let none: i64 = new
            .query_row("SELECT COUNT(*) FROM shared_switch_owed", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(none, 0);
    }

    /// Step 37 gives a follow kept from before the channel held under its
    /// repository's `owner/name` as its own (decision 2026-11-06 (joining),
    /// rule 2.8), whatever its list names. It gives none where that name is
    /// of a channel no longer held, of two channels, or of two repositories
    /// followed, and none where the channel is filed under another name: the
    /// person says yes again there. Nothing else of a follow changes.
    #[test]
    fn step_37_gives_a_follow_the_channel_filed_as_its_repository() {
        let conn = Connection::open_in_memory().unwrap();
        init_db_as_alpha_19(&conn).unwrap();
        migrate_in_one(&conn, STEP_34, 34).unwrap();
        migrate_in_one(&conn, &step_35(), 35).unwrap();
        migrate_in_one(&conn, STEP_36, 36).unwrap();
        for (n, name, state) in [
            (1u8, "team/project", 1),
            (2, "team/moved", 3),
            (3, "team/twice", 1),
            (4, "team/twice", 1),
            (5, "team/two-hosts", 1),
            (6, "by-hand", 1),
        ] {
            conn.execute(
                "INSERT INTO shared_channels (channel, card, name, came, state, first_held)
                     VALUES (?1, zeroblob(65), ?2, 1, ?3, 1)",
                rusqlite::params![vec![n; 32], name, state],
            )
            .unwrap();
        }
        for identity in [
            "example.org/team/project",
            "example.org/team/moved",
            "example.org/team/twice",
            "example.org/team/two-hosts",
            "example.net/team/two-hosts",
            "example.org/team/by-hand",
        ] {
            conn.execute(
                "INSERT INTO shared_follows (identity, remote, clone, followed_at, list)
                     VALUES (?1, 'origin', '/work', 7, x'2320')",
                [identity],
            )
            .unwrap();
        }
        let follows = |conn: &Connection| rows_of(conn, &["shared_follows".into()]);
        let before = follows(&conn);
        init_db(&conn).unwrap();
        let after = follows(&conn);
        assert_eq!(after.len(), before.len());
        for (before, after) in before.iter().zip(&after) {
            let own = match before.contains("example.org/team/project") {
                true => format!("Blob({:?})", [1u8; 32]),
                false => "Null".into(),
            };
            assert_eq!(*after, format!("{before}, {own}, Null"));
        }
    }

    /// Step 39 keeps each place and what was sent as they were, and gives
    /// each a moment of its own in the week before, when the channel is
    /// taken to have been read there from its start (decision 2026-10-04
    /// §16): so in each day of the week after, some are due, and at its end
    /// each has been.
    #[test]
    fn step_39_keeps_each_place_and_spreads_the_reads_over_a_week() {
        use cordelia_core::protocol::CHANNEL_READ_AGAIN_SECS;
        const DAY: i64 = 24 * 60 * 60;
        let week = CHANNEL_READ_AGAIN_SECS as i64;
        let conn = Connection::open_in_memory().unwrap();
        init_db_as_alpha_19(&conn).unwrap();
        migrate_in_one(&conn, STEP_34, 34).unwrap();
        migrate_in_one(&conn, &step_35(), 35).unwrap();
        migrate_in_one(&conn, STEP_36, 36).unwrap();
        let relay = [1u8; 32];
        for n in 0..=255u8 {
            conn.execute(
                "INSERT INTO at_relays (relay, channel, mark, place, sent_to, carried_to)
                 VALUES (?1, ?2, X'0102030405060708', 7, 9, 3)",
                rusqlite::params![relay.as_slice(), vec![n; 32]],
            )
            .unwrap();
        }
        let before = now(&conn);
        init_db(&conn).unwrap();
        assert_eq!(version(&conn), SCHEMA_VERSION);
        let after = now(&conn);
        let kept = crate::at_relays::kept(&conn, &relay, &[8; 32]).unwrap();
        assert_eq!(kept.place, Some(([1, 2, 3, 4, 5, 6, 7, 8], 7)));
        assert_eq!((kept.sent_to, kept.carried_to), (9, 3));
        let due = |at: i64| {
            crate::at_relays::due_from_the_start(&conn, &relay, at, week)
                .unwrap()
                .len()
        };
        // None at once but what falls in the step's own second, and each
        // day some more: of 256, 36 or so.
        assert!(due(before - 1) <= 8, "{}", due(before - 1));
        let mut so_far = due(after);
        assert!(so_far <= 8, "{so_far}");
        for day in 1..=7 {
            let by_then = due(after + day * DAY);
            let more = by_then - so_far;
            assert!((8..=90).contains(&more), "{day}: {so_far} and {more}");
            so_far = by_then;
        }
        assert_eq!(so_far, 256);
    }

    /// The time of day, in seconds, as the database says it.
    fn now(conn: &Connection) -> i64 {
        conn.query_row("SELECT CAST(strftime('%s', 'now') AS INTEGER)", [], |row| {
            row.get(0)
        })
        .unwrap()
    }

    /// A new database is the baseline and then the steps after it (decision
    /// 2026-11-10 (older kind), rule 5): it holds nothing of the older
    /// kind, no table, trigger, counter or key, everything else that
    /// alpha.19's schema holds, and what the later steps add
    /// ([`kem_keys_table`]).
    #[test]
    fn a_new_database_is_the_baseline_and_then_step_34() {
        let new = Connection::open_in_memory().unwrap();
        init_db(&new).unwrap();
        let alpha_19 = Connection::open_in_memory().unwrap();
        init_db_as_alpha_19(&alpha_19).unwrap();
        assert_eq!((version(&new), version(&alpha_19)), (SCHEMA_VERSION, 33));

        let of_the_older_kind = |definition: &String| {
            let table = definition.split('|').nth(2).unwrap();
            OLDER_TABLES.contains(&table) || table.starts_with("search_fts_")
        };
        let mut kept: Vec<String> = but_those_that_gain_a_column(definitions(&alpha_19))
            .into_iter()
            .filter(|definition| !of_the_older_kind(definition))
            .collect();
        let added = kem_keys_table(&new);
        assert_eq!(added.len(), 20, "{added:?}");
        assert!(
            added
                .iter()
                .any(|definition| definition.contains("PRIMARY KEY (channel, maker, new_channel)")),
            "{added:?}"
        );
        kept.extend(added);
        kept.sort();
        assert_eq!(definitions(&new), kept);
        assert!(definitions(&alpha_19).iter().any(of_the_older_kind));
        for table in ["entries", "person", "relay_channels", "shared_follows"] {
            assert!(
                kept.iter()
                    .any(|d| d.starts_with(&format!("table|{table}|")))
            );
        }

        let counters: Vec<(String, i64)> = new
            .prepare("SELECT name, value FROM counters")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(counters, [("entry_seq".to_string(), 0)]);
        let marks: i64 = new
            .query_row("SELECT COUNT(*) FROM person_clear_mark", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(marks, 1);
    }

    /// alpha.19's database, at step 33, holding rows of the older kind and
    /// of every key step 34 removes, as a device or a relay held them, with
    /// the guard that a personal node's first start set on `channels`; and
    /// rows that stay, of the new kind and of settings.
    fn alpha_19_holding_the_older_kind(path: &std::path::Path) {
        let conn = Connection::open(path).unwrap();
        init_db_as_alpha_19(&conn).unwrap();
        conn.execute_batch(
            "INSERT INTO channels (channel_id, channel_type, mode, access, creator_id,
                                   created_at, updated_at)
                 VALUES ('grp_older', 'group', 'batch', 'open', zeroblob(32), 't', 't');
             INSERT INTO channel_members (channel_id, entity_key, role, joined_at)
                 VALUES ('grp_older', zeroblob(32), 'owner', 't');
             INSERT INTO channel_keys (channel_id, encrypted_psk)
                 VALUES ('grp_older', zeroblob(48));
             INSERT INTO items (item_id, channel_id, author_id, item_type, published_at,
                                content_hash, signature, encrypted_blob, content_length,
                                seq)
                 VALUES ('ci_one', 'grp_older', zeroblob(32), 'memory', 't', zeroblob(32),
                         zeroblob(64), zeroblob(40), 40, 1);
             UPDATE counters SET value = 1 WHERE name = 'item_seq';
             INSERT INTO search_content (item_id, channel_id, item_type, published_at, name)
                 VALUES ('ci_one', 'grp_older', 'memory', 't', 'a word');
             INSERT INTO invites (item_id, inviter, channel_id, status, received_at)
                 VALUES ('ci_two', zeroblob(32), 'grp_older', 'pending', 't');
             INSERT INTO state_offers (channel_id, member, epoch, item_id, sent_at,
                                       last_offered_at)
                 VALUES ('grp_older', zeroblob(32), 1, 'ci_three', 1, 1);
             INSERT INTO trusted_keys (entity_key, kind, added_at)
                 VALUES (zeroblob(32), 'device', 't');
             INSERT INTO entries (channel_id, slot, author, rev, is_delete, content,
                                  author_sig, channel_sig, seq, stored_at, channel_place)
                 VALUES (zeroblob(32), zeroblob(32), zeroblob(32), 1, 0, X'01',
                         zeroblob(64), zeroblob(64), 1, 1, 1);
             UPDATE counters SET value = 1 WHERE name = 'entry_seq';
             INSERT INTO node_meta (key, value) VALUES
                 ('personal_channel_id', 'grp_older'),
                 ('membership.accepted_personal_from', 'a key'),
                 ('first_start.done', 'stepped by 0.2.0-alpha.19'),
                 ('sync.claude.all', 'off'),
                 ('sync.claude.notice', '[]'),
                 ('sync.claude.dir', '/home/a/.claude'),
                 ('sync.claude.last_change', '2026-11-09T10:00:00Z'),
                 ('sync.claude.activity', '{\"notes\": {}}');
             CREATE TRIGGER moved_on_takes_no_channel BEFORE INSERT ON channels BEGIN
                 SELECT RAISE(ABORT, 'this database was moved on');
             END;",
        )
        .unwrap();
        let count = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
        assert_eq!(
            count("SELECT value FROM counters WHERE name = 'item_count'"),
            1
        );
        assert_eq!(count("SELECT COUNT(*) FROM search_fts"), 1);
    }

    /// Step 34 takes over alpha.19's database (decision 2026-11-10 (older
    /// kind), rule 5): each table of the older kind goes, with its
    /// triggers, the guard among them, and with the counters of `items`
    /// and the keys only the older kind and the first start read. Every
    /// other definition and row stays as it was, `sync.claude.last_change`
    /// and `sync.claude.activity` among them.
    #[test]
    fn step_34_drops_the_older_kind_and_keeps_everything_else() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        alpha_19_holding_the_older_kind(&path);
        let (kept_definitions, kept_rows) = {
            let conn = Connection::open(&path).unwrap();
            let older = |definition: &String| {
                let table = definition.split('|').nth(2).unwrap();
                OLDER_TABLES.contains(&table) || table.starts_with("search_fts_")
            };
            let mut tables = tables_but(&conn, &OLDER_TABLES);
            tables.retain(|table| !table.starts_with("search_fts_"));
            let rows: Vec<String> = rows_of(&conn, &tables)
                .into_iter()
                .filter(|row| {
                    !row.starts_with("counters: \"item_")
                        && !OLDER_KEYS
                            .iter()
                            .any(|key| row.starts_with(&format!("node_meta: \"{key}\",")))
                })
                .collect();
            let definitions: Vec<String> = definitions(&conn)
                .into_iter()
                .filter(|definition| !older(definition))
                .collect();
            (definitions, rows)
        };

        let conn = crate::db::open(&path).unwrap();
        assert_eq!(version(&conn), SCHEMA_VERSION);
        let mut kept_definitions = but_those_that_gain_a_column(kept_definitions);
        kept_definitions.extend(kem_keys_table(&conn));
        kept_definitions.sort();
        assert_eq!(definitions(&conn), kept_definitions);
        let tables = tables_but(&conn, &[]);
        assert!(
            tables
                .iter()
                .all(|table| !OLDER_TABLES.contains(&table.as_str())
                    && !table.starts_with("search_fts")),
            "{tables:?}"
        );
        assert_eq!(rows_of(&conn, &tables), kept_rows);
        let kept_keys: Vec<String> = conn
            .prepare("SELECT key FROM node_meta ORDER BY key")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            kept_keys,
            [
                "sync.claude.activity",
                "sync.claude.dir",
                "sync.claude.last_change"
            ]
        );
        let counters: Vec<String> = conn
            .prepare("SELECT name FROM counters")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(counters, ["entry_seq"]);
        // Again: nothing more.
        drop(conn);
        let conn = crate::db::open(&path).unwrap();
        assert_eq!(definitions(&conn), kept_definitions);
    }

    /// Two that open a new database at one moment both read it as at no
    /// step: the second to step finds each step made, inside its
    /// transaction, and makes none again.
    #[test]
    fn a_new_database_opened_twice_at_once_is_made_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let first = Connection::open(&path).unwrap();
        let second = Connection::open(&path).unwrap();
        assert_eq!((version(&first), version(&second)), (0, 0));
        init_db(&first).unwrap();
        // The second goes on as it would have, having read no step.
        pragmas(&second).unwrap();
        migrate_in_one(&second, BASELINE, ALPHA_19_VERSION).unwrap();
        migrate_in_one(&second, STEP_34, 34).unwrap();
        migrate_in_one(&second, &step_35(), 35).unwrap();
        migrate_in_one(&second, STEP_36, 36).unwrap();
        migrate_in_one(&second, STEP_37, 37).unwrap();
        migrate_in_one(&second, STEP_38, 38).unwrap();
        migrate_in_one(&second, STEP_39, 39).unwrap();
        assert_eq!(version(&second), SCHEMA_VERSION);
        assert_eq!(definitions(&first), definitions(&second));
    }

    /// A database from a later version, or from a Cordelia before alpha.19,
    /// is refused, by whoever opens it, with its version named, and
    /// nothing of it is changed (decision 2026-10-04 §10.1; decision
    /// 2026-11-10 (older kind), rule 6): not its version, not a row, not
    /// the way it is journalled, not a byte of its file. Before alpha.19 is
    /// any step from 1 to 32, alpha.18's 32 and alpha.8's 10 among them,
    /// and no step with something in it. A new file, and one at this
    /// schema's version or alpha.19's, is opened.
    #[test]
    fn test_a_database_from_a_later_or_an_earlier_version_is_refused_and_not_changed() {
        let dir = tempfile::tempdir().unwrap();
        let later = SCHEMA_VERSION + 1;
        for found in [later, 32, 10, 1, 0] {
            let path = dir.path().join(format!("at-{found}.db"));
            {
                let conn = Connection::open(&path).unwrap();
                match found {
                    // alpha.18's: alpha.19's schema, but for what its step
                    // 33 added, at step 32.
                    32 => init_db_as_alpha_19(&conn).unwrap(),
                    _ => conn
                        .execute_batch(
                            "PRAGMA journal_mode = DELETE;
                             CREATE TABLE of_another_version (what TEXT);
                             INSERT INTO of_another_version VALUES ('kept');",
                        )
                        .unwrap(),
                }
                conn.execute_batch("PRAGMA journal_mode = DELETE;").unwrap();
                conn.pragma_update(None, "user_version", found).unwrap();
            }
            let before = std::fs::read(&path).unwrap();

            let refused = match crate::db::open(&path) {
                Err(e) => e,
                Ok(_) => panic!("a database at step {found} was opened"),
            };
            let says = refused.to_string();
            match found {
                _ if found == later => {
                    assert!(
                        matches!(refused, StorageError::LaterVersion { found, own }
                            if found == later && own == SCHEMA_VERSION),
                        "{refused:?}"
                    );
                    assert!(
                        says.contains(&format!("schema version {later}"))
                            && says.contains(&format!("schema version {SCHEMA_VERSION} "))
                            && says.contains("nothing was changed"),
                        "{says}"
                    );
                }
                _ => {
                    assert!(
                        matches!(refused, StorageError::EarlierVersion { found: f } if f == found),
                        "{refused:?}"
                    );
                    assert!(
                        says.contains(&format!("schema step {found},"))
                            && says.contains("before 0.2.0-alpha.19")
                            && says.contains("changed nothing"),
                        "{says}"
                    );
                }
            }
            assert_eq!(std::fs::read(&path).unwrap(), before, "{found}");
            let conn = Connection::open(&path).unwrap();
            assert!(init_db(&conn).is_err(), "{found}");
            let journal: String = conn
                .pragma_query_value(None, "journal_mode", |row| row.get(0))
                .unwrap();
            assert_eq!((version(&conn), journal.as_str()), (found, "delete"));
            drop(conn);
            assert_eq!(std::fs::read(&path).unwrap(), before, "{found}");
        }

        // A new file, and one at alpha.19's step or at this schema's:
        // opened, and nothing refused.
        let new = dir.path().join("new.db");
        drop(std::fs::File::create(&new).unwrap());
        drop(crate::db::open(&new).unwrap());
        assert!(crate::db::open(&new).is_ok());
        let alpha_19 = dir.path().join("alpha-19.db");
        init_db_as_alpha_19(&Connection::open(&alpha_19).unwrap()).unwrap();
        assert_eq!(
            version(&crate::db::open(&alpha_19).unwrap()),
            SCHEMA_VERSION
        );
    }

    /// A step that does not finish changes nothing: the database is at
    /// the step before, with every table it had (decision 2026-11-10
    /// (older kind), rule 9). Here a trigger stops the step's last write,
    /// an error that is neither a full disk nor one of I/O: it goes on as
    /// it is, and is not a step that did not finish for want of room.
    #[test]
    fn a_step_that_does_not_finish_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        {
            let conn = Connection::open(&path).unwrap();
            init_db_as_alpha_19(&conn).unwrap();
            conn.execute_batch(
                "INSERT INTO node_meta (key, value) VALUES ('personal_channel_id', 'grp_x');
                 CREATE TRIGGER step_34_cannot_finish BEFORE DELETE ON node_meta
                 BEGIN SELECT RAISE(ABORT, 'stopped'); END;",
            )
            .unwrap();
        }
        let before = definitions(&Connection::open(&path).unwrap());
        let refused = match crate::db::open(&path) {
            Err(e) => e,
            Ok(_) => panic!("the step finished"),
        };
        assert!(
            matches!(&refused, StorageError::Sqlite(e) if e.to_string().contains("stopped")),
            "{refused:?}"
        );
        let conn = Connection::open(&path).unwrap();
        assert_eq!(version(&conn), ALPHA_19_VERSION);
        assert_eq!(definitions(&conn), before);
    }

    /// The steps are one: where the last does not finish, the database is as
    /// the version before left it, and not between two steps (decision
    /// 2026-12-24 (a copy before a step), rule 1). So a copy made at the next
    /// start is of that database, and that version opens it.
    #[test]
    fn where_the_last_step_does_not_finish_none_was_taken() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let conn = Connection::open(&path).unwrap();
        init_db_as_alpha_23(&conn).unwrap();
        let before = definitions(&conn);
        // What step 40 makes is there already.
        conn.execute_batch("CREATE TABLE shared_anew_offers_of_each (stopped)")
            .unwrap();
        assert!(init_db(&conn).is_err());
        assert_eq!(version(&conn), ALPHA_23_VERSION);
        conn.execute_batch("DROP TABLE shared_anew_offers_of_each")
            .unwrap();
        assert_eq!(definitions(&conn), before);
        init_db(&conn).unwrap();
        assert_eq!(version(&conn), SCHEMA_VERSION);
    }

    /// Only a full disk, or a write or read that failed, is a step that did
    /// not finish for want of room (rule 9): `SQLITE_FULL` and
    /// `SQLITE_IOERR`, with their extended codes. A busy lock, and any
    /// other error, goes on as it is.
    #[test]
    fn only_a_full_disk_or_an_io_error_is_a_step_that_did_not_finish() {
        use rusqlite::ffi;
        let sqlite = |code: i32| {
            StorageError::Sqlite(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None))
        };
        for code in [ffi::SQLITE_FULL, ffi::SQLITE_IOERR, ffi::SQLITE_IOERR_WRITE] {
            assert!(
                matches!(
                    failed(34, sqlite(code)),
                    StorageError::StepFailed { step: 34, .. }
                ),
                "{code}"
            );
        }
        let full = failed(34, sqlite(ffi::SQLITE_FULL));
        assert!(full.to_string().contains("database is full"), "{full}");
        for code in [
            ffi::SQLITE_BUSY,
            ffi::SQLITE_LOCKED,
            ffi::SQLITE_CONSTRAINT_TRIGGER,
        ] {
            assert!(
                matches!(failed(34, sqlite(code)), StorageError::Sqlite(_)),
                "{code}"
            );
        }
        assert!(matches!(
            failed(34, StorageError::Migration("x".into())),
            StorageError::Migration(_)
        ));
    }

    /// A store opened as a personal node opens it has `secure_delete` on
    /// before the schema's steps run (decision 2026-10-09 §7.1): step 34,
    /// which drops the older kind's tables, leaves nothing of what they
    /// held in the file. Opened as a relay's is, it stays in pages that
    /// are free.
    #[test]
    fn step_34_writes_zeros_where_the_store_is_opened_so() {
        let words = "an item of grebe-tamarind-cobalt";
        let dir = tempfile::tempdir().unwrap();
        let held_after_the_steps = |name: &str, secure_delete: bool| -> usize {
            let path = dir.path().join(name);
            let at_33 = Connection::open(&path).unwrap();
            init_db_as_alpha_19(&at_33).unwrap();
            at_33
                .execute_batch(
                    "INSERT INTO channels (channel_id, channel_type, mode, access, creator_id,
                                           created_at, updated_at)
                     VALUES ('c', 'group', 'batch', 'open', zeroblob(32), 't', 't');",
                )
                .unwrap();
            // More than the later steps write over the pages it leaves.
            for n in 0..200 {
                at_33
                    .execute(
                        "INSERT INTO items (item_id, channel_id, author_id, item_type,
                                            published_at, content_hash, signature,
                                            encrypted_blob, content_length)
                         VALUES ('i' || ?1, 'c', zeroblob(32), 'memory', 't', zeroblob(32),
                                 zeroblob(64), ?2, 32)",
                        rusqlite::params![n, words.as_bytes()],
                    )
                    .unwrap();
            }
            drop(at_33);

            let conn = crate::db::open_as(&path, secure_delete).unwrap();
            assert_eq!(version(&conn), SCHEMA_VERSION);
            assert!(crate::db::checkpoint_truncating(&conn).unwrap());
            let bytes = std::fs::read(&path).unwrap();
            bytes
                .windows(words.len())
                .filter(|at| *at == words.as_bytes())
                .count()
        };
        assert!(held_after_the_steps("relay.db", false) > 0);
        assert_eq!(held_after_the_steps("personal.db", true), 0);
    }

    /// The text of what alpha.19's steps made for `tables`: each table's,
    /// with its indexes' and triggers', as the baseline keeps it.
    fn made_for(tables: &[&str]) -> String {
        let conn = Connection::open_in_memory().unwrap();
        init_db_as_alpha_19(&conn).unwrap();
        let mut texts = Vec::new();
        for table in tables {
            let mut found: Vec<String> = conn
                .prepare(
                    "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND tbl_name = ?1 \
                     ORDER BY rowid",
                )
                .unwrap()
                .query_map([table], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(!found.is_empty(), "{table}");
            texts.append(&mut found);
        }
        texts.join("\n")
    }

    /// The tables of messages between the person's own agents, which
    /// alpha.19's step 19 made (decision 2026-10-09).
    const STEP_19_TABLES: [&str; 14] = [
        "message_generations",
        "message_index",
        "message_numbers",
        "message_first_held",
        "message_signers",
        "message_places",
        "message_lists",
        "message_read_here",
        "message_announced",
        "message_read_by_a_person",
        "message_sends",
        "message_kept",
        "message_kept_numbers",
        "message_kept_taken",
    ];

    /// The bounds that step 19 wrote as numbers in its SQL are those of
    /// protocol.rs (decision 2026-10-09 §2.2, §2.3): a value's length, the
    /// highest number of a message, and the highest statement. Each is
    /// written where a column takes it, and nowhere with another value.
    #[test]
    fn step_19s_bounds_are_those_of_protocol_rs() {
        use cordelia_core::protocol::{
            AGENT_MESSAGE_NUMBER_MAX, AGENT_MESSAGE_VALUE_BYTES, MAX_STATEMENT_NUMBER,
        };
        let made = made_for(&STEP_19_TABLES);
        let count = |text: &str| made.matches(text).count();
        assert_eq!(
            count(&format!("length(value) = {AGENT_MESSAGE_VALUE_BYTES})")),
            1
        );
        assert_eq!(count("length(value)"), 1);
        assert_eq!(count(&format!("number <= {AGENT_MESSAGE_NUMBER_MAX})")), 3);
        assert_eq!(count(&format!("highest <= {AGENT_MESSAGE_NUMBER_MAX})")), 1);
        assert_eq!(count(&AGENT_MESSAGE_NUMBER_MAX.to_string()), 4);
        assert_eq!(count(&format!("statement <= {MAX_STATEMENT_NUMBER})")), 1);
        assert_eq!(count("statement <="), 1);
        assert_eq!(count("counted_from <= highest"), 1);
    }

    /// The bounds that step 27 wrote as numbers in its SQL are those of
    /// protocol.rs (decision 2026-10-10 §3.4): a list's value at every
    /// bound and an empty list, a revision's most, and the last statement.
    /// A list's bound came down with its labels, from 64 to 48 (decision
    /// 2026-12-16 (post-quantum seals), rule 15), and the baseline is never
    /// edited: its bound, alpha.19's, holds every list at the bound of now.
    #[test]
    fn the_bounds_of_step_27_are_those_of_protocol_rs() {
        use cordelia_core::protocol::{MAX_REV, MAX_STATEMENT_NUMBER, SHARED_LIST_MAX_VALUE_BYTES};
        let made = made_for(&["shared_lists", "shared_list_taken"]);
        let count = |text: &str| made.matches(text).count();
        const ALPHA_19S: usize = 41_333;
        assert_eq!(count(&format!("length(list) <= {ALPHA_19S})")), 1);
        assert_eq!(count(&ALPHA_19S.to_string()), 1);
        const { assert!(SHARED_LIST_MAX_VALUE_BYTES <= ALPHA_19S) };
        assert_eq!(SHARED_LIST_MAX_VALUE_BYTES, ALPHA_19S - 16 * 210);
        // An empty list: its form and four counts of nothing.
        assert_eq!(count("length(list) >= 5 "), 1);
        assert_eq!(count(&format!("rev <= {MAX_REV})")), 1);
        assert_eq!(count(&format!("generation <= {MAX_STATEMENT_NUMBER})")), 1);
    }

    /// The bounds that step 28 wrote as numbers in its SQL are those of
    /// protocol.rs (decision 2026-10-10 §2.1, §2.3, §6.3): a card of one
    /// relay and of two, a name at its longest, a revision kept below the
    /// half of band 0, and a message's highest number.
    #[test]
    fn step_28s_bounds_are_those_of_protocol_rs() {
        use cordelia_core::protocol::{
            AGENT_MESSAGE_NAME_MAX_BYTES, AGENT_MESSAGE_NUMBER_MAX, REV_BAND_HALF,
            SHARED_MAX_RELAYS, SHARED_SEED_BYTES,
        };
        let made = made_for(&[
            "shared_channels",
            "shared_keys",
            "shared_unopened",
            "shared_labelled",
            "shared_index",
            "shared_numbers",
            "shared_first_held",
            "shared_signers",
            "shared_places",
        ]);
        let count = |text: &str| made.matches(text).count();
        let card = |relays: usize| SHARED_SEED_BYTES + 1 + 32 * relays;
        assert_eq!(SHARED_MAX_RELAYS, 2);
        assert_eq!(
            count(&format!("length(card) IN ({}, {}))", card(1), card(2))),
            1
        );
        assert_eq!(
            count(&format!(
                "length(CAST(name AS BLOB)) <= {AGENT_MESSAGE_NAME_MAX_BYTES})"
            )),
            1
        );
        assert_eq!(count(&format!("_rev < {REV_BAND_HALF}))")), 2);
        assert_eq!(count(&REV_BAND_HALF.to_string()), 2);
        assert_eq!(count(&format!("number <= {AGENT_MESSAGE_NUMBER_MAX})")), 2);
        assert_eq!(count(&format!("highest <= {AGENT_MESSAGE_NUMBER_MAX})")), 1);
    }

    /// The bound that step 29 wrote as a number in its SQL is that of
    /// protocol.rs: a revision of a shared channel is below the half of
    /// band 0.
    #[test]
    fn the_bounds_of_step_29_are_those_of_protocol_rs() {
        use cordelia_core::protocol::REV_BAND_HALF;
        let made = made_for(&[
            "shared_relay_places",
            "shared_relay_sent",
            "shared_take_out_channels",
            "shared_take_out_keys",
        ]);
        let count = |text: &str| made.matches(text).count();
        assert_eq!(count(&format!("rev < {REV_BAND_HALF})")), 1);
        assert_eq!(count(&REV_BAND_HALF.to_string()), 1);
    }

    /// Each column of step 19 takes only its type and its bound (decision
    /// 2026-10-09 §9.2): a channel's ID, a signer, a key, a mark, an ID, a
    /// thread, an answer, a relay and a value are blobs of their length,
    /// and a text of that length is refused; every count, number and time
    /// is an integer, and a real or a text is refused; a statement's
    /// number is at most the highest statement; `counted_from` is at most
    /// `highest`; and a flag is 0 or 1 as an integer. Each refused value
    /// is taken in its place where it is of its type.
    #[test]
    fn step_19s_columns_take_only_their_type_and_their_bound() {
        let conn = Connection::open_in_memory().unwrap();
        init_db(&conn).unwrap();
        let id = "X'01010101010101010101010101010101'";
        conn.execute_batch(&format!(
            "INSERT INTO message_generations (id, channel, statement, first_held)
                 VALUES (1, zeroblob(32), 1, 8);
             INSERT INTO message_index (id, signer, label, generation, to_kind, to_name,
                                        from_name, sent, subject, thread, answers, asks,
                                        link, body, first_held, placed_at)
                 VALUES ({id}, zeroblob(32), 'laptop', 1, 1, 'notes', '~', 9, 'a',
                         zeroblob(16), zeroblob(16), 0, NULL, 'a', 9, NULL);
             INSERT INTO message_kept (id, generation, value, sent, kept_at)
                 VALUES ({id}, 1, zeroblob(1936), 9, 9);"
        ))
        .unwrap();
        let text = |bytes: usize| format!("'{}'", "a".repeat(bytes));
        let other = "X'03030303030303030303030303030303'";
        let index = |at: usize, value: &str| -> String {
            let mut values = [
                other.to_string(),
                "zeroblob(32)".into(),
                "'laptop'".into(),
                "1".into(),
                "1".into(),
                "'notes'".into(),
                "'~'".into(),
                "9".into(),
                "'a'".into(),
                "zeroblob(16)".into(),
                "zeroblob(16)".into(),
                "0".into(),
                "NULL".into(),
                "'a'".into(),
                "9".into(),
                "NULL".into(),
            ];
            values[at] = value.to_string();
            format!(
                "INSERT INTO message_index (id, signer, label, generation, to_kind, to_name,
                                            from_name, sent, subject, thread, answers, asks,
                                            link, body, first_held, placed_at)
                 VALUES ({})",
                values.join(", ")
            )
        };
        // Each: what is refused, and the same row with a value of its type
        // and bound, which is taken and then taken out again.
        let cases: Vec<(String, String, &str)> = vec![
            (
                format!(
                    "INSERT INTO message_generations (channel, statement, first_held)
                     VALUES ({}, 1, 9)",
                    text(32)
                ),
                format!(
                    "INSERT INTO message_generations (channel, statement, first_held)
                     VALUES (X'{}', 1, 9)",
                    "05".repeat(32)
                ),
                "DELETE FROM message_generations WHERE id <> 1",
            ),
            (
                format!(
                    "INSERT INTO message_generations (channel, statement, first_held)
                     VALUES (X'{}', 257, 9)",
                    "05".repeat(32)
                ),
                format!(
                    "INSERT INTO message_generations (channel, statement, first_held)
                     VALUES (X'{}', 256, 9)",
                    "05".repeat(32)
                ),
                "DELETE FROM message_generations WHERE id <> 1",
            ),
            (
                format!(
                    "INSERT INTO message_generations (channel, statement, first_held)
                     VALUES (X'{}', 1.5, 9)",
                    "05".repeat(32)
                ),
                format!(
                    "INSERT INTO message_generations (channel, statement, first_held)
                     VALUES (X'{}', 2, 9)",
                    "05".repeat(32)
                ),
                "DELETE FROM message_generations WHERE id <> 1",
            ),
            (
                format!(
                    "INSERT INTO message_generations (channel, statement, first_held)
                     VALUES (X'{}', 1, 'soon')",
                    "05".repeat(32)
                ),
                format!(
                    "INSERT INTO message_generations (channel, statement, first_held)
                     VALUES (X'{}', 1, 10)",
                    "05".repeat(32)
                ),
                "DELETE FROM message_generations WHERE id <> 1",
            ),
            (
                index(0, &text(16)),
                index(0, other),
                "DELETE FROM message_index WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                index(1, &text(32)),
                index(1, "zeroblob(32)"),
                "DELETE FROM message_index WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                index(9, &text(16)),
                index(9, "zeroblob(16)"),
                "DELETE FROM message_index WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                index(10, &text(16)),
                index(10, "zeroblob(16)"),
                "DELETE FROM message_index WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                index(7, "9.5"),
                index(7, "10"),
                "DELETE FROM message_index WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                index(11, "'1'||'x'"),
                index(11, "1"),
                "DELETE FROM message_index WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                index(11, "0.5"),
                index(11, "1"),
                "DELETE FROM message_index WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                index(14, "'then'"),
                index(14, "9"),
                "DELETE FROM message_index WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                index(15, "10.5"),
                index(15, "10"),
                "DELETE FROM message_index WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                index(3, "'1'||'x'"),
                index(3, "1"),
                "DELETE FROM message_index WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                format!(
                    "INSERT INTO message_numbers (signer, generation, number, id)
                     VALUES (zeroblob(32), 1, 2.5, {id})"
                ),
                format!(
                    "INSERT INTO message_numbers (signer, generation, number, id)
                     VALUES (zeroblob(32), 1, 2, {id})"
                ),
                "DELETE FROM message_numbers",
            ),
            (
                format!(
                    "INSERT INTO message_numbers (signer, generation, number, id)
                     VALUES ({}, 1, 2, {id})",
                    text(32)
                ),
                format!(
                    "INSERT INTO message_numbers (signer, generation, number, id)
                     VALUES (zeroblob(32), 1, 2, {id})"
                ),
                "DELETE FROM message_numbers",
            ),
            (
                format!(
                    "INSERT INTO message_first_held (signer, generation, number, id, sent,
                                                     first_held)
                     VALUES (zeroblob(32), 1, 2, {}, 9, 9)",
                    text(16)
                ),
                format!(
                    "INSERT INTO message_first_held (signer, generation, number, id, sent,
                                                     first_held)
                     VALUES (zeroblob(32), 1, 2, {id}, 9, 9)"
                ),
                "DELETE FROM message_first_held",
            ),
            (
                format!(
                    "INSERT INTO message_first_held (signer, generation, number, id, sent,
                                                     first_held)
                     VALUES (zeroblob(32), 1, 2, {id}, 9.5, 9)"
                ),
                format!(
                    "INSERT INTO message_first_held (signer, generation, number, id, sent,
                                                     first_held)
                     VALUES (zeroblob(32), 1, 2, {id}, 9, 9)"
                ),
                "DELETE FROM message_first_held",
            ),
            (
                format!(
                    "INSERT INTO message_first_held (signer, generation, number, id, sent,
                                                     first_held)
                     VALUES ({}, 1, 2, {id}, 9, 9)",
                    text(32)
                ),
                format!(
                    "INSERT INTO message_first_held (signer, generation, number, id, sent,
                                                     first_held)
                     VALUES (zeroblob(32), 1, 2, {id}, 9, 9)"
                ),
                "DELETE FROM message_first_held",
            ),
            (
                format!(
                    "INSERT INTO message_first_held (signer, generation, number, id, sent,
                                                     first_held)
                     VALUES (zeroblob(32), 1, 2.5, {id}, 9, 9)"
                ),
                format!(
                    "INSERT INTO message_first_held (signer, generation, number, id, sent,
                                                     first_held)
                     VALUES (zeroblob(32), 1, 2, {id}, 9, 9)"
                ),
                "DELETE FROM message_first_held",
            ),
            (
                format!(
                    "INSERT INTO message_first_held (signer, generation, number, id, sent,
                                                     first_held)
                     VALUES (zeroblob(32), 1, 2, {id}, 9, 'then')"
                ),
                format!(
                    "INSERT INTO message_first_held (signer, generation, number, id, sent,
                                                     first_held)
                     VALUES (zeroblob(32), 1, 2, {id}, 9, 9)"
                ),
                "DELETE FROM message_first_held",
            ),
            (
                format!(
                    "INSERT INTO message_signers (signer, generation, highest)
                     VALUES ({}, 1, 5)",
                    text(32)
                ),
                "INSERT INTO message_signers (signer, generation, highest)
                 VALUES (zeroblob(32), 1, 5)"
                    .into(),
                "DELETE FROM message_signers",
            ),
            (
                "INSERT INTO message_signers (signer, generation, highest, counted_from)
                 VALUES (zeroblob(32), 1, 5, 4.5)"
                    .into(),
                "INSERT INTO message_signers (signer, generation, highest, counted_from)
                 VALUES (zeroblob(32), 1, 5, 4)"
                    .into(),
                "DELETE FROM message_signers",
            ),
            (
                "INSERT INTO message_signers (signer, generation, highest, counted_from)
                 VALUES (zeroblob(32), 1, 5, 6)"
                    .into(),
                "INSERT INTO message_signers (signer, generation, highest, counted_from)
                 VALUES (zeroblob(32), 1, 5, 5)"
                    .into(),
                "DELETE FROM message_signers",
            ),
            (
                "INSERT INTO message_signers (signer, generation, highest)
                 VALUES (zeroblob(32), 1, 5.5)"
                    .into(),
                "INSERT INTO message_signers (signer, generation, highest)
                 VALUES (zeroblob(32), 1, 5)"
                    .into(),
                "DELETE FROM message_signers",
            ),
            (
                "INSERT INTO message_signers (signer, generation, highest, overwritten)
                 VALUES (zeroblob(32), 1, 5, 'many')"
                    .into(),
                "INSERT INTO message_signers (signer, generation, highest, overwritten)
                 VALUES (zeroblob(32), 1, 5, 7)"
                    .into(),
                "DELETE FROM message_signers",
            ),
            (
                "INSERT INTO message_signers (signer, generation, highest, not_messages)
                 VALUES (zeroblob(32), 1, 5, 0.5)"
                    .into(),
                "INSERT INTO message_signers (signer, generation, highest, not_messages)
                 VALUES (zeroblob(32), 1, 5, 1)"
                    .into(),
                "DELETE FROM message_signers",
            ),
            (
                format!(
                    "INSERT INTO message_places (signer, generation, placed_at)
                     VALUES ({}, 1, 10)",
                    text(32)
                ),
                "INSERT INTO message_places (signer, generation, placed_at)
                 VALUES (zeroblob(32), 1, 10)"
                    .into(),
                "DELETE FROM message_places",
            ),
            (
                "INSERT INTO message_places (signer, generation, placed_at)
                 VALUES (zeroblob(32), 1, 10.5)"
                    .into(),
                "INSERT INTO message_places (signer, generation, placed_at)
                 VALUES (zeroblob(32), 1, 10)"
                    .into(),
                "DELETE FROM message_places",
            ),
            (
                format!(
                    "INSERT INTO message_lists (key, mark) VALUES ({}, zeroblob(16))",
                    text(32)
                ),
                "INSERT INTO message_lists (key, mark) VALUES (zeroblob(32), zeroblob(16))".into(),
                "DELETE FROM message_lists",
            ),
            (
                format!(
                    "INSERT INTO message_lists (key, mark) VALUES (zeroblob(32), {})",
                    text(16)
                ),
                "INSERT INTO message_lists (key, mark) VALUES (zeroblob(32), zeroblob(16))".into(),
                "DELETE FROM message_lists",
            ),
            (
                format!(
                    "INSERT INTO message_read_here (mark, seq, made_at, merged_at)
                     VALUES ({}, 1, 8, 9)",
                    text(16)
                ),
                "INSERT INTO message_read_here (mark, seq, made_at, merged_at)
                 VALUES (zeroblob(16), 1, 8, 9)"
                    .into(),
                "DELETE FROM message_read_here",
            ),
            (
                "INSERT INTO message_read_here (mark, seq, made_at, merged_at)
                 VALUES (zeroblob(16), 1.5, 8, 9)"
                    .into(),
                "INSERT INTO message_read_here (mark, seq, made_at, merged_at)
                 VALUES (zeroblob(16), 1, 8, 9)"
                    .into(),
                "DELETE FROM message_read_here",
            ),
            (
                "INSERT INTO message_read_here (mark, seq, made_at, merged_at)
                 VALUES (zeroblob(16), 1, 8, 'then')"
                    .into(),
                "INSERT INTO message_read_here (mark, seq, made_at, merged_at)
                 VALUES (zeroblob(16), 1, 8, 9)"
                    .into(),
                "DELETE FROM message_read_here",
            ),
            (
                "INSERT INTO message_read_here (mark, seq, made_at, merged_at)
                 VALUES (zeroblob(16), 1, 8.5, 9)"
                    .into(),
                "INSERT INTO message_read_here (mark, seq, made_at, merged_at)
                 VALUES (zeroblob(16), 1, 8, 9)"
                    .into(),
                "DELETE FROM message_read_here",
            ),
            (
                "INSERT INTO message_sends (sent_at, name, to_all) VALUES (9, 'notes', 0.5)".into(),
                "INSERT INTO message_sends (sent_at, name, to_all) VALUES (9, 'notes', 0)".into(),
                "DELETE FROM message_sends",
            ),
            (
                "INSERT INTO message_sends (sent_at, name, to_all) VALUES ('now', 'notes', 0)"
                    .into(),
                "INSERT INTO message_sends (sent_at, name, to_all) VALUES (9, 'notes', 0)".into(),
                "DELETE FROM message_sends",
            ),
            (
                format!(
                    "INSERT INTO message_kept (id, generation, value, sent, kept_at)
                     VALUES ({other}, 1, {}, 9, 9)",
                    text(1936)
                ),
                format!(
                    "INSERT INTO message_kept (id, generation, value, sent, kept_at)
                     VALUES ({other}, 1, zeroblob(1936), 9, 9)"
                ),
                "DELETE FROM message_kept WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                format!(
                    "INSERT INTO message_kept (id, generation, value, sent, kept_at)
                     VALUES ({}, 1, zeroblob(1936), 9, 9)",
                    text(16)
                ),
                format!(
                    "INSERT INTO message_kept (id, generation, value, sent, kept_at)
                     VALUES ({other}, 1, zeroblob(1936), 9, 9)"
                ),
                "DELETE FROM message_kept WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                format!(
                    "INSERT INTO message_kept (id, generation, value, sent, kept_at)
                     VALUES ({other}, 1, zeroblob(1936), 9.5, 9)"
                ),
                format!(
                    "INSERT INTO message_kept (id, generation, value, sent, kept_at)
                     VALUES ({other}, 1, zeroblob(1936), 9, 9)"
                ),
                "DELETE FROM message_kept WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                format!(
                    "INSERT INTO message_kept (id, generation, value, sent, kept_at)
                     VALUES ({other}, 1, zeroblob(1936), 9, 'then')"
                ),
                format!(
                    "INSERT INTO message_kept (id, generation, value, sent, kept_at)
                     VALUES ({other}, 1, zeroblob(1936), 9, 9)"
                ),
                "DELETE FROM message_kept WHERE id <> X'01010101010101010101010101010101'",
            ),
            (
                format!("INSERT INTO message_kept_numbers (id, number) VALUES ({id}, 2.5)"),
                format!("INSERT INTO message_kept_numbers (id, number) VALUES ({id}, 2)"),
                "DELETE FROM message_kept_numbers",
            ),
            (
                format!("INSERT INTO message_kept_numbers (id, number) VALUES ({id}, '2'||'x')"),
                format!("INSERT INTO message_kept_numbers (id, number) VALUES ({id}, 2)"),
                "DELETE FROM message_kept_numbers",
            ),
            (
                format!(
                    "INSERT INTO message_kept_taken (id, relay) VALUES ({id}, {})",
                    text(32)
                ),
                format!("INSERT INTO message_kept_taken (id, relay) VALUES ({id}, zeroblob(32))"),
                "DELETE FROM message_kept_taken",
            ),
            (
                "UPDATE message_index SET not_every_relay = 0.5".into(),
                "UPDATE message_index SET not_every_relay = 1".into(),
                "UPDATE message_index SET not_every_relay = 0",
            ),
        ];
        for (refused, taken, undo) in cases {
            assert!(conn.execute(&refused, []).is_err(), "{refused}");
            assert_eq!(conn.execute(&taken, []), Ok(1), "{taken}");
            conn.execute_batch(undo).unwrap();
        }
    }

    /// The table takes no row that cannot be a channel a relay holds: an
    /// ID of another length, a second row for one channel, a channel that
    /// holds less than nothing, and a holding with no mark, with a mark
    /// of another length, or with the mark of no holding.
    #[test]
    fn test_the_table_of_a_relays_channels_refuses_a_row_that_is_no_channel() {
        let conn = Connection::open_in_memory().unwrap();
        init_db(&conn).unwrap();
        let marked = |channel: &[u8], bytes: i64, mark: &[u8]| {
            conn.execute(
                "INSERT INTO relay_channels (channel_id, held_since, used_at, bytes, mark)
                 VALUES (?1, 7, 8, ?2, ?3)",
                rusqlite::params![channel, bytes, mark],
            )
        };
        let insert = |channel: &[u8], bytes: i64| marked(channel, bytes, &[9u8; 8]);
        assert!(insert(&[1u8; 31], 0).is_err());
        assert!(insert(&[1u8; 33], 0).is_err());
        assert!(insert(&[1u8; 32], -1).is_err());
        assert_eq!(insert(&[1u8; 32], 0), Ok(1));
        assert!(insert(&[1u8; 32], 0).is_err());
        assert_eq!(insert(&[2u8; 32], 1280), Ok(1));

        // The mark of a holding: 8 bytes, and not all zeros.
        for mark in [&[9u8; 7][..], &[9u8; 9], &[9u8; 32], &[], &[0u8; 8]] {
            assert!(marked(&[3u8; 32], 0, mark).is_err(), "{mark:?}");
        }
        assert!(
            conn.execute(
                "INSERT INTO relay_channels (channel_id, held_since, used_at, bytes)
                 VALUES (?1, 7, 8, 0)",
                [&[3u8; 32][..]],
            )
            .is_err(),
            "a holding with no mark was taken"
        );
        assert_eq!(marked(&[3u8; 32], 0, &[0, 0, 0, 0, 0, 0, 0, 1]), Ok(1));
        // Two holdings may have one mark: it is told apart by its channel.
        assert_eq!(marked(&[4u8; 32], 0, &[9u8; 8]), Ok(1));
    }
}
