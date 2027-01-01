# Data Formats Specification

**Status**: Draft
**Author**: Russell Wing, Claude (Opus 4.6)
**Date**: 2026-03-12
**Scope**: Phase 1 (Encrypted Pub/Sub MVP)
**Implements**: Storage layer for WP2, WP3, WP4, WP8
**Depends on**: specs/ecies-envelope-encryption.md, specs/channels-api.md, [specs/channel-naming.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/specs/channel-naming.md), [specs/search-indexing.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/search-indexing.md), specs/identity.md

> **v1 status.** **The schema is one baseline and the steps after it**
> ([decision record of 2026-11-10 (older kind)](../decisions/2026-11-10-removing-the-older-kind.md),
> rule 5; `crates/cordelia-storage/src/schema.rs`). Its version is 44.
>
> - **The baseline is alpha.19's schema, exactly,** at step 33
>   (`crates/cordelia-storage/src/baseline.sql`, made from alpha.19's own
>   `cordelia init` with sqlite3, and never edited: a change is a step). It
>   is what alpha.19's 33 steps left, as `sqlite_master` holds it, with the
>   rows those steps put in an empty database (`counters`,
>   `person_clear_mark`).
> - **Step 34 drops the older kind of channel** (a random ID, a ring of
>   keys, a list of members): the tables of §3 and the rest that only it
>   read (rules 1 and 5; below, and §5.2).
> - **Step 35 keeps the ML-KEM keys of other devices** (`kem_keys`), an
>   offer's hybrid seal and a hand-over's parts, and **step 36 notes each
>   shared channel held**, or past a bound, when this version takes a
>   database over
>   (`shared_switch_owed`): each is reset once after the switch (the
>   [decision record of 2026-12-16 (post-quantum seals)](../decisions/2026-12-16-post-quantum-seals.md),
>   rules 7, 13 and 16).
> - **Step 37 keeps the own channel of each repository followed**
>   (`shared_follows.channel`), the only one this device hands over or takes
>   for its list, and the person's devices whose moves took the follow there
>   since their yes (`shared_follows.moved_by`: their keys, 32 bytes each,
>   one after another), since it ends once one of them no longer counts. A
>   follow kept from before takes the channel held under its
>   repository's `owner/name`, where one follow and one channel have that
>   name, and otherwise none (the
>   [decision record of 2026-11-06 (joining)](../decisions/2026-11-06-joining-by-pull-request.md),
>   rule 2.8).
> - **Step 38 keeps what a device's sweep of old deletes took**
>   (`swept_revisions`): for each author whose delete went, the slot, the
>   author and the revision. The store takes no entry of that author in that
>   slot below it. The rows go with the secret of their generation (the
>   [decision record of 2026-10-04](../decisions/2026-10-04-a-persons-devices.md),
>   section 2.3, "What a sweep keeps").
> - **Step 39 adds `from_start_at` to `at_relays`:** when the device last
>   began to read a channel of its own at a relay from its start, in seconds.
>   A week after it, the device does so again (decision 2026-10-04 §16). Each
>   row kept from before is given a moment in the week before the step, at
>   random, so that not every device reads everything again at the update.
> - **Step 40 keeps each offer that a device read in a shared channel**
>   (`shared_anew_offers`): one row for each channel, maker and new channel,
>   as it was read first, so that nothing the maker writes later changes it.
>   It drops the revision, and has one column for the seal. Each channel held
>   in which an entry was never opened, was refused for room or was let go is
>   read again from its start (the
>   [decision record of 2026-10-24 (removal)](../decisions/2026-10-24-removal-fails-safe.md),
>   rule 26).
> - **Step 41 keeps the names of this device's secrets** (`secrets`): each
>   name with the bytes of its entry (one form byte, then the vault, mount,
>   path and field, each ending in a newline), when it was added and last ran
>   here, and whether its value was too short to be looked for in a
>   program's output. It holds no value (the
>   [decision record of 2026-12-22](../decisions/2026-12-22-secrets.md),
>   rule 1 and section 10).
> - **Step 42 keeps what the leak check knows a value by** (`secret_rows`):
>   whose value it is, its length, 16 bits of a keyed hash of its last 8
>   bytes, a slow hash of all of it, and when it last ran here. The table
>   refuses a row of a value under 24 bytes. `secret_refused` has each memory
>   file that the check stops, with whose value it holds. `secret_cleared` has
>   each file and row that a person let go (the same record, rule 7). Of a value
>   that Cordelia keeps itself no row and no hash is in any of the three
>   (decision 2026-12-22 (native lock), rule 5): a file that one stops has the
>   secret's name alone.
> - **Step 43 keeps what this device last ran or added under each secret's
>   name** (`secrets_here`): the bytes of the entry then (one byte 0 where a
>   person set a value there that Cordelia keeps itself, or said yes to one),
>   when it last ran
>   here and whether its value was short, both of which leave `secrets`; and
>   the entry that the name stands for since, with the key it was first seen
>   under, whether that key brought it along at a change, and when. The names
>   themselves are entries of a channel of the
>   person's own, `:secrets`. `secrets` has only those that are in no channel
>   (the same record, rule 8).
> - **Step 44 keeps what each of the person's devices used at a vault**
>   (`secret_devices`), as this one first saw it, for when that one is removed:
>   the accessor of each login with when it ends, each name that ran there, and
>   each name that a recovery did not copy in. A row with no device is of this
>   device's own logins. `secret_places` has each place that a name was seen to
>   stand for, with the key that signed it and the keys that it came through, 16
>   bytes of each. `secret_reminders` has each device that the person removed on
>   this one, where it knew of any secret: whether a recovery took its word, and
>   when they said that all is done. No token and no value is in any of them
>   (the same record, rule 9).
> - **A new database** runs the baseline, in one transaction that reads the
>   version again, and then every step after it. **A database at step 33**,
>   as alpha.19 left it, or at a later one, runs the steps after its own.
>   **Any other is refused** (rules 4 and 6; §5.2).
> - **A channel from its secret** (the
>   [decision record of 2026-10-04](../decisions/2026-10-04-a-persons-devices.md))
>   is the one kind of channel: its tables are in §9 to §11.
>
> The 33 steps are gone from the code. What each one added is below, as the
> baseline holds it; what each table holds is said in full where alpha.19
> made them, in [`schema.rs` at c3cc5756](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/crates/cordelia-storage/src/schema.rs).
>
> Steps 4 to 10, per the
> [decision record of 2026-09-30](../decisions/2026-09-30-agent-memory-sync.md):
>
> - **v4:** `channels` admits type `inbox` and gains `epoch` and
>   `epoch_author`; new tables `trusted_keys`, `invites` and `node_meta`.
>   Step 34 drops all of these but `node_meta`.
> - **v5:** `items` gains `seq` (arrival order), `slot`, `rev` and
>   `relayed_at` (the outbox), with a `counters` table. Step 34 drops
>   `items` and its counters; `counters` stays.
> - **v6:** `sync_files`, the adapter's record of each file it has synced.
> - **v7:** `peer_sightings`, a relay's keyed-hash record for usage counts.
> - **v8:** `state_offers`, the newest channel state sent to each member of
>   each channel, kept until the member is seen to hold it (decision §4.1).
>   Step 34 drops it.
> - **v9:** `sync_files` gains `author`: the key that signed the entry a
>   folder agreed (32 bytes), or `NULL` in a row that does not say (decision
>   §4.5; decision 2026-10-04 §16).
> - **v10:** `index_lines`, the adapter's record of each memory that this
>   device deleted with its line in the index (decision §4.5): for a memory
>   folder, a channel and a file, the line that was taken out and when, when
>   the file's delete was published, whether both were within an hour (the
>   record is then whole), and how many times the line has been put back.
>   Times are seconds, in UTC. It holds index lines as text, where the rest
>   of the database holds names and hashes of memory.
>
> Steps 11 to 18, per the decision record of 2026-10-04 (each is set out in
> §10):
>
> - **v11:** `entries`, the entries of channels from their secrets, and the
>   counter `entry_seq`.
> - **v12:** what a device holds of its person: `person`, `person_secrets`,
>   `person_change_entries`, `person_additions`, `person_names`.
> - **v13:** `relay_channels`, the channels a relay holds; `entries` gains
>   `channel_place`; `person_hand_overs`; and the counters `item_count` and
>   `item_bytes`, kept by three triggers on `items`, which step 34 drops
>   with `items`.
> - **v14:** `at_relays` and `person_carried`: where a device stands at each
>   relay in each channel of its own.
> - **v15:** `person_typed_keys`, `person_left_out`, `person_cleared`: what a
>   person did at a terminal, and what the device has still to tell them.
> - **v16:** `at_relays_refused`: what a relay refused for room, kept to be
>   sent again.
> - **v17:** `sync_files` gains `chain`; `person_names_before`.
> - **v18:** `person_typed_keys` gains `stood`; `person_left_out` gains
>   `cleared_at`; `person_left`.
>
> Step 19, per the decision record of 2026-10-09 (set out in §10.7):
>
> - **v19:** the tables of messages between the person's own agents:
>   `message_generations` (a generation is the messages channel, not its
>   statement's number), `message_index`, `message_numbers`,
>   `message_first_held`, `message_signers`, `message_places`,
>   `message_lists`, `message_read_here`, `message_announced`,
>   `message_read_by_a_person`, `message_sends`, `message_kept`,
>   `message_kept_numbers` and `message_kept_taken`. It changes no older
>   row.
>
> Step 21, per the decision record of 2026-10-24 (removal) (set out in
> §10.3):
>
> - **v21:** what a device knows of removals: `person_removed_keys`,
>   `person_holders` and `person_holders_past`; and `person_clear_mark`,
>   with the triggers `person_clear_on_*` that make its mark anew at every
>   write of what says whether the change followed is clear. It fills none
>   of the first three, writes the mark's one row, and changes no older
>   row. **A limit of the step:** a record of an addition that the bound of
>   256 records not counted dropped before it is no holder, since its key
>   was kept nowhere apart and the step has nothing to fill the holders
>   from. Only what a device sees from the step on is kept apart.
>
> Step 22, per the same record (set out in §10.3):
>
> - **v22:** `person_change_entries` made again, to keep the change a device
>   follows and up to seven heads set aside, each with when it was set
>   aside; every row carried, the latest as the change followed and the one
>   made apart as a head set aside at the step's time. `person_change_times`,
>   empty: the time of each change a device applies or keeps. And
>   `person.judge_kept` in `node_meta` on a device that follows a phrase: at
>   the next start that is not held up, the node notes the time of each
>   entry it kept, and a device in a fork judges the one it kept apart by
>   rule 8; the mark goes with the judging (rule 12).
>
> Step 23, per the same record (set out in §10.1 and §10.2):
>
> - **v23:** a relay keeps every head. `entries` made again, with a column
>   `head` in its key: empty for the row kept by the store's rule (every
>   row a device keeps, and every row at the step), and the entry's ID for
>   a head that a relay keeps beside it by its lineage. Every row carried
>   with its places. `relay_head_rooms`, empty: each author's slot whose
>   room for a second head a relay counts.
>
> Step 24, per the same record (set out in §10.3 and §10.6):
>
> - **v24:** what a device took before it knew of a removal (decision
>   2026-10-24 (removal), rules 2, 6 and 7). `person_change_times_lists`:
>   beside the time of each change noted, the keys its statement lists as
>   removed, its chain and its devices, from which each removed key's cut
>   time is worked out. `person_removed_keys_by`: for a key that rule 6
>   removed, the removed key whose record added it. `person_removed_keys_spared`:
>   a key that the person said, at a recovery made on this device, is a
>   device they still have, which rule 6 does not remove. `file_arrivals_stored`,
>   `file_arrivals` and `file_arrivals_dropped`: the arrivals of each file,
>   by channel and slot, kept across carries. `file_put_back`, beside
>   `sync_files`: a folder's file that a carry left out, which the next
>   cycle takes back. `file_line_from`, beside `index_lines`: the keys that
>   signed the version a line was removed from. All empty at the step,
>   which changes no older table or row.
>
> - **v26:** what a cut touched (the review of the fixes of the removal
>   build, its H1 and M2). `file_cut (folder, file)`: a file of a folder
>   that a carry cut (rule 7), whether or not the carry changed
>   what the folder holds; kept for as long as the database is.
>   `file_cut_written (folder, file, sha256, at)`: each text (SHA-256 in
>   hex) the device published itself of such a file after its latest cut,
>   with when by its clock; a row older than 30 days goes, and a cut of the
>   file again clears them. `cordelia restore` puts back no version of a
>   file cut but one of these texts. It was step 28 while rule 27 of that
>   record was built; steps 26 and 27 held that rule's columns and tables,
>   and went with it, unreleased. A database of such a build, at step 26,
>   27 or 28, is refused, as is every database before step 33 (§5.2).
>
> Steps 27 to 32, per the decision record of 2026-10-10 (a shared channel
> for messages, section 14):
>
> - **v27:** the person's lists of shared channels: `shared_lists` (the
>   list this device last wrote, with its revision) and
>   `shared_list_taken` (when this device first took each act).
> - **v28:** the shared channels a device holds: `shared_channels`,
>   `shared_keys` (the table of keys of each, with its room),
>   `shared_unopened`, `shared_labelled`, and the index of shared messages
>   (`shared_index`, `shared_numbers`, `shared_first_held`,
>   `shared_signers`, `shared_places`).
> - **v29:** what the shared pass keeps: `shared_relay_places`,
>   `shared_relay_sent`, and the take-outs begun and not ended
>   (`shared_take_out_channels`, `shared_take_out_keys`).
> - **v30:** making, sharing and taking: `shared_typed_keys`,
>   `shared_shares`, `shared_share_sent`.
> - **v31:** subscribing and messages: the tables `shared_msg_*`.
> - **v32:** channels made anew: `shared_anew_offers`, `shared_anew_made`,
>   `shared_anew_not_clean`.
>
> Each is empty at its step, and changes no older row. The shared channels'
> build numbered them 21 to 26 before the removal build's steps came first;
> no release made a database of that numbering, and one that a build of it
> made is refused, as is every database before step 33 (§5.2).
>
> Step 33, per the decision record of 2026-11-06 (joining a repository's
> shared channel by pull request):
>
> - **v33:** the repositories a device follows: `shared_follows` (each by
>   its identity, `host/owner/name`, with the clone's remote and path, the
>   last commit read, the last list read, and where the node's next turn
>   of hand-overs starts), `shared_follow_typed` (the node's own typings
>   of listed keys, apart from the person's) and `shared_follow_notices`
>   (a key new on the list and a changed channel line until `cordelia
>   shared seen`, and a key the list dropped until it leaves the channel). Columns are added
>   to `shared_shares` (`by_node`: the node made the share) and to
>   `shared_anew_made` (`left_out`, `line`, `cut` and `named_at`: what a
>   making anew left out, the channel line it printed, and when a list
>   first named the new channel). The tables are empty at the step, and
>   each new column is empty or 0; no older row changes otherwise. A relay
>   keeps nothing in them.
>
> Step 34, per the decision record of 2026-11-10 (older kind), rule 5:
>
> - **v34:** the older kind of channel goes. Its tables are dropped,
>   children first and `channels` last, as they refer to it with foreign
>   keys on: `channel_members`, `channel_keys`, `dm_peers`, `items`,
>   `search_content`, `search_fts` (the search index, with its FTS5
>   tables), `invites`, `state_offers`, `trusted_keys`, `channels`. Each
>   table's triggers and indexes go with it: among them the `items_counted_*`
>   triggers, and the guard `moved_on_takes_no_channel` that an earlier
>   version's first start set on `channels`. The `counters` rows `item_seq`,
>   `item_count` and `item_bytes` are deleted (`entry_seq` stays), and so are
>   the `node_meta` keys `personal_channel_id`,
>   `membership.accepted_personal_from`, `first_start.done`,
>   `sync.claude.all` and `sync.claude.notice` (§11). Nothing else changes.
>   The node logs how long it took (`applied schema step 34`, in ms): on a
>   relay that held many items of the older kind it may take seconds, and
>   the file keeps its size.
>
> PSK envelope items (§4), and the sealed channel states that replaced them,
> are gone with the older kind (decision 2026-11-10 (older kind)). The
> search index (`search-indexing.md`, now in [`docs/archive/`](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/README.md))
> was built from what was published through the Channels API of the older
> kind, and v1 does not use it: step 34 drops it.

---

## 1. Purpose

This spec defines the SQLite schema and internal data structures that sit between the Channels API (developer-facing) and the wire protocol (network-facing). It is the authoritative reference for:

- SQLite table definitions (DDL)
- Schema migration framework

The specs that describe *what* happens (channels-api.md, ecies-envelope-encryption.md) depend on this spec for *how* data is stored.

---

## 2. SQLite Database

Single file: `~/.cordelia/cordelia.db` (mode 0600). WAL mode enabled for concurrent read/write.

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA user_version = 1;      -- schema version, incremented per migration
```

### 2.1 Schema Version

The node checks `PRAGMA user_version` on startup and applies pending migrations in order. Each migration is idempotent (re-running a migration on an already-migrated database is a no-op). Migrations are embedded in the binary, not external SQL files.

---

## 3. Core Tables

> **v1 status.** §3.1 to §3.5 were the tables of the older kind of channel.
> **Step 34 drops them** (decision 2026-11-10 (older kind), rule 5), with
> `search_content`, `search_fts`, `invites`, `state_offers` and
> `trusted_keys`, and their triggers: no database of this version holds
> them. A new database makes them in the baseline and drops them at once,
> in step 34. What they held is at
> [c3cc5756](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/specs/data-formats.md).
> The tables of a channel from its secret are in §10.

### 3.1 channels

Gone (decision 2026-11-10 (older kind), rule 5): step 34 drops it.

### 3.2 channel_members

Gone (decision 2026-11-10 (older kind), rule 5): step 34 drops it.

### 3.3 channel_keys

Gone (decision 2026-11-10 (older kind), rule 5): step 34 drops it.

### 3.4 items

Gone (decision 2026-11-10 (older kind), rule 5): step 34 drops it.

### 3.5 dm_peers

Gone (decision 2026-11-10 (older kind), rule 5): step 34 drops it.

---

## 4. PSK Envelope Items

Gone, with the older kind of channel (decision 2026-11-10 (older kind)): no node makes, reads or verifies a PSK envelope, and step 34 drops `items`, which held them (§3.4).

---

## 5. Schema Migration Framework

### 5.1 Version Tracking

```sql
PRAGMA user_version;     -- returns current schema version (integer)
```

### 5.2 Migration Procedure

On startup:

```
1. current = PRAGMA user_version
2. For each migration M where M.version > current, in order:
   a. BEGIN TRANSACTION
   b. Execute M.sql
   c. PRAGMA user_version = M.version
   d. COMMIT
3. If any migration fails: ROLLBACK, log CRITICAL, refuse to start
```

> **v1 status.** The version is read before anything else is done. **A
> database at a later version than the program's own is refused:** no pragma
> is set and no step is run, and whoever opened it is told both versions. A
> relay or a bootnode then does not start. A personal node stays up over an
> empty database in memory, writes nothing to the one on disk, and says so in
> its status (decision 2026-10-04 §10.1).
>
> **So is a database from before 0.2.0-alpha.19** (decision 2026-11-10
> (older kind), rules 4 and 6): one at steps 1 to 32, or at step 0 with
> anything in it. It is refused in the same way, before any pragma, and
> nothing in it is changed. Whoever opened it is told so in the words of
> rule 6 (operations.md §10.5); a personal node's status says `held.by`
> `earlier_database`, and its log names the step ("the database is at
> schema step N"). A file with nothing in it, at step 0, is a new database.
>
> **The steps** (§2.1): a new database runs the baseline, and a database at
> step 33 does not; then step 34 runs on either, and each step after it. All
> that a database lacks run in one transaction, which reads the version again
> inside it. So a start that is cut short leaves the database as the version
> before had it, never between two steps, and two that open it at one moment run
> a step once.
>
> **Only the node runs a step on a database that is there** (decision
> 2026-12-24 (a copy before a step), rule 1). Once the steps are taken, and
> before they are committed, it copies the database as it was to
> `cordelia.db.before-<version>` beside it (`VACUUM INTO` through a second
> connection, mode 0600). It keeps the copy for 7 days
> (`COPY_BEFORE_A_STEP_SECS`). A command that opens such a database refuses, and
> says how the node is started. `init --force` leaves the database alone.

### 5.3 Migration v1 (Initial Schema)

Gone (decision 2026-11-10 (older kind), rule 5): the steps are gone from the
code, and a new database runs the baseline, alpha.19's schema at step 33,
and then step 34 (§5.2).

### 5.4 Additive Migrations Only

Phase 1 migrations are additive (new tables, new columns with defaults, new indexes). No column drops, no type changes, no destructive ALTER TABLE. This ensures forward-compatibility for rollback (operations.md §10.4).

If a future migration requires destructive changes, the release notes MUST state this and the rollback section MUST document the procedure.

> **v1 status.** Step 34 is not additive: it drops the tables of the older
> kind (§3). alpha.19 refuses a database at step 34 as one from a later
> version, and changes nothing in it. Going back is by the copy that the node
> keeps from before the steps (§5.2; operations.md §10.4).

---

## 6. Column-to-API Field Mapping

Gone, with the older kind's routes (decision 2026-11-10 (older kind), rule 2): no route serves a row of `items` or `channels`.

---

## 7. Item Content Serialisation

Gone, with the older kind of channel (decision 2026-11-10 (older kind)): no node seals, opens or signs an item. An entry of a channel from its secret is in §9.2.

---

## 8. Local History Files

Local history (decision 2026-09-30 §4.5b) is not in the database. It is a
directory, `history/`, in the node's data directory, mode `0700`, with one
file for each record, mode `0600`.

**A record's name is its id:** 14 lower-case hex digits. The first eight are
the second it was written, by this device's clock; the next three are the
millisecond within it; the last three are random. So names sort by age, two
records made in different milliseconds are in the order they were made, and a
record that cannot be read still has an age. A record whose change has not been
made yet has `.pending` after its id. One that was pending and belonged to
no change in hand (found when the node started, at a sweep, or before a drop)
has `.interrupted`: its change may or may not have been made. Nothing else in
the directory is a record.

**A record's content** is one line of JSON, a line break, and then the text
as it was, byte for byte (nothing, where the record keeps no text). The JSON:

| Field | Type | Meaning |
|---|---|---|
| `at` | string | When it was written (RFC 3339, UTC, to the second) |
| `agent` | string | The name the folder syncs under |
| `folder` | string | The memory folder the file is in |
| `file` | string | The file's name |
| `change` | string | `pulled`, `removed`, `merged`, `edited_here`, `deleted_here`, `restored` or `arrived` |
| `kept` | object or null | `whose`: `{"here": {"agreed": <revision or null>}}` for this device's file (null: it had agreed none, or the record is of what a restore replaced, which does not look), or `{"channel": {"device": <key>, "rev": <revision>}}` for the channel's version; and `sha256`, the hash of the text in hex. Null where no text is kept |
| `replaced_by` | object or string | `{"entry": {"device": <key>, "rev": <revision>}}`, `{"record": <id>}` for a restore, or `"nothing"` |
| `behind` | boolean | This device's file was the version it had agreed, and a later one replaced it |

The text is flushed to the disk before the change it was kept for is made.
It is read back only while its hash is the one the record carries: a record
that was cut short, or changed on the disk, is refused.

> **v1 status.** A version that a device carried into a channel when it
> applied a statement is named, in `kept` and in `replaced_by`, by the key
> that signed the entry it was carried from, and not by the device that
> carried it (decision 2026-10-04 §16). A chain names a key by its first 16
> bytes: where the device knows of no key, or of two, with those bytes, the
> record says `a key that begins` and the bytes in hex. A record names the
> revision that an entry had when the text was kept: local history is not
> renumbered when a statement is applied.

A name or a path is never taken from a record's content to make a path in
the history directory, and an id from the command line is checked for its
shape before any path is made from it. A restore does write to the `folder`
and `file` its record names: it refuses a `file` that is not a plain file
name, and a `folder` that is not there.

## 9. A Channel From Its Secret

The forms of the [decision record of 2026-10-04](../decisions/2026-10-04-a-persons-devices.md),
as `crates/cordelia-crypto/src` has them. The record says what each is for;
this section says what the bytes are. In every form below a number is eight
bytes and a count or a length is two, the higher byte first, unless the form
says otherwise. Reading is strict throughout: bytes that end early, bytes
after the end, and a list over its bound are refused, so each thing has one
form. The published vectors are in four files, and tests check the code
against each:

- [`step4-test-vectors.json`](../reference/step4-test-vectors.json): the
  derivations, and two statements;
- [`change-entry-test-vectors.json`](../reference/change-entry-test-vectors.json):
  the change entry, whole, in each of its layouts;
- [`entry-test-vectors.json`](../reference/entry-test-vectors.json): ordinary
  entries, whole, the proof on a connection, a hand-over, a key channel, a
  share, an offer, an act and a message. It has proofs that must be refused
  too: an implementation that takes one of them checks a signature by another
  rule than this one;
- [`native-lock-test-vectors.json`](../reference/native-lock-test-vectors.json):
  the records of a secret's value and of its openers, and records that must be
  refused.

A **hybrid seal** below is X25519 and ML-KEM-768 together: an ephemeral
X25519 key (32), an ML-KEM ciphertext (1,088), a nonce (12), the ciphertext
and a tag (16): 1,148 bytes more than what it seals. It is made for a
**purpose**, a label and what it names, and opens for no other
(`hybrid.rs`; decision 2026-12-16 (post-quantum seals), rules 1 and 2). It has
vectors of its own in
[`encryption-test-vectors.md`](../reference/encryption-test-vectors.md).

### 9.1 What Is Derived (decision §2.1, §2.2, §5)

A channel is a secret of 32 bytes. Each thing is derived from it with
HKDF-SHA256, with an empty salt, under a label of its own. Each is 32 bytes,
but an ML-KEM seed, which is 64. The labels are in `protocol.rs`, and no
label begins another.

| What | From | Label (`info`) |
|---|---|---|
| A channel's entry key (AES-256-GCM) | the channel's secret | `cordelia v2 entry` |
| A channel's slot key (HMAC-SHA256) | the channel's secret | `cordelia v2 slot` |
| The seed of a channel's signing key (Ed25519) | the channel's secret | `cordelia v2 sign` |
| The personal channel's secret | the person secret | `cordelia v2 personal` |
| The secret of a channel of the person's own, by name | the person secret | `cordelia v2 own`, the name's length, the name |
| The messages channel's secret | the person secret | `cordelia v2 messages` |
| A pair channel's secret | X25519 of the two devices' keys | `cordelia v2 pair`, the two public keys, the lower first |
| A share pair channel's secret (decision 2026-10-10 §3.1) | X25519 of the two devices' keys | `cordelia v2 share pair`, the two public keys, the lower first |
| A shared channel's secret (decision 2026-10-10 §2.1) | the channel's seed | `cordelia v2 shared`, the hash of its relays |
| The secret of a device's key channel (decision 2026-12-16 (post-quantum seals), rule 7) | the device's public key | `cordelia v2 key channel` |
| A device's ML-KEM-768 seed, 64 bytes (the same, rule 5) | the seed in `identity.key` | `cordelia v2 kem seed` |
| A locked channel's secret (its derivation only, decision §11) | the person secret and the lock's key, 64 bytes | `cordelia v2 locked`, the name's length, the name |
| The secret of the phrase's channel | the phrase's 16 bytes | `cordelia v2 recovery` |
| The seed of the phrase's signing key | the phrase's 16 bytes | `cordelia v2 phrase sign` |
| The statement key | the phrase's 16 bytes | `cordelia v2 phrase statement` |
| The key that seals the part of a change entry for the phrase | the phrase's 16 bytes | `cordelia v2 phrase seal` |
| The seed of the phrase as an opener of secrets (decision 2026-12-22 (native lock), rule 3) | the phrase's 16 bytes | `cordelia v2 phrase opener` |

- **A channel's ID** is the public half of its signing key: 32 bytes. As text
  it is `cordelia_ch1...` (Bech32, 70 characters), beside a device's key,
  which is `cordelia_pk1...`. Neither is read as the other.
- **A name** is in its one spelling (decision 2026-09-30 §4.5), at least one
  byte, and another spelling is refused and not tidied.
- **A pair channel, and a share pair channel,** refuse a key that is not a
  usable public key, the device's own key, that key with its top bit flipped
  (the same key to X25519), and a shared secret that is all zeros. The keys
  are written as Ed25519 public keys. X25519 takes the same two keys, each
  converted.
- **The hash of a shared channel's relays** is SHA-256 of `cordelia v2 relays`
  and the list of them as a card holds it (§9.10). So the same seed at other
  relays is another channel.
- **A key channel is no secret:** anyone who knows a device's public key can
  derive it. Once the device's first entry there has come, a relay deletes
  what others wrote there and takes no more of it.
- **An ML-KEM seed** is d and then z (FIPS 203). It comes from the seed and
  never from the Ed25519 scalar.
- **A slot** is `HMAC-SHA256(slot key, "cordelia:slot:v1:" || name)`, as for
  the older kind. The slot key is derived, so it changes with the channel's
  secret. One slot is not under a slot key: the change entry's (§9.6).
- **The person secret** is 32 random bytes. It is never derived from the
  phrase.
- **The recovery phrase** is twelve words of the BIP39 English list: 128
  bits and a checksum. Everything that comes from it is derived from the 16
  bytes that the words encode.
- **A key's fingerprint** is SHA-256 of `cordelia v2 fingerprint` and the
  key. It is shown as words of the same list, eleven bits to a word from the
  hash's first bit, and the first four are shown beside a label. They are no
  recovery phrase: they have no checksum.

### 9.2 An Entry (decision §2.3)

**On the wire, and as a relay stores it** (`wire.rs`):

```text
channel's ID   32
slot           32
author         32   the key that signed it
revision       8    from 1 to 2^53 - 1
delete         1    1 where the entry is a delete, and otherwise 0
length         4    the content's length
content        that many bytes: a power of two from 256 to 65536
author's       64   the author's signature
channel's      64   the signature of the channel's signing key
```

That is 237 bytes and the content (`ENTRY_WIRE_OVERHEAD_BYTES`). Refused as
no entry: a length that is not the length of the content that is there, a
content of a size that no entry's is, a delete that is neither 0 nor 1, and a
revision that no entry has.

**What is signed** is 137 bytes:

```text
channel's ID   32
slot           32
author         32
revision       8
delete         1
content        32   SHA-256 of the content
```

The author signs `cordelia v2 author` and those bytes. The channel's signing
key signs `cordelia v2 channel` and the same bytes. Each signature has its
label, so that neither is taken for the other.

**An entry's ID** is SHA-256 of what is signed. There is no random ID. An
author can sign two entries at one revision, and they have two IDs.

**The check that needs no key** (`Entry::check`), which a relay makes before
it stores an entry and a device makes on what it is sent: the revision is
within its bound; the content is of an allowed size; the author's key and the
channel's ID are usable public keys (under a point of small order anyone can
make a signature that is accepted); and both signatures hold, by the one rule
that the [threat model](../security/threat-model.md#the-limits-of-the-cryptography)
gives.

**The content** is a nonce (12), a ciphertext and a tag (16), AES-256-GCM
under the channel's entry key. Its associated data is `cordelia v2 content`,
the channel's ID, the slot and the revision: content that is moved to another
channel, slot or revision does not open. What it says is filled up with zeros,
inside the encryption, to the smallest of the nine sizes that holds it: a
relay sees a size class and no length.

**Inside the ciphertext:**

```text
name     its length, then the name: UTF-8, at least one byte
value    1 byte: 0 nothing (a delete), 1 a text, 2 other bytes;
         and for a text and for other bytes its length, then the bytes
chain    a count, from 0 to 100, then for each link 32 bytes:
           16   the first 16 bytes of SHA-256 of a version's value
                (zeros for a delete)
           16   the first 16 bytes of the key that signed the entry
                that version was taken from
         then zeros, to the content's size
```

- **The chain** is what the entry was written after: the versions it descends
  from, the newest first (decision §7.3). A new name's chain is empty. A link
  may stand twice, and the newest link with a hash decides.
- **A name and a value may together be 61,440 bytes** (60 KB,
  `MAX_ENTRY_NAME_AND_VALUE_BYTES`). At that bound, with 100 links, the
  content is 64,675 bytes of the 65,536 it may be: the chain always fits, and
  no link is left out for room.
- **A chain that cannot be read:** a count over 100, or a link that is not
  whole. The entry then lacks what it should say. It is a version all the
  same, and is known to follow nothing.
- **What follows the last link is passed over** (decision 2026-12-24 (no clean
  break), rule 7). Today it is the zeros that fill the smallest size which
  holds what is said. A later version may say more there, and nothing here
  reads it or trusts it.
- **An entry that is no version:** one whose content does not open; one that
  opens to something that is not this form (a name of no bytes, a name or a
  text that is not UTF-8, a kind of value that there is not); one whose name
  and value are over their bound; one whose slot is not the slot of its name;
  one that is a delete in clear and not inside, or the other way round; and
  one whose revision is in no band it may be in (§9.3).
- **Other bytes** (kind 2) are what the local API writes that is not a text.
  They are tagged so, and a text is never read from them.

**Which entry of a slot is current** (`version.rs`). A store keeps one entry
for each author in each slot. A device looks only at entries whose signer
counts (decision §4.4). The current version is the one at the highest
revision among versions. At one revision a text beats a delete, and of two
texts the one with the higher SHA-256 of the text wins. Two entries with one
value at one revision are one version, whoever signed them.

### 9.3 A Revision (decision §2.3)

A revision is one number below 2^53, compared as one. Its top nine bits are
its **band** and the 44 below them its **count** (`revision.rs`).

- Band 0 is ordinary editing: a name's first revision is 1. A statement's
  band is its number, 1 to 256. Revision 0 is no entry's.
- **Under statement n an entry's revision is in band n, or in the bottom half
  of a lower band** (a count below 2^43). Any other is no version.
- **The next revision** is one above the highest that counts. Where that is
  in the top half of a band below n, it is moved as a move would move it.
  Where it would be in a band above n, there is none until the next
  statement.
- **At a move** (a device applies a statement) a revision in the top half of
  a band goes to the same place in the bottom half of the next band: 2^43 is
  added. Any other is unchanged, and so is one in band 256, which has no
  next. It is a function of the number alone, the same on every device, and
  applying it twice is applying it once.

Outside a generation's channels a revision is a plain number: a change
entry's is its statement's number.

### 9.4 The Statement (decision §4.1)

Canonical form (`statement.rs`):

```text
number        8                   from 1 to 256
maker         32                  the key of the device it was made on
chain         count, then for each: number 8, hash 16
commitment    32                  to the new secret
devices       count, then for each: key 32, label's length, label
removed       count, then for each: key 32
phrase's key  32                  the public half of the phrase's signing key
reserved      length, which is 0
```

A signed statement is this form and then 64 bytes: the phrase's key signs
`cordelia v2 statement` and the form.

- **The commitment** is SHA-256 of `cordelia v2 commitment` and the secret.
- **A statement's hash**, as a chain names it, is the first 16 bytes of
  SHA-256 of its canonical form, without the signature.
- **The chain** is in order of number and then hash, with none named twice.
  Its numbers start at 1 and leave none out up to the one before this
  statement's. Two statements that were made apart and then settled have one
  number.
- **The devices** keep the order their maker gave them, which is the order
  of the secrets sealed to them in the change entry. None is listed twice,
  each key is a usable public key, and the maker is among them.
- **The removed keys** are in order, with none listed twice, and none of
  them is among the devices.
- **A label** is 1 to 64 bytes of printable ASCII (0x20 to 0x7E), with no
  space at either end.
- **The reserved field** is empty, and a statement in which it is not is
  refused.
- **Bounds:** 64 devices, 256 removed keys, 256 statements on a chain. At
  every bound together a signed statement is 20,784 bytes
  (`MAX_STATEMENT_BYTES`).

### 9.5 The Record of an Addition (decision §6)

Canonical form (`addition.rs`):

```text
key        32                  the new device's
label      its length, then the label, as a statement's
time       8                   when it was added, in seconds, in UTC,
                               by the clock of the device that adds
statement  number 8, hash 16   the statement it is made under
adder      32                  the device that adds, which signs
```

A signed record is this form and then 64 bytes: the adder signs
`cordelia v2 addition` and the form. At its longest it is 226 bytes
(`MAX_ADDITION_BYTES`). Refused: a label that a statement could not carry, a
key that is no usable public key, and a device that adds itself.

A record is the value of an entry in the personal channel, under the name
`added/` and the new device's key as a device's key is written (§9.7), and
it travels in a hand-over (§9.8).

### 9.6 The Change Entry (decision §4.6, §9)

One entry in the phrase's channel (`change_entry.rs`). Its author is the
phrase's key, its revision is the statement's number, and it is no delete.
**Its slot is `HMAC-SHA256(channel's ID, "cordelia:slot:v1:change")`:** under
the channel's ID and not under a slot key, since no device holds a key of the
phrase's channel and each has to know the change entry's slot from any other.
It is signed by the phrase's key and by the key of the phrase's channel, as
every entry is by its author and its channel.

**Its content is always 65,536 bytes,** in two sealed parts and a lineage
in the clear (decision 2026-10-24 (removal), rule 13; decision 2026-12-16
(post-quantum seals), rule 15). Each part is a nonce (12), a ciphertext and a
tag (16), and is one size whatever it says: what it says is filled up with
zeros inside the encryption.

```text
offset     0  the part for the devices  61440 bytes, under the statement key
offset 61440  the part for the phrase    1024 bytes, under the phrase's sealing key
offset 62464  the lineage                3072 bytes, in the clear
```

**Two older layouts are still opened, and never made.** Each is 32,768 bytes,
and its part for the devices is the first 28,672, with each secret sealed by
X25519 alone in 92 bytes:

- `v0.2.0-alpha.18` to `alpha.23`: the part for the phrase is the 1,024 bytes
  after it, and the lineage the last 3,072;
- `v0.2.0-alpha.17` and earlier: the part for the phrase is the last 4,096
  bytes, and there is no lineage.

The size and the lineage's mark tell the three apart. A device opens a
secret of an older layout only while the change it stands on is of one
(decision 2026-12-16 (post-quantum seals), rule 14).
`change-entry-test-vectors.json` pins every place and size, and has an entry
of each.

The associated data of the part for the devices is
`cordelia v2 change devices`, the statement's number and the phrase's public
key; of the part for the phrase, `cordelia v2 change phrase` and the same
two. So a part is no part of another entry.

```text
for the devices   the signed statement's length, the signed statement,
                  a count, and for each device of the statement, in the
                  statement's order, the secret in a hybrid seal to its
                  keys (1180)
for the phrase    the secret (32), a count from 0 to 8, and for each
                  earlier generation its number (8) and its secret (32),
                  the newest first
the lineage       a mark (8: the first bytes of SHA-256 of the label
                  `cordelia v2 lineage`), the time the change was made by
                  its maker's clock (8, in seconds), the first 8 bytes of
                  the statement's hash, a count (2), and the first 8 bytes
                  of the hash of each statement on its chain, in the
                  chain's order; then zeros
```

A count or a length is two bytes and a number eight, the higher byte
first. At every bound the part for the phrase needs 382 bytes, and the
lineage of a chain of 256 needs 2,074 (`MAX_LINEAGE_BYTES`).

- **The lineage is in the clear,** and a relay reads it: it keeps every head
  of the phrase's channel by it (decision 2026-10-24 (removal), rule 14).
  The entry's two signatures cover it, so only the phrase writes one. It
  tells a relay how the person's statements follow each other, when two
  were made apart, and when each was made.
- **An entry whose lineage region does not open with the mark has no
  lineage:** it was made on `v0.2.0-alpha.17` or earlier, and is judged by its statement
  alone. A device refuses an entry whose lineage does not match its
  statement (another statement's hash, or another chain), or is not in its
  form. A relay cannot open the statement, so it cannot tell whether a
  lineage matches: it keeps an entry whose lineage is not in its form as
  one with no lineage, by the store's rule.

- **A secret sealed to a device** is a hybrid seal of 1,180 bytes. Its
  purpose is `cordelia v2 change secret`, the statement's number and the
  phrase's key: what was sealed to a device for any other use, or for another
  statement, does not open as this statement's secret. In an older layout it
  is an ephemeral X25519 key (32), a nonce (12), the 32 bytes and a tag (16)
  (`ecies-envelope-encryption.md` §4), under a key derived with the same
  bytes as its `info`.
- **A change lists at most 32 devices** (`MAX_CHANGE_DEVICES`), so that a
  seal for each fits. A statement of an older layout may list 64.
- **The earlier secrets** are in order of number, and by the secret where
  two generations have one number, the newer first, none twice, each of a
  statement before this one.
- **Opening** takes an entry that passed the check, the phrase key that the
  reader follows and the ID of that phrase's channel. Refused: an entry of
  another channel, one that the phrase's key did not write, one in another
  slot, one that says it is a delete, a statement under another phrase, and a
  statement whose number is not the entry's revision.
- **A list of sealed secrets that is missing or short** (a count below the
  number of devices) is a change that was made with a fault. A device that
  the statement lists reads the statement, and that its secret did not open.
  A reader that the statement does not list is refused the entry.
- **A count above the number of devices, or anything after the sealed
  secrets but zeros,** is refused, whoever reads.

### 9.7 The Names of the Personal Channel, and of the Others

Each is the name of an entry, inside the ciphertext, in the channel named.

| Channel | Name | Value | Decision |
|---|---|---|---|
| Personal | `name/<the name>` | A device's word that it syncs the name: its own entry there that is no delete. A delete when it unmaps the name, or turns sync off | §2.2, §7.3 |
| Personal | `added/<the new device's key>` | A signed record of an addition (§9.5). Each device that adds the key has an entry of its own there | §6 |
| Personal | `applied/<the device's key>` | The number of the statement the device has applied, in digits; and ` sent` after it once the device has sent what it carried | §8 |
| Personal | `left/<the device's key>` | A device's word that it has left, written before it starts again under another phrase or with another key | §5.2 |
| Personal | `reached/<the device's key>` | A device's word that what it carried is at the relays it names, where the others are out of reach (`reached.rs`) | 2026-10-19, rules 4 and 5 |
| Personal | `kem/<the device's key>` | The device's ML-KEM key, signed: a form byte, 1, the key (1,184) and the device's signature (64) over `cordelia v2 kem key`, its Ed25519 key, the form byte and the key | 2026-12-16 (post-quantum seals), rules 6 and 7 |
| Personal | `shared/<the device's key>` | The device's list of shared channels, subscriptions and labels (`acts.rs`) | 2026-10-10 §3.4 |
| Personal | `made/<a shared channel's ID, in hex>` | The change that the device followed when it made the channel: its number (8) and its hash (16) | 2026-10-24 (removal), rule 25 |
| `:secrets` | `<a secret's name>` | A form byte, 1, and where the value is: the vault, the mount, the path and the field, each with a newline after it | 2026-12-22 (secrets), rules 1 and 8 |
| `:secrets` | `device/<the device's key>` | A form byte, 1, and what the device used, in lines: `vault <name>`, and under it `login <accessor> <when it ends, in seconds>` and `ran <a secret's name>`, each kind in order. A word that is spelled in any other way is no word | 2026-12-22 (secrets), rule 9 |
| `:secrets` | `value/<a secret's name>` | The record of a value that Cordelia keeps itself, or of its removal (§9.14). Never an ordinary delete | 2026-12-22 (native lock), rules 1 and 4 |
| `:secrets` | `opener/<a device's key>/<what it asks>`, `opener/phrase` | The record of an opener (§9.14). Never an ordinary delete | 2026-12-22 (native lock), rules 3 and 4 |
| A key channel | `kem` | The same signed ML-KEM key, at revision 1 | 2026-12-16 (post-quantum seals), rule 7 |
| The phrase's | `change` | The change entry (§9.6). The name gives the slot, and the content holds no name | §2.2, §4.6 |
| A pair channel | `hand-over` | The hand-over (§9.8) | §2.2, §6 |
| A pair channel | `hand-over/<the hash>/<n>` | A part of the change entry that the hand-over brings, `n` from 0 to 2 (§9.8). Nothing else in a pair channel is read | 2026-12-16 (post-quantum seals), rule 16 |

A key is written `cordelia_pk1...`. Only a device's own entry under
`applied/`, `left/`, `reached/`, `shared/` and `device/` with its key, and under
a `name/`, is its word, whatever another key wrote there. What is under `kem/`
is taken from any author's entry, since the device named signed the ML-KEM key
in it. A word under `name/` is read as a name only
where it is one that this version would itself map, in its one spelling:
anything else is counted and never shown (decision §16).

### 9.8 The Hand-over (decision §6)

The value of the entry `hand-over` in a pair channel (`hand_over.rs`):

```text
made           8      when it was made, in seconds, in UTC, by the clock
                      of the device that adds
statement      its length, then the signed statement the adder has applied
sealed         1212   the person secret of that statement (32) and the
                      statement key (32), in one hybrid seal to the new
                      device
change entry   32     SHA-256 of the change entry, as its parts carry it
records        1 byte: how many, from 0 to 2; then for each its length and
               the signed record
```

- **The secret and the statement key are never in the clear** in a pair
  channel, whose secret is X25519 of two public keys. The seal's purpose is
  `cordelia v2 hand-over seal`, the adder's key and the new device's key.
- **The change entry goes beside it,** whole, so that the new device can keep
  it and show it to a relay. It is the channel's ID (32), the slot (32), the
  author's signature (64), the channel's signature (64) and the content
  (65,536, or 32,768 in an older layout): 65,728 bytes at most, more than one
  entry's value may hold. So it is cut in three: each part is a third, rounded
  up, and the last is what is left. Part `n` is the value of the entry
  `hand-over/<the hash in hex>/<n>`, from 0. The
  parts are taken only where they join to bytes of the hash that the hand-over
  names. The change entry's author and its revision are the statement's phrase
  key and number, and are not written a second time.
- The first record is the record of the addition. The second, where there
  is one, is the record of the adder's own addition. A key that the statement
  already lists is handed the change with no record.
- At every bound together the value is 22,495 bytes (`MAX_HAND_OVER_BYTES`),
  so the entry is one of 32 KB. So is each part beside it, or one of 16 KB
  where the change entry is of an older layout.
- **A hand-over that is read holds together,** and one that does not is
  refused, by whoever makes it and by whoever reads it: the phrase's key
  signed the statement; the statement commits to the secret; the change entry
  passes the check, is in the change entry's slot of its channel, and opens
  under the statement key to that very statement; each record was signed by
  its adder and is made under that statement; no record adds a key that the
  statement lists, as a device or as removed; and the adder is a device of
  the statement, or comes with the record of its own addition by one.
- The revision of the entry that carries it is the time it was made, or one
  above the adder's last (decision §2.2): it orders the hand-overs of one
  device to another, and can run ahead of any clock. The time that is judged
  is the one inside.

### 9.9 The Proof on a Connection (decision §2.4, item 3)

A relay hands a channel's entries only to a connection that has proved that
it holds the channel's key (`proof.rs`). The proof is 64 bytes: the channel's
signing key signs `cordelia v2 proof` and these 96:

```text
session        32   what both ends export from this one TLS session, under
                    the label `EXPORTER-cordelia v2 session`
prover         32   the node key of the end that proves
channel's ID   32
```

Both ends know the first two from the connection, so what is sent is the
channel's ID and the signature. A proof made on another connection does not
hold, nor one that the other end made.

### 9.10 The Card, and the Share (decision 2026-10-10 §2.1, §3.1)

A card is what a device needs to hold a shared channel (`share.rs`):

```text
seed     32
relays   1 byte: how many, 1 or 2; then each relay's key (32), the lower
         first
```

A share is one entry in the share pair channel of the sharer and the taker,
under the name `share/` and the channel's ID in hex. Its value, tagged as
other bytes, is always 1,943 bytes (`SHARE_VALUE_BYTES`), so the content is
2,048:

```text
form     1      1
made     8      seconds since 1970, by the sharer's clock
for      32     the taker's key
sealed   1245   the card, filled with zeros to 97 bytes, in a hybrid seal
                to the taker
         then zeros
```

The seal's purpose is `cordelia v2 share seal`, the sharer's key, the taker's
key and the channel's ID. The card that is opened must give that very ID.

### 9.11 The Offer (decision 2026-10-10 §7)

When a shared channel is reset, its maker writes an offer: the new channel,
with its seed sealed to each key that stays (`shared.rs`). It is the value of
the entry `anew/<the maker's key>` in the old channel, tagged as other bytes,
and always 61,365 bytes (`SHARED_ANEW_VALUE_BYTES`), so the content is 65,536:

```text
form     1      5
made     8      seconds since 1970, by the maker's clock
new      32     the new channel's ID
relays   as a card holds them
seals    1 byte: how many, from 1 to 48; then for each: the key (32), and
         the new seed in a hybrid seal to it (1180)
         then zeros
```

- **The seal's purpose** is `cordelia v2 anew seal`, the old channel's ID and
  the new one's. The seed that is opened, with the relays the offer names, must
  give the new ID.
- **A device that has made no offer** writes the form and then zeros, at the
  same size. So every device's entry there is one size, whatever it says.
- **A key stands once,** and each is a usable public key. A reader takes the
  seals in any order.
- **Refused:** a `made` above 2^40, and an offer whose new channel is the old
  one.
- **Of this size and in no form that this version reads:** a reset by a later
  version. The device writes nothing more in that channel until its person acts
  (decision 2026-12-24 (no clean break), rule 6). So a later version writes one
  of two things in this slot, the empty record above or a reset, and each has
  this size.

### 9.12 An Act of a List (decision 2026-10-10 §3.4)

A device's list in the personal channel (`shared/`, §9.7) is made of acts
(`acts.rs`), each signed by the device that made it, so that a list can carry
another device's. An act is an item's fields, and then:

```text
time       8    when it was made, in seconds since 1970, by the maker's
                clock; at most 2^40
count      8    what orders two acts at that greatest time; 0 below it
maker      32   the key of the device that made it
signature  64   the maker's
```

The maker signs `cordelia v2 act`, the item's kind (1 byte) and every field up
to the signature. The items, a length being one byte unless it says otherwise:

```text
1  filing        the channel's ID (32), its card (65 or 97), the length of
                 the name it is filed under, the name, and how it came: 0
                 made; 1 taken, and the key it is from (32); 2 moved, and
                 the ID of the channel it is from (32)
2  drop          the channel's ID (32)
3  subscription  the channel's ID (32), the length of the agent's name, the
                 name, and 1 subscribed or 0 not
4  label         a key (32), the label's length (2), 0 for none, and the
                 label
```

A filing whose card is not the channel's is refused.

### 9.13 A Message, and its ID (decision 2026-10-09 §2.2)

The value of a message between a person's own agents (`message.rs`), tagged as
other bytes and always 1,936 bytes (`AGENT_MESSAGE_VALUE_BYTES`), so the
content is 2,048:

```text
form       1    1
flags      1    bit 0: it asks for an answer; every other bit is 0
sent       8    seconds since 1970, by the sender's clock
nonce      16   random
thread     16   the ID of the message that began the thread, or zeros
answers    16   the ID of the message that it answers, or zeros
from       its length (2), then the agent's name, 1 to 200 bytes
to         1 byte: 1 one name, 2 every name; then the name's length (2),
           which is 0 for every name, and the name
link       its length (1), then `owner/repo#n`, up to 151 bytes, or nothing
body       its length (2), then the text, 1 to 1,024 bytes
           then zeros
```

**A message's ID** is the first 16 bytes of SHA-256 of
`cordelia v2 message id`, the key of the device that signs it, and the whole
value, its zeros included. A message in a shared channel is of another form
(decision 2026-10-10 §6.1), and its ID is made the same way.

### 9.14 A Secret's Value, and its Openers (decision 2026-12-22 (native lock))

A value that Cordelia keeps itself is one entry in `:secrets`, sealed to the
person's openers: each device whose chip keeps a seed for secrets, and the
recovery phrase (`native_lock.rs`). Each value below is tagged as other bytes.
An opener's keys come from its seed as a device's come from `identity.key`.

**The phrase's word for an opener,** 139 bytes, stands inside both records:

```text
date       8    when the phrase gave it, in seconds since 1970
whose      32   the key of the device whose the opener is, or the phrase's own
                signing key for the phrase
of         1    0 the opener is gone, 1 a device's, 2 the person's own
keeper     1    what keeps the seed: 1 a TPM, 2 a Secure Enclave, 3 the
                recovery phrase
asks       1    what the opener asks before it opens: 1 nothing, 255 that the
                phrase is typed. A higher number asks for more
opener     32   the opener's key
signature  64   the phrase's, over `cordelia v2 opener` and the 75 bytes above
```

**The record of an opener,** 1,389 bytes (`SECRET_OPENER_RECORD_BYTES`):

```text
form       1    1
word       139  the phrase's word for it
kem        1249 the opener's ML-KEM key, signed by the opener as a device
                signs its own (§9.7, `kem/`)
```

**The record that an opener is gone,** 140 bytes, under the same name: the form (1)
and a later word for it, whose `of` is 0.

**The record of a value,** 246 to 52,882 bytes
(`SECRET_NATIVE_RECORD_MAX_BYTES`):

```text
form       1    1
word       139  the phrase's word for the opener that signed the record
set by     32   the key of the device that set the value
asks       1    what the secret asks before it opens, by the numbers of the
                word: 1 is nothing
date       8    when the value was set, in seconds since 1970
count      1    how many copies: 1 to 40, of which this version writes 8 at
                most. 0 is a name that was removed, and then the signature
                follows
hash       32   SHA-256 of `cordelia v2 secret hash`, the value's key (32
                random bytes) and the value
value           what is left: AES-256-GCM under that key, a nonce (12), the
                ciphertext of the value (1 to 4,096) and a tag (16)
copies          for each: the opener's key (32), and the value's key in a
                hybrid seal to that opener (1,180)
signature  64   the opener's, over `cordelia v2 secret signed`, the hash of the
                name (32), and all of the above
```

- **The hash of the name** is SHA-256 of the entry's whole name, `value/` with
  it. The seal of the value has as its additional data `cordelia v2 secret
  value`, the same hash and the 214 bytes above the value. The purpose of a
  copy's seal is `cordelia v2 secret key`, the opener's key and the same hash.
- **No length is written:** the copies are the last 1,212 bytes for each, and the
  value is what is between them and the hash.
- **Whoever opens a copy opens the value with that key,** and then checks the hash of
  both. A value that the phrase seals again keeps its key, and so its hash.
- **An opener's record stands** where the phrase signed the word, the word is
  for the name that the record is under, and the opener signed the ML-KEM key. One
  whose word has `of` 0 has no ML-KEM key, and any other has one.
  The name is `opener/phrase` where `whose` is the phrase's key, and else
  `opener/`, `whose`, written `cordelia_pk1...`, `/` and `asks` as a decimal number
  with nothing before it: `opener/cordelia_pk1.../1`.
- **A value stands** where the phrase signed the word, and the opener of that
  word signed the record for this name, the word's `of` is not 0, and the record's
  `asks` is not 0 and no more than the word's. `set by` is
  `whose` of the word, but under the phrase's own, where it is what the record says. So
  whoever has the phrase's public key can judge it. What comes after `value/` is a
  secret's name.
- **Refused:** a form that is not 1, a word whose `asks` is 0, an opener's key that
  is not a usable public key, two copies for one opener, and a value of no bytes. An
  `of`, a `keeper` or an `asks` of a word that a reader does not know is not refused:
  the phrase signed it. Nor is a value with such an `asks`: it is judged, kept and
  carried, and not opened.
- **Of two that stand under one name,** the one whose `asks` is the higher number
  counts, then the one with the later date, then the one whose word is later, and then
  the one with the higher SHA-256 of the whole record, as a number of 32 bytes, the
  higher byte first. The entry's revision says nothing of it. An opener's record has
  the `asks` and the date of its word, one that is gone too. One whose date, or the date
  of whose word, is more than a day after the time that another node agreed to
  (`SECRET_DATE_AHEAD_MAX_SECS`) does not count yet. What has the same two dates as
  what is held is not judged by the clock again (`native_lock::judge`).
- **A device's store keeps an entry under such a name that says the value that
  counts,** and at most its own last one beside it. Under any other name it keeps the
  last entry of each key (§10.1).

---

## 10. Tables of a Channel From Its Secret (Steps 11 to 19)

Times are in seconds, in UTC, by the clock of the node that writes them. A
key, a channel's ID and a slot are each 32 bytes, and a signature 64: in the
tables of §10.1 to §10.5 each such column is checked for its length.

### 10.1 entries (v11, v13, v23; decision §2.3, §2.4)

One row for each author in each slot of each channel: the newest revision
that author signed there. A relay holds here what it carries, and a device
what it holds of its own channels. **A relay also keeps every head** where
entries carry a lineage (decision 2026-10-24 (removal), rule 14): up to
eight (`MAX_CHANGE_HEADS`) for an author in a slot, each with its ID in
`head`.

```sql
CREATE TABLE entries (
    channel_id   BLOB NOT NULL CHECK(length(channel_id) = 32),
    slot         BLOB NOT NULL CHECK(length(slot) = 32),
    author       BLOB NOT NULL CHECK(length(author) = 32),
    rev          INTEGER NOT NULL CHECK(rev >= 1),
    is_delete    INTEGER NOT NULL CHECK(is_delete IN (0, 1)),
    content      BLOB NOT NULL,
    author_sig   BLOB NOT NULL CHECK(length(author_sig) = 64),
    channel_sig  BLOB NOT NULL CHECK(length(channel_sig) = 64),
    seq          INTEGER NOT NULL,
    stored_at    INTEGER NOT NULL,
    channel_place INTEGER NOT NULL DEFAULT 0,      -- v13
    head         BLOB NOT NULL DEFAULT x''         -- v23
                 CHECK(typeof(head) = 'blob' AND length(head) IN (0, 32)),
    PRIMARY KEY (channel_id, slot, author, head)   -- v23: was (channel_id, slot, author)
);

CREATE UNIQUE INDEX idx_entries_channel_seq   ON entries(channel_id, seq);
CREATE UNIQUE INDEX idx_entries_channel_place ON entries(channel_id, channel_place);
```

- The table refers to no other: an entry is stored with no list of members
  and no state of the channel.
- **A row is replaced only by a higher revision** from that author in that
  slot. An entry at the revision of the one held is not stored, except
  as a head at a relay (below): two heads can share a number. Nothing
  compares one author's entries with another's.
- **A head** (`head` holds its ID) is kept by a relay where the entry
  carries a lineage (§9.6): one that no other entry it keeps there was made
  after. An entry that one it keeps was made after is not stored; one made
  after some that it keeps replaces them; one made apart from all is kept
  beside them; the highest numbers are kept first. An entry with no lineage
  is kept as before, only where every entry of that author in the slot has
  a lower revision, and it replaces the row of the store's rule, never a
  head. A device's rows all have `head` empty.
- **`relay_head_rooms`** (v23) names each author's slot where a relay counts
  the entry with a lineage at twice its size, so that a second head always
  has room (rule 15). In a slot that is new, the first entry with a lineage
  is taken only with room for both, and is otherwise refused for room
  itself. Where it replaces an entry of the version before, it is taken as
  a replacement that is no larger, and the share is counted only where the
  relay has the room; where it had none, it counts the share at a later
  entry with a lineage taken there, if it then has the room. A relay makes
  no room by dropping channels.

  ```sql
  CREATE TABLE relay_head_rooms (
      channel_id  BLOB NOT NULL CHECK(length(channel_id) = 32),
      slot        BLOB NOT NULL CHECK(length(slot) = 32),
      author      BLOB NOT NULL CHECK(length(author) = 32),
      PRIMARY KEY (channel_id, slot, author)
  );
  ```
- `seq` is the order in which this node stored all of its entries, from the
  counter `entry_seq`, which never goes backwards.
- `channel_place` is the entry's place in its channel alone: a count from 1.
  A channel is handed to a holder of its key in pages by that count, so the
  places say nothing of what the node stored for anyone else in between.
- Only an entry that passed the check (§9.2) is stored, and what is read
  from a slot is checked again as it is read.
- **Old deletes are swept by these two columns** (decision §2.3): `is_delete`
  says in clear that an entry is a delete, and `stored_at` is when this node
  stored it. Once an hour a node looks for each slot that holds a delete
  which it stored 90 days ago or longer (`KEYED_TOMBSTONE_RETENTION_DAYS`).
  A slot goes whole, or not at all.
  - **A relay** drops a slot where every row in it is such a delete. The
    channel's `bytes` in `relay_channels` (§10.2) follows, and a channel of
    which nothing is left loses its row.
  - **A device** drops a slot of a name it holds where the slot's current
    version is a delete, and every row that is that delete is 90 days old.
    The slot stays while a row of `sync_files` (§10.6) names a text for that
    file. When it goes, the rows of `sync_files` that say the file is deleted
    go with it. In its personal channel and in a pair channel it drops a slot
    as a relay does. Its own delete goes only once some relay was sent it, by the rows
    of `at_relays` and `at_relays_refused`.

### 10.2 relay_channels (v13; decision §2.4, §2.5): a relay's

One row for each channel from its secret that this node holds as a relay.

```sql
CREATE TABLE relay_channels (
    channel_id  BLOB PRIMARY KEY CHECK(length(channel_id) = 32),
    held_since  INTEGER NOT NULL,
    used_at     INTEGER NOT NULL,
    bytes       INTEGER NOT NULL CHECK(bytes >= 0),
    mark        BLOB NOT NULL CHECK(length(mark) = 8 AND mark != zeroblob(8))
);

CREATE INDEX idx_relay_channels_held ON relay_channels(held_since);
CREATE INDEX idx_relay_channels_used ON relay_channels(used_at);
```

- `held_since`: when the relay first took the channel, or an earlier time
  that a relay its operator lists says it has held it since. Over its cap a
  relay drops the channels it has held for the shortest time first.
- `used_at`: when the channel's key was last proved, or an entry of it last
  shown that the relay holds. It is written at most once an hour, and never
  an earlier time than the one kept. What nobody uses for 90 days is dropped.
- `bytes`: what the channel holds, as entries are counted (content and 1 KB
  each), and not as the database's pages count it. From step 23 it also
  counts, in each slot that `relay_head_rooms` names and that holds one
  head, the room kept for a second (§10.1).
- `mark`: 8 random bytes that are this holding's own. A channel that is
  dropped loses its row and its entries, and is taken again under another
  mark: a place in a channel means something only with its mark.

A device keeps nothing here. The functions that write or drop here refuse a
database in which a device follows a phrase.

### 10.3 What a Device Holds of Its Person (v12, v13, v17, v21; decision §3 to §6, and decision 2026-10-24 (removal))

They are in the node's database so that they change in one transaction with
a statement. A relay keeps nothing in any of them.

```sql
CREATE TABLE person (
    one             INTEGER PRIMARY KEY CHECK(one = 1),
    state           TEXT NOT NULL
                    CHECK(state IN ('applied', 'fork', 'removed', 'not_listed', 'not_opened')),
    phrase_key      BLOB NOT NULL CHECK(length(phrase_key) = 32),
    statement_key   BLOB NOT NULL CHECK(length(statement_key) = 32),
    phrase_channel  BLOB NOT NULL CHECK(length(phrase_channel) = 32),
    statement       BLOB NOT NULL
);

CREATE TABLE person_secrets (
    number   INTEGER NOT NULL CHECK(number BETWEEN 1 AND 256),
    secret   BLOB NOT NULL CHECK(length(secret) = 32),
    left_at  INTEGER,
    PRIMARY KEY (number, secret)
);
CREATE UNIQUE INDEX idx_person_secrets_applied ON person_secrets((left_at IS NULL))
    WHERE left_at IS NULL;

CREATE TABLE person_change_entries (               -- made again by v22
    place         INTEGER PRIMARY KEY,
    followed      INTEGER NOT NULL CHECK(followed IN (0, 1)),
    set_aside_at  INTEGER CHECK(set_aside_at IS NULL OR typeof(set_aside_at) = 'integer'),
    channel       BLOB NOT NULL CHECK(length(channel) = 32),
    slot          BLOB NOT NULL CHECK(length(slot) = 32),
    author        BLOB NOT NULL CHECK(length(author) = 32),
    rev           INTEGER NOT NULL CHECK(rev BETWEEN 1 AND 256),
    content       BLOB NOT NULL,
    author_sig    BLOB NOT NULL CHECK(length(author_sig) = 64),
    channel_sig   BLOB NOT NULL CHECK(length(channel_sig) = 64),
    CHECK((followed = 1) = (set_aside_at IS NULL))
);
CREATE UNIQUE INDEX idx_person_change_entries_followed
    ON person_change_entries(followed) WHERE followed = 1;

CREATE TABLE person_additions (
    seen     INTEGER PRIMARY KEY,
    record   BLOB NOT NULL UNIQUE,
    key      BLOB NOT NULL CHECK(length(key) = 32),
    adder    BLOB NOT NULL CHECK(length(adder) = 32),
    counted  INTEGER NOT NULL CHECK(counted IN (0, 1)),
    seen_at  INTEGER NOT NULL
);

CREATE TABLE person_names (
    name     TEXT PRIMARY KEY CHECK(length(name) >= 1),
    channel  BLOB NOT NULL UNIQUE CHECK(length(channel) = 32),
    held_at  INTEGER NOT NULL
);

CREATE TABLE person_hand_overs (                    -- v13
    key      BLOB PRIMARY KEY CHECK(length(key) = 32),
    channel  BLOB NOT NULL CHECK(length(channel) = 32),
    rev      INTEGER NOT NULL CHECK(rev >= 1),
    made_at  INTEGER NOT NULL,
    held     INTEGER NOT NULL CHECK(held IN (0, 1))
);

CREATE TABLE person_names_before (                  -- v17
    name     TEXT NOT NULL CHECK(length(name) >= 1),
    said_by  BLOB NOT NULL CHECK(length(said_by) = 32),
    left_at  INTEGER NOT NULL,
    PRIMARY KEY (name, said_by)
);

CREATE TABLE person_removed_keys (                  -- v21
    key      BLOB PRIMARY KEY CHECK(typeof(key) = 'blob' AND length(key) = 32),
    seen_at  INTEGER NOT NULL CHECK(typeof(seen_at) = 'integer')
);

CREATE TABLE person_holders (                       -- v21
    number  INTEGER NOT NULL CHECK(typeof(number) = 'integer' AND number >= 1),
    hash    BLOB NOT NULL CHECK(typeof(hash) = 'blob' AND length(hash) = 16),
    key     BLOB NOT NULL CHECK(typeof(key) = 'blob' AND length(key) = 32),
    PRIMARY KEY (number, hash, key)
);

CREATE TABLE person_holders_past (                  -- v21
    number  INTEGER NOT NULL CHECK(typeof(number) = 'integer' AND number >= 1),
    hash    BLOB NOT NULL CHECK(typeof(hash) = 'blob' AND length(hash) = 16),
    PRIMARY KEY (number, hash)
);

CREATE TABLE person_change_times (                  -- v22
    number   INTEGER NOT NULL CHECK(typeof(number) = 'integer' AND number BETWEEN 1 AND 256),
    hash     BLOB NOT NULL CHECK(typeof(hash) = 'blob' AND length(hash) = 16),
    made_at  INTEGER CHECK(made_at IS NULL OR typeof(made_at) = 'integer'),
    PRIMARY KEY (number, hash)
);

CREATE TABLE person_change_times_lists (            -- v24
    number   INTEGER NOT NULL CHECK(typeof(number) = 'integer' AND number BETWEEN 1 AND 256),
    hash     BLOB NOT NULL CHECK(typeof(hash) = 'blob' AND length(hash) = 16),
    removed  BLOB NOT NULL CHECK(typeof(removed) = 'blob' AND length(removed) % 32 = 0),
    chain    BLOB NOT NULL CHECK(typeof(chain) = 'blob' AND length(chain) % 24 = 0),
    devices  BLOB NOT NULL CHECK(typeof(devices) = 'blob' AND length(devices) % 32 = 0),
    PRIMARY KEY (number, hash)
);

CREATE TABLE person_removed_keys_by (               -- v24
    key       BLOB PRIMARY KEY CHECK(typeof(key) = 'blob' AND length(key) = 32),
    added_by  BLOB NOT NULL CHECK(typeof(added_by) = 'blob' AND length(added_by) = 32)
);

CREATE TABLE person_removed_keys_spared (                -- v24
    key     BLOB PRIMARY KEY CHECK(typeof(key) = 'blob' AND length(key) = 32),
    number  INTEGER NOT NULL CHECK(typeof(number) = 'integer' AND number BETWEEN 1 AND 256)
);

CREATE TABLE file_arrivals_stored (                 -- v24
    place               INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id          BLOB NOT NULL CHECK(length(channel_id) = 32),
    slot                BLOB NOT NULL CHECK(length(slot) = 32),
    number              INTEGER NOT NULL CHECK(typeof(number) = 'integer' AND number >= 1),
    hash                BLOB NOT NULL CHECK(typeof(hash) = 'blob' AND length(hash) = 16),
    stored_at           INTEGER NOT NULL CHECK(typeof(stored_at) = 'integer'),
    full_signers        BLOB CHECK(full_signers IS NULL OR length(full_signers) % 16 = 0),
    before_author       BLOB CHECK(before_author IS NULL OR length(before_author) = 32),
    before_rev          INTEGER,
    before_delete       INTEGER,
    before_content      BLOB,
    before_author_sig   BLOB,
    before_channel_sig  BLOB
);
CREATE INDEX file_arrivals_stored_by_file ON file_arrivals_stored(channel_id, slot, place);

CREATE TABLE file_arrivals (                        -- v24
    stored     INTEGER NOT NULL,
    signer     BLOB NOT NULL CHECK(typeof(signer) = 'blob' AND length(signer) = 16),
    link_hash  BLOB CHECK(link_hash IS NULL OR length(link_hash) = 16),
    times      INTEGER NOT NULL DEFAULT 1 CHECK(typeof(times) = 'integer' AND times >= 1)
);
CREATE INDEX file_arrivals_by_stored ON file_arrivals(stored);

CREATE TABLE file_arrivals_dropped (                -- v24
    channel_id          BLOB NOT NULL CHECK(length(channel_id) = 32),
    slot                BLOB NOT NULL CHECK(length(slot) = 32),
    number              INTEGER NOT NULL,
    hash                BLOB NOT NULL CHECK(length(hash) = 16),
    newest_at           INTEGER NOT NULL,
    first_place         INTEGER NOT NULL,
    before_author       BLOB CHECK(before_author IS NULL OR length(before_author) = 32),
    before_rev          INTEGER,
    before_delete       INTEGER,
    before_content      BLOB,
    before_author_sig   BLOB,
    before_channel_sig  BLOB,
    PRIMARY KEY (channel_id, slot, number, hash)
);

CREATE TABLE person_clear_mark (                    -- v21
    one   INTEGER PRIMARY KEY CHECK(one = 1),
    mark  BLOB NOT NULL CHECK(typeof(mark) = 'blob' AND length(mark) = 16)
);
-- One row, written by the step with randomblob(16). A trigger after each
-- insert, update and delete of person, person_additions,
-- person_removed_keys, person_holders and person_holders_past, and of the
-- row of node_meta whose key is person.removed_past_bound, sets the mark
-- to randomblob(16): eighteen in all, person_clear_on_<table>_<write>.
```

| Table | What it holds | Decision |
|---|---|---|
| `person` | One row, or none where the device follows no phrase. What it follows: the phrase's public key, the statement key and the ID of the phrase's channel, never the words. The statement it has applied, as its signed bytes. And its state: `applied`; `fork` (it is closed: it follows no clear change, decision 2026-10-24 (removal), rule 10; stored under the old name `fork`); `removed`; `not_listed` (a later statement has its key in neither list); `not_opened` (a later statement lists it, and the secret that came with it did not open) | §4.2 to §4.5, §5 |
| `person_secrets` | The person secret it has applied (`left_at` is NULL: at most one such row), and each one it left, with when it left it. A secret that was left is kept 90 days by the device's own clock and then forgotten. Two generations can have one number, after two changes made apart. A machine that recovers is handed the secret of the generation it recovered from, and of those before it that the change entry gave the phrase (nine in all at most), and keeps each as a secret it left then | §3, §9 |
| `person_change_entries` | The change entry of the change it follows (`followed` 1), whole, to show to a relay: on a device that stopped, the one that stopped it. And up to seven heads it sets aside (`followed` 0), each with when it set it aside: eight in all (`MAX_CHANGE_HEADS`). Step 22 made it again: the latest entry was carried as the change followed, and the one made apart as a head set aside at the step's time | §4.5, §4.6; decision 2026-10-24 (removal), rule 1 |
| `person_change_times` | For each change it applied or kept, by its statement's number and hash, the time its lineage says it was made, or none for a change made on the version before. Kept after the change goes, until the device leaves its phrase, for the cut time of rule 2 | decision 2026-10-24 (removal), rule 2 |
| `person_change_times_lists` | Beside a change's time, the keys its statement lists as removed, its chain (each link its number in 8 bytes, big-endian, then its hash) and the keys it lists as devices. A removed key's cut time is worked out from them: the time of the change that first removes it, where it and the change before it are noted, and otherwise of the newest earlier change noted, less ten minutes; a key that a change on the chain of its adder's removal lists is not removed by rule 6 | decision 2026-10-24 (removal), rules 2 and 6 |
| `person_removed_keys_by` | For a key that rule 6 removed, the removed key whose record added it after that key's cut time, or in a generation made apart from its removal. Its cut is that key's | decision 2026-10-24 (removal), rule 6 |
| `person_removed_keys_spared` | A key that the person said, at the terminal of a recovery made on this device, is a device they still have, with that change's number. Rule 6 does not remove it: it is added again (decision 2026-10-04 §9, step 6) | decision 2026-10-24 (removal), rule 6 |
| `file_arrivals_stored`, `file_arrivals` | For each file, by its channel and slot, each entry the door stored that made arrivals: the generation it came in (the change followed, by number and hash), when it was stored, the version current before it as one entry (sealed again as this device's own at each carry), and, where its chain was full, the other keys its links name; and each arrival, a key's first 16 bytes and, for a link, its hash and how many times it stands. A carry goes back to the version before the first arrival it cuts, and leaves out that arrival and everything after it. At most 1,024 arrivals a file (`MAX_FILE_ARRIVALS`), the oldest going first | decision 2026-10-24 (removal), rule 7 |
| `file_arrivals_dropped` | For each file and generation, the newest time an event went past the bound, judged as an arrival of every removed key, and the place of the first event of it that went with the version current before that event (sealed again at each carry, as the events' are): where what went is cut, the file goes back to that version, and not to before the oldest event kept, which a removed key may have written | decision 2026-10-24 (removal), rule 7 |
| `file_cut`, `file_cut_written` | Each file of a folder that a carry cut, whether or not it changed what the folder holds, kept for as long as the database is; and each text the device published itself of it after its latest cut, for 30 days. `cordelia restore` puts back no version of such a file but one of those texts | decision 2026-10-24 (removal), rule 7; the review of the fixes of the removal build, H1 and M2 |
| `person_additions` | The records of additions it has seen under the applied statement, in the order it saw them, each counted or not. At most 64 devices count in all, and at most 256 records are kept as not counted | §6 |
| `person_names` | The names it holds in the generation it has applied, each with its channel's ID, so that either is found from the other: the names its folders are mapped to, and those that a carry by command or a recovery brought in (`person.names_carried`, §11.1) | §2.2, §7.3 |
| `person_hand_overs` | For each key it made a hand-over for, the last one: its pair channel, its revision there (the next is above it), when it says it was made, and whether the store still holds it. Never the hand-over, which holds the secret | §6 |
| `person_names_before` | Each name that a key had said it syncs, in the personal channel of a generation the device left, with when it left it. Written in the transaction that applies a statement. It is what a device shows of the names that no device lists yet in the new generation | §7.3, §8 |
| `person_removed_keys` | Every key that a change the device has seen and checked lists as removed, on any branch, and every device that rule 6 removed, with when it was first kept. They only grow, and go only where the device leaves its phrase. At most 2,048 (`MAX_KNOWN_REMOVED`); past them the device is closed (`person.removed_past_bound`) | decision 2026-10-24 (removal), rule 2 |
| `person_holders` | For the change it follows, and each it keeps as a head set aside, by its statement's number and hash, each key that a record of an addition under it adds, counted or not, kept apart from `person_additions` and its bound. A change's rows, and its row in `person_holders_past`, go when the device keeps it no more: at a move the change left keeps them, with the keys of its records. At most 2,048 a change (`MAX_KNOWN_HOLDERS`) | decision 2026-10-24 (removal), rule 3 |
| `person_holders_past` | Each change that a record would have given more holders than are kept. Such a change is not clear | decision 2026-10-24 (removal), rule 3 |
| `person_clear_mark` | One mark of 16 random bytes, made anew by a trigger at every write of the tables above that say whether the change followed is clear: the row of `person`, `person_additions`, the three before this one, and `person.removed_past_bound`. The node works out whether the change it follows is clear once for each mark, and reads the mark alone after that: a write undone puts back its mark with it, and a mark is never made twice | decision 2026-10-24 (removal), rules 3 and 5 |

**The person secret is in the database,** which its owner alone can read
(mode 0600), and not in a file beside it: it changes in one transaction with
the statement (decision §3). Whoever reads a device's database has the
person secret (decision §12).

### 10.4 Where a Device Stands at Each Relay (v14, v16; decision §4.6, §7.3, §16)

```sql
CREATE TABLE at_relays (
    relay       BLOB NOT NULL CHECK(length(relay) = 32),
    channel     BLOB NOT NULL CHECK(length(channel) = 32),
    mark        BLOB CHECK(mark IS NULL OR (length(mark) = 8 AND mark != zeroblob(8))),
    place       INTEGER NOT NULL DEFAULT 0 CHECK(place >= 0),
    sent_to     INTEGER NOT NULL DEFAULT 0 CHECK(sent_to >= 0),
    carried_to  INTEGER NOT NULL DEFAULT 0 CHECK(carried_to >= 0),
    from_start_at INTEGER NOT NULL DEFAULT 0        -- v39
                CHECK(typeof(from_start_at) = 'integer'),
    PRIMARY KEY (relay, channel)
);
CREATE INDEX idx_at_relays_channel ON at_relays(channel);

CREATE TABLE person_carried (
    one    INTEGER PRIMARY KEY CHECK(one = 1),
    up_to  INTEGER NOT NULL CHECK(up_to >= 0)
);

CREATE TABLE at_relays_refused (                    -- v16
    relay BLOB NOT NULL CHECK(length(relay) = 32),
    channel BLOB NOT NULL CHECK(length(channel) = 32),
    seq INTEGER NOT NULL CHECK(seq > 0),
    PRIMARY KEY (relay, channel, seq)
);
CREATE INDEX idx_at_relays_refused_channel ON at_relays_refused(channel);
```

- `at_relays`: one row for each relay, by its node key, and channel of the
  device's own. `mark` and `place` are the device's place in the relay's
  holding of the channel, where its next pull goes on from: no mark is no
  place, and the channel is read from the start. `sent_to` is how far the
  device has sent the relay what its own store holds of the channel, in the
  store's order (`entries.seq`). `carried_to` is the same for what the device
  carried into the channel when it applied a statement, which is sent by a
  rule of its own (decision §7.3). `from_start_at` is when the device last
  began to read the channel there from its start, in seconds, and 0 where it
  keeps no place yet: it does so once a week (decision §16).
- `person_carried`: one row. The store's order as it stood when the device
  last applied a statement: an entry of the device's own, in the channel of
  a name, that the store took no later than that, is one it carried.
- `at_relays_refused`: an entry that a relay had no room for, by its place in
  the store's order. How far the relay was sent the channel goes on past it,
  so that what follows is still offered; the entry is sent again after a
  wait, and its row goes when the relay holds it or the store holds it no
  more. So is an entry of the device's own that the relay said it stored, and
  did not hand when the channel was read there from its start.

A relay keeps nothing in any of them.

### 10.5 What a Person Did at a Terminal (v15, v18; decision §5.1, §6, §8)

```sql
CREATE TABLE person_typed_keys (
    key       BLOB PRIMARY KEY CHECK(length(key) = 32),
    typed_at  INTEGER NOT NULL,
    taken_at  INTEGER,
    said      TEXT,
    stood     TEXT NOT NULL DEFAULT ''               -- v18
);

CREATE TABLE person_left_out (
    key        BLOB PRIMARY KEY CHECK(length(key) = 32),
    label      TEXT NOT NULL,
    number     INTEGER NOT NULL CHECK(number >= 1),
    noted_at   INTEGER NOT NULL,
    cleared_at INTEGER                               -- v18
);

CREATE TABLE person_cleared (
    notice      BLOB PRIMARY KEY CHECK(length(notice) = 32),
    cleared_at  INTEGER NOT NULL
);

CREATE TABLE person_left (                           -- v18
    key       BLOB PRIMARY KEY CHECK(length(key) = 32),
    notice    BLOB NOT NULL CHECK(length(notice) = 32),
    number    INTEGER NOT NULL CHECK(number >= 1),
    noted_at  INTEGER NOT NULL
);
```

| Table | What it holds | Decision |
|---|---|---|
| `person_typed_keys` | A key that a person typed at `cordelia accept`, with when. A pair channel is read only with such a key, and only for an hour after it was typed. `stood` is the row of the record's 5.1 that the device stood in when its yes was said: `no_phrase`, `alone`, `several` or `not_listed`. A hand-over is taken with the key only while the device stands there. `taken_at` is when a hand-over was taken with it: the key is then spent. `said` is what became of the last hand-over read with it, in words for a person. A key that is typed takes the place of every other that is not spent, and one key at most reads: the last one typed. A row is kept for a day, to say what became of the key | §2.2, §5.1, §16 |
| `person_left_out` | A key that this device counted as a device before a statement it applied, and that is in neither of that statement's lists, with the label it was known by and the statement's number. It is shown until a person clears it (`cleared_at`) or a later statement lists it. Cleared, the row stays, so that adding that key still says what it is | §8 |
| `person_cleared` | A notice that a person has cleared here, by the 32 bytes the notice is named by. It is shown no more on this device | §5.2, §6 |
| `person_left` | A device's word that it left, kept when a statement is applied that still lists its key, where nobody had cleared it: the word itself is in a personal channel that the device reads no more. Shown until a person clears it here, or a statement lists the key no more | §5.2, §7.1 |

A relay keeps nothing in any of them.

### 10.6 sync_files and index_lines (v6, v9, v10, v17)

The adapter's records are in the tables they were in. In this version a row
is of a channel from the person's secret: `channel_id` is the channel's ID as
it is written (`cordelia_ch1...`).

```sql
CREATE TABLE sync_files (
    folder      TEXT NOT NULL,
    channel_id  TEXT NOT NULL,
    key         TEXT NOT NULL,
    hash        BLOB,                -- SHA-256 of the agreed text; NULL: deleted
    rev         INTEGER NOT NULL,
    author      BLOB,                -- v9: the key that signed the entry agreed
    chain       BLOB,                -- v17: that entry's chain
    PRIMARY KEY (folder, channel_id, key)
);
```

- A folder's record of a file is of one entry: the hash of its text, its
  revision, the key that signed it and its chain (decision §2.3, §16). Where
  a version is held in several entries, it is the one that a device writes
  over: its own where it holds one, and otherwise the one whose signer has
  the lowest key.
- `chain` is the links one after another, 32 bytes each (§9.2), with no
  count. NULL where that entry lacked what it should say.
- **When a device applies a statement** the rows of each folder go with the
  name to the name's new channel, with its rows of `index_lines`, and each
  revision in them is renumbered as §9.3 says. Local history is left as it
  is.
- Step 34 leaves both tables as they are: a device that takes this version
  from alpha.19 keeps what each folder had agreed.
- **Beside them (v24, decision 2026-10-24 (removal), rule 7):**
  `file_put_back (folder, channel_id, key)` marks a file that a carry left
  out: the record names the version the carry went back to (a NULL hash and
  revision 0 for none), and the next cycle puts that version into the file,
  whatever it holds, with what it held kept in local history alone; the
  mark goes when the record is saved again. Local history keeps what it
  held as a record set aside (`set_aside`), which `cordelia restore` does
  not put back. Step 26 adds `file_cut (folder,
  file)`, written with each mark, which stays when the mark goes: restore
  puts back no version of such a file but a text the device published
  itself after the cut (`file_cut_written`). `file_line_from (folder,
  channel_id, file, from_signers)` holds, for a record of `index_lines`, the
  keys (32 bytes each) that signed the version its line was removed from:
  no line is put back from a version that a removed key signed, where the
  cut would leave out what that key wrote in the generation the device
  follows, judged at the time of the put-back. Both move
  with the folder's records, and go with them.

### 10.7 Messages Between the Person's Own Agents (v19; decision 2026-10-09 §2.3, §2.5, §6, §7, §9.2)

What a device keeps of the messages channel beside its entries, which are in
`entries` as every channel's are. A signer is the key that signed a
message's entry, a generation is the messages channel an entry is in, kept
as the ID of its row in `message_generations`, a message's ID is 16 bytes, a
mark 16, and a time is by the device's own clock. A number, and the highest
number held, is at most 2^42 - 1 (§2.3), and a statement's number at most
256. Each column takes only its type and its bound: a blob of its length,
or an integer, and a flag 0 or 1. A flag, and a kind of `to`, need no
check of their type besides their `IN (...)`: a column of integer affinity
that holds 0 or 1 holds an integer. Nor does a generation, whose foreign
key to the integer key of `message_generations` refuses what is not one.
The fields that a row is overwritten in
before it goes take any type, since they are written over with a blob of
zeros. A test ties each bound written in the SQL to `protocol.rs`.

```sql
CREATE TABLE message_generations (
    id          INTEGER PRIMARY KEY,
    channel     BLOB NOT NULL UNIQUE CHECK(typeof(channel) = 'blob' AND length(channel) = 32),
    statement   INTEGER NOT NULL CHECK(typeof(statement) = 'integer'
                                       AND statement >= 1 AND statement <= 256),
    first_held  INTEGER NOT NULL CHECK(typeof(first_held) = 'integer')
);

CREATE TABLE message_index (
    id               BLOB PRIMARY KEY CHECK(typeof(id) = 'blob' AND length(id) = 16),
    signer           BLOB NOT NULL CHECK(typeof(signer) = 'blob' AND length(signer) = 32),
    label            TEXT NOT NULL,
    generation       INTEGER NOT NULL REFERENCES message_generations(id),
    to_kind          INTEGER NOT NULL CHECK(to_kind IN (1, 2)),
    to_name          TEXT CHECK((to_kind = 1) = (to_name IS NOT NULL)),
    from_name        TEXT NOT NULL,
    sent             INTEGER NOT NULL CHECK(typeof(sent) = 'integer'),
    subject          TEXT NOT NULL,
    thread           BLOB NOT NULL CHECK(typeof(thread) = 'blob' AND length(thread) = 16),
    answers          BLOB NOT NULL CHECK(typeof(answers) = 'blob' AND length(answers) = 16),
    asks             INTEGER NOT NULL CHECK(asks IN (0, 1)),
    link             TEXT,
    body             TEXT NOT NULL,
    first_held       INTEGER NOT NULL CHECK(typeof(first_held) = 'integer'),
    placed_at        INTEGER CHECK(placed_at IS NULL OR typeof(placed_at) = 'integer'),
    not_every_relay  INTEGER NOT NULL DEFAULT 0
                         CHECK(not_every_relay IN (0, 1))
);

CREATE INDEX idx_message_index_signer ON message_index(signer, generation);

CREATE TABLE message_numbers (
    signer      BLOB NOT NULL CHECK(typeof(signer) = 'blob' AND length(signer) = 32),
    generation  INTEGER NOT NULL REFERENCES message_generations(id),
    number      INTEGER NOT NULL CHECK(typeof(number) = 'integer'
                                       AND number >= 1 AND number <= 4398046511103),
    id          BLOB NOT NULL REFERENCES message_index(id) ON DELETE CASCADE,
    PRIMARY KEY (signer, generation, number)
);

CREATE INDEX idx_message_numbers_id ON message_numbers(id);

CREATE TABLE message_first_held (
    signer      BLOB NOT NULL CHECK(typeof(signer) = 'blob' AND length(signer) = 32),
    generation  INTEGER NOT NULL REFERENCES message_generations(id),
    number      INTEGER NOT NULL CHECK(typeof(number) = 'integer'
                                       AND number >= 1 AND number <= 4398046511103),
    id          BLOB CHECK(id IS NULL OR (typeof(id) = 'blob' AND length(id) = 16)),
    sent        INTEGER CHECK(sent IS NULL OR typeof(sent) = 'integer'),
    first_held  INTEGER NOT NULL CHECK(typeof(first_held) = 'integer'),
    CHECK((id IS NULL) = (sent IS NULL)),
    PRIMARY KEY (signer, generation, number)
);

CREATE TABLE message_signers (
    signer        BLOB NOT NULL CHECK(typeof(signer) = 'blob' AND length(signer) = 32),
    generation    INTEGER NOT NULL REFERENCES message_generations(id),
    highest       INTEGER NOT NULL CHECK(typeof(highest) = 'integer'
                                         AND highest >= 0 AND highest <= 4398046511103),
    overwritten   INTEGER NOT NULL DEFAULT 0
                      CHECK(typeof(overwritten) = 'integer' AND overwritten >= 0),
    not_messages  INTEGER NOT NULL DEFAULT 0
                      CHECK(typeof(not_messages) = 'integer' AND not_messages >= 0),
    counted_from  INTEGER CHECK(counted_from IS NULL
                                OR (typeof(counted_from) = 'integer'
                                    AND counted_from >= 1 AND counted_from <= highest)),
    PRIMARY KEY (signer, generation)
);

CREATE TABLE message_places (
    signer      BLOB NOT NULL CHECK(typeof(signer) = 'blob' AND length(signer) = 32),
    generation  INTEGER NOT NULL REFERENCES message_generations(id),
    placed_at   INTEGER NOT NULL CHECK(typeof(placed_at) = 'integer')
);

CREATE INDEX idx_message_places ON message_places(signer, generation, placed_at);

-- A list is stored without repeats: whoever writes the taking of a list
-- must keep each of its marks once, since a row is keyed by the device's
-- key and the mark.
CREATE TABLE message_lists (
    key   BLOB NOT NULL CHECK(typeof(key) = 'blob' AND length(key) = 32),
    mark  BLOB NOT NULL CHECK(typeof(mark) = 'blob' AND length(mark) = 16),
    PRIMARY KEY (key, mark)
);

CREATE INDEX idx_message_lists_mark ON message_lists(mark);

CREATE TABLE message_read_here (
    mark       BLOB PRIMARY KEY CHECK(typeof(mark) = 'blob' AND length(mark) = 16),
    seq        INTEGER NOT NULL UNIQUE CHECK(typeof(seq) = 'integer'),
    id         BLOB REFERENCES message_index(id),
    name       TEXT CHECK(name IS NULL OR length(name) >= 1),
    made_at    INTEGER NOT NULL CHECK(typeof(made_at) = 'integer'),
    merged_at  INTEGER CHECK(merged_at IS NULL OR typeof(merged_at) = 'integer'),
    CHECK((id IS NULL) = (name IS NULL)),
    CHECK(id IS NOT NULL OR merged_at IS NOT NULL)
);

CREATE INDEX idx_message_read_here_id ON message_read_here(id);

CREATE TABLE message_announced (
    id    BLOB NOT NULL REFERENCES message_index(id) ON DELETE CASCADE,
    name  TEXT NOT NULL CHECK(length(name) >= 1),
    PRIMARY KEY (id, name)
);

CREATE TABLE message_read_by_a_person (
    id  BLOB PRIMARY KEY REFERENCES message_index(id) ON DELETE CASCADE
);

CREATE TABLE message_sends (
    sent_at  INTEGER NOT NULL CHECK(typeof(sent_at) = 'integer'),
    name     TEXT CHECK(name IS NULL OR length(name) >= 1),
    to_all   INTEGER NOT NULL CHECK(to_all IN (0, 1)),
    CHECK(name IS NOT NULL OR to_all = 0)
);

CREATE INDEX idx_message_sends_at ON message_sends(sent_at);

CREATE TABLE message_kept (
    id          BLOB PRIMARY KEY CHECK(typeof(id) = 'blob' AND length(id) = 16),
    generation  INTEGER NOT NULL REFERENCES message_generations(id),
    value       BLOB NOT NULL CHECK(typeof(value) = 'blob' AND length(value) = 1936),
    sent        INTEGER NOT NULL CHECK(typeof(sent) = 'integer'),
    kept_at     INTEGER NOT NULL CHECK(typeof(kept_at) = 'integer'),
    again       INTEGER NOT NULL DEFAULT 0 CHECK(typeof(again) = 'integer' AND again IN (0, 1))
);

CREATE TABLE message_kept_numbers (
    id      BLOB NOT NULL REFERENCES message_kept(id) ON DELETE CASCADE,
    number  INTEGER NOT NULL CHECK(typeof(number) = 'integer'
                                   AND number >= 1 AND number <= 4398046511103),
    PRIMARY KEY (id, number)
);

CREATE TABLE message_kept_taken (
    id     BLOB NOT NULL REFERENCES message_kept(id) ON DELETE CASCADE,
    relay  BLOB NOT NULL CHECK(typeof(relay) = 'blob' AND length(relay) = 32),
    PRIMARY KEY (id, relay)
);
```

- `message_generations`: one row for each messages channel the device has
  held, by an integer ID that is the generation in every other table, with
  the channel's ID (unique), the number of the statement that began it, and
  when the device first held it. A statement's number is not a generation: a
  device alone under a phrase that makes a new phrase is at statement 1
  again, with a new messages channel (§9.2). A generation other than the one
  the device stands applied under goes at the hourly task once it holds no
  index row and no kept value, with its rows of first holding, its signers
  and its places (§7.1).
- `message_index`: one row for each message the device holds opened, by its
  ID, with every field it was opened to (decision 2026-10-09 §2.2): the label
  the device knew its signer by, `to_kind` (1: one name, in `to_name`; 2:
  every name, and no `to_name`), `from_name`, `sent`, the subject, `thread`
  and `answers` (zeros where none), whether it asks for an answer, the link
  (NULL where none), the body, when the device first held it, and its place:
  when it was first shown, NULL until then (§6, §7.1); and `not_every_relay`,
  1 where it is the device's own and its kept value was dropped before every
  relay had taken it, which `log` says (§2.3, §4.1). `summary`, `read` and
  `log` read it, and open no entry. A message is looked up by its ID and its
  generation: one held in another generation is not shown again, and is not
  held at a number of this one. **A row that goes is overwritten first:**
  its body, link, subject, `from_name` and `to_name` are written over with
  zeros of the same length, and then it is deleted, with its marks and its
  rows of numbers held, in one transaction (§7.1).
- `message_numbers`: the numbers each message is held at. A message held at
  two numbers is one row of the index and two here.
- `message_first_held`: one row for each live number held, with its ID,
  `sent` and when it was first held; or with no ID and no `sent` where the
  number was first held as a clearing, which counts it as gone and never as
  overwritten (§2.5). It outlives the index row, so that an entry taken
  again at a live number after its 30 days is not shown again.
- `message_signers`: for each signer and generation, H (`highest`), the
  highest number held of a message or a clearing, and the counts of numbers
  overwritten before they were shown and of entries that were not messages,
  and `counted_from`, the first number of that signer held in that
  generation, or a lower one held after it while it was live, from which
  the overwritten are counted, NULL until one is held, and never above H
  (§2.5).
- `message_places`: the time of each place given to a signer, kept for the
  hour of the reader's rate (§6).
- `message_lists`: the marks of the latest list of each other device, by its
  key (§7.2). A list is stored without repeats, which whoever writes the
  taking of a list must do.
- `message_read_here`: the device's own table of what its agents read: each
  mark, with the message's ID and the name that read it, and when it was
  made; or the mark alone, where it was merged from the device's own list on
  a relay and no message has been found for it, with when (§7.2). `seq` is
  the table's order, unique on the device: the newest is the highest, and a
  mark merged as older than any held takes one below the lowest. When a
  message's row goes from the index, each of its marks stays as the mark
  alone, `merged_at` being when it became so; its key to the index has no
  cascade.
- `message_announced` and `message_read_by_a_person`: the device's own marks,
  that `summary` announced a message to the agent of a name here, and that a
  person read it here. They are never synced.
- `message_sends`: one row for each send, by the device's clock, with the name
  of the folder's agent and whether it was to every name; a send again has no
  name (§6).
- `message_kept`, `message_kept_numbers` and `message_kept_taken`: each
  message of the device's own that not every relay has taken: its value as it
  was sent (always 1,936 bytes), the numbers it was sent under, and the relays
  that have taken it (§2.3); and `again`, 1 where it waits to be sent again
  under the next number: a relay answered that it holds another entry of the
  device's at its newest number, or handed back the device's own entry over it.
  What a relay answered of a push of the messages channel is kept here in the
  write that moves `sent_to` for it (`at_relays`), so that neither is kept
  without the other.

**`secure_delete` is not a step.** A personal node sets SQLite's
`secure_delete` on its store's connection where it opens it, before the
schema's steps run, and on no relay's: on a personal node it covers every table. After each hourly clearing
a personal node runs `PRAGMA wal_checkpoint(TRUNCATE)` (§7.1), and
then leaves the log room for one change (decision 2026-12-25 (full disk),
rule 2). A relay keeps
nothing in any of these tables.

**Nor is `fullfsync`.** A personal node sets it at the same place. On a Mac an
ordinary flush can end while the data is still in the disk's own memory, and a
power cut then loses what was committed, or damages the database. With it, each
commit and each checkpoint is on the disk once it is done. On Linux it changes
nothing. A relay does not set it.

---

## 11. Stored Keys and Counters

### 11.1 node_meta

`node_meta` (v4) is a table of keys and values. The keys of this version:

| Key | Value | Whose |
|---|---|---|
| `sync.claude.dir`, `sync.claude.last_dir` | The Claude Code directory that sync is on for; and the one it last ran with, kept while sync is off | A device's settings: kept |
| `sync.claude.mappings` | JSON array of declared mappings, `[{"folder": "/abs/path", "name": "..."}]` | Kept |
| `sync.claude.home`, `sync.claude.home_name` | Whether home memory is off on this device, and the name that home memory syncs under or last did | Kept |
| `sync.claude.exclude` | JSON array of the project names, and the folders, kept off this device while everything found synced. Only what is mapped syncs, so there is nothing left to exclude; what an older panel sends is still stored (decision §10.1, rule 5) | Kept |
| `sync.never` | JSON array of the folders and names that never sync on this device, each as `cordelia sync never` writes it (cordelia-node#50). Anything else there is a list that cannot be read, and then no folder syncs. An older version ignores it, and syncs what is mapped | Kept |
| `sync.never.told` | JSON object: the `list` that was asked under; whether it covers `home` memory; and `answers`, one for each mapped folder and for each that was mapped and whose name this device still has: its `mapping`, what ruled it out (`ruled_out`, or null), `since` when, and the other directories whose memory Claude Code kept in the same folder (`recorded`). A mapped folder with no answer here under the list as it stands does not sync until it is asked | An answer is kept until its name goes from this device |
| `sync.claude.report` | JSON report of the last sync cycle, written again by each cycle | |
| `sync.claude.last_change` | When a cycle last sent or received a memory (RFC 3339) | Kept: the sync loop writes it |
| `sync.claude.activity` | JSON object, for each name that syncs, of when this device last received and last sent a memory under it | Kept: the sync loop writes it |
| `person.not_carried` | JSON of the files whose record could not be carried when the device applied the statement it has applied: each as the name it syncs under and the file. Replaced at each statement applied. A file goes from it once it has met its channel (a folder has a record of it there at the end of a cycle), and a name's files go when the device stops the name | Decision §4.2 |
| `person.removed_a_key` | Present where the statement that the device has applied removes a key that the statement it held before did not, as the device found it when it applied the statement. A renewal removes nobody, though its list of removed keys names every key removed so far. Written at each statement applied. Its value is the JSON array of those keys in hex, which `/devices/list` gives as `newly_removed` (decision 2026-11-11 (plain words)); `1`, an earlier version's value, names none. A status shows a removal as not yet applied by every device only where it is present | Decision §10.1 |
| `person.names_carried` | JSON array of the names that the device holds by a carry that a person asked for, or by a recovery, with no folder of its own mapped to them. It holds each, and lists it in the personal channel, whether or not sync is on. A name goes from the list when the device stops it | Decision §7.3, §9 |
| `person.look_pending` | Present while the look of a recovery that was made on this machine has not ended: set where the recovery's statement is applied, and removed when the look has carried what it takes, or when a later statement is applied. While it is present the machine does not write that it has sent what it carried | Decision §8, §9 |
| `person.recovered` | The number of the change that a recovery made on this machine, as an integer in text: set where the recovery's statement is applied. `cordelia recover`, run again, says it. Absent where no recovery was made here, or one was made on an earlier version | Decision 2026-10-17 §14, rule 14.5 |
| `messages.list_again` | How many times in a row the device's list of what its agents read was written again because a relay answered that it holds another at the revision pushed, since a list was last written for a mark it lacked. A list's marks go under at most four revisions (`AGENT_MESSAGE_SENDS_MAX`), as a message's do | Decision 2026-10-09 §2.4 |
| `messages.listed_seq` | The highest `seq` of the device's table of what its agents read when it last wrote its list, as an integer in text. A mark above it was made since and is not yet said. A merge of the device's own later list puts what the table lacked just above it, moving the marks made since up, and raises it to the highest of the marks merged. Absent where the device never wrote a list from this store; a mark made later is always above it | Decision 2026-10-09 §2.4, §7.2 |
| `messages.display` | JSON object of a person's display on this device: `on`, whether a person turned it on; `marked`, how many messages it marked as read by them, which never starts again; and `last_marked`, when the last was, in seconds, or null. Absent where it was never on | Decision 2026-12-26 (a display), section 3 |
| `person.removed_labels` | JSON object of what the device called each key that a statement it applied removed, by the key in hex. A statement lists removed keys bare, and a person names one by its label at `cordelia sync carry --from`. A key that the device never knew by a label is not in it | Decision §7.3 |
| `person.moved_from` | JSON array of the moves the device made (decision 2026-10-24 (removal), rule 9), the latest last, up to eight (`MAX_CHANGE_HEADS`): each the change entry of the change it left, in hex (`from`), and what a command that waits after that change says of the move (`says`). The look gives it as `moved`, and `cordelia change-made` ends with status 3 where it names the change that the command made. It goes when the device leaves its phrase | Decision 2026-10-24 (removal), rule 9 |
| `secret.opener` | This device as an opener of secrets (§9.14): the opener's key in hex, a space, and in base64 the block that the device's chip opens to the opener's seed, 8,192 bytes at most (`SECRET_CHIP_BLOCK_MAX_BYTES`). On Linux the block is what systemd's service gave, and its first 16 bytes name the kind of key. It is written in one transaction with the opener's record. It opens nothing without the chip | Decision 2026-12-22 (native lock), rule 2. It goes when the device leaves its phrase |
| `usage.sighting_secret` | The secret a node hashes peer keys with for its usage counts. It never leaves the node | Kept |

Step 34 removes five keys that only the older kind and the first start of
an earlier version read: `personal_channel_id`,
`membership.accepted_personal_from`, `first_start.done`, `sync.claude.all`
(the stored scope of everything found) and `sync.claude.notice` (the
notice of the folders that stopped syncing at that first start) (decision
2026-11-10 (older kind), rules 5 and 9).

The four `person.*` keys that a device writes under a phrase, and
`person.not_carried`, go when the device leaves its phrase.

### 11.2 counters

| Name | Value |
|---|---|
| `entry_seq` | The order in which this node stored its `entries` (v11) |

Step 34 deletes the counters of `items`: `item_seq` (v5), and `item_count`
and `item_bytes` (v13), whose triggers go with `items`. `entry_seq` keeps
its value.

### 11.3 The Guard

Gone (decision 2026-11-10 (older kind), rule 9): no node sets it. Where an
earlier version's first start set the trigger `moved_on_takes_no_channel`
on `channels`, step 34 drops it with that table.

---

## 12. The Lock on a Data Directory

> **v1 status.** The first start of a personal node, and its copy, are gone
> (decision 2026-11-10 (older kind), rule 9): no mark, no copy into
> `before-<version>`, no step that empties rows, no guard and no handling of
> key files. A database at step 33 has had it. Where it has not (a command
> stepped it, or it was held for want of room), it has no copy, and step 34
> drops its rows of the older kind (§5.2). A folder `channel-keys/` or
> `before-<version>` that an earlier version left is read by nothing, and a
> person may remove it. What this section said of the first start is at
> [c3cc5756](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/specs/data-formats.md).
> The lock stays.

**The lock.** A data directory is one node's. A node of any role takes an
advisory lock on a file in it, `node.lock` (mode 0600, and empty), after the
port of its local API is bound and before it opens the database, and holds
it for as long as the process lives. A second node that is started on the
same directory says that another is running there, and stops, with nothing
changed. On a volume that knows no such lock the node starts, and says so in
its log.

**At each start that is not held up**, a personal node judges the change
entries it kept (`person::judge_kept`; decision 2026-10-24 (removal), rule
12), before its sync loop and its first pass are started.

---

## 13. References

| Document | What It Defines |
|----------|----------------|
| specs/ecies-envelope-encryption.md | ECIES envelope format (§4.4), item encryption (§5), key ring (§6.4), CBOR signing (§11) |
| specs/channels-api.md | REST API endpoints, error codes |
| [specs/channel-naming.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/specs/channel-naming.md) | Channel ID derivation (§4), prefix disambiguation (§5), of the older kind |
| [specs/search-indexing.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/search-indexing.md) | FTS5 + sqlite-vec DDL (§2), indexing pipeline |
| specs/identity.md | Key types, entity ID format |
| specs/network-protocol.md | The streams of entries (§4.9) |
| decisions/2026-10-04-a-persons-devices.md | A channel from its secret, the statement, the change entry, adding, removing and recovery: what §9 to §11 are the forms of |
| decisions/2026-11-10-removing-the-older-kind.md | The baseline, step 34, and the refusal of a database from before alpha.19 (§3, §5) |
| reference/step4-test-vectors.json | Vectors for the derivations of §9.1 |
| reference/native-lock-test-vectors.json | Vectors for the records of §9.14 |

---

*Draft: 2026-03-12. Closes buildability gaps for WP2/WP3/WP4 implementation.*
