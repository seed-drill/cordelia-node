//! The sweep of old deletes in a device's own store (decision 2026-10-04
//! §2.3, §7.3, §16; decision 2026-09-30 §4.4).
//!
//! A delete is a version: it is stored, sent and carried like a text, so
//! that a device which was away learns that a file was deleted. It is
//! held for 90 days (`KEYED_TOMBSTONE_RETENTION_DAYS`), counted from when
//! this device stored the entry, and then it goes ([`sweep_deletes`]). A
//! delete that is carried at a statement is a new entry, so its 90 days
//! start again there.
//!
//! **A sweep takes only deletes** (§16). An entry that is no delete
//! stays where it is, whatever goes around it. Which deletes go turns on
//! what the device can know of their slot:
//!
//! - **In the channel of a name it holds,** the device reads the slot as
//!   it reads it for a folder: with the name's secret, under the
//!   statement it has applied, and with its word on who counts. The
//!   slot's old deletes go where its current version is a delete, and the
//!   device has held every entry that is that delete for 90 days.
//!   - **They stay while the slot holds an entry that is no delete and
//!     that the store took before the delete.** Were the delete to go,
//!     that entry would be the slot's version again, and a file that was
//!     deleted would come back. (An entry that is no delete and that came
//!     after the delete is another thing: the file written again by a
//!     device that never saw the delete, or that holds nothing of it. It
//!     stays, and is the slot's version once the delete has gone.)
//!   - **They stay while one is the device's own and no relay was sent it**
//!     (below).
//!   - **They stay while a folder's record names a text there.** Such a
//!     folder has not taken the delete yet: with the delete gone, its
//!     file would meet the channel as a new file does, and be published
//!     again. Once every folder has agreed that the file is deleted, the
//!     delete goes, and those records go with it: no folder's record
//!     names a version that the store holds no more.
//! - **In any other channel of its own** (the personal channel, and the
//!   pair channel of a hand-over it made), an entry is one device's own
//!   word, whatever another key wrote in its slot. A slot's deletes go
//!   there only where every entry in it is a delete that the device has
//!   held for 90 days, as a relay sweeps a slot, and some relay was sent
//!   its own.
//!
//! **A delete of the device's own goes only once some relay was sent it**
//! ([`was_sent`]). The 90 days are how long the other devices have to hear
//! of a delete, and they hear of it from a relay. A device that reaches none
//! for longer, or whose clock was far behind when it wrote, would otherwise
//! drop a delete that nobody heard of as soon as it reached one: the file
//! would stay on every other device, and be refused on this one by the row
//! that the sweep kept, with no word on either side. A delete that another
//! key signed came from a relay.
//!
//! **What a sweep takes is kept** (§2.3, "What a sweep keeps"): for each
//! author whose delete went, the slot, the author and the highest
//! revision that went. The store takes no entry of that author in that
//! slot below it, nor one at it that is no delete, from a relay, another
//! device or a carry: with nothing left to compare it with, an older
//! revision of the file would be the file again. The delete itself it
//! takes back, as a store that never swept it would. A file made again on
//! this device starts above every revision that went, so it reaches at
//! once a device that still holds the delete.
//!
//! **A channel that a sweep took anything of is read again from its
//! start, at every relay** (§16). A relay that still holds the delete
//! hands it again, and the device holds it for 90 days more, as before
//! this version: it stands again over an older text that a relay hands
//! late. The read was first for a file made again below the delete by
//! the delete's own author: the row now refuses that file (below).
//!
//! A device that follows no phrase holds no channel of its own, and one
//! that has stopped keeps what it holds until a person acts: neither
//! sweeps anything.
//!
//! **What a sweep costs.** A row for each author whose delete went, kept
//! with the secret of its generation. A file made again by the delete's
//! author, on a device that holds no row of it, starts at the first
//! revision. Such a device swept on a version before this one, even if it
//! has been upgraded since. Or its database is new, or it left and came
//! back. The file is below the delete on a node that still holds it, and
//! below the row on one that swept it, and reaches neither until it is
//! written above them (§2.3, "Its limits").

use std::collections::{BTreeSet, HashMap};

use rusqlite::Connection;

use cordelia_core::protocol::{KEYED_TOMBSTONE_RETENTION_DAYS, SECRETS_CHANNEL_NAME};
use cordelia_crypto::bech32::encode_channel_id;
use cordelia_crypto::derive;
use cordelia_crypto::entry::Value;
use cordelia_crypto::version;
use cordelia_storage::at_relays as places;
use cordelia_storage::entries;
use cordelia_storage::person::{self as held_rows, State};
use cordelia_storage::sync_state;

use crate::person::{PersonError, in_one};
use crate::publish::Standing;

/// How long a delete is held, in seconds.
const DELETE_HELD_SECS: i64 = KEYED_TOMBSTONE_RETENTION_DAYS as i64 * 24 * 60 * 60;

/// What a sweep of old deletes did on a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Swept {
    /// How many slots it took deletes of.
    pub slots: usize,
    /// How many entries went: each of them a delete.
    pub entries: usize,
    /// How many slots keep their delete, though it is old, because a
    /// folder's record names a text there.
    pub kept_for_a_folder: usize,
    /// How many slots keep their delete, though it is old, because an
    /// entry that is no delete was stored there before it.
    pub kept_over_an_entry: usize,
    /// How many slots keep their delete, though it is old, because it is
    /// this device's own and no relay was sent it.
    pub kept_to_send: usize,
    /// How many channels it took something of: each is read again from
    /// its start, at every relay.
    pub read_again: usize,
}

/// Drop from the store of the device whose key is `own` each delete that it
/// has held for 90 days and that may go (see the module's documentation), at
/// `now`, the device's time in seconds, and forget the device's places in
/// each channel that something went from. All of it happens, or none.
pub fn sweep_deletes(conn: &Connection, own: &[u8; 32], now: i64) -> Result<Swept, PersonError> {
    in_one(conn, || {
        let standing = match Standing::of(conn) {
            Ok(standing) if standing.held.state == State::Applied => standing,
            Ok(_) | Err(PersonError::FollowsNoPhrase) => return Ok(Swept::default()),
            Err(e) => return Err(e),
        };
        let by = now.saturating_sub(DELETE_HELD_SECS);
        // The channels of the person's own that are of no name, in which
        // whatever this device writes is for a relay.
        let personal = derive::channel_id(&derive::personal_secret(&standing.secret)?)?;
        let messages = derive::channel_id(&derive::messages_secret(&standing.secret)?)?;
        // The channel of each name the device holds, with its secret.
        let mut names: HashMap<[u8; 32], [u8; 32]> = HashMap::new();
        for held in held_rows::names(conn)? {
            let secret = derive::own_secret(&standing.secret, &held.name)?;
            names.insert(derive::channel_id(&secret)?, secret);
        }
        // The names of the person's secrets are swept as any name's files.
        let secrets = standing.name_secret(conn, SECRETS_CHANNEL_NAME)?;
        names.insert(derive::channel_id(&secrets)?, secrets);

        let mut swept = Swept::default();
        // The channels that something went from.
        let mut taken_of: BTreeSet<[u8; 32]> = BTreeSet::new();
        for (channel, slot) in entries::slots_with_a_delete_stored(conn, by)? {
            let goes = match names.get(&channel) {
                Some(secret) => match of_a_name(conn, &standing, own, &channel, &slot, secret, by)?
                {
                    Judged::Goes => true,
                    Judged::KeptForAFolder => {
                        swept.kept_for_a_folder += 1;
                        false
                    }
                    Judged::KeptOverAnEntry => {
                        swept.kept_over_an_entry += 1;
                        false
                    }
                    Judged::KeptToSend => {
                        swept.kept_to_send += 1;
                        false
                    }
                    Judged::Stays => false,
                },
                None => {
                    let old = entries::holds_only_deletes_stored(conn, &channel, &slot, by)?;
                    // Of any other channel (the pair channel of a hand-over,
                    // or of a share) nothing is kept here of a relay that was
                    // sent nothing of it. A hand-over that went nowhere has a
                    // delete that is for nobody, and what is kept of a relay
                    // goes once its delete went everywhere.
                    let for_a_relay = channel == personal
                        || channel == messages
                        || places::keeps_any_anywhere(conn, &channel)?;
                    let to_send =
                        old && for_a_relay && !was_sent(conn, own, &channel, &slot, false, by)?;
                    swept.kept_to_send += usize::from(to_send);
                    old && !to_send
                }
            };
            if goes {
                // The deletes, and nothing else: an entry that is no
                // delete stays.
                swept.entries += entries::remove_deletes_stored(conn, &channel, &slot, by)?;
                swept.slots += 1;
                taken_of.insert(channel);
            }
        }
        // Each channel that something went from is read again from its
        // start, at every relay: a delete that a relay still holds comes
        // back, and stands again over an older text that a relay hands
        // late (decision 2026-10-04 §16).
        for channel in &taken_of {
            places::forget_places_of(conn, channel)?;
        }
        swept.read_again = taken_of.len();
        Ok(swept)
    })
}

/// What a sweep makes of one slot in the channel of a name.
enum Judged {
    /// Its current version is a delete held for 90 days, no entry that is
    /// no delete came before it, no folder's record names a text there, and
    /// some relay was sent the device's own: its old deletes go, with each
    /// folder's record that the file is deleted.
    Goes,
    /// They would go, and a folder's record names a text there.
    KeptForAFolder,
    /// Its current version is a delete held for 90 days, and the slot
    /// holds an entry that is no delete and that came before it: with the
    /// delete gone, that entry would be the file again.
    KeptOverAnEntry,
    /// They would go, and one is the device's own that no relay was sent.
    KeptToSend,
    /// Its current version is no delete, or one that is not old yet.
    Stays,
}

/// Whether some relay was sent the delete that the device whose key is `own`
/// signed in one slot, and that its store took by the time `by`
/// ([`places::some_relay_was_sent`]): so too where there is none. `of_a_name`
/// says that the channel is a name's.
fn was_sent(
    conn: &Connection,
    own: &[u8; 32],
    channel: &[u8; 32],
    slot: &[u8; 32],
    of_a_name: bool,
    by: i64,
) -> Result<bool, PersonError> {
    let stored = entries::slot_stored(conn, channel, slot)?;
    let goes = stored
        .iter()
        .find(|held| held.entry.author == *own && held.entry.delete && held.stored_at <= by);
    Ok(match goes {
        Some(held) => places::some_relay_was_sent(conn, channel, held.seq, of_a_name)?,
        None => true,
    })
}

/// Judge one slot of the channel of a name that the device holds, whose
/// secret is `secret`: `by` is the time at or before which a delete that
/// goes was stored. A slot whose deletes go has its folders' records of
/// the delete forgotten here.
fn of_a_name(
    conn: &Connection,
    standing: &Standing,
    own: &[u8; 32],
    channel: &[u8; 32],
    slot: &[u8; 32],
    secret: &[u8; 32],
    by: i64,
) -> Result<Judged, PersonError> {
    let stored = entries::slot_stored(conn, channel, slot)?;
    let checked: Vec<_> = stored
        .iter()
        .filter_map(|held| held.entry.clone().check().ok())
        .collect();
    let read = version::current(&checked, secret, standing.number(), |key| {
        standing.counting.counts(key)
    })?;
    let Some(current) = read.current else {
        return Ok(Judged::Stays);
    };
    if current.value != Value::Delete {
        return Ok(Judged::Stays);
    }
    // The device has held the delete for 90 days in every entry that is
    // it: one that arrived since says that a device still wrote it then.
    let of_the_delete = |held: &&entries::StoredEntry| {
        let id = held.entry.id();
        current.entries.iter().any(|one| one.id == id)
    };
    let held_long = current.entries.iter().all(|one| {
        stored
            .iter()
            .any(|held| held.entry.id() == one.id && held.stored_at <= by)
    });
    if !held_long {
        return Ok(Judged::Stays);
    }
    // An entry that is no delete, and that the store took before the
    // last entry of the delete: whoever signed it, and whether or not it
    // is read today. The delete is what keeps it from being the file.
    let delete_came = stored
        .iter()
        .filter(of_the_delete)
        .map(|held| held.seq)
        .max();
    let under = stored
        .iter()
        .any(|held| !held.entry.delete && Some(held.seq) < delete_came);
    if under {
        return Ok(Judged::KeptOverAnEntry);
    }
    let written = encode_channel_id(channel)?;
    if sync_state::names_a_text(conn, &written, &current.name)? {
        return Ok(Judged::KeptForAFolder);
    }
    if !was_sent(conn, own, channel, slot, true, by)? {
        return Ok(Judged::KeptToSend);
    }
    sync_state::forget_deleted(conn, &written, &current.name)?;
    Ok(Judged::Goes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::publish::{PlannedAgainst, Published, Write, publish};
    use crate::several::{Machine, Several};
    use cordelia_storage::sync_state::Agreed;

    const DAY: i64 = 24 * 60 * 60;
    const RELAY: [u8; 32] = [0xa1; 32];
    const OTHER_RELAY: [u8; 32] = [0xa2; 32];
    const MARK: [u8; 8] = [0x4d, 1, 2, 3, 4, 5, 6, 7];

    /// The sweep of `on` at `now`, by what its relays were sent.
    fn swept_as_it_is(on: &Machine, now: i64) -> Swept {
        sweep_deletes(&on.conn, &on.key(), now).unwrap()
    }

    /// The place that `on` keeps at `relay` in `channel`.
    fn place_at(on: &Machine, relay: &[u8; 32], channel: &[u8; 32]) -> Option<([u8; 8], u64)> {
        places::kept(&on.conn, relay, channel).unwrap().place
    }

    /// The channel of `name` on `on`.
    fn channel_of(on: &Machine, name: &str) -> [u8; 32] {
        derive::channel_id(&on.own(name)).unwrap()
    }

    /// Device `n` writes a delete under `file` in `name`, over what it
    /// reads there.
    fn deletes(s: &mut Several, n: usize, name: &str, file: &str) {
        let now = s.tick();
        let on = &s[n];
        let write = Write {
            name,
            file,
            value: Value::Delete,
            planned: PlannedAgainst::what_is_in(&on.slot(name, file)),
            merge: None,
        };
        let made = publish(&on.conn, &on.identity, &write, now).unwrap();
        assert!(matches!(made, Published::Made(_)), "{made:?}");
    }

    /// The channel of `name` on `on`, as a folder's record writes it.
    fn written(on: &Machine, name: &str) -> String {
        encode_channel_id(&derive::channel_id(&on.own(name)).unwrap()).unwrap()
    }

    /// A folder's record of `file` in `name`: a text where `said` is one,
    /// and that the file is deleted otherwise.
    fn records(on: &Machine, folder: &str, name: &str, file: &str, said: Option<&str>) {
        let agreed = Agreed {
            hash: said.map(|said| cordelia_crypto::sha256(said.as_bytes())),
            rev: 1,
            signer: Some(on.key()),
            chain: Some(Vec::new()),
        };
        sync_state::save(&on.conn, folder, &written(on, name), file, &agreed).unwrap();
    }

    fn recorded(on: &Machine, name: &str) -> Vec<(String, String)> {
        sync_state::files(&on.conn, &written(on, name)).unwrap()
    }

    /// How many entries the device holds of the channel of `name`.
    fn held_of(on: &Machine, name: &str) -> usize {
        on.stored_in(&on.own(name)).len()
    }

    /// In the channel of a name, a slot's delete goes where it is the
    /// slot's current version and the device has held it for 90 days, and
    /// not a second before (decision 2026-10-04 §2.3, §7.3, §16). **Only
    /// deletes go.** A slot whose current version is a text stays,
    /// however old a delete below it is. And a delete stays while the
    /// slot holds an entry that is no delete and that came before it:
    /// that entry would be the file again, and no file comes back.
    ///
    /// The device forgets its places, at every relay, in a channel that
    /// the sweep took something of, and in no other; and none where the
    /// sweep took nothing.
    #[test]
    fn test_a_sweep_takes_the_deletes_held_for_90_days_and_nothing_else() {
        assert_eq!(KEYED_TOMBSTONE_RETENTION_DAYS, 90);
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "lab");
        s.write(0, "lab", "gone.md", "a text that its writer deletes");
        s.write(0, "lab", "under.md", "a text that another device deletes");
        s.write(0, "lab", "kept.md", "a text that stays");
        s.meet(&[0, 1]);
        // Device 0 deletes a file of its own: a store holds one entry for
        // an author in a slot, so the delete is all that the slot holds.
        deletes(&mut s, 0, "lab", "gone.md");
        let deleted = s.now;
        // Device 1 deletes another: its delete stands beside device 0's
        // text in the slot.
        deletes(&mut s, 1, "lab", "under.md");
        // And it deletes another that device 0 then writes again, above
        // the delete: the slot's current version is a text.
        s.write(1, "lab", "back.md", "first");
        deletes(&mut s, 1, "lab", "back.md");
        s.meet(&[0, 1]);
        s.write(0, "lab", "back.md", "written again");
        s.meet(&[0, 1]);
        let stored = s.now;
        for n in 0..2 {
            for file in ["gone.md", "under.md"] {
                assert_eq!(s[n].slot("lab", file).current.unwrap().value, Value::Delete);
            }
            assert_eq!(held_of(&s[n], "lab"), 6, "device {n}");
        }
        let on = &s[0];
        let (lab, personal) = (
            channel_of(on, "lab"),
            derive::channel_id(&on.personal()).unwrap(),
        );
        let reaches = |channel: &[u8; 32]| {
            for relay in [RELAY, OTHER_RELAY] {
                places::keep_place(&on.conn, &relay, channel, &MARK, 7).unwrap();
                places::sent(&on.conn, &relay, channel, 5).unwrap();
            }
        };
        reaches(&lab);
        reaches(&personal);
        let there = Some((MARK, 7));

        // A second short of 90 days from when this device stored its
        // delete, nothing goes, and no place is forgotten.
        let none = on.sweeps(deleted + 90 * DAY - 1);
        assert_eq!(none, Swept::default());
        assert_eq!(held_of(on, "lab"), 6);
        assert_eq!(place_at(on, &RELAY, &lab), there);
        // At 90 days the delete of `gone.md` goes: the slot holds
        // nothing. The delete that device 1 wrote is not old here yet.
        let swept = on.sweeps(deleted + 90 * DAY);
        assert_eq!(
            swept,
            Swept {
                slots: 1,
                entries: 1,
                read_again: 1,
                ..Swept::default()
            }
        );
        assert!(on.slot("lab", "gone.md").current.is_none());
        assert_eq!(held_of(on, "lab"), 5);
        // The name's channel is read again from its start, at each
        // relay: what was sent there is kept. A place in another channel
        // stays.
        for relay in [RELAY, OTHER_RELAY] {
            let kept = places::kept(&on.conn, &relay, &lab).unwrap();
            assert_eq!((kept.place, kept.sent_to), (None, 5));
            assert_eq!(place_at(on, &relay, &personal), there);
        }

        // Once everything is 90 days old: the delete of `under.md` stays,
        // over the text that came before it, and that text is not the
        // file again. The others stay. Nothing went, so no place is
        // forgotten.
        reaches(&lab);
        for long_after in [stored + 90 * DAY, stored + 3650 * DAY] {
            let swept = on.sweeps(long_after);
            assert_eq!(
                swept,
                Swept {
                    kept_over_an_entry: 1,
                    ..Swept::default()
                }
            );
        }
        assert_eq!(
            on.slot("lab", "under.md").current.unwrap().value,
            Value::Delete
        );
        assert_eq!(
            on.text("lab", "kept.md").as_deref(),
            Some("a text that stays")
        );
        assert_eq!(on.text("lab", "back.md").as_deref(), Some("written again"));
        assert_eq!(held_of(on, "lab"), 5);
        assert_eq!(place_at(on, &RELAY, &lab), there);
        // The other device is as it was until its own sweep.
        assert_eq!(held_of(&s[1], "lab"), 6);
    }

    /// **A file made again under a swept name is above its delete, and
    /// reaches at once a device that still holds the delete** (decision
    /// 2026-10-04 §2.3, "What a sweep keeps"). Device 0 writes a file and
    /// deletes it, and device 1 stores that delete ten days after device
    /// 0 did. At its 90 days device 0's delete goes, and it keeps the
    /// delete's revision. The file is made again there, above it. Device
    /// 1 takes it at once, over the delete it still holds; at its own 90
    /// days nothing goes, and the file stays.
    #[test]
    fn test_a_file_made_again_under_a_swept_name_reaches_a_device_that_holds_the_delete() {
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "lab");
        let first = s.write(0, "lab", "again.md", "first");
        s.write(0, "lab", "other.md", "stays");
        deletes(&mut s, 0, "lab", "again.md");
        let deleted = s[0].slot("lab", "again.md").current.unwrap();
        let early = s.now;
        s.now += 10 * DAY;
        s.pass(0, 1);
        let late = s.now;
        assert_eq!(held_of(&s[1], "lab"), 2);

        // Device 0's 90 days: its delete goes, and the slot holds
        // nothing. The file is made again there, above the delete.
        let swept = s[0].sweeps(early + 90 * DAY);
        assert_eq!((swept.slots, swept.entries, swept.read_again), (1, 1, 1));
        assert!(s[0].slot("lab", "again.md").current.is_none());
        s.now = early + 91 * DAY;
        let again = s.write(0, "lab", "again.md", "made again");
        assert!(again.rev > deleted.rev && deleted.rev > first.rev);

        // Device 1 is handed it, and takes it over the delete.
        s.pass(0, 1);
        let on = &s[1];
        assert_eq!(on.text("lab", "again.md").as_deref(), Some("made again"));
        // At its own 90 days nothing goes: the file is the slot's version.
        let swept = on.sweeps(late + 90 * DAY);
        assert_eq!(swept, Swept::default());
        assert_eq!(on.text("lab", "again.md").as_deref(), Some("made again"));
        assert_eq!(on.text("lab", "other.md").as_deref(), Some("stays"));
    }

    /// **A file written by a device that never saw the delete stays on
    /// every device, also after a change of devices** (decision 2026-10-04
    /// §2.3, §16). Device 0 writes a file and deletes it, and device 1
    /// stores the delete ten days after device 0 did. Device 0 sweeps it
    /// at its 90 days. Device 2 never saw the delete, and writes the file
    /// below the delete's revision: over the first text, or with nothing
    /// before it. Device 1 keeps that text below its delete, which came
    /// first. At its own 90 days the delete goes, and the text is the file.
    /// At the next change of devices each device carries the text.
    #[test]
    fn test_a_file_written_by_a_device_that_never_saw_the_delete_stays_on_every_device() {
        for had_the_first in [true, false] {
            let mut s = Several::of_one_person(3);
            s.hold(&[0, 1, 2], "lab");
            s.write(0, "lab", "plan.md", "v1");
            if had_the_first {
                s.pass(0, 2);
            }
            s.write(0, "lab", "plan.md", "v2");
            s.write(0, "lab", "plan.md", "v3");
            deletes(&mut s, 0, "lab", "plan.md");
            let deleted = s[0].slot("lab", "plan.md").current.unwrap();
            let early = s.now;
            s.now += 10 * DAY;
            s.pass(0, 1);
            let late = s.now;
            let swept = s[0].sweeps(early + 90 * DAY);
            assert_eq!(swept.slots, 1, "{had_the_first}");

            s.now = early + 95 * DAY;
            let written = s.write(2, "lab", "plan.md", "the edit of device 2");
            assert!(written.rev < deleted.rev, "{had_the_first}");
            s.pass(2, 0);
            s.pass(2, 1);
            s.pass(0, 2);
            let text = |s: &Several, n: usize| s[n].text("lab", "plan.md");
            let live = Some("the edit of device 2".to_string());
            assert_eq!(text(&s, 0), live, "{had_the_first}");
            assert_eq!(text(&s, 2), live, "{had_the_first}");
            // Device 1 keeps it below the delete, until its own 90 days.
            assert_eq!(text(&s, 1).as_deref(), Some("Delete"), "{had_the_first}");
            let swept = s[1].sweeps(late + 90 * DAY);
            assert_eq!(swept.slots, 1, "{had_the_first}");
            assert_eq!(text(&s, 1), live, "{had_the_first}");

            // A change of devices: each carries the text.
            s.now = late + 200 * DAY;
            let change = s.change(0, &[0, 1, 2], &[]);
            let now = s.tick();
            for n in [1, 2] {
                crate::person::shown(&s[n].conn, &s[n].identity, &change, now).unwrap();
            }
            s.meet(&[0, 1, 2]);
            s.meet(&[0, 1, 2]);
            for n in 0..3 {
                assert_eq!(text(&s, n), live, "device {n}, {had_the_first}");
            }
        }
    }

    /// A slot stays while a folder's record names a text there: that
    /// folder has not taken the delete, and with the slot gone its file
    /// would be published again. Once every folder has agreed that the
    /// file is deleted the slot goes, and those records go with it.
    #[test]
    fn test_a_delete_stays_while_a_folders_record_names_a_text_there() {
        let mut s = Several::of_one_person(1);
        s.hold(&[0], "lab");
        s.write(0, "lab", "gone.md", "a text");
        s.write(0, "lab", "other.md", "another");
        deletes(&mut s, 0, "lab", "gone.md");
        let long_after = s.now + 91 * DAY;
        let on = &s[0];
        // Two folders sync the name. One has agreed the delete, and the
        // other still has the text.
        records(on, "/home/sam/one", "lab", "gone.md", None);
        records(on, "/home/sam/two", "lab", "gone.md", Some("a text"));
        records(on, "/home/sam/two", "lab", "other.md", Some("another"));

        let swept = on.sweeps(long_after);
        assert_eq!(
            swept,
            Swept {
                kept_for_a_folder: 1,
                ..Swept::default()
            }
        );
        assert_eq!(
            on.slot("lab", "gone.md").current.unwrap().value,
            Value::Delete
        );
        assert_eq!(recorded(on, "lab").len(), 3);

        // The second folder takes the delete: the slot goes, with both
        // folders' records that the file is deleted. A record of another
        // file stays, and so does that file.
        records(on, "/home/sam/two", "lab", "gone.md", None);
        let swept = on.sweeps(long_after);
        assert_eq!(
            swept,
            Swept {
                slots: 1,
                entries: 1,
                read_again: 1,
                ..Swept::default()
            }
        );
        assert!(on.slot("lab", "gone.md").current.is_none());
        assert_eq!(
            recorded(on, "lab"),
            [("/home/sam/two".to_string(), "other.md".to_string())]
        );
        assert_eq!(on.text("lab", "other.md").as_deref(), Some("another"));
    }

    /// A delete is held for 90 days from when this device stored the
    /// entry that is it. Where the device holds the delete in two
    /// entries (two devices wrote it), each has to be old: one that
    /// arrived since says that a device still wrote it then.
    #[test]
    fn test_a_delete_is_old_only_once_every_entry_of_it_is() {
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "lab");
        s.write(0, "lab", "gone.md", "a text");
        s.meet(&[0, 1]);
        // Each deletes it apart: one version, in two entries.
        deletes(&mut s, 0, "lab", "gone.md");
        deletes(&mut s, 1, "lab", "gone.md");
        let own_stored = s.now;
        // Device 1's delete reaches device 0 ten days later.
        s.now += 10 * DAY;
        s.pass(1, 0);
        let arrived = s.now;
        let on = &s[0];
        let current = on.slot("lab", "gone.md").current.unwrap();
        assert_eq!(
            (current.value.clone(), current.entries.len()),
            (Value::Delete, 2)
        );

        assert_eq!(on.sweeps(own_stored + 90 * DAY), Swept::default());
        assert_eq!(on.sweeps(arrived + 90 * DAY - 1), Swept::default());
        let swept = on.sweeps(arrived + 90 * DAY);
        assert_eq!((swept.slots, swept.entries), (1, 2));
    }

    /// Where two devices wrote a delete apart, it is one version in two
    /// entries, and it came whole with the last of them. A text that the
    /// store took before that keeps the delete, though it came after the
    /// first entry of it: it was written by a device that had seen
    /// neither, and with the delete gone it would be the file.
    #[test]
    fn test_a_delete_stays_over_an_entry_that_came_before_the_last_entry_of_it() {
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 1, 2], "lab");
        // Devices 0 and 2 each write the file, apart. Device 1 sees
        // device 0's text, and each of the two deletes it.
        s.write(0, "lab", "apart.md", "of device 0");
        s.write(2, "lab", "apart.md", "of device 2");
        s.meet(&[0, 1]);
        deletes(&mut s, 0, "lab", "apart.md");
        deletes(&mut s, 1, "lab", "apart.md");
        // Device 0 is handed device 2's text, and then device 1's delete.
        s.pass(2, 0);
        s.pass(1, 0);
        let stored = s.now;
        let on = &s[0];
        let current = on.slot("lab", "apart.md").current.unwrap();
        assert_eq!(
            (current.value.clone(), current.entries.len()),
            (Value::Delete, 2)
        );
        assert_eq!(held_of(on, "lab"), 3);

        let swept = on.sweeps(stored + 90 * DAY);
        assert_eq!(
            swept,
            Swept {
                kept_over_an_entry: 1,
                ..Swept::default()
            }
        );
        assert_eq!(held_of(on, "lab"), 3);
        assert_eq!(
            on.slot("lab", "apart.md").current.unwrap().value,
            Value::Delete
        );
    }

    /// In the personal channel an entry is one device's own word, whatever
    /// another key wrote in its slot: a slot goes only where every entry
    /// in it is a delete held for 90 days. A device's word that it syncs a
    /// name stays, though another device's delete in that slot is old and
    /// at a higher revision.
    #[test]
    fn test_in_the_personal_channel_a_slot_goes_only_where_every_word_is_an_old_delete() {
        use crate::names::{say, unsay};
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "lab");
        s.hold(&[0, 1], "old");
        let now = s.tick();
        for n in 0..2 {
            for name in ["lab", "old"] {
                assert!(say(&s[n].conn, &s[n].identity, name, now).unwrap());
            }
        }
        // Device 1 says, stops, says and stops again, so that its delete
        // is above device 0's word. Both stop syncing `old`.
        for step in 0..3 {
            let now = s.tick();
            let on = &s[1];
            match step % 2 {
                0 => assert!(unsay(&on.conn, &on.identity, "lab", now).unwrap()),
                _ => assert!(say(&on.conn, &on.identity, "lab", now).unwrap()),
            }
        }
        let now = s.tick();
        for n in 0..2 {
            assert!(unsay(&s[n].conn, &s[n].identity, "old", now).unwrap());
        }
        s.meet(&[0, 1]);
        let long_after = s.now + 91 * DAY;
        let on = &s[0];
        let listed = |on: &Machine| -> Vec<String> {
            crate::names::listed(&on.conn)
                .unwrap()
                .into_iter()
                .map(|listed| listed.name)
                .collect()
        };
        assert_eq!(listed(on), ["lab"]);
        let personal = on.stored_in(&on.personal()).len();

        let swept = on.sweeps(long_after);
        // The slot of `old` goes, with both devices' deletes. The slot
        // of `lab` stays whole: device 0's word is there.
        assert_eq!((swept.slots, swept.entries), (1, 2));
        assert_eq!(on.stored_in(&on.personal()).len(), personal - 2);
        assert_eq!(listed(on), ["lab"]);
    }

    /// A device that follows no phrase has nothing to sweep, and one that
    /// has stopped keeps what it holds until a person acts.
    #[test]
    fn test_a_device_that_has_stopped_sweeps_nothing() {
        let fresh = Several::new(1);
        assert_eq!(
            fresh[0].sweeps(crate::several::START + 3650 * DAY),
            Swept::default()
        );

        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "lab");
        s.write(0, "lab", "gone.md", "a text");
        deletes(&mut s, 0, "lab", "gone.md");
        s.meet(&[0, 1]);
        let long_after = s.now + 91 * DAY;
        // Eighty days on device 1 is removed, and learns of it.
        s.now += 80 * DAY;
        let change = s.change(0, &[0], &[1]);
        let carried = s.now;
        let now = s.tick();
        let on = &s[1];
        crate::person::shown(&on.conn, &on.identity, &change, now).unwrap();
        assert_eq!(on.state(), State::Removed);
        let before = on.everything();
        assert_eq!(on.sweeps(long_after), Swept::default());
        assert_eq!(on.everything(), before);
        // The device that goes on carried the delete: it is a new entry
        // there, and its 90 days started again when it was carried.
        let on = &s[0];
        assert_eq!(
            on.slot("lab", "gone.md").current.unwrap().value,
            Value::Delete
        );
        assert_eq!(on.sweeps(long_after), Swept::default());
        assert_eq!(on.sweeps(carried + 90 * DAY - 1), Swept::default());
        let swept = on.sweeps(carried + 90 * DAY);
        assert_eq!((swept.slots, swept.entries), (1, 1));
    }

    /// What a sweep takes is kept (decision 2026-10-04 §2.3, "What a sweep
    /// keeps"). An older revision of a file, handed to a device after its
    /// delete went, is refused at the door, and so is a word of the
    /// personal channel that was deleted. The delete itself is taken back.
    /// A file made again starts above the delete, and the other device
    /// takes it. And a word said again after its delete went is above it,
    /// and is taken too.
    #[test]
    fn test_after_a_sweep_an_older_revision_is_refused_and_one_made_again_is_above() {
        use crate::take::{Taken, take};
        use cordelia_storage::entries::Outcome;
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "lab");
        let first = s.write(0, "lab", "gone.md", "a first text");
        s.write(0, "lab", "gone.md", "a later text");
        s.meet(&[0, 1]);
        deletes(&mut s, 0, "lab", "gone.md");
        let said = s.tick();
        let own_word = |s: &Several| {
            entries::author_entry(
                &s[0].conn,
                &derive::channel_id(&s[0].personal()).unwrap(),
                &word_slot(&s[0], "garden"),
                &s[0].identity.public_key(),
            )
            .unwrap()
            .unwrap()
            .entry
            .check()
            .unwrap()
        };
        crate::names::say(&s[0].conn, &s[0].identity, "garden", said).unwrap();
        let word_said = own_word(&s);
        crate::names::unsay(&s[0].conn, &s[0].identity, "garden", said).unwrap();
        let unsaid = own_word(&s);
        s.meet(&[0, 1]);
        let deleted = s[0].slot("lab", "gone.md").current.unwrap();
        assert_eq!(deleted.value, Value::Delete);
        let the_delete = s[0]
            .stored()
            .into_iter()
            .find(|entry| entry.id() == deleted.entries[0].id)
            .unwrap();
        let later = s.now + 90 * DAY;
        for n in 0..2 {
            let swept = s[n].sweeps(later);
            assert!(swept.slots >= 2, "device {n}: {swept:?}");
            assert!(s[n].slot("lab", "gone.md").current.is_none());
        }

        // Handed again, the first text is refused on both, and so is the
        // word that was deleted.
        for n in 0..2 {
            for old in [&first, &word_said] {
                let taken = take(&s[n].conn, &s[n].identity, old, later).unwrap();
                assert!(
                    matches!(
                        taken,
                        Taken::Own {
                            stored: Outcome::OlderThanHeld,
                            ..
                        }
                    ),
                    "device {n}: {taken:?}"
                );
            }
            assert!(s[n].slot("lab", "gone.md").current.is_none());
        }
        // A relay that still holds the delete hands it to device 1: it is
        // taken back, and the file is still deleted there.
        let taken = take(&s[1].conn, &s[1].identity, &the_delete, later).unwrap();
        assert!(
            matches!(
                taken,
                Taken::Own {
                    stored: Outcome::Stored,
                    ..
                }
            ),
            "{taken:?}"
        );
        assert_eq!(s[1].text("lab", "gone.md").as_deref(), Some("Delete"));

        // Made again, the file is above the delete, and device 1 takes it.
        let again = s.write(0, "lab", "gone.md", "made again");
        assert!(
            again.rev > deleted.rev,
            "{} over {}",
            again.rev,
            deleted.rev
        );
        s.meet(&[0, 1]);
        assert_eq!(s[1].text("lab", "gone.md").as_deref(), Some("made again"));
        // And the name's word, said again, is above its delete.
        let now = s.tick();
        crate::names::say(&s[0].conn, &s[0].identity, "garden", now).unwrap();
        s.meet(&[0, 1]);
        let word = entries::author_entry(
            &s[1].conn,
            &derive::channel_id(&s[1].personal()).unwrap(),
            &word_slot(&s[1], "garden"),
            &s[0].identity.public_key(),
        )
        .unwrap()
        .expect("device 1 takes the word said again");
        assert!(word.entry.rev > unsaid.rev);
        assert!(!word.entry.delete);
    }

    /// The delete over a hand-over is written again once a sweep took it,
    /// and the store takes it back (decision 2026-10-04 §2.3, "What a
    /// sweep keeps"): a relay that was out of reach for 90 days still
    /// waits for it. It is written once, and not again at each pass.
    #[test]
    fn test_the_delete_over_a_hand_over_is_written_once_again_after_a_sweep() {
        use crate::adding::{drop_old_hand_overs, write_over_dropped};
        let mut s = Several::new(2);
        s.make_phrase(0);
        let added = s.hand(0, 1);
        let on = &s[0];
        let pair = derive::pair_secret(&on.identity, &s.key(1)).unwrap();
        places::sending(&on.conn, &RELAY, &added.hand_over.channel).unwrap();
        let later = s.now + 3 * 60 * 60;
        drop_old_hand_overs(&on.conn, later).unwrap();
        let over = |at| write_over_dropped(&on.conn, &on.identity, at).unwrap();
        assert_eq!(over(later), 1);
        let held = on.stored_in(&pair).len();
        assert!(held > 0);
        assert_eq!(over(later + 1), 0);
        let swept = on.sweeps(later + 90 * DAY);
        assert!(swept.slots > 0, "{swept:?}");
        assert!(on.stored_in(&pair).is_empty());
        // Written again once, and taken: not again at the next pass.
        assert_eq!(over(later + 90 * DAY), 1);
        assert_eq!(on.stored_in(&pair).len(), held);
        assert_eq!(over(later + 90 * DAY + 1), 0);
    }

    /// A hand-over made again after a sweep took the delete over the last
    /// one is above that delete (decision 2026-10-04 §2.3, "What a sweep
    /// keeps"), also where the clock was set back to before it: below, or
    /// at it as no delete, the store would refuse it.
    #[test]
    fn test_a_hand_over_made_again_after_a_sweep_is_above_the_delete_that_went() {
        use crate::adding::{drop_old_hand_overs, write_over_dropped};
        let mut s = Several::new(2);
        s.make_phrase(0);
        let start = s.now;
        let added = s.hand(0, 1);
        let pair = derive::pair_secret(&s[0].identity, &s.key(1)).unwrap();
        places::sending(&s[0].conn, &RELAY, &added.hand_over.channel).unwrap();
        let later = s.now + 3 * 60 * 60;
        drop_old_hand_overs(&s[0].conn, later).unwrap();
        assert_eq!(
            write_over_dropped(&s[0].conn, &s[0].identity, later).unwrap(),
            1
        );
        let swept = s[0].sweeps(later + 90 * DAY);
        assert!(swept.slots > 0, "{swept:?}");
        assert!(s[0].stored_in(&pair).is_empty());
        // The clock is set back to when the first was made.
        s.now = start;
        let again = s.hand(0, 1);
        assert!(again.hand_over.rev > added.hand_over.rev + 1);
        let held = s[0].stored_in(&pair);
        assert!(
            held.iter().any(|entry| entry.id() == again.hand_over.id()),
            "{held:?}"
        );
    }

    /// Another key's delete in the slot of a device's own word holds
    /// nothing back once it is swept (decision 2026-10-04 §2.3, "What a
    /// sweep keeps"): a device's next word starts above its own row only.
    /// Device 2 writes a delete at the top of the band in the slots of
    /// device 0's word for a name, and of its word that it left. After the
    /// sweep, device 0 says the name and begins to leave all the same.
    #[test]
    fn test_another_keys_swept_delete_holds_back_no_word_of_a_device() {
        use crate::take::take;
        let mut s = Several::of_one_person(3);
        let top = ((s[0].number() + 1) << cordelia_core::protocol::REV_COUNT_BITS) - 1;
        let now = s.tick();
        let personal = s[0].personal();
        let left = crate::leaving::left_name(&s.key(0)).unwrap();
        for name in [crate::names::word_name("garden"), left] {
            let entry =
                crate::several::entry_by(&s[2].identity, &personal, top, &name, Value::Delete, &[]);
            take(&s[0].conn, &s[0].identity, &entry, now).unwrap();
        }
        let later = now + 90 * DAY;
        let swept = s[0].sweeps(later);
        assert!(swept.slots >= 2, "{swept:?}");
        crate::names::say(&s[0].conn, &s[0].identity, "garden", later).unwrap();
        let begun = crate::leaving::begin(&s[0].conn, &s[0].identity, later).unwrap();
        assert!(begun.word.is_some());
    }

    /// The slot of the word of `name` in the personal channel of `on`.
    fn word_slot(on: &Machine, name: &str) -> [u8; 32] {
        cordelia_crypto::slots::slot_id(
            &derive::slot_key(&on.personal()).unwrap(),
            &crate::names::word_name(name),
        )
    }

    /// **A delete goes only once some relay was sent it** (decision
    /// 2026-10-04 §2.3). Device 0 is away from every relay for longer than a
    /// delete is kept, and deleted a file meanwhile. The delete stays until
    /// it was sent, so the other device hears of it, and the file is gone on
    /// both. Then it goes at its next sweep. So it is for a delete that is
    /// old only because the clock was behind when it was written.
    #[test]
    fn test_a_delete_that_no_relay_was_sent_stays_until_one_was() {
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "lab");
        s.write(0, "lab", "gone.md", "a text");
        s.meet(&[0, 1]);
        for n in 0..2 {
            s[n].is_sent_all(&RELAY);
        }
        deletes(&mut s, 0, "lab", "gone.md");
        let kept = Swept {
            kept_to_send: 1,
            ..Swept::default()
        };
        for days in [90, 91, 3650] {
            let later = s.now + days * DAY;
            assert_eq!(swept_as_it_is(&s[0], later), kept, "{days}");
        }
        // It reaches the other device, whose file goes.
        let lab = channel_of(&s[0], "lab");
        let delete = s[0].slot("lab", "gone.md").highest;
        s.meet(&[0, 1]);
        assert_eq!(s[1].slot("lab", "gone.md").highest, delete);
        assert_eq!(s[1].text("lab", "gone.md").as_deref(), Some("Delete"));
        // A relay with no room for it was not sent it.
        let last = places::last_taken(&s[0].conn, &lab).unwrap();
        places::refused(&s[0].conn, &RELAY, &lab, last).unwrap();
        places::sent(&s[0].conn, &RELAY, &lab, last).unwrap();
        let later = s.now + 91 * DAY;
        assert_eq!(swept_as_it_is(&s[0], later), kept);
        // Another that took it was: it goes.
        places::sent(&s[0].conn, &OTHER_RELAY, &lab, last).unwrap();
        assert_eq!(swept_as_it_is(&s[0], later).entries, 1);
        assert_eq!(s[0].text("lab", "gone.md"), None);
    }

    /// What was sent to a relay is of the relay as it stands now. One that
    /// holds the channel anew, one that was found to lack the delete, and one
    /// that the device is set up with no more, do not have it: where no other
    /// was sent it, the delete stays.
    #[test]
    fn test_a_delete_stays_where_the_relay_that_was_sent_it_has_it_no_more() {
        let of = |what: &dyn Fn(&Machine, &[u8; 32], i64)| -> Swept {
            let mut s = Several::of_one_person(1);
            s.hold(&[0], "lab");
            s.write(0, "lab", "gone.md", "a text");
            deletes(&mut s, 0, "lab", "gone.md");
            s[0].is_sent_all(&RELAY);
            let lab = channel_of(&s[0], "lab");
            let last = places::last_taken(&s[0].conn, &lab).unwrap();
            what(&s[0], &lab, last);
            swept_as_it_is(&s[0], s.now + 90 * DAY)
        };
        assert_eq!(of(&|_, _, _| {}).entries, 1);
        let anew = of(&|on, lab, _| {
            places::start_again(&on.conn, &RELAY, lab).unwrap();
        });
        let lacks = of(&|on, lab, last| {
            places::wait_again(&on.conn, &RELAY, lab, &[last]).unwrap();
        });
        let no_more = of(&|on, _, _| {
            places::forget_relays_but(&on.conn, &[OTHER_RELAY]).unwrap();
        });
        for swept in [anew, lacks, no_more] {
            assert_eq!((swept.entries, swept.kept_to_send), (0, 1), "{swept:?}");
        }
    }

    /// What a device carried at a change of devices is a delete of its own in
    /// the new channel, and is sent apart from what came since: how far a
    /// relay was sent the one says nothing of the other.
    #[test]
    fn test_a_carried_delete_stays_until_what_was_carried_was_sent() {
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 1], "lab");
        s.write(0, "lab", "gone.md", "a text");
        deletes(&mut s, 0, "lab", "gone.md");
        s.change(0, &[0, 1], &[2]);
        let on = &s[0];
        let lab = channel_of(on, "lab");
        let last = places::last_taken(&on.conn, &lab).unwrap();
        assert!(last > 0 && last <= places::carried_up_to(&on.conn).unwrap());
        let later = s.now + 91 * DAY;
        places::sent(&on.conn, &RELAY, &lab, last + 100).unwrap();
        let swept = swept_as_it_is(on, later);
        assert_eq!((swept.entries, swept.kept_to_send), (0, 1), "{swept:?}");
        places::carried(&on.conn, &RELAY, &lab, last).unwrap();
        assert_eq!(swept_as_it_is(on, later).entries, 1);
    }

    /// A device's word that it syncs a name no more goes only once some relay
    /// was sent it: until then every other device reads the word before it.
    #[test]
    fn test_a_word_taken_back_stays_until_a_relay_was_sent_it() {
        let mut s = Several::of_one_person(1);
        s.hold(&[0], "lab");
        let now = s.tick();
        crate::names::say(&s[0].conn, &s[0].identity, "lab", now).unwrap();
        s[0].is_sent_all(&RELAY);
        let now = s.tick();
        crate::names::stop(&s[0].conn, &s[0].identity, "lab", now).unwrap();
        let later = s.now + 91 * DAY;
        let swept = swept_as_it_is(&s[0], later);
        assert_eq!((swept.entries, swept.kept_to_send), (0, 1), "{swept:?}");
        // So it is where the device keeps nothing of any relay.
        places::forget_relays_but(&s[0].conn, &[]).unwrap();
        let swept = swept_as_it_is(&s[0], later);
        assert_eq!((swept.entries, swept.kept_to_send), (0, 1), "{swept:?}");
        s[0].is_sent_all(&RELAY);
        assert_eq!(swept_as_it_is(&s[0], later).entries, 1);
    }

    /// The limit that §2.3 states, under what the rule does not cover: a
    /// delete that a device made while it was away takes away a file that
    /// another device made meanwhile under that name, where the delete's
    /// revision is the higher one. It was so within 90 days before the delete
    /// was kept until it is sent, and it is so after them too.
    #[test]
    fn test_a_delete_made_while_away_can_take_a_file_made_anew_of_that_name() {
        for days in [10, 91] {
            let mut s = Several::of_one_person(2);
            s.hold(&[0, 1], "lab");
            s.meet(&[0, 1]);
            s.write(0, "lab", "notes.md", "made while away");
            deletes(&mut s, 0, "lab", "notes.md");
            s.now += days * DAY;
            s.write(1, "lab", "notes.md", "another file");
            let swept = swept_as_it_is(&s[0], s.now);
            assert_eq!(swept.entries, 0, "{days}");
            s.meet(&[0, 1]);
            for n in 0..2 {
                let said = s[n].text("lab", "notes.md");
                assert_eq!(said.as_deref(), Some("Delete"), "{days} days, device {n}");
            }
        }
    }
}
