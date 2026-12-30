//! Entries that no version of Cordelia writes, signed by a device of the
//! person's (decision 2026-10-04 §2.3, "An entry that no version writes").
//!
//! Every entry of a name's channel is sealed by one function, under the key
//! that the channel's own secret gives, at a revision by one rule. So one
//! that does not open there, or that stands at a revision that no entry may
//! have, was made by something else, which has the channel's secret and that
//! device's key. The person is told which device it is, until they remove
//! it or clear the notice (`cordelia devices --clear`), across a restart. A
//! new such entry tells of it again.
//!
//! What is kept is written at the door ([`crate::take`]), in the write that
//! stores the entry, and shown as a notice ([`crate::look`]).
//!
//! **One in a band above the statement's is not stored** (§2.3), so the store
//! cannot say whether it was handed before: each relay hands it, and again once
//! a week. What was told of is kept here instead ([`Planted::refused`]), so that
//! a notice that a person cleared stays cleared.

use std::collections::BTreeMap;

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use cordelia_core::protocol::PLANTED_NOTED_MAX;
use cordelia_storage::meta;

use crate::person::PersonError;

/// What one device's key signed so.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Planted {
    /// The file that each stands over, by its slot in hex: its name and the
    /// name it syncs under, and `None` where this device knows no file there.
    /// `PLANTED_NOTED_MAX` at most.
    pub(crate) over: BTreeMap<String, Option<(String, String)>>,
    /// Whether there are more than that.
    pub(crate) more: bool,
    /// The slots, in hex, of those that this device refused, each with the
    /// highest revision that it was told of: `PLANTED_NOTED_MAX` at most. They
    /// stay when the person clears the notice, and go at a change, which comes
    /// with other channels. Past the bound, what a person cleared is told of
    /// again when a relay hands it again.
    #[serde(default)]
    pub(crate) refused: BTreeMap<String, u64>,
}

impl Planted {
    /// How many of the files told of stand under one that this device refused:
    /// where its own key signed it, nothing that this device writes there goes
    /// above it.
    pub(crate) fn refused_over(&self) -> usize {
        let told = |slot: &&String| self.over.contains_key(*slot);
        self.refused.keys().filter(told).count()
    }
}

/// What is kept, by the device's key in hex.
type Kept = BTreeMap<String, Planted>;

fn kept(conn: &Connection) -> Result<Kept, PersonError> {
    let kept = meta::get(conn, meta::PERSON_PLANTED)?;
    Ok(kept
        .and_then(|kept| serde_json::from_str(&kept).ok())
        .unwrap_or_default())
}

/// Have `make` change what is kept: written only where it did, since a flood of
/// them past the bound says nothing more.
fn change(conn: &Connection, make: impl FnOnce(&mut Kept)) -> Result<(), PersonError> {
    let before = kept(conn)?;
    let mut after = before.clone();
    make(&mut after);
    after.retain(|_, planted| *planted != Planted::default());
    if after == before {
        return Ok(());
    }
    if after.is_empty() {
        return Ok(meta::remove(conn, meta::PERSON_PLANTED)?);
    }
    let after = serde_json::to_string(&after)
        .map_err(|e| PersonError::Held(format!("the entries that no version writes: {e}")))?;
    Ok(meta::set(conn, meta::PERSON_PLANTED, &after)?)
}

/// The key `by` signed such an entry in `slot`, over `file`: a file's name,
/// and the name it syncs under. A file is told of once: after a change it is in
/// another slot.
pub(crate) fn note(
    conn: &Connection,
    by: &[u8; 32],
    slot: &[u8; 32],
    file: Option<(String, String)>,
) -> Result<(), PersonError> {
    change(conn, |all| {
        let of_it = all.entry(hex::encode(by)).or_default();
        let slot = hex::encode(slot);
        of_it.over.retain(|_, over| over.is_none() || *over != file);
        if of_it.over.len() < PLANTED_NOTED_MAX || of_it.over.contains_key(&slot) {
            of_it.over.insert(slot, file);
        } else {
            of_it.more = true;
        }
    })
}

/// Whether one that the key `by` signed in `slot` at `rev`, and that this device
/// refuses, was not told of yet.
pub(crate) fn is_new(
    conn: &Connection,
    by: &[u8; 32],
    slot: &[u8; 32],
    rev: u64,
) -> Result<bool, PersonError> {
    let all = kept(conn)?;
    let told = all.get(&hex::encode(by));
    let told = told.and_then(|planted| planted.refused.get(&hex::encode(slot)));
    Ok(told.is_none_or(|told| *told < rev))
}

/// [`note`], of one at `rev` that this device refuses.
pub(crate) fn note_refused(
    conn: &Connection,
    by: &[u8; 32],
    slot: &[u8; 32],
    rev: u64,
    file: Option<(String, String)>,
) -> Result<(), PersonError> {
    change(conn, |all| {
        let refused = &mut all.entry(hex::encode(by)).or_default().refused;
        let slot = hex::encode(slot);
        if refused.len() < PLANTED_NOTED_MAX || refused.contains_key(&slot) {
            refused.insert(slot, rev);
        }
    })?;
    note(conn, by, slot, file)
}

/// Each device's key that signed one that the person is to be told of, with
/// what it stands over.
pub(crate) fn all(conn: &Connection) -> Result<Vec<([u8; 32], Planted)>, PersonError> {
    let of_a_key = |(key, planted): (String, Planted)| {
        let key: [u8; 32] = hex::decode(key).ok()?.try_into().ok()?;
        (!planted.over.is_empty()).then_some((key, planted))
    };
    Ok(kept(conn)?.into_iter().filter_map(of_a_key).collect())
}

/// A person cleared the notice of the key `key`: nothing more is told of it
/// until it signs another.
pub(crate) fn cleared(conn: &Connection, key: &[u8; 32]) -> Result<(), PersonError> {
    change(conn, |all| {
        if let Some(planted) = all.get_mut(&hex::encode(key)) {
            planted.over.clear();
            planted.more = false;
        }
    })
}

/// A change was applied: nothing more is told of a key that it does not list,
/// as `lists` says. Every channel is another one, in which nothing was refused
/// yet.
pub(crate) fn changed(
    conn: &Connection,
    lists: impl Fn(&[u8; 32]) -> bool,
) -> Result<(), PersonError> {
    change(conn, |all| {
        all.retain(|key, _| {
            let key = hex::decode(key).ok().and_then(|key| key.try_into().ok());
            key.is_some_and(|key| lists(&key))
        });
        for planted in all.values_mut() {
            planted.refused.clear();
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::look::{self, Notice};
    use crate::several::{EACH_UNREADABLE, Several, Unreadable, entry_by, no_version, text};
    use crate::take::{NotTaken, Taken, take, take_to_read};
    use cordelia_core::protocol::{REV_BAND_HALF, REV_COUNT_BITS};
    use cordelia_core::revision::may_be_under;
    use cordelia_crypto::bech32::encode_channel_id;
    use cordelia_crypto::derive;
    use cordelia_crypto::entry::CheckedEntry;
    use cordelia_storage::sync_state::{self, Agreed};

    const PLANTED: Unreadable = Unreadable::DoesNotOpen;

    /// The notices of this kind that device `n` shows.
    fn told(s: &Several, n: usize) -> Vec<Notice> {
        let look = look::look(&s[n].conn, &s[n].identity, &Default::default(), s.now).unwrap();
        let of_it = |notice: &Notice| notice.kind == "planted";
        look.notices.into_iter().filter(of_it).collect()
    }

    fn given(s: &mut Several, n: usize, entry: &CheckedEntry) {
        let now = s.tick();
        take(&s[n].conn, &s[n].identity, entry, now).unwrap();
    }

    fn cleared(s: &mut Several, n: usize, notice: &Notice) {
        let now = s.tick();
        let id: [u8; 32] = hex::decode(&notice.id).unwrap().try_into().unwrap();
        let gone = look::clear(&s[n].conn, &s[n].identity, &id, now).unwrap();
        assert_eq!(gone.as_ref(), Some(notice));
    }

    fn two() -> Several {
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 1, 2], "lab");
        s.write(0, "lab", "a.md", "the text");
        s.meet(&[0, 1, 2]);
        // A folder of device 0's has agreed the file: so it knows its name.
        let channel = derive::channel_id(&s[0].own("lab")).unwrap();
        let channel = encode_channel_id(&channel).unwrap();
        let agreed = Agreed {
            hash: None,
            rev: 1,
            signer: None,
            chain: None,
        };
        sync_state::save(&s[0].conn, "folder", &channel, "a.md", &agreed).unwrap();
        s
    }

    /// **A device whose key signed what no version of Cordelia writes is told
    /// of, by name, with the file, until a person clears it or removes it.** A
    /// change that keeps it does not end it, and nor does the same entry handed
    /// again raise it once it is cleared. Another one does.
    #[test]
    fn a_device_that_signed_what_no_version_writes_is_told_of_until_it_is_ended() {
        let mut s = two();
        let entry = no_version(&s[0].own("lab"), &s[1].identity, "a.md", 9, PLANTED);
        given(&mut s, 0, &entry);
        // And in a slot of no file that this device knows.
        let other = no_version(&s[0].own("lab"), &s[1].identity, "none.md", 9, PLANTED);
        given(&mut s, 0, &other);
        let notices = told(&s, 0);
        assert_eq!(notices.len(), 1);
        let by = notices[0].device.clone().unwrap();
        assert_eq!(by.label, "device 1");
        let says = &notices[0].says;
        assert!(
            says.contains(&by.named()) && says.contains(&by.key),
            "{says}"
        );
        assert!(
            says.contains("for 2 files: \"a.md\" in lab and 1 more."),
            "{says}"
        );
        assert!(told(&s, 2).is_empty());

        cleared(&mut s, 0, &notices[0]);
        given(&mut s, 0, &entry);
        assert!(told(&s, 0).is_empty(), "the store had it");
        let again = no_version(&s[0].own("lab"), &s[1].identity, "a.md", 10, PLANTED);
        given(&mut s, 0, &again);
        assert!(told(&s, 0)[0].says.contains("for 1 file: \"a.md\" in lab."));

        s.change(0, &[0, 1, 2], &[]);
        assert_eq!(told(&s, 0).len(), 1);
        s.change(0, &[0, 2], &[1]);
        assert!(told(&s, 0).is_empty());
        assert!(all(&s[0].conn).unwrap().is_empty());
    }

    /// Where it is this device's own key, somebody has a copy of this device:
    /// it says so, and what to do is another thing.
    #[test]
    fn what_this_devices_own_key_signed_so_says_that_there_is_a_copy_of_it() {
        let mut s = two();
        let entry = no_version(&s[0].own("lab"), &s[0].identity, "a.md", 9, PLANTED);
        given(&mut s, 0, &entry);
        let says = &told(&s, 0)[0].says;
        assert!(says.contains("may have a copy of this device"), "{says}");
        assert!(says.contains("cordelia init --new-key"), "{says}");
        assert!(!says.contains("cordelia remove-device"), "{says}");
    }

    /// What a later version may have written accuses nobody, and nor does what
    /// this version writes. An entry at a revision that no entry may have does,
    /// though it opens.
    #[test]
    fn only_what_no_version_writes_tells_of_a_device() {
        let mut s = two();
        for (how, rev) in EACH_UNREADABLE.into_iter().zip(9..) {
            let entry = no_version(&s[0].own("lab"), &s[1].identity, "a.md", rev, how);
            given(&mut s, 0, &entry);
            assert_eq!(told(&s, 0).len(), usize::from(how == PLANTED), "{how:?}");
            if let Some(notice) = told(&s, 0).first() {
                cleared(&mut s, 0, notice);
            }
        }
        s.write(1, "lab", "b.md", "ordinary");
        s.pass(1, 0);
        assert!(told(&s, 0).is_empty());
        // The top half of band 0, under statement 1.
        const { assert!(REV_BAND_HALF < 1 << REV_COUNT_BITS) };
        let of = &s[0].own("lab");
        let jumped = entry_by(
            &s[1].identity,
            of,
            REV_BAND_HALF + 1,
            "a.md",
            text("x"),
            &[],
        );
        given(&mut s, 0, &jumped);
        assert_eq!(told(&s, 0).len(), 1);
    }

    /// What is kept of one device has a bound, and past it the notice says so.
    #[test]
    fn what_is_kept_of_a_device_has_a_bound() {
        let s = two();
        let conn = &s[0].conn;
        for n in 0..PLANTED_NOTED_MAX + 3 {
            note(conn, &s.key(1), &[n as u8; 32], None).unwrap();
        }
        let kept = &all(conn).unwrap()[0].1;
        assert_eq!((kept.over.len(), kept.more), (PLANTED_NOTED_MAX, true));
        let says = &told(&s, 0)[0].says;
        assert!(
            says.contains(&format!("for at least {PLANTED_NOTED_MAX} files.")),
            "{says}"
        );
    }

    /// The revision at `count` in `band`.
    fn at(band: u64, count: u64) -> u64 {
        (band << REV_COUNT_BITS) + count
    }

    /// One that device `by`'s key signed for `file` at `rev`, which device 0
    /// refuses for its band.
    fn refused(s: &mut Several, by: usize, file: &str, rev: u64) {
        let entry = no_version(&s[0].own("lab"), &s[by].identity, file, rev, PLANTED);
        let now = s.tick();
        let taken = take(&s[0].conn, &s[0].identity, &entry, now).unwrap();
        assert_eq!(taken, Taken::Refused(NotTaken::BandAboveTheStatements));
    }

    /// **One in a band above the statement's is told of too**, though the store
    /// does not take it: a relay keeps it in the place of what that device wrote.
    /// Each relay hands it, and again once a week. So a notice that the person
    /// cleared stays cleared until that key signs another.
    #[test]
    fn one_that_this_device_refuses_is_told_of_once() {
        let mut s = two();
        let before = s[0].everything();
        refused(&mut s, 1, "a.md", at(2, 1));
        assert_eq!(s[0].everything(), before);
        let notices = told(&s, 0);
        let says = &notices[0].says;
        assert!(
            says.contains("device 1") && says.contains("for 1 file: \"a.md\" in lab."),
            "{says}"
        );
        assert!(!says.contains("reaches no relay"), "{says}");
        cleared(&mut s, 0, &notices[0]);
        for _ in 0..2 {
            refused(&mut s, 1, "a.md", at(2, 1));
            assert!(told(&s, 0).is_empty(), "handed again");
        }
        for (file, rev) in [("a.md", at(2, 2)), ("a.md", at(9, 1)), ("b.md", at(2, 1))] {
            refused(&mut s, 1, file, rev);
            let notices = told(&s, 0);
            assert_eq!(notices.len(), 1, "{file} {rev}");
            cleared(&mut s, 0, &notices[0]);
        }

        // At a change that keeps the device, a notice stays. What was refused
        // before it is of channels that are left.
        refused(&mut s, 1, "a.md", at(9, 2));
        s.change(0, &[0, 1, 2], &[]);
        assert_eq!(told(&s, 0).len(), 1);
        assert!(all(&s[0].conn).unwrap()[0].1.refused.is_empty());
        s.change(0, &[0, 2], &[1]);
        assert_eq!(meta::get(&s[0].conn, meta::PERSON_PLANTED).unwrap(), None);
    }

    /// Only one of a key that counts, in the channel of a name, on a device: what
    /// anybody else signs tells of nobody, and nor does what a reader that seals
    /// nothing reads. The personal channel and the messages channel are not
    /// watched.
    #[test]
    fn one_that_is_refused_is_told_of_only_in_a_names_channel_and_of_a_device() {
        let mut s = two();
        let lab = s[0].own("lab");
        let stranger = crate::several::identity_of(9);
        let by_nobody = no_version(&lab, &stranger, "a.md", at(2, 1), PLANTED);
        given(&mut s, 0, &by_nobody);
        let messages = derive::messages_secret(&s[0].secret()).unwrap();
        for channel in [s[0].personal(), messages] {
            let entry = no_version(&channel, &s[1].identity, "a.md", at(2, 1), PLANTED);
            given(&mut s, 0, &entry);
        }
        let entry = no_version(&lab, &s[1].identity, "a.md", at(2, 1), PLANTED);
        take_to_read(&s[0].conn, &s[0].identity, &entry, s.now).unwrap();
        assert!(told(&s, 0).is_empty());
    }

    /// **Under this device's own key, the notice says that what the device writes
    /// there reaches no relay**, and names what ends that: a new key. A change
    /// brings other channels, and the words go with it. But whoever has the copy
    /// opens the change too, and can do it again.
    #[test]
    fn a_copy_of_this_device_that_stands_above_all_that_it_writes_is_said() {
        let mut s = two();
        let none = "reaches no relay";
        let own = no_version(&s[0].own("lab"), &s[0].identity, "a.md", 9, PLANTED);
        given(&mut s, 0, &own);
        assert!(!told(&s, 0)[0].says.contains(none));
        let of = |which: &str| {
            format!(
                "What this device writes in {which} reaches no relay. A new device ID ends that. \
                 Remove this device on another of your devices. Then run cordelia init --new-key \
                 here"
            )
        };
        refused(&mut s, 0, "a.md", at(2, 1));
        let says = told(&s, 0)[0].says.clone();
        assert!(says.contains(&of("that file")), "{says}");
        refused(&mut s, 0, "b.md", at(2, 1));
        let says = told(&s, 0)[0].says.clone();
        assert!(says.contains(&of("those files")), "{says}");
        let own = no_version(&s[0].own("lab"), &s[0].identity, "c.md", 9, PLANTED);
        given(&mut s, 0, &own);
        let says = told(&s, 0)[0].says.clone();
        assert!(says.contains(&of("some of those files")), "{says}");

        let notice = told(&s, 0).remove(0);
        cleared(&mut s, 0, &notice);
        refused(&mut s, 0, "a.md", at(2, 2));
        s.change(0, &[0, 1, 2], &[]);
        assert!(!told(&s, 0)[0].says.contains(none));
        // The copy holds the same key, and with it the secret of the change. The
        // file is in another slot now, and is told of once.
        let channel = derive::channel_id(&s[0].own("lab")).unwrap();
        let channel = encode_channel_id(&channel).unwrap();
        let agreed = Agreed {
            hash: None,
            rev: 1,
            signer: None,
            chain: None,
        };
        sync_state::save(&s[0].conn, "folder", &channel, "a.md", &agreed).unwrap();
        refused(&mut s, 0, "a.md", at(3, 1));
        let says = told(&s, 0)[0].says.clone();
        assert!(says.contains(&of("that file")), "{says}");
    }

    /// What is kept of those refused has the same bound, and what is past it is
    /// told of all the same.
    #[test]
    fn what_is_kept_of_those_refused_has_a_bound() {
        let mut s = two();
        for n in 0..PLANTED_NOTED_MAX + 2 {
            refused(&mut s, 1, &format!("{n}.md"), at(2, 1));
        }
        let kept = &all(&s[0].conn).unwrap()[0].1;
        let kept = (kept.over.len(), kept.refused.len(), kept.more);
        assert_eq!(kept, (PLANTED_NOTED_MAX, PLANTED_NOTED_MAX, true));
        let notice = told(&s, 0).remove(0);
        cleared(&mut s, 0, &notice);
        // Of one that is not kept, a relay that hands it again tells again.
        refused(&mut s, 1, "0.md", at(2, 1));
        assert!(told(&s, 0).is_empty());
        refused(&mut s, 1, &format!("{PLANTED_NOTED_MAX}.md"), at(2, 1));
        assert_eq!(told(&s, 0).len(), 1);
    }

    /// Each device is handed what each other holds, but for the changes, and none
    /// tells of any other. What each holds stands where an entry may under the
    /// change that it follows.
    fn hand_each_other_all_and_accuse_nobody(s: &mut Several, what: &str) {
        for to in 0..3 {
            for from in 0..3 {
                for entry in s[from].stored() {
                    given(s, to, &entry);
                }
            }
        }
        for n in 0..3 {
            assert!(told(s, n).is_empty(), "{what}: device {n}");
            for entry in s[n].stored_in(&s[n].own("lab")) {
                assert!(may_be_under(entry.rev, s[n].number()), "{what}: device {n}");
            }
        }
    }

    /// **No honest device is told of so.** Each change has channels of its own,
    /// and a device writes there in the band of that change or below. So what a
    /// device writes that is behind, ahead, or on a change made apart is of
    /// another channel to the others, whatever its revision. Here: a renewal that
    /// two devices have not seen; a second one, two changes ahead; and changes
    /// made apart, one line of them longer than the other. Beside each, a file
    /// whose revision jumped to the top half of its band, from where the next
    /// edits and each move take it up.
    #[test]
    fn what_honest_devices_write_under_other_changes_accuses_nobody() {
        let mut s = two();
        let jumped = entry_by(
            &s[1].identity,
            &s[0].own("lab"),
            at(1, REV_BAND_HALF + 5),
            "jumped.md",
            text("far up"),
            &[],
        );
        for n in 0..3 {
            given(&mut s, n, &jumped);
        }
        let write = |s: &mut Several, what: &str| {
            for n in 0..3 {
                for file in ["a.md", "jumped.md", &format!("{n}.md")] {
                    s.write(n, "lab", file, &format!("{what}, by device {n}"));
                }
            }
            hand_each_other_all_and_accuse_nobody(s, what);
        };
        write(&mut s, "under one change");
        s.change(0, &[0, 1, 2], &[]);
        write(&mut s, "a renewal that the others have not seen");
        let ahead = s.change(0, &[0, 1, 2], &[]);
        write(&mut s, "two changes ahead");
        s.change(1, &[0, 1, 2], &[]);
        write(&mut s, "changes made apart");
        s.change(1, &[0, 1, 2], &[]);
        s.change(1, &[0, 1, 2], &[]);
        assert_eq!([0, 1, 2].map(|n| s[n].number()), [3, 4, 1]);
        write(&mut s, "one line longer than the other");
        // The one that was behind comes to the first line.
        given(&mut s, 2, &ahead);
        assert_eq!(s[2].number(), 3);
        write(&mut s, "one that was behind");
    }
}
