//! An entry over a memory file that this device cannot read (decision
//! 2026-10-04 §2.3, "An entry that no version writes"): what the folder does,
//! what its report says, and what the removal of the device that signed it
//! brings back.
//!
//! Three devices: the laptop (`st`), the desktop (`other`), and the tablet,
//! whose key somebody else has.

use super::*;
use crate::memory_md::INDEX_FILE as INDEX;
use cordelia_crypto::entry::EntryError;

/// How the entry is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    /// It does not open: no version of Cordelia writes it.
    DoesNotOpen,
    /// It opens, and holds a kind of value that this version does not know.
    LaterKind,
}

/// An entry of `file` in the pair's channel, at `rev`, that `by` and the
/// channel signed, and that this version cannot read.
fn unreadable(p: &Pair, by: &AppState, file: &str, rev: u64, how: How) -> CheckedEntry {
    use cordelia_core::protocol::{
        ITEM_SEAL_OVERHEAD_BYTES, LABEL_ENTRY_CONTENT, MIN_ENTRY_CONTENT_BYTES,
    };
    let secret = name_secret(&p.st, NAME);
    let slot = cordelia_crypto::slots::slot_id(&derive::slot_key(&secret).unwrap(), file);
    let (content, why) = match how {
        How::DoesNotOpen => (vec![7u8; MIN_ENTRY_CONTENT_BYTES], EntryError::DidNotOpen),
        How::LaterKind => {
            let mut said = (file.len() as u16).to_be_bytes().to_vec();
            said.extend_from_slice(file.as_bytes());
            said.push(9);
            said.resize(MIN_ENTRY_CONTENT_BYTES - ITEM_SEAL_OVERHEAD_BYTES, 0);
            let id = derive::channel_id(&secret).unwrap();
            let bound = [LABEL_ENTRY_CONTENT, &id, &slot, &rev.to_be_bytes()].concat();
            let key = derive::entry_key(&secret).unwrap();
            let content = cordelia_crypto::item_encrypt(&key, &said, &bound).unwrap();
            (content, EntryError::NotThisForm)
        }
    };
    let entry = signed_in(&secret, &by.identity, slot, rev, content);
    assert_eq!(entry.open(&secret), Err(why));
    entry
}

/// `on` is given `entry`, as from a relay.
fn given(on: &AppState, entry: &CheckedEntry) {
    let db = on.db.lock().unwrap();
    let taken = take::take(&db, &on.identity, entry, now()).unwrap();
    assert!(matches!(taken, take::Taken::Own { .. }), "{taken:?}");
}

/// The laptop and the desktop are given an entry of the tablet's over `file`
/// that nobody can read.
fn planted(p: &Pair, tablet: &AppState, file: &str, how: How) {
    let entry = unreadable(p, tablet, file, 90, how);
    given(&p.st, &entry);
    given(&p.other, &entry);
}

fn three() -> (Pair, AppState) {
    let p = Pair::new();
    let tablet = p.third();
    deliver(&p.st, &p.other, NAME);
    deliver(&p.st, &tablet, NAME);
    (p, tablet)
}

fn to_both(p: &Pair, from: &AppState) {
    deliver(from, &p.st, NAME);
    deliver(from, &p.other, NAME);
}

/// Both cycle, and each is given what the other has, `rounds` times.
fn go_on(p: &Pair, rounds: usize) -> Vec<(FolderReport, FolderReport)> {
    let round = |_| {
        let reports = (p.cycle_now(), p.other_cycle());
        deliver(&p.st, &p.other, NAME);
        deliver(&p.other, &p.st, NAME);
        reports
    };
    (0..rounds).map(round).collect()
}

/// The laptop and the desktop have `file` in these ways, one after another of
/// the tablet's writing, before its key signs the entry over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Had {
    /// Both took the newest text.
    BothTheNewest,
    /// The laptop has an older text, and the desktop the newest.
    LaptopAnOlder,
    /// The same, and the older text is the laptop's own: it can be read under
    /// the entry.
    LaptopItsOwnOlder,
    /// The laptop has a text that the tablet has deleted since.
    LaptopMissedTheDelete,
}

const EACH_HAD: [Had; 4] = [
    Had::BothTheNewest,
    Had::LaptopAnOlder,
    Had::LaptopItsOwnOlder,
    Had::LaptopMissedTheDelete,
];

const OLDER: &str = "- [One](one.md) one\n";
const NEWEST: &str = "- [One](one.md) one\n- [Two](two.md) two\n";

/// The three devices once each folder has `file` so.
fn having(file: &str, had: Had) -> (Pair, AppState) {
    let (p, tablet) = three();
    if had == Had::LaptopItsOwnOlder {
        p.file(file, OLDER);
        p.cycle_now();
        deliver(&p.st, &tablet, NAME);
        deliver(&p.st, &p.other, NAME);
    } else {
        write(&tablet, NAME, file, text(OLDER));
        to_both(&p, &tablet);
    }
    p.cycle_now();
    p.other_cycle();
    let last = match had {
        Had::LaptopMissedTheDelete => Value::Delete,
        _ => text(NEWEST),
    };
    write(&tablet, NAME, file, last);
    match had {
        Had::BothTheNewest => to_both(&p, &tablet),
        _ => deliver(&tablet, &p.other, NAME),
    }
    p.cycle_now();
    p.other_cycle();
    (p, tablet)
}

/// What the two folders have: the laptop's, and the desktop's.
type InBoth = [Vec<(String, String)>; 2];

fn in_both(p: &Pair) -> InBoth {
    [files_in(&p.mem), files_in(&p.other_mem())]
}

/// **An entry that cannot be read changes no folder** (decision 2026-10-04
/// §2.3), whatever each has, and whatever can be read under the entry.
///
/// Nothing is written again either: so a file that the laptop has and the
/// tablet deleted does not come back, and an older text takes the place of no
/// newer one.
#[test]
fn an_entry_that_cannot_be_read_changes_no_folder() {
    for file in ["note.md", INDEX] {
        for had in EACH_HAD {
            for how in [How::DoesNotOpen, How::LaterKind] {
                let (p, tablet) = having(file, had);
                let before = in_both(&p);
                planted(&p, &tablet, file, how);
                let entries = held(&p.st, NAME);
                let case = format!("{file} {had:?} {how:?}");
                for (laptop, desktop) in go_on(&p, 4) {
                    for report in [&laptop, &desktop] {
                        assert_eq!(did(report), (0, 0, 0), "{case}");
                        // Which device signed it is told elsewhere, and what a
                        // later version may have written is said here.
                        let later: &[&str] = match how {
                            How::DoesNotOpen => &[],
                            How::LaterKind => &[file],
                        };
                        assert_eq!(report.unread, later, "{case}");
                    }
                }
                assert_eq!(in_both(&p), before, "{case}");
                assert_eq!(held(&p.st, NAME), entries, "{case}");
            }
        }
    }
}

/// **The removal of that device gives back what the others had** (decision
/// 2026-10-04 §7.3): its entry is not in the channel that they come to. The
/// tablet is removed an hour after its last writing, so the cut takes nothing.
///
/// Where the two devices had different things, and the store of neither has the
/// newest any more, each publishes its own: two texts are both kept, and a
/// delete that the laptop had missed is undone. That is the limit.
#[test]
fn the_removal_of_that_device_gives_back_what_the_others_had() {
    for file in ["note.md", INDEX] {
        for had in EACH_HAD {
            let (p, tablet) = having(file, had);
            planted(&p, &tablet, file, How::DoesNotOpen);
            go_on(&p, 1);
            let gone = tablet.identity.public_key();
            let change = removes_at(&p.st, &p.phrase, &gone, now() + 3_600);
            p.other_is_shown(&change);
            go_on(&p, 5);
            let [laptop, desktop] = in_both(&p);
            let case = format!("{file} {had:?}");
            assert_eq!(laptop, desktop, "{case}");
            let texts: Vec<&str> = laptop.iter().map(|(_, text)| text.as_str()).collect();
            match (had, file == INDEX) {
                (Had::BothTheNewest, _) | (Had::LaptopAnOlder | Had::LaptopItsOwnOlder, true) => {
                    assert_eq!(texts, [NEWEST], "{case}");
                }
                (Had::LaptopAnOlder | Had::LaptopItsOwnOlder, false) => {
                    assert_eq!(texts.len(), 2, "{case}");
                    assert!(texts.contains(&NEWEST) && texts.contains(&OLDER), "{case}");
                }
                (Had::LaptopMissedTheDelete, _) => assert_eq!(texts, [OLDER], "{case}"),
            }
        }
    }
}

/// An edit and a delete that are made here go above the entry, and say that
/// they were written after what the folder had agreed: so another device that
/// has that takes each with nothing kept beside it.
#[test]
fn what_is_written_here_goes_above_an_entry_that_cannot_be_read() {
    for file in ["note.md", INDEX] {
        for edited in [Some("- [Three](three.md) edited here\n"), None] {
            let (p, tablet) = having(file, Had::BothTheNewest);
            planted(&p, &tablet, file, How::LaterKind);
            match edited {
                Some(text) => p.file(file, text),
                None => std::fs::remove_file(p.mem.join(file)).unwrap(),
            }
            assert_eq!(did(&p.cycle_now()), (1, 0, 0));
            let (_, rev, _) = version(&p.st, NAME, file).unwrap();
            assert_eq!(rev, 91);
            let chain = [Some(NEWEST), Some(OLDER)].map(|text| link(text, &tablet));
            assert_eq!(said(&p.st, NAME, file).unwrap(), chain);
            deliver(&p.st, &p.other, NAME);
            assert_eq!(did(&p.other_cycle()), (0, 1, 0));
            let left: Vec<(&str, &str)> = edited.map(|text| (file, text)).into_iter().collect();
            assert_eq!(in_both(&p), [these(&left), these(&left)]);
            assert!(p.cycle_now().unread.is_empty());
        }
    }
}

/// What can be read under the entry is not what an edit made here replaced: no
/// line of it is noted as one that this device took out of the index.
#[test]
fn an_edit_above_an_entry_that_cannot_be_read_replaces_nothing_under_it() {
    let (p, tablet) = three();
    p.file(INDEX, "- [Old](old.md) old\n");
    p.cycle_now();
    deliver(&p.st, &tablet, NAME);
    write(&tablet, NAME, INDEX, text(OLDER));
    to_both(&p, &tablet);
    assert_eq!(did(&p.cycle_now()), (0, 1, 0));
    planted(&p, &tablet, INDEX, How::DoesNotOpen);
    p.file(INDEX, NEWEST);
    assert_eq!(did(&p.cycle_now()), (1, 0, 0));
    let db = p.st.db.lock().unwrap();
    let noted: i64 = db
        .query_row("SELECT COUNT(*) FROM index_lines", [], |row| row.get(0))
        .unwrap();
    assert_eq!(noted, 0);
}

/// **A device cannot carry its late writing past its removal under such an
/// entry** (decision 2026-10-24 (removal), rule 7). The laptop took the
/// tablet's late text, and its agent adds a line. The desktop has the
/// laptop's edit alone: it says whose text it was written after, so the cut
/// takes it there as it does on the laptop.
#[test]
fn late_writing_under_an_entry_that_cannot_be_read_is_cut_in_an_edit_too() {
    let (p, tablet) = three();
    p.file("note.md", "honest\n");
    p.cycle_now();
    for on in [&p.other, &tablet] {
        deliver(&p.st, on, NAME);
    }
    p.other_cycle();
    write(&tablet, NAME, "note.md", text("honest\nlate\n"));
    deliver(&tablet, &p.st, NAME);
    assert_eq!(did(&p.cycle_now()), (0, 1, 0));
    given(
        &p.st,
        &unreadable(&p, &tablet, "note.md", 90, How::DoesNotOpen),
    );
    p.file("note.md", "honest\nlate\nthe laptop's\n");
    assert_eq!(did(&p.cycle_now()), (1, 0, 0));
    // The desktop is handed the laptop's own entries alone.
    let mine = p.st.identity.public_key();
    let entries = held(&p.st, NAME).into_iter();
    for entry in entries.filter(|entry| entry.author == mine) {
        given(&p.other, &entry);
    }
    p.other_cycle();
    let change = removes_at(&p.st, &p.phrase, &tablet.identity.public_key(), now());
    p.other_is_shown(&change);
    go_on(&p, 5);
    let honest = these(&[("note.md", "honest\n")]);
    assert_eq!(in_both(&p), [honest.clone(), honest]);
}

/// A version by another device that arrived above what the folder agreed, and
/// below the entry, is taken as ever: an entry that cannot be read keeps
/// nobody's edit out.
#[test]
fn a_later_edit_below_an_entry_that_cannot_be_read_is_taken() {
    for how in [How::DoesNotOpen, How::LaterKind] {
        let (p, tablet) = having("note.md", Had::BothTheNewest);
        write(&p.other, NAME, "note.md", text("the desktop's\n"));
        deliver(&p.other, &p.st, NAME);
        planted(&p, &tablet, "note.md", how);
        assert_eq!(did(&p.cycle_now()), (0, 1, 0), "{how:?}");
        assert_eq!(p.read("note.md").as_deref(), Some("the desktop's\n"));
    }
}

/// When what a folder agreed was displaced: only by an entry of the key that
/// signed it, or of this device's own, above it, while that key counts, and
/// where nothing that can be read stands in its place.
#[test]
fn what_a_folder_agreed_is_displaced_by_its_signers_entry_alone() {
    let p = Pair::new();
    let counting = {
        let db = p.st.db.lock().unwrap();
        publish::read_name(&db, NAME).unwrap().counting
    };
    let (me, other) = (p.st.identity.public_key(), p.other.identity.public_key());
    let of = |hash: Option<&str>, signer: [u8; 32]| Agreed {
        hash: hash.map(|text| Content::new(text).hash),
        rev: 5,
        signer: Some(signer),
        chain: Some(Vec::new()),
    };
    let above = |author: [u8; 32], rev: u64| {
        [Unread {
            author,
            rev,
            may_be_later: false,
        }]
    };
    let there = |rev: u64, value: Value| PlannedAgainst::Version {
        rev,
        kind: publish::Kind::of(&value),
        hash: publish::value_hash(&value),
        entries: Vec::new(),
    };
    let judged = |agreed: &Agreed, there: Option<&PlannedAgainst>, entries: &[Unread]| {
        is_displaced(agreed, there, entries, &counting, &me)
    };
    let theirs = of(Some("theirs"), other);
    assert!(judged(&theirs, None, &above(other, 6)));
    assert!(judged(&of(Some("mine"), me), None, &above(me, 6)));
    // This device had carried it: its own entry was displaced.
    assert!(judged(&theirs, None, &above(me, 6)));
    // By no entry at its revision or below, and by no other key's.
    assert!(!judged(&theirs, None, &above(other, 5)));
    assert!(!judged(&of(Some("mine"), me), None, &above(other, 6)));
    // What a key that counts no more signed is a removal's to judge.
    assert!(!judged(&of(Some("gone"), [9; 32]), None, &above(me, 6)));
    // What can be read there: an older one, another at that revision, the
    // version itself, and a later one.
    for (rev, value, displaced) in [
        (4, text("theirs"), true),
        (5, text("another"), true),
        (5, Value::Delete, true),
        (5, text("theirs"), false),
        (6, text("another"), false),
    ] {
        let there = there(rev, value);
        assert_eq!(judged(&theirs, Some(&there), &above(other, 9)), displaced);
    }
    let deleted = of(None, other);
    let delete = there(5, Value::Delete);
    assert!(!judged(&deleted, Some(&delete), &above(other, 9)));
}

/// What a later version may have written in a slot of no file that this device
/// knows is counted, and not passed over in silence.
#[test]
fn a_later_versions_file_that_is_not_known_here_is_counted() {
    let (p, tablet) = three();
    planted(&p, &tablet, "never seen.md", How::LaterKind);
    planted(&p, &tablet, "nor this.md", How::DoesNotOpen);
    let report = p.cycle_now();
    assert_eq!(did(&report), (0, 0, 0));
    assert_eq!((report.unread.len(), report.unread_more), (0, 1));
}
