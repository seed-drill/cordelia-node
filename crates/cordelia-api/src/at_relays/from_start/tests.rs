//! A channel read at a relay from its start, and what of a device's own the
//! relay lacks (decision 2026-10-04 §16).

use super::*;
use crate::at_relays::Kind;

use std::collections::BTreeSet;

use cordelia_crypto::entry::{CheckedEntry, Entry, Value};

use super::super::{Batch, Most, PageTaken, Places, Pushed, Which, channels, sent, take_page};
use super::super::{not_held_at, place, to_send};
use crate::publish::{PlannedAgainst, Published, Write, publish};
use crate::several::{EACH_UNREADABLE, Machine, Several, no_version};
use crate::take::{NotTaken, Taken, take};

mod histories;

const RELAY: [u8; 32] = [0xa1; 32];
const OTHER_RELAY: [u8; 32] = [0xa2; 32];
const MARK: Mark = [0x4d, 1, 2, 3, 4, 5, 6, 7];
const WEEK: i64 = CHANNEL_READ_AGAIN_SECS as i64;
const DAY: i64 = 24 * 60 * 60;

fn lab(on: &Machine) -> Own {
    let named = Kind::Name("lab".into());
    channels(&on.conn, &on.identity)
        .unwrap()
        .into_iter()
        .find(|own| own.kind == named)
        .unwrap()
}

/// Device `n` deletes `file` in `lab`, over what it reads there.
fn deletes(s: &mut Several, n: usize, file: &str) -> CheckedEntry {
    let now = s.tick();
    let on = &s[n];
    let write = Write {
        name: "lab",
        file,
        value: Value::Delete,
        planned: PlannedAgainst::what_is_in(&on.slot("lab", file)),
        merge: None,
    };
    match publish(&on.conn, &on.identity, &write, now).unwrap() {
        Published::Made(entry) => *entry,
        other => panic!("{other:?}"),
    }
}

/// What `on` sends `relay` next of `channel`, what waits to be sent again
/// among it.
fn sends(on: &Machine, relay: &[u8; 32], channel: &Own, which: Which) -> Batch {
    let most = Most {
        entries: 100,
        bytes: 1_000_000,
    };
    to_send(&on.conn, &on.identity, relay, channel, which, most, true).unwrap()
}

/// `on` sends `relay` everything that waits of `channel`, and is told that
/// it holds each entry. Returns what it was sent, by its ID.
fn sends_all(on: &Machine, relay: &[u8; 32], channel: &Own) -> BTreeSet<[u8; 32]> {
    let mut all = BTreeSet::new();
    for which in [Which::Since, Which::Carried] {
        loop {
            let batch = sends(on, relay, channel, which);
            if batch.is_empty() {
                break;
            }
            all.extend(batch.entries.iter().map(Entry::id));
            let answers = vec![Pushed::Holds; batch.entries.len()];
            sent(&on.conn, relay, channel, &batch, &answers).unwrap();
        }
    }
    all
}

/// `on` takes `page` at `now`, as a pass takes it.
fn takes(on: &Machine, page: &Page<'_>, now: i64) {
    let taken = take_page(&on.conn, &on.identity, page, Places::Kept, now, Some(now)).unwrap();
    assert!(matches!(taken, PageTaken::Taken { .. }), "{taken:?}");
}

/// The relay holds nothing of `channel`, and says so to `on` at `now`.
fn holds_none(on: &Machine, channel: &Own, now: i64) {
    not_held_at(&on.conn, &on.key(), &RELAY, &channel.id, Some(now)).unwrap();
}

/// `relay` hands `on` the whole of `holding`, from its start, in pages of
/// two, and `on` does at its end what a pass does. Returns how many entries
/// it lacks.
fn reads_from_the_start(
    on: &Machine,
    relay: &[u8; 32],
    channel: &Own,
    holding: &[&CheckedEntry],
    now: i64,
) -> usize {
    let mut handed = None;
    let (mut asked, mut after) = ((NO_MARK, 0), 0);
    loop {
        let to = (after + 2).min(holding.len());
        let entries: Vec<CheckedEntry> = holding[after..to].iter().map(|e| (*e).clone()).collect();
        let page = Page {
            relay,
            channel,
            entries: &entries,
            mark: MARK,
            next: to as u64,
        };
        takes(on, &page, now);
        handed = Handed::after_page(handed, asked, &page);
        let so_far = handed.as_ref().expect("a read from the start");
        if entries.is_empty() {
            return ended(&on.conn, &on.identity, relay, channel, so_far).unwrap();
        }
        (asked, after) = ((MARK, to as u64), to);
    }
}

/// What a device signed, that a relay said it stored, and that it does not
/// hand when the channel is read from its start, is sent there again: that
/// entry, once, and nothing else. What the relay hands, also where it is
/// this device's later entry, is not. And nothing is asked of another
/// device's entry, nor is anything sent again at another relay.
#[test]
fn what_a_relay_said_it_stored_and_does_not_hand_is_sent_again() {
    let mut s = Several::of_one_person(2);
    s.hold(&[0, 1], "lab");
    let there = s.write(0, "lab", "there.md", "held");
    let lost = s.write(0, "lab", "lost.md", "thrown away");
    let anothers = s.write(1, "lab", "another's.md", "of the other device");
    s.meet(&[0, 1]);
    let on = &s[0];
    let lab = lab(on);
    for relay in [&RELAY, &OTHER_RELAY] {
        assert_eq!(sends_all(on, relay, &lab).len(), 3);
    }

    // Read again, it holds all: nothing waits.
    let all = [&there, &lost, &anothers];
    assert_eq!(reads_from_the_start(on, &RELAY, &lab, &all, s.now), 0);
    assert!(sends_all(on, &RELAY, &lab).is_empty());

    // It holds one of the three.
    assert_eq!(reads_from_the_start(on, &RELAY, &lab, &[&there], s.now), 1);
    assert_eq!(
        kept_rows::waiting_refused(&on.conn, &RELAY, &lab.id)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(sends_all(on, &RELAY, &lab), BTreeSet::from([lost.id()]));
    assert!(sends_all(on, &RELAY, &lab).is_empty());
    assert!(sends_all(on, &OTHER_RELAY, &lab).is_empty());
}

/// What was not said to be stored is not lacked: it waits to be sent as it
/// did.
#[test]
fn what_a_relay_was_not_sent_yet_is_not_lacked() {
    let mut s = Several::of_one_person(1);
    s.hold(&[0], "lab");
    let first = s.write(0, "lab", "a.md", "sent");
    let lab = lab(&s[0]);
    assert_eq!(sends_all(&s[0], &RELAY, &lab).len(), 1);
    let waits = s.write(0, "lab", "b.md", "not sent yet");
    let on = &s[0];
    assert_eq!(reads_from_the_start(on, &RELAY, &lab, &[&first], s.now), 0);
    let batch = sends(on, &RELAY, &lab, Which::Since);
    assert_eq!(
        batch.entries.iter().map(Entry::id).collect::<Vec<_>>(),
        [waits.id()]
    );
}

/// **A delete is sent again only where the relay holds what it was written
/// over.** A relay sweeps a slot of old deletes, so that it does not hand
/// one says nothing. A delete sent there again would be kept for 90 days
/// more, and would take away a file that was made again under its name. But
/// a relay that hands the text the delete was written over never took the
/// delete: this device's own text, or another device's that this one held
/// before.
#[test]
fn a_delete_is_sent_again_only_over_what_it_was_written_over() {
    let mut s = Several::of_one_person(3);
    s.hold(&[0, 1, 2], "lab");
    let own_text = s.write(0, "lab", "own.md", "of this device");
    let anothers_text = s.write(1, "lab", "another's.md", "of the other device");
    s.write(0, "lab", "swept.md", "deleted long ago");
    s.meet(&[0, 1]);
    let own = deletes(&mut s, 0, "own.md");
    let anothers = deletes(&mut s, 0, "another's.md");
    deletes(&mut s, 0, "swept.md");
    let lab_0 = lab(&s[0]);
    assert_eq!(sends_all(&s[0], &RELAY, &lab_0).len(), 4);
    // A third device, which never had it, makes the swept file again: at
    // the first revision, which is below the delete's.
    let made_again = s.write(2, "lab", "swept.md", "made again");
    let on = &s[0];

    // The relay swept that slot, and holds the file made again there. It
    // holds the delete of each of the others.
    let holding = [&own, &anothers_text, &anothers, &made_again];
    assert_eq!(reads_from_the_start(on, &RELAY, &lab_0, &holding, s.now), 0);
    // It lost both deletes, and hands the texts.
    let holding = [&own_text, &anothers_text, &made_again];
    assert_eq!(reads_from_the_start(on, &RELAY, &lab_0, &holding, s.now), 2);
    assert_eq!(
        sends_all(on, &RELAY, &lab_0),
        BTreeSet::from([own.id(), anothers.id()])
    );
    // It holds nothing of any: no delete is sent.
    assert_eq!(reads_from_the_start(on, &RELAY, &lab_0, &[], s.now), 0);
}

/// Two devices of one person, in step, each holding `lab` with two files,
/// `gone.md` and `stays.md`, that the second wrote. Then a change of the
/// person's devices: each carried both files, and holds its own copy of
/// each, and no other. Returns them with `lab` as the first goes through it.
fn two_that_carried() -> (Several, Own) {
    let mut s = Several::of_one_person(2);
    s.hold(&[0, 1], "lab");
    s.write(1, "lab", "gone.md", "a text");
    s.write(1, "lab", "stays.md", "another");
    s.meet(&[0, 1]);
    let change = s.change(0, &[0, 1], &[]);
    let now = s.tick();
    crate::person::shown(&s[1].conn, &s[1].identity, &change, now).unwrap();
    let lab_0 = lab(&s[0]);
    for n in 0..2 {
        assert_eq!(stored(&s[n]).len(), 2);
    }
    (s, lab_0)
}

/// What `on` holds of `lab`.
fn stored(on: &Machine) -> Vec<CheckedEntry> {
    on.stored_in(&on.own("lab"))
}

/// What a device carried into a channel when it applied a statement is sent
/// again where the relay lacks it, but not where another device's entry of
/// that version is held here: the rule by which it is sent at first
/// (decision 2026-10-04 §7.3).
#[test]
fn what_was_carried_is_sent_again_only_where_no_other_carried_it() {
    let (s, lab_0) = two_that_carried();
    let (on, now) = (&s[0], s.now);
    let (own, others) = (stored(on), stored(&s[1]));
    let all = |entries: &[CheckedEntry]| entries.iter().map(|entry| entry.id()).collect();
    // The relay had none of another's: it is sent this device's, loses them,
    // and is sent them again.
    assert_eq!(sends_all(on, &RELAY, &lab_0), all(&own));
    assert_eq!(reads_from_the_start(on, &RELAY, &lab_0, &[], now), 2);
    assert_eq!(sends_all(on, &RELAY, &lab_0), all(&own));

    // It hands the other device's copy of one: that is held here from now
    // on. This device's own copy of the other alone is lacked.
    let one = &others[0];
    assert_eq!(reads_from_the_start(on, &RELAY, &lab_0, &[one], now), 1);
    let rest: Vec<CheckedEntry> = own
        .iter()
        .filter(|entry| entry.slot != one.slot)
        .cloned()
        .collect();
    assert_eq!(sends_all(on, &RELAY, &lab_0), all(&rest));
    // So it is where the relay hands nothing.
    assert_eq!(reads_from_the_start(on, &RELAY, &lab_0, &[], now), 1);
}

/// **A copy that was held back never brings a deleted file back** (decision
/// 2026-10-04 §16), with every node honest. Both devices carried a file. The
/// second's copy reached the relay, and the first's was held back: how far
/// the relay was sent what was carried went past it all the same. The second
/// deletes the file, and after 90 days the relay and the second sweep the
/// delete. The first reads the channel from its start, and finds nothing in
/// that slot: it sends nothing there. So it is where it took the delete, and
/// where it was off since before the file was deleted. A file that is there
/// still is untouched.
#[test]
fn a_copy_that_was_held_back_never_brings_a_deleted_file_back() {
    for was_off in [false, true] {
        let (mut s, lab_0) = two_that_carried();
        let others = stored(&s[1]);
        let holding: Vec<&CheckedEntry> = others.iter().collect();
        let now = s.now;
        assert_eq!(
            reads_from_the_start(&s[0], &RELAY, &lab_0, &holding, now),
            0
        );
        let held_back = sends(&s[0], &RELAY, &lab_0, Which::Carried);
        assert!(held_back.entries.is_empty(), "{held_back:?}");
        assert!(sends_all(&s[0], &RELAY, &lab_0).is_empty());

        let delete = deletes(&mut s, 1, "gone.md");
        if !was_off {
            s.pass(1, 0);
            assert_eq!(s[0].text("lab", "gone.md").as_deref(), Some("Delete"));
            // (Here it came by hand, and so it waits for the relay, which
            // holds it.)
            assert_eq!(
                sends_all(&s[0], &RELAY, &lab_0),
                BTreeSet::from([delete.id()])
            );
        }
        s.now += 91 * DAY;
        let now = s.now;
        for n in 0..2 {
            s[n].sweeps(now);
        }
        assert_eq!(s[1].text("lab", "gone.md"), None);
        let stays: Vec<&CheckedEntry> = others
            .iter()
            .filter(|entry| entry.slot != delete.slot)
            .collect();
        assert_eq!(stays.len(), 1);
        assert_eq!(
            reads_from_the_start(&s[0], &RELAY, &lab_0, &stays, now),
            0,
            "off: {was_off}"
        );
        assert!(sends_all(&s[0], &RELAY, &lab_0).is_empty());
    }
}

/// **No version is sent again that another device wrote over** (decision
/// 2026-10-04 §16). A relay lost this device's text and what another device
/// wrote over it: a later text, or a delete. The old text is not sent there
/// again: a third device would read it as the file. The later one is its own
/// device's to send.
#[test]
fn no_version_is_sent_again_that_another_device_wrote_over() {
    for later in [None, Some("the later text")] {
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "lab");
        s.write(0, "lab", "a.md", "the old text");
        let alone = s.write(0, "lab", "b.md", "of this device alone");
        s.meet(&[0, 1]);
        match later {
            None => deletes(&mut s, 1, "a.md"),
            Some(text) => s.write(1, "lab", "a.md", text),
        };
        s.pass(1, 0);
        let lab_0 = lab(&s[0]);
        let (on, now) = (&s[0], s.now);
        sends_all(on, &RELAY, &lab_0);
        assert_eq!(reads_from_the_start(on, &RELAY, &lab_0, &[], now), 1);
        assert_eq!(
            sends_all(on, &RELAY, &lab_0),
            BTreeSet::from([alone.id()]),
            "{later:?}"
        );
        // The other device sends its own: a delete only over what it was
        // written over, which the relay does not hold.
        let lab_1 = lab(&s[1]);
        sends_all(&s[1], &RELAY, &lab_1);
        let lacked = reads_from_the_start(&s[1], &RELAY, &lab_1, &[&alone], now);
        assert_eq!(lacked, usize::from(later.is_some()));
    }
}

/// Two devices each edited a file apart, at one revision, and each holds the
/// other's edit. Both were sent to the relay, which lost them: each device
/// sends its own again (decision 2026-10-04 §16). Were neither to, whoever
/// reads that relay alone would not have the file.
#[test]
fn an_edit_made_apart_at_one_revision_is_sent_again() {
    let mut s = Several::of_one_person(2);
    s.hold(&[0, 1], "lab");
    let edits = [0, 1].map(|n| s.write(n, "lab", "a.md", &format!("the edit of {n}")));
    assert_eq!(edits[0].rev, edits[1].rev);
    s.meet(&[0, 1]);
    for (n, edit) in edits.iter().enumerate() {
        let (on, lab) = (&s[n], lab(&s[n]));
        assert_eq!(sends_all(on, &RELAY, &lab).len(), 2);
        assert_eq!(reads_from_the_start(on, &RELAY, &lab, &[], s.now), 1);
        assert_eq!(sends_all(on, &RELAY, &lab), BTreeSet::from([edit.id()]));
    }
}

/// Pages count as a read from the start only where they are one: from the
/// first place, each asked from where the one before ended. A relay that
/// hands a place below the one asked from hands the channel from its start.
/// One that hands more than a relay holds of a channel has nothing said of
/// it.
#[test]
fn only_pages_that_follow_one_another_from_the_start_are_a_whole_read() {
    let mut s = Several::of_one_person(1);
    s.hold(&[0], "lab");
    let entry = s.write(0, "lab", "a.md", "a text");
    let lab = lab(&s[0]);
    let one = [entry];
    let page = |entries: &'static str, mark: Mark, next: u64| (entries, mark, next);
    let after = |so_far: Option<Handed>, asked: (Mark, u64), (entries, mark, next)| {
        let entries: &[CheckedEntry] = match entries {
            "one" => &one,
            _ => &[],
        };
        let page = Page {
            relay: &RELAY,
            channel: &lab,
            entries,
            mark,
            next,
        };
        Handed::after_page(so_far, asked, &page)
    };
    // From a place in the middle: none.
    assert_eq!(after(None, (MARK, 3), page("one", MARK, 4)), None);
    assert_eq!(after(None, (MARK, 3), page("none", MARK, 3)), None);
    // From the start: by no mark, by the first place, by another mark, and
    // by a place below the one asked from.
    for asked in [(NO_MARK, 0), (MARK, 0), ([9; 8], 7), (MARK, 7)] {
        let handed = after(None, asked, page("one", MARK, 1)).unwrap();
        assert_eq!((handed.at, handed.noted), ((MARK, 1), 1), "{asked:?}");
        // On from there, and not from elsewhere.
        let next = after(Some(handed.clone()), (MARK, 1), page("one", MARK, 2));
        assert_eq!(next.unwrap().noted, 2);
        assert_eq!(after(Some(handed), (MARK, 2), page("one", MARK, 3)), None);
    }
    // A relay that holds the channel no more hands no read of it.
    assert_eq!(after(None, (MARK, 7), page("none", NO_MARK, 0)), None);
    // Without end: no more is noted.
    let mut handed = after(None, (NO_MARK, 0), page("one", MARK, 1));
    for n in 1..=MAX_ENTRIES_OF_A_CHANNEL_AT_RELAY as u64 {
        assert!(handed.as_ref().unwrap().slots.is_some());
        handed = after(handed, (MARK, n), page("one", MARK, n + 1));
    }
    let handed = handed.unwrap();
    assert_eq!(handed.slots, None);
    let on = &s[0];
    sends_all(on, &RELAY, &lab);
    let lacked = ended(&on.conn, &on.identity, &RELAY, &lab, &handed);
    assert_eq!(lacked.unwrap(), 0);
}

/// A channel is read again a week after a read of it from its start last
/// began, at each relay apart, one at a time, the one begun longest ago
/// first. The mark stays, so that a relay that holds the channel anew is
/// known by it. A clock that was set back makes one due.
#[test]
fn a_channel_is_read_again_a_week_after_it_was_last_begun() {
    let mut s = Several::of_one_person(1);
    s.hold(&[0], "lab");
    let entry = s.write(0, "lab", "a.md", "a text");
    let on = &s[0];
    let own = channels(&on.conn, &on.identity).unwrap();
    let lab = lab(on);
    let begins = |relay: &[u8; 32], now: i64| begin_one(&on.conn, relay, &own, now).unwrap();
    let start = s.now;
    // Never read there: no place, and nothing to read again.
    assert_eq!(begins(&RELAY, start), None);
    // The first page gives a place, and the week begins.
    reads_from_the_start(on, &RELAY, &lab, &[&entry], start);
    let stands = place(&on.conn, &RELAY, &lab.id).unwrap();
    assert_eq!(stands, (MARK, 1));
    assert_eq!(begins(&RELAY, start), None);
    assert_eq!(begins(&RELAY, start + WEEK - 1), None);
    assert_eq!(place(&on.conn, &RELAY, &lab.id).unwrap(), stands);
    // At another relay it was read a day later.
    reads_from_the_start(on, &OTHER_RELAY, &lab, &[&entry], start + DAY);
    assert_eq!(begins(&RELAY, start + WEEK), Some(lab.id));
    assert_eq!(place(&on.conn, &RELAY, &lab.id).unwrap(), (MARK, 0));
    assert_eq!(begins(&OTHER_RELAY, start + WEEK), None);
    // The clock is a year back.
    assert_eq!(begins(&OTHER_RELAY, start - 365 * DAY), Some(lab.id));
    assert_eq!(begins(&OTHER_RELAY, start - 365 * DAY), None);
}

/// **A channel whose read never ends keeps no other from being read**
/// (decision 2026-10-04 §16): two are due, and the one begun longest ago is
/// begun. No page of it is ever taken. The next to begin is the other, and
/// then none until a week after. One that is the device's no more is none.
#[test]
fn a_channel_whose_read_never_ends_keeps_no_other_waiting() {
    let mut s = Several::of_one_person(1);
    s.hold(&[0], "lab");
    let on = &s[0];
    let own = channels(&on.conn, &on.identity).unwrap();
    let lab = lab(on);
    let personal = own.iter().find(|own| own.kind == Kind::Personal).unwrap();
    let start = s.now;
    for (channel, began) in [
        (&personal.id, start),
        (&lab.id, start + 1),
        (&[7; 32], start - 1),
    ] {
        kept_rows::keep_place(&on.conn, &RELAY, channel, &MARK, 5).unwrap();
        kept_rows::began_from_the_start(&on.conn, &RELAY, channel, began).unwrap();
    }
    let begins = |now: i64| begin_one(&on.conn, &RELAY, &own, now).unwrap();
    let later = start + 2 * WEEK;
    assert_eq!(begins(later), Some(personal.id));
    assert_eq!(begins(later), Some(lab.id));
    assert_eq!(begins(later), None);
    assert!(begins(later + WEEK).is_some());
}

/// Each of `entries`, given to `on` as from outside at `now`.
fn given(on: &Machine, entries: &[&CheckedEntry], now: i64) {
    for entry in entries {
        let taken = take(&on.conn, &on.identity, entry, now).unwrap();
        assert!(matches!(taken, Taken::Own { .. }), "{taken:?}");
    }
}

/// What `on` holds of `lab` that it signed itself.
fn its_own(on: &Machine) -> Vec<CheckedEntry> {
    let mut held = on.stored_in(&on.own("lab"));
    held.retain(|entry| entry.author == on.key());
    held
}

/// **An entry that is no version holds nothing back that a device carried**
/// (decision 2026-10-04 §2.3, §7.3). Device 2 was off at a change, with an
/// edit and a delete that nobody else has. A device that counts, taken over,
/// has put an entry that nobody can read in each of those slots meanwhile,
/// far above.
///
/// What device 2 carried is sent, at its own revision, and is what every other
/// device reads below that entry.
#[test]
fn an_entry_that_is_no_version_holds_back_nothing_that_was_carried() {
    for how in EACH_UNREADABLE {
        let mut s = Several::of_one_person(4);
        s.hold(&[0, 1, 2, 3], "lab");
        s.write(0, "lab", "edited.md", "first");
        s.write(0, "lab", "gone.md", "to be deleted");
        s.meet(&[0, 1, 2, 3]);
        s.write(2, "lab", "edited.md", "written while off");
        deletes(&mut s, 2, "gone.md");
        let change = s.change(0, &[0, 1, 2, 3], &[]);
        s.pass(0, 1);
        s.pass(0, 3);
        let lab_now = s[0].own("lab");
        let planted = ["edited.md", "gone.md"]
            .map(|file| no_version(&lab_now, &s[1].identity, file, 60, how));

        // Device 2 is back. It applies the change, and reads the relay.
        let now = s.tick();
        take(&s[2].conn, &s[2].identity, &change, now).unwrap();
        let on = &s[2];
        let channel = lab(on);
        let carried = its_own(on);
        assert_eq!(carried.len(), 2);
        let mut holding = s[0].stored_in(&lab_now);
        holding.extend(planted.iter().cloned());
        let handed: Vec<&CheckedEntry> = holding.iter().collect();
        assert_eq!(reads_from_the_start(on, &RELAY, &channel, &handed, now), 0);
        for relay in [&RELAY, &OTHER_RELAY] {
            assert!(super::super::carried_waits_at(&on.conn, &on.identity, relay).unwrap());
            let sent = sends_all(on, relay, &channel);
            for entry in &carried {
                assert!(sent.contains(&entry.id()), "{how:?}");
            }
        }
        // At the revision it had, below what was planted.
        assert_eq!(
            carried.iter().map(|entry| entry.rev).collect::<Vec<_>>(),
            [2, 2]
        );

        // Device 0 takes all of it, and reads device 2's edit and delete.
        let all: Vec<&CheckedEntry> = planted.iter().chain(&carried).collect();
        given(&s[0], &all, now);
        assert_eq!(
            s[0].text("lab", "edited.md").as_deref(),
            Some("written while off")
        );
        assert_eq!(
            s[0].slot("lab", "gone.md").current.unwrap().value,
            Value::Delete
        );
    }
}

/// **Two devices that carried one file do not climb over each other, nor
/// over what was planted:** the first to send it sends it, once. The other
/// finds it at the relay, and sends nothing. Nothing gets a new revision.
#[test]
fn two_devices_that_carried_a_file_below_a_planted_entry_send_it_once() {
    for how in EACH_UNREADABLE {
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 1, 2], "lab");
        s.write(0, "lab", "a.md", "the text");
        s.meet(&[0, 1, 2]);
        let change = s.change(0, &[0, 1, 2], &[]);
        let now = s.tick();
        for n in [1, 2] {
            take(&s[n].conn, &s[n].identity, &change, now).unwrap();
        }
        let planted = no_version(&s[0].own("lab"), &s[1].identity, "a.md", 60, how);
        let (first, second) = (&s[0], &s[2]);
        given(first, &[&planted], now);
        let sent = sends_all(first, &RELAY, &lab(first));
        let its = its_own(first);
        assert!(sent.contains(&its[0].id()), "{how:?}");
        given(second, &[&planted, &its[0]], now);
        let sent = sends(second, &RELAY, &lab(second), Which::Carried);
        assert!(sent.entries.is_empty(), "{how:?}");
        // And so at any later pass, on both, and once a week.
        for on in [first, second] {
            sends_all(on, &RELAY, &lab(on));
            for at in 1..4 {
                let handed = [&planted, &its[0]];
                let lacked = reads_from_the_start(on, &RELAY, &lab(on), &handed, now + at * WEEK);
                assert_eq!(lacked, 0);
                assert!(sends_all(on, &RELAY, &lab(on)).is_empty());
            }
            assert_eq!(on.slot("lab", "a.md").current.unwrap().rev, 1);
            assert_eq!(on.text("lab", "a.md").as_deref(), Some("the text"));
        }
    }
}

/// **What was held back is sent once what it was held back for stands no
/// more** (decision 2026-10-04 §7.3). Device 1 is first to send what every
/// device carried, and device 2 holds its own copy back. Then device 1's key
/// signs an entry that nobody can read, which takes the place of the one copy
/// that the relays have.
///
/// Device 2 sends the copy that it holds, at once and at each relay: that very
/// entry, at its own revision. It writes nothing, and it does so once.
#[test]
fn what_was_held_back_is_sent_once_what_covered_it_cannot_be_read() {
    for how in EACH_UNREADABLE {
        let mut s = Several::of_one_person(4);
        s.hold(&[0, 1, 2, 3], "lab");
        s.write(0, "lab", "a.md", "the text");
        s.write(0, "lab", "b.md", "another");
        s.meet(&[0, 1, 2, 3]);
        let change = s.change(0, &[0, 1, 2, 3], &[]);
        let now = s.tick();
        for n in [1, 2, 3] {
            take(&s[n].conn, &s[n].identity, &change, now).unwrap();
        }
        let on = &s[2];
        let first = its_own(&s[1]);
        given(on, &first.iter().collect::<Vec<_>>(), now);
        for relay in [&RELAY, &OTHER_RELAY] {
            let sent = sends_all(on, relay, &lab(on));
            assert!(its_own(on).iter().all(|its| !sent.contains(&its.id())));
        }
        // While a third device's copy stands too, nothing is sent.
        let of = &on.own("lab");
        let third = its_own(&s[3]);
        let of_b = |entry: &&CheckedEntry| entry.slot == on.slot_of("lab", "b.md");
        given(on, &[third.iter().find(of_b).unwrap()], now);
        for file in ["a.md", "b.md"] {
            let entry = no_version(of, &s[1].identity, file, 60, how);
            given(on, &[&entry], now);
        }
        let before = its_own(on);
        let its = |entry: &&CheckedEntry| entry.slot == on.slot_of("lab", "a.md");
        let its = before.iter().find(its).unwrap();
        for relay in [&RELAY, &OTHER_RELAY] {
            let sent = sends_all(on, relay, &lab(on));
            assert!(sent.contains(&its.id()), "{how:?}");
            let own = before.iter().filter(|entry| sent.contains(&entry.id()));
            assert_eq!(own.count(), 1, "{how:?}");
        }
        // Another such entry over the first has nothing sent again.
        given(on, &[&no_version(of, &s[1].identity, "a.md", 61, how)], now);
        let sent = sends_all(on, &RELAY, &lab(on));
        assert!(!sent.contains(&its.id()), "{how:?}");
        assert_eq!(its_own(on), before, "nothing was written");
        assert_eq!(on.slot("lab", "a.md").current.unwrap().rev, 1);
    }
}

/// The weekly read passes over what cannot be read too: a relay that lacks
/// what this device sent, or held back before it knew better, is sent it
/// though such an entry stands above. A version above it still keeps it back.
#[test]
fn an_entry_that_cannot_be_read_keeps_nothing_from_the_weekly_read() {
    for how in EACH_UNREADABLE {
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "lab");
        s.write(0, "lab", "sent.md", "of this device");
        s.write(0, "lab", "newer.md", "of this device");
        s.meet(&[0, 1]);
        let newer = s.write(1, "lab", "newer.md", "written over");
        let now = s.tick();
        let on = &s[0];
        sends_all(on, &RELAY, &lab(on));
        let of = &on.own("lab");
        let over = no_version(of, &s[1].identity, "sent.md", 60, how);
        given(on, &[&newer, &over], now);
        sends_all(on, &RELAY, &lab(on));
        let handed = [&newer, &over];
        let lacked = reads_from_the_start(on, &RELAY, &lab(on), &handed, now + WEEK);
        assert_eq!(lacked, 1, "{how:?}");
        let sent = sends_all(on, &RELAY, &lab(on));
        let its = its_own(on);
        let its = its.iter().find(|its| its.slot == over.slot).unwrap();
        assert_eq!(sent, BTreeSet::from([its.id()]), "{how:?}");
    }

    // What it carried and held back, where the entry that nobody can read
    // was in its store before this rule.
    let mut s = Several::of_one_person(2);
    s.hold(&[0, 1], "lab");
    s.write(0, "lab", "a.md", "the text");
    s.meet(&[0, 1]);
    let change = s.change(0, &[0, 1], &[]);
    let now = s.tick();
    take(&s[1].conn, &s[1].identity, &change, now).unwrap();
    let on = &s[0];
    given(on, &[&its_own(&s[1])[0]], now);
    sends_all(on, &RELAY, &lab(on));
    let over = no_version(
        &on.own("lab"),
        &s[1].identity,
        "a.md",
        60,
        EACH_UNREADABLE[0],
    );
    entries::store(&on.conn, &over, now).unwrap();
    let lacked = reads_from_the_start(on, &RELAY, &lab(on), &[&over], now + WEEK);
    assert_eq!(lacked, 1);
}

/// A revision in a band above that of change 2, which no entry may have there.
const ABOVE: u64 = (3 << cordelia_core::protocol::REV_COUNT_BITS) + 1;

/// `count` devices of one person that each carried `a.md`, which holds "the old
/// text", into change 2.
fn that_carried(count: u16) -> Several {
    let all: Vec<usize> = (0..usize::from(count)).collect();
    let mut s = Several::of_one_person(count);
    s.hold(&all, "lab");
    s.write(0, "lab", "a.md", "the old text");
    s.meet(&all);
    let change = s.change(0, &all, &[]);
    let now = s.tick();
    for on in &s.machines[1..] {
        take(&on.conn, &on.identity, &change, now).unwrap();
    }
    s
}

/// `relay` hands `on` a page of `entries`, after which nothing is left.
fn hands(on: &Machine, relay: &[u8; 32], entries: &[&CheckedEntry], now: i64) {
    let entries: Vec<CheckedEntry> = entries.iter().map(|entry| (*entry).clone()).collect();
    let page = Page {
        relay,
        channel: &lab(on),
        entries: &entries,
        mark: MARK,
        next: entries.len() as u64,
    };
    takes(on, &page, now);
}

/// Whether `on` sends `relay`, of all that waits for it, its own entry `mine`.
fn goes(on: &Machine, relay: &[u8; 32], mine: &CheckedEntry) -> bool {
    sends_all(on, relay, &lab(on)).contains(&mine.id())
}

/// The one entry of `lab` that `on` signed.
fn mine(on: &Machine) -> CheckedEntry {
    let [mine] = its_own(on).try_into().unwrap();
    mine
}

/// Device 2 holds its copy of `a.md` back at RELAY, since device 1's stands
/// there, and has not come to send OTHER_RELAY what it carried.
fn holds_back(s: &Several) {
    let (on, now) = (&s[2], s.now);
    let first = mine(&s[1]);
    for relay in [&RELAY, &OTHER_RELAY] {
        hands(on, relay, &[&first], now);
    }
    assert!(!goes(on, &RELAY, &mine(on)));
}

/// **One that this device refuses holds back nothing either** (decision
/// 2026-10-04 §2.3): an entry in a band above the statement's, which a relay
/// keeps in the place of what that device wrote. This device's store still has
/// the other, and so cannot say what the relays lack. What it carried goes to
/// each relay: one where it was held back, one that it is still to come to, and
/// one that hands the entry in its first page. So it does where a third device's
/// copy stands here, since that one can be gone in the same way.
#[test]
fn what_was_held_back_is_sent_once_a_relay_hands_one_above_the_statement() {
    const THIRD_RELAY: [u8; 32] = [0xa3; 32];
    for beside in [false, true] {
        let s = that_carried(4);
        holds_back(&s);
        let (on, now) = (&s[2], s.now);
        if beside {
            hands(on, &OTHER_RELAY, &[&mine(&s[3])], now);
        }
        let its = mine(on);
        let before = on.stored_in(&on.own("lab"));
        let of = &on.own("lab");
        let over = no_version(of, &s[1].identity, "a.md", ABOVE, EACH_UNREADABLE[0]);
        assert_eq!(
            take(&on.conn, &on.identity, &over, now).unwrap(),
            Taken::Refused(NotTaken::BandAboveTheStatements)
        );
        for relay in [&RELAY, &OTHER_RELAY] {
            assert!(goes(on, relay, &its), "{beside}");
            assert!(!goes(on, relay, &its), "{beside}: once");
        }
        hands(on, &THIRD_RELAY, &[&over], now);
        assert!(goes(on, &THIRD_RELAY, &its), "{beside}");
        // Nothing was written, and the store has what it had.
        assert_eq!(on.stored_in(&on.own("lab")), before);
        // A relay that lost the copy hands that entry again once a week.
        assert_eq!(
            reads_from_the_start(on, &RELAY, &lab(on), &[&over], now + WEEK),
            0
        );
        assert!(goes(on, &RELAY, &its), "{beside}");
    }

    // Under this device's own key a relay keeps that entry above all of its own.
    let s = that_carried(4);
    holds_back(&s);
    let on = &s[2];
    let of = &on.own("lab");
    let own = no_version(of, &on.identity, "a.md", ABOVE, EACH_UNREADABLE[0]);
    hands(on, &RELAY, &[&own], s.now);
    assert!(!goes(on, &RELAY, &mine(on)));
}

/// **A text that was deleted or written over does not come back by an entry that
/// nobody can read** (decision 2026-10-04 §7.3). Device 1 writes over `a.md`, or
/// deletes it, and device 2 takes that. Then device 1's key signs such an entry
/// in its place. The copy of the old text that device 2 held back stays here: at
/// that moment, at a relay that it is still to come to, and at the weekly read.
/// So it does where one that this device refuses comes, before or after.
#[test]
fn a_text_that_was_written_over_or_deleted_is_not_sent_below_what_nobody_can_read() {
    for (deleted, revs) in [true, false].into_iter().flat_map(|deleted| {
        [
            (deleted, &[60][..]),
            (deleted, &[60, ABOVE]),
            (deleted, &[ABOVE]),
        ]
    }) {
        for how in EACH_UNREADABLE {
            let mut s = that_carried(4);
            holds_back(&s);
            let last = match deleted {
                true => deletes(&mut s, 1, "a.md"),
                false => s.write(1, "lab", "a.md", "the newest text"),
            };
            let (on, now) = (&s[2], s.now);
            let its = mine(on);
            given(on, &[&last], now);
            assert!(!goes(on, &RELAY, &its));
            let of = &on.own("lab");
            let over = revs
                .iter()
                .map(|rev| no_version(of, &s[1].identity, "a.md", *rev, how));
            let over: Vec<CheckedEntry> = over.collect();
            for entry in &over {
                take(&on.conn, &on.identity, entry, now).unwrap();
            }
            let what = format!("deleted {deleted}, {revs:?}, {how:?}");
            assert!(!goes(on, &RELAY, &its), "at once: {what}");
            assert!(!goes(on, &OTHER_RELAY, &its), "at a later relay: {what}");
            let handed = [over.last().unwrap()];
            for relay in [&RELAY, &OTHER_RELAY] {
                let lacked = reads_from_the_start(on, relay, &lab(on), &handed, now + WEEK);
                assert_eq!(lacked, 0, "{what}");
                assert!(!goes(on, relay, &its), "once a week: {what}");
            }
        }
    }
}

/// **A text that was brought back is the newest, and goes.** Device 1 writes over
/// `a.md`, or deletes it, and then writes the old text again: the very text that
/// device 2 carried. The chain of that version names it further back, but it is
/// no older text. Once that version has lost its place, device 2's copy goes to
/// each relay.
#[test]
fn a_text_that_was_brought_back_is_sent_below_what_nobody_can_read() {
    for (deleted, how) in [true, false]
        .into_iter()
        .flat_map(|deleted| EACH_UNREADABLE.map(|how| (deleted, how)))
    {
        let mut s = that_carried(4);
        holds_back(&s);
        match deleted {
            true => deletes(&mut s, 1, "a.md"),
            false => s.write(1, "lab", "a.md", "something else"),
        };
        let back = s.write(1, "lab", "a.md", "the old text");
        let now = s.tick();
        let on = &s[2];
        given(on, &[&back], now);
        let its = mine(on);
        assert!(!goes(on, &RELAY, &its));
        let over = no_version(&on.own("lab"), &s[1].identity, "a.md", 60, how);
        given(on, &[&over], now);
        let what = format!("deleted {deleted}, {how:?}");
        assert!(goes(on, &RELAY, &its), "{what}");
        assert!(goes(on, &OTHER_RELAY, &its), "{what}");
        let lacked = reads_from_the_start(on, &RELAY, &lab(on), &[&over], now + WEEK);
        assert_eq!(lacked, 1, "{what}");
    }
}

/// **No text that this device alone has is kept from a relay so.** Device 2 was
/// off, and wrote `a.md` while device 1 wrote it twice: device 1's version stands
/// above, and does not say that it was written over device 2's. Whether or not a
/// folder took it, and whatever copy it kept beside the file, once that version
/// has lost its place device 2's own text goes to each relay.
#[test]
fn a_text_that_was_made_apart_from_the_version_above_it_is_sent() {
    for how in EACH_UNREADABLE {
        let mut s = Several::of_one_person(3);
        s.hold(&[0, 1, 2], "lab");
        s.write(0, "lab", "a.md", "the old text");
        s.meet(&[0, 1, 2]);
        s.write(1, "lab", "a.md", "apart");
        s.write(1, "lab", "a.md", "and again");
        s.write(2, "lab", "a.md", "nobody else has this");
        let change = s.change(0, &[0, 1, 2], &[]);
        let now = s.tick();
        for n in [1, 2] {
            take(&s[n].conn, &s[n].identity, &change, now).unwrap();
        }
        let on = &s[2];
        let its = mine(on);
        assert_eq!((its.rev, mine(&s[1]).rev), (2, 3));
        // A version above keeps it back, as at every carry.
        holds_back(&s);
        let over = no_version(&on.own("lab"), &s[1].identity, "a.md", 60, how);
        given(on, &[&over], now);
        assert!(goes(on, &RELAY, &its), "{how:?}");
        assert!(goes(on, &OTHER_RELAY, &its), "{how:?}");
        let lacked = reads_from_the_start(on, &RELAY, &lab(on), &[&over], now + WEEK);
        assert_eq!(lacked, 1, "{how:?}");
        assert!(goes(on, &RELAY, &its), "{how:?}");
    }
}

/// A delete that this device carried is sent again below such an entry, though
/// the file was made again over it: it brings no text back.
#[test]
fn a_delete_that_was_carried_is_sent_below_what_nobody_can_read() {
    let mut s = Several::of_one_person(3);
    s.hold(&[0, 1, 2], "lab");
    s.write(0, "lab", "a.md", "the old text");
    deletes(&mut s, 0, "a.md");
    s.meet(&[0, 1, 2]);
    let change = s.change(0, &[0, 1, 2], &[]);
    let now = s.tick();
    for n in [1, 2] {
        take(&s[n].conn, &s[n].identity, &change, now).unwrap();
    }
    holds_back(&s);
    let anew = s.write(1, "lab", "a.md", "made again");
    let (on, now) = (&s[2], s.now);
    let over = no_version(
        &on.own("lab"),
        &s[1].identity,
        "a.md",
        60,
        EACH_UNREADABLE[0],
    );
    given(on, &[&anew, &over], now);
    assert!(goes(on, &OTHER_RELAY, &mine(on)));
}

/// **A version that lost a tie loses its place as the current one does.** Device
/// 2 held its copy back for device 1's entry of that very version. A version
/// made apart at the same revision then ranks above both. When an entry that
/// nobody can read takes the place of device 1's, no relay has that version any
/// more, and device 2 sends it.
#[test]
fn a_version_that_lost_a_tie_is_sent_once_its_other_copy_is_gone() {
    let mut s = that_carried(4);
    holds_back(&s);
    let now = s.tick();
    let on = &s[2];
    let its = mine(on);
    let of = &on.own("lab");
    // Whichever of these ranks above the text at revision 1.
    let ranks = |n: &u32| {
        let hash = |said: &str| cordelia_crypto::sha256(said.as_bytes());
        hash(&format!("apart {n}")) > hash("the old text")
    };
    let said = format!("apart {}", (0..).find(ranks).unwrap());
    let apart = crate::several::entry_by(
        &s[3].identity,
        of,
        1,
        "a.md",
        Value::Text(said.clone()),
        &[],
    );
    given(on, &[&apart], now);
    let slot = on.slot("lab", "a.md");
    assert_eq!(slot.current.unwrap().value, Value::Text(said));
    assert_eq!(slot.lost.len(), 1);
    assert!(!goes(on, &RELAY, &its));
    let over = no_version(of, &s[1].identity, "a.md", 60, EACH_UNREADABLE[0]);
    given(on, &[&over], now);
    assert!(goes(on, &RELAY, &its));
}

/// This device's own later edit goes out, whatever stood above what it carried
/// and whatever nobody can read stands above the edit: and again where a relay
/// lacks it.
#[test]
fn an_edit_made_over_the_version_that_stood_above_is_sent() {
    for how in EACH_UNREADABLE {
        let mut s = that_carried(3);
        holds_back(&s);
        let newest = s.write(1, "lab", "a.md", "the newest text");
        let now = s.tick();
        given(&s[2], &[&newest], now);
        let edit = s.write(2, "lab", "a.md", "mine, over that");
        let on = &s[2];
        let over = no_version(&on.own("lab"), &s[1].identity, "a.md", 60, how);
        given(on, &[&over], now);
        for relay in [&RELAY, &OTHER_RELAY] {
            assert!(goes(on, relay, &edit), "{how:?}");
            let lacked = reads_from_the_start(on, relay, &lab(on), &[&over], now + WEEK);
            assert_eq!(lacked, 1, "{how:?}");
            assert!(goes(on, relay, &edit), "{how:?}");
        }
    }
}

/// **With nothing unreadable, a relay that lost its store gets every file**, from
/// a device that carried and wrote some of them and from one that only received
/// them: also a file whose newest version came from another device, over the copy
/// that was held back here.
#[test]
fn a_relay_that_lost_its_store_is_sent_every_file_by_any_device() {
    for by in [0, 2, 3] {
        let mut s = that_carried(3);
        for file in ["b.md", "c.md"] {
            s.write(2, "lab", file, "of device 2");
        }
        s.meet(&[0, 1, 2]);
        s.write(1, "lab", "a.md", "the newest text");
        s.write(1, "lab", "b.md", "over that");
        deletes(&mut s, 1, "c.md");
        // One that came after the change, and carried nothing.
        s.machines.push(Machine::new(3));
        s.add(0, 3);
        s.hold(&[3], "lab");
        s.meet(&[0, 1, 2, 3]);
        let on = &s[by];
        sends_all(on, &RELAY, &lab(on));
        holds_none(on, &lab(on), s.now);
        let sent = sends_all(on, &RELAY, &lab(on));
        let at_the_relay = stored(on).into_iter().filter(|it| sent.contains(&it.id()));
        let at_the_relay: Vec<CheckedEntry> = at_the_relay.collect();

        s.machines.push(Machine::new(4));
        s.add(0, 4);
        s.hold(&[4], "lab");
        let new = &s[4];
        given(new, &at_the_relay.iter().collect::<Vec<_>>(), s.now);
        let read = ["a.md", "b.md", "c.md"].map(|file| new.text("lab", file));
        let read = read.each_ref().map(|text| text.as_deref());
        let deleted = s[by].text("lab", "c.md");
        assert_eq!(
            read,
            [
                Some("the newest text"),
                Some("over that"),
                deleted.as_deref()
            ],
            "{by}"
        );
        assert_eq!(
            new.slot("lab", "c.md").current.unwrap().value,
            Value::Delete
        );
    }
}

/// Device 2 as it is once device 1 wrote over `a.md` and its key then signed what
/// nobody can read in its place: the old text is the last that device 2 can read,
/// and is kept back.
fn after_a_plant_over_a_later_version() -> Several {
    let mut s = that_carried(4);
    holds_back(&s);
    let last = s.write(1, "lab", "a.md", "the newest text");
    let now = s.tick();
    let on = &s[2];
    let of = &on.own("lab");
    let over = no_version(of, &s[1].identity, "a.md", 60, EACH_UNREADABLE[0]);
    given(on, &[&last, &over], now);
    assert!(!goes(on, &RELAY, &mine(on)));
    s
}

/// **What stood in the channels that a change left holds nothing back in the ones
/// that it brings.** After the removal of the device that planted, and after a
/// change that keeps it, each device sends what it could still read. So it does
/// where another device's key then signs over the first copy at the relays.
#[test]
fn after_a_change_what_stood_above_before_it_holds_nothing_back() {
    for removed in [&[1][..], &[]] {
        let mut s = after_a_plant_over_a_later_version();
        let stay: Vec<usize> = (0..4).filter(|n| !removed.contains(n)).collect();
        let change = s.change(0, &stay, removed);
        let now = s.tick();
        for n in [2, 3] {
            take(&s[n].conn, &s[n].identity, &change, now).unwrap();
        }
        let on = &s[2];
        let its = mine(on);
        assert_eq!(on.text("lab", "a.md").as_deref(), Some("the old text"));
        assert!(goes(on, &RELAY, &its), "{removed:?}");
        // At another relay device 3 is first with that version. Then its key
        // signs over it.
        hands(on, &OTHER_RELAY, &[&mine(&s[3])], now);
        assert!(!goes(on, &OTHER_RELAY, &its), "{removed:?}");
        let of = &on.own("lab");
        let over = no_version(of, &s[3].identity, "a.md", 60, EACH_UNREADABLE[0]);
        given(on, &[&over], now);
        assert!(goes(on, &OTHER_RELAY, &its), "{removed:?}");
    }
}

/// A device that is restored from a backup of its data goes by what that says.
/// One from before the later version came sends its copy once the entry that
/// nobody can read comes. One from after it holds that copy back until the next
/// change, and then sends what it carries, as every device does.
#[test]
fn a_device_restored_from_a_backup_sends_what_the_relays_lack() {
    let dir = tempfile::tempdir().unwrap();
    let backed_up = |on: &Machine, name: &str| {
        let path = dir.path().join(name);
        let into = path.to_str().unwrap();
        on.conn.execute("VACUUM INTO ?1", [into]).unwrap();
        cordelia_storage::db::open(&path).unwrap()
    };
    let mut s = that_carried(4);
    holds_back(&s);
    let earlier = backed_up(&s[2], "earlier.db");
    let last = s.write(1, "lab", "a.md", "the newest text");
    let now = s.tick();
    let over = no_version(
        &s[2].own("lab"),
        &s[1].identity,
        "a.md",
        60,
        EACH_UNREADABLE[0],
    );
    given(&s[2], &[&last, &over], now);
    let later = backed_up(&s[2], "later.db");

    s.machines[2].conn = earlier;
    let on = &s[2];
    hands(on, &RELAY, &[&over], now);
    assert!(goes(on, &RELAY, &mine(on)));

    let change = s.change(0, &[0, 2, 3], &[1]);
    s.machines[2].conn = later;
    let (on, now) = (&s[2], s.now);
    assert!(!goes(on, &RELAY, &mine(on)));
    take(&on.conn, &on.identity, &change, now).unwrap();
    assert!(goes(on, &RELAY, &mine(on)));
}

/// What a recovery brought in goes to the relays below what nobody can read, as
/// what any device carried does: the machine that recovers has no later version
/// that stood there.
#[test]
fn what_a_recovery_brought_in_is_sent_below_what_nobody_can_read() {
    use crate::carry::{Brought, Rule, bring, read};
    let mut s = that_carried(3);
    let old = s[2].own("lab");
    let at_the_relays = s[2].stored_in(&old);
    // As a recovery's change does, this one lists one device alone.
    s.machines.push(Machine::new(3));
    s.change(0, &[0], &[1, 2]);
    s.add(0, 3);
    let number = s[0].number() - 1;
    let was = read(&at_the_relays, &old, number, |_| true).unwrap();
    let now = s.tick();
    let on = &s[0];
    let version = cordelia_crypto::version::Version {
        name: "only-there.md".into(),
        ..was.versions[0].clone()
    };
    let brought = bring(
        &on.conn,
        &on.identity,
        "lab",
        &version,
        Rule::EmptySlots,
        now,
    );
    assert_eq!(brought.unwrap(), Brought::Carried);
    kept_rows::carried_to_here(&on.conn).unwrap();
    let slot = on.slot_of("lab", "only-there.md");
    let its = its_own(on).into_iter().find(|it| it.slot == slot).unwrap();
    let of = &on.own("lab");
    let over = no_version(of, &s[3].identity, "only-there.md", 60, EACH_UNREADABLE[0]);
    given(on, &[&over], now);
    assert!(goes(on, &RELAY, &its));
    let lacked = reads_from_the_start(on, &RELAY, &lab(on), &[&over], now + WEEK);
    assert!(lacked >= 1);
    assert!(goes(on, &RELAY, &its));
}
