//! A channel read at a relay from its start, and what of a device's own the
//! relay lacks (decision 2026-10-04 §16).

use super::*;
use crate::at_relays::Kind;

use std::collections::BTreeSet;

use cordelia_crypto::entry::{CheckedEntry, Entry, Value};

use super::super::{Batch, Most, PageTaken, Places, Pushed, Which, channels, sent, take_page};
use super::super::{not_held_at, place, to_send};
use crate::publish::{PlannedAgainst, Published, Write, publish};
use crate::several::{Machine, Several};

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
