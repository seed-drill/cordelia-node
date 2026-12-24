//! What a removal removes (decision 2026-10-24 (removal), rules 6 and 20):
//! each device that the removed one added and that counted here, at any
//! depth. A key that never counted was no device, and is passed over; so is
//! one that the person named as another person's (`shared_anew/tests.rs`).

use std::collections::BTreeSet;

use cordelia_crypto::addition::Addition;

use super::*;
use crate::adding::{Accepted, WouldAdd};
use crate::several::{Machine, Several, Twin, identity_of, listed_as, signs_many};

/// A change is made on `on` as a command makes one there
/// (`person_cmd::asked`): `goes` goes, with each key that it added since
/// the last change and that counts, at any depth; each key in `removed`,
/// what the node hands, is listed as removed; and of each other device of
/// the change followed, of a head set aside or added since, `stays` says
/// whether it stays or is removed. Where a head is kept it is a settlement.
fn make(
    on: &Machine,
    phrase: &Phrase,
    goes: Option<[u8; 32]>,
    mut removed: Vec<[u8; 32]>,
    stays: &mut dyn FnMut(&[u8; 32]) -> bool,
    now: i64,
) -> Result<Statement, PersonError> {
    let held = on.held();
    let applied = &held.statement;
    let own = on.key();
    let added: Vec<Addition> = held_rows::additions(&on.conn)?
        .iter()
        .filter(|record| record.counted)
        .map(|record| SignedAddition::from_bytes(&record.record).map(|read| read.addition))
        .collect::<Result<_, _>>()?;
    let mut going: Vec<[u8; 32]> = goes.into_iter().collect();
    while let Some(one) = added.iter().find(|one| {
        going.contains(&one.adder) && !going.contains(&one.device.key) && one.device.key != own
    }) {
        going.push(one.device.key);
    }
    removed.extend(going);
    let heads = set_aside_heads(&on.conn, &on.identity, &held.following)?;
    let mut stay: Vec<Device> = Vec::new();
    let every = applied.statement.devices.iter();
    let every = every
        .chain(
            heads
                .iter()
                .flat_map(|head| &head.statement.statement.devices),
        )
        .chain(added.iter().map(|one| &one.device));
    for device in every {
        let key = device.key;
        if removed.contains(&key) || stay.iter().any(|one| one.key == key) {
            continue;
        }
        match key == own || stays(&key) {
            true => stay.push(device.clone()),
            false => removed.push(key),
        }
    }
    if !stay.iter().any(|device| device.key == own) {
        stay.push(on.listed());
    }
    let kem = crate::several::kem_keys_of(stay.iter().map(|device| device.key));
    let over = on.latest();
    let entries: Vec<&CheckedEntry> = heads.iter().map(|head| &head.entry).collect();
    let prepared = match heads.is_empty() {
        true => crate::change::prepare_change(applied, &own, stay, &removed, &kem)?,
        false => {
            let joined: Vec<SignedStatement> =
                heads.iter().map(|head| head.statement.clone()).collect();
            crate::change::prepare_settlement(applied, &joined, &own, stay, &removed, &kem)?
        }
    };
    let entry = prepared.sign_at(phrase, &over, &entries, now as u64)?;
    let ids: Vec<[u8; 32]> = entries.iter().map(|entry| entry.id()).collect();
    apply_made(&on.conn, &on.identity, &entry, &over.id(), &ids, now)?;
    Ok(on.held().statement.statement)
}

fn sorted(mut keys: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    keys.sort_unstable();
    keys
}

/// Four devices of one person on change 2, which lists each. The tablet
/// (2) has signed hundreds of records there, which the laptop (0) and the
/// desktop (1) keep, and the laptop's change 3 removes it with the keys
/// that counted. The desktop applies it. Returns the keys that change 3
/// lists as removed, in order, and those whose record never counted.
fn after_a_flood_and_a_removal() -> (Several, Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let mut s = Several::of_one_person(4);
    s.change(0, &[0, 1, 2, 3], &[]);
    s.meet(&[0, 1, 2, 3]);
    let now = s.tick();
    let (counted, never) = {
        let on = [&s[0].conn, &s[1].conn];
        signs_many(&s[2].identity, 1_000, 256, &on, now)
    };
    let three = make(
        &s[0],
        &s.phrase,
        Some(s.key(2)),
        removed(&s[0]),
        &mut |_| true,
        now,
    )
    .unwrap();
    let listed = sorted(vec![s.key(2), counted[0], counted[1]]);
    assert_eq!((three.number, &three.removed), (3, &listed));
    let entry = s[0].latest();
    let shown = shown(&s[1].conn, &s[1].identity, &entry, now).unwrap();
    assert!(matches!(shown, Shown::Applied(_)), "{shown:?}");
    (s, listed, never)
}

/// The keys that `on` knows to be removed, in order.
fn removed(on: &Machine) -> Vec<[u8; 32]> {
    held_rows::removed_keys(&on.conn).unwrap()
}

/// **A key that never counted is no removed key** (the person's ruling of
/// 23 December): on the device that made the removal and on one that
/// applied it. It counts for nothing, and the change is not sealed to it. A
/// person may add it by hand, as any key the device was never told of.
#[test]
fn a_key_that_never_counted_is_passed_over() {
    let (s, listed, never) = after_a_flood_and_a_removal();
    let entry = s[0].latest();
    for on in [&s[0], &s[1]] {
        assert_eq!(removed(on), listed);
        assert!(follows_a_clear_change(&on.conn).unwrap());
        let counting = who_counts(&on.conn).unwrap();
        assert!(!never.iter().any(|key| counting.counts(key)));
        let statement = on.held().statement.statement;
        let named = |key: &[u8; 32]| statement.lists(key) || statement.removes(key);
        assert!(!never.iter().any(named));
        let by_hand = crate::adding::would_add(&on.conn, &on.identity, &never[0], "a device");
        assert!(matches!(by_hand, Ok(WouldAdd::Adds { .. })), "{by_hand:?}");
        let counted = crate::adding::would_add(&on.conn, &on.identity, &listed[0], "a device");
        assert!(matches!(counted, Err(PersonError::KeyRemoved)));
    }
    // The secret of the change opens for the laptop, and for none of them.
    let following = s[0].held().following;
    let opens = |identity: &NodeIdentity| {
        change_entry::open_for_device(
            &entry,
            &following.phrase_key,
            &following.phrase_channel,
            &following.statement_key,
            identity,
            stands_on(&s[0].conn).unwrap(),
        )
        .is_ok_and(|opened| matches!(opened.secret, DeviceSecret::Opened(_)))
    };
    assert!(opens(&s[0].identity) && !opens(&identity_of(1_002)));
}

/// What is known of removals grows by what a person removes, and by no more:
/// a device that is not itself removed signs again under each change, and
/// the person removes each time the key that it added. Every change is
/// made, and applied by the other device.
#[test]
fn what_is_known_of_removals_grows_by_devices_alone() {
    let mut s = Several::of_one_person(3);
    s.change(0, &[0, 1, 2], &[]);
    s.meet(&[0, 1, 2]);
    for round in 0..6u16 {
        let now = s.tick();
        let on = [&s[0].conn, &s[1].conn];
        let (counted, _) = signs_many(&s[2].identity, 1_000 + round * 100, 48, &on, now);
        let (laptop, desktop) = (&s[0], &s[1]);
        let goes = Some(counted[0]);
        make(laptop, &s.phrase, goes, removed(laptop), &mut |_| true, now).unwrap();
        let seen = shown(&desktop.conn, &desktop.identity, &laptop.latest(), now).unwrap();
        assert!(matches!(seen, Shown::Applied(_)), "{seen:?}");
        for on in [laptop, desktop] {
            assert_eq!(removed(on).len(), 2 * (usize::from(round) + 1));
        }
    }
}

/// A key passed over closes no device: the laptop (0) took its record, and
/// the desktop (1) did not. A person adds it by hand on the desktop. The
/// laptop takes the record, counts it as the desktop does, and goes on.
#[test]
fn a_key_passed_over_and_added_by_hand_closes_no_device() {
    let mut s = Several::of_one_person(3);
    s.change(0, &[0, 1, 2], &[]);
    s.meet(&[0, 1, 2]);
    let now = s.tick();
    let (_, never) = signs_many(&s[2].identity, 1_000, 3, &[&s[0].conn], now);
    let laptop = &s[0];
    let goes = Some(s.key(2));
    make(laptop, &s.phrase, goes, removed(laptop), &mut |_| true, now).unwrap();
    s.pass(0, 1);
    let now = s.tick();
    let desktop = &s[1];
    crate::several::knows_kem_of(&desktop.conn, &identity_of(1_002));
    crate::adding::add_device(&desktop.conn, &desktop.identity, &never[0], "watch", now).unwrap();
    s.pass(1, 0);
    for on in [&s[0], &s[1]] {
        assert!(on.counts(&never[0]));
        assert_eq!(on.state(), State::Applied);
        assert!(follows_a_clear_change(&on.conn).unwrap());
    }
}

/// A key that counted here, and that only this device's own records say was
/// added, is listed by the next change made here, though no change names it:
/// the device that made the removal never saw its record (rule 20). So each
/// device comes to know of it. One that never counted is not.
#[test]
fn a_key_that_counted_where_the_remover_never_saw_it_is_listed() {
    let mut s = Several::of_one_person(3);
    s.change(0, &[0, 1, 2], &[]);
    s.meet(&[0, 1, 2]);
    let now = s.tick();
    let (counted, never) = signs_many(&s[2].identity, 1_000, 3, &[&s[1].conn], now);
    let entry = s.change(0, &[0, 1], &[2]);
    let seen = shown(&s[1].conn, &s[1].identity, &entry, now).unwrap();
    assert!(matches!(seen, Shown::Applied(_)), "{seen:?}");
    let on = &s[1];
    let to_list = sorted(vec![s.key(2), counted[0], counted[1]]);
    assert_eq!(removed(on), to_list);

    // A change made here that leaves one of them out is refused, with
    // nothing changed.
    let before = on.everything();
    let lacks = |lacking: &[u8; 32]| {
        let handed = to_list.iter().filter(|key| *key != lacking);
        make(
            on,
            &s.phrase,
            None,
            handed.copied().collect(),
            &mut |_| true,
            now,
        )
    };
    for lacking in &counted {
        assert!(matches!(
            lacks(lacking),
            Err(PersonError::LeavesOutARemovedKey)
        ));
        assert_eq!(on.everything(), before);
    }
    let renewed = make(on, &s.phrase, None, to_list.clone(), &mut |_| true, now).unwrap();
    assert_eq!((renewed.number, &renewed.removed), (4, &to_list));
    // The laptop, which never saw their records, knows of both now.
    let entry = on.latest();
    let laptop = &s[0];
    assert!(!who_counts(&laptop.conn).unwrap().is_removed(&counted[0]));
    let seen = shown(&laptop.conn, &laptop.identity, &entry, now).unwrap();
    assert!(matches!(seen, Shown::Applied(_)), "{seen:?}");
    let counting = who_counts(&laptop.conn).unwrap();
    assert!(counted.iter().all(|key| counting.is_removed(key)));
    assert!(!never.iter().any(|key| counting.is_removed(key)));
}

/// The record of device `new` that device `adder` signs, under the change
/// that device `adder` follows.
fn record_of(s: &Several, adder: usize, new: usize) -> SignedAddition {
    let statement = s[adder].held().statement.statement;
    Addition::under(&statement, s[new].listed(), s.key(adder), s.now as u64)
        .unwrap()
        .sign(&s[adder].identity)
        .unwrap()
}

/// **What a key passed over wrote late is cut here too** (rules 6 and 7).
/// The laptop (0) removes the tablet (2), and nobody has heard. A key that
/// the tablet added (6) counts on the desktop (1), and on the phone (3) it
/// does not: the phone lacks the record that lets its adder (5) add. The
/// key writes a file, the desktop edits it, and the phone takes the edit.
/// Once each hears, neither carries the text, and neither hands it back.
#[test]
fn late_writing_of_a_key_that_never_counted_here_is_cut() {
    let mut s = Several::of_one_person(4);
    s.change(0, &[0, 1, 2, 3], &[]);
    s.meet(&[0, 1, 2, 3]);
    s.machines.extend([4, 5, 6].map(Machine::new));
    s.hold(&[0, 1, 2, 3], "notes");
    s.now += 10_000;
    s.change(0, &[0, 1, 3], &[2]);
    s.add(2, 4);
    s.add(4, 5);
    let now = s.tick();
    for (adder, new) in [(2, 4), (4, 5)] {
        let record = record_of(&s, adder, new);
        see_addition(&s[1].conn, &record, now).unwrap();
        see_addition(&s[3].conn, &record, now).unwrap();
    }
    // The tablet adds 5 too, which reaches the desktop and not the phone.
    for on in [1, 5] {
        see_addition(&s[on].conn, &record_of(&s, 2, 5), now).unwrap();
    }
    s.add(5, 6);
    let of_the_key = record_of(&s, 5, 6);
    let counts = see_addition(&s[1].conn, &of_the_key, now).unwrap();
    let not = see_addition(&s[3].conn, &of_the_key, now).unwrap();
    assert_eq!(counts, AdditionSeen::Counted);
    assert_eq!(not, AdditionSeen::NotCounted(NotCounted::MayNotAdd));
    s.hold(&[6], "notes");
    s.write(6, "notes", "k.md", "late, by the key");
    s.pass(6, 1);
    s.write(1, "notes", "k.md", "late, by the key, and the desktop");
    let channel = s[1].own("notes");
    let now = s.tick();
    for entry in s[1].stored_in(&channel) {
        crate::take::take(&s[3].conn, &s[3].identity, &entry, now).unwrap();
    }
    let edited = Some("late, by the key, and the desktop");
    assert_eq!(s[3].text("notes", "k.md").as_deref(), edited);

    s.pass(0, 3);
    s.pass(0, 1);
    s.meet(&[1, 3]);
    for on in [1, 3] {
        assert_eq!(s[on].number(), 3);
        assert_eq!(s[on].text("notes", "k.md"), None, "{on}");
    }
    let known = sorted(vec![s.key(2), s.key(4), s.key(5)]);
    assert_eq!(removed(&s[3]), known);
    let known = sorted(vec![s.key(2), s.key(4), s.key(5), s.key(6)]);
    assert_eq!(removed(&s[1]), known);
}

/// A record of the removed device's that names a device of the last change
/// says nothing of that device: it is no removed key, and nothing that it
/// wrote is cut.
#[test]
fn a_record_that_names_a_device_of_the_last_change_cuts_nothing_of_it() {
    let mut s = Several::of_one_person(3);
    s.change(0, &[0, 1, 2], &[]);
    s.meet(&[0, 1, 2]);
    s.hold(&[0, 1, 2], "notes");
    let now = s.tick();
    let seen = see_addition(&s[0].conn, &record_of(&s, 2, 1), now).unwrap();
    assert_eq!(seen, AdditionSeen::NotCounted(NotCounted::CountsAlready));
    s.write(1, "notes", "d.md", "by the desktop");
    s.pass(1, 0);
    // Known, and not applied: the laptop is still on change 2.
    held_rows::keep_removed(&s[0].conn, &[s.key(2)], now).unwrap();
    judge_records_by_their_cut(&s[0].conn, &s.key(0), now).unwrap();
    let cuts = crate::cut::Cuts::read(&s[0].conn).unwrap();
    assert!(cuts.of_key(&s.key(2)).is_some() && cuts.of_key(&s.key(1)).is_none());
    assert_eq!(removed(&s[0]), [s.key(2)]);

    s.change(0, &[0, 1], &[2]);
    let text = s[0].text("notes", "d.md");
    assert_eq!(text.as_deref(), Some("by the desktop"));
}

/// **A closed device makes its settlement** though the keys of records that
/// never counted hold the secret of the change it is still on (rules 20 and
/// 21). The laptop (0) removes the tablet (2); the desktop (1), apart,
/// removes the phone (3), and keeps hundreds of the tablet's records under
/// that change. Shown the laptop's change, the desktop has no clear change
/// and is closed. It settles the two: the settlement lists the keys that
/// were a device, is clear, and the laptop applies it.
#[test]
fn a_closed_device_settles_past_records_that_never_counted() {
    let mut s = Several::of_one_person(4);
    s.change(0, &[0, 1, 2, 3], &[]);
    s.meet(&[0, 1, 2, 3]);
    let by_the_laptop = s.change(0, &[0, 1, 3], &[2]);
    s.change(1, &[0, 1, 2], &[3]);
    let now = s.tick();
    let (counted, never) = signs_many(&s[2].identity, 1_000, 256, &[&s[1].conn], now);
    let desktop = &s[1];
    assert_eq!(
        shown(&desktop.conn, &desktop.identity, &by_the_laptop, now).unwrap(),
        Shown::Closed
    );
    let to_list = sorted(vec![s.key(2), s.key(3), counted[0], counted[1]]);
    assert_eq!(removed(desktop), to_list);
    let settled = make(
        desktop,
        &s.phrase,
        None,
        to_list.clone(),
        &mut |_| true,
        now,
    )
    .unwrap();
    assert_eq!((settled.number, &settled.removed), (4, &to_list));
    assert_eq!(desktop.state(), State::Applied);
    assert!(follows_a_clear_change(&desktop.conn).unwrap());
    assert!(!never.iter().any(|key| settled.lists(key)));
    let laptop = &s[0];
    let seen = shown(&laptop.conn, &laptop.identity, &desktop.latest(), now).unwrap();
    assert!(matches!(seen, Shown::Applied(_)), "{seen:?}");
}

/// A device that counted here by the record of a device that stays, and
/// that the removed device added too, is listed (rule 20): rule 6 removes it
/// by the removed device's record, which did not count, and it was a device
/// all the same. The laptop (0), which made the removal, never saw it; the
/// desktop (1) applies the change, and keeps neither record after.
#[test]
fn a_device_that_counted_by_another_record_is_listed() {
    let mut s = Several::of_one_person(3);
    s.change(0, &[0, 1, 2], &[]);
    s.meet(&[0, 1, 2]);
    let now = s.tick();
    let desktop = &s[1];
    let statement = desktop.held().statement.statement;
    let already = AdditionSeen::NotCounted(NotCounted::CountsAlready);
    for (adder, seen) in [(1, AdditionSeen::Counted), (2, already)] {
        let record = Addition::under(&statement, listed_as(9), s.key(adder), now as u64)
            .unwrap()
            .sign(&s[adder].identity)
            .unwrap();
        assert_eq!(see_addition(&desktop.conn, &record, now).unwrap(), seen);
    }
    let entry = s.change(0, &[0, 1], &[2]);
    let desktop = &s[1];
    let seen = shown(&desktop.conn, &desktop.identity, &entry, now).unwrap();
    assert!(matches!(seen, Shown::Applied(_)), "{seen:?}");
    assert!(held_rows::additions(&desktop.conn).unwrap().is_empty());
    let nine = identity_of(9).public_key();
    assert!(!desktop.held().statement.statement.removes(&nine));
    assert_eq!(removed(desktop), sorted(vec![s.key(2), nine]));
}

/// **A device that knows of too many removed keys makes no change:** a change
/// lists every key it knows, and there is no room. It goes on under the change
/// it follows. The way on: the desktop takes a new device ID, which forgets
/// them, the laptop adds it again, and the change is made on it. The laptop,
/// which still knows them all, applies it.
#[test]
fn a_device_that_knew_of_too_many_before_is_got_out_by_a_new_device_id() {
    let mut s = Several::of_one_person(4);
    let tablet = s.key(2);
    s.change(0, &[0, 1, 3], &[2]);
    s.pass(0, 1);
    let now = s.tick();
    let old: Vec<[u8; 32]> = (0..300)
        .map(|n| identity_of(3_000 + n).public_key())
        .collect();
    for on in [&s[0], &s[1]] {
        for key in &old {
            held_rows::keep_removed_added_by(&on.conn, key, &tablet, now).unwrap();
        }
        let refused = make(on, &s.phrase, None, removed(on), &mut |_| true, now);
        assert!(
            matches!(
                refused,
                Err(PersonError::Statement(StatementError::TooManyRemoved(301)))
            ),
            "{refused:?}"
        );
        assert_eq!((on.number(), on.state()), (2, State::Applied));
        assert!(follows_a_clear_change(&on.conn).unwrap());
    }
    // `cordelia init --new-key` on the desktop, and `add-device` for it.
    crate::leaving::forget(&s[1].conn, &s[1].identity, false, now).unwrap();
    s.machines[1].identity = identity_of(50);
    assert!(matches!(s.add(0, 1), Accepted::Joined(_)));
    let now = s.tick();
    let (laptop, desktop) = (&s[0], &s[1]);
    assert_eq!(removed(desktop), [tablet]);
    let phone = Some(s.key(3));
    let made = make(
        desktop,
        &s.phrase,
        phone,
        removed(desktop),
        &mut |_| true,
        now,
    )
    .unwrap();
    assert_eq!(made.removed, sorted(vec![tablet, s.key(3)]));
    let seen = shown(&laptop.conn, &laptop.identity, &desktop.latest(), now).unwrap();
    assert!(matches!(seen, Shown::Applied(_)), "{seen:?}");
}

/// Numbers drawn from a seed (splitmix64).
struct Drawn(u64);

impl Drawn {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % bound as u64) as usize
    }

    fn one<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

/// What a sequence knows of one device, beside what the device keeps.
#[derive(Default, Clone)]
struct Known {
    /// Every key the device knew to be removed after the last step.
    removed: BTreeSet<[u8; 32]>,
    /// Each key that a change shown to the device or made on it removes.
    by_a_change: BTreeSet<[u8; 32]>,
}

/// The keys that count on `on` by a record it keeps.
fn counted_by_a_record(on: &Machine) -> BTreeSet<[u8; 32]> {
    held_rows::additions(&on.conn)
        .unwrap()
        .iter()
        .filter(|record| record.counted)
        .map(|record| record.key)
        .collect()
}

/// What holds of a device after every step of a sequence, where `before`
/// are the keys that counted there by a record before the step.
fn holds(on: &Machine, known: &mut Known, before: &BTreeSet<[u8; 32]>, at: &str) {
    let removed: BTreeSet<[u8; 32]> = held_rows::removed_keys(&on.conn)
        .unwrap()
        .into_iter()
        .collect();
    assert!(known.removed.is_subset(&removed), "they only grow: {at}");
    // Each was a device here, or a change removes it.
    for key in removed.difference(&known.removed) {
        let was = before.contains(key) || known.by_a_change.contains(key);
        assert!(was, "{at}");
    }
    known.removed = removed;
    let held = on.held();
    let statement = &held.statement.statement;
    if !matches!(held.state, State::Applied | State::Fork) {
        return;
    }
    // Every one is refused, and its twin.
    let counting = who_counts(&on.conn).unwrap();
    let devices = counting.devices_held();
    for key in &known.removed {
        let twin = Twin::of_key(key);
        for key in [key, &twin] {
            assert!(!counting.counts(key) && counting.is_removed(key), "{at}");
            assert!(!devices.holds(key), "{at}");
        }
    }
    // What it seals under: a secret that none of them holds.
    if crate::publish::Standing::to_write(&on.conn).is_ok() {
        let link = statement.link().unwrap();
        let mut holders = held_rows::holders(&on.conn, link.number, &link.hash).unwrap();
        holders.extend(statement.devices.iter().map(|device| device.key));
        for key in holders {
            assert!(!counting.is_removed(&key), "{at}");
        }
        for key in known.removed.iter().take(1) {
            assert!(matches!(
                crate::adding::would_add(&on.conn, &on.identity, key, "a device"),
                Err(PersonError::KeyRemoved)
            ));
        }
    }
}

/// **Whatever records are signed and seen, and whichever changes are made
/// where and seen in what order, no removed key comes back, and none was
/// anything but a device** (decision 2026-10-24 (removal), rules 2 to 4, 6,
/// 8 and 20). Five devices of one person add keys, each of which
/// may add more, twins of keys and keys removed before among them, in
/// records that some devices see and others do not; they are removed,
/// renew, settle, are shown each other's changes in any order, and are
/// added again. After every step, on each device: every key it knew to be
/// removed is still known, counts nowhere, is refused by `add-device`, and
/// holds nothing that the device seals under; and each that it came to know
/// had counted there, or a change removes it. Every change lists each, and
/// is applied by its maker and by each device it lists, one that was made
/// after the change that device follows and is clear there.
#[test]
fn in_any_sequence_no_removed_key_comes_back_and_each_was_a_device() {
    let (mut made, mut settled, mut swept, mut elsewhere) = (0, 0, 0, 0);
    for seed in 0..6u64 {
        let mut drawn = Drawn(seed);
        let mut s = Several::of_one_person(5);
        s.change(0, &[0, 1, 2, 3, 4], &[]);
        for n in 1..5 {
            s.pass(0, n);
        }
        let mut known = vec![Known::default(); 5];
        // The keys made since, each with its key pair, and the devices'.
        let mut made_since: Vec<NodeIdentity> = (0..5).map(identity_of).collect();
        let mut changes: Vec<(CheckedEntry, Statement)> = Vec::new();
        for step in 0..70 {
            let at = format!("seed {seed}, step {step}");
            let now = s.tick();
            let n = drawn.below(5);
            let before: Vec<_> = (0..5).map(|n| counted_by_a_record(&s[n])).collect();
            let stands = matches!(s[n].state(), State::Applied | State::Fork);
            match drawn.below(10) {
                // Keys sign records under the change this device follows,
                // which it sees, and some of the others. The first signer is
                // mostly one that counts here, and each record is mostly of
                // a new key. In a chain each key signs the next one's, and
                // the last signs the rest's.
                0..=2 => {
                    let statement = s[n].held().statement.statement;
                    let counts = who_counts(&s[n].conn).unwrap();
                    let counting: Vec<usize> = (0..made_since.len())
                        .filter(|one| counts.counts(&made_since[*one].public_key()))
                        .collect();
                    let mut adder = match (counting.is_empty(), drawn.below(6)) {
                        (true, _) | (_, 0) => drawn.below(made_since.len()),
                        (_, 1..=2) => *drawn.one(&counting),
                        _ => counting[drawn.below(counting.len().min(5))],
                    };
                    let chain = [0, 1, 2, 2][drawn.below(4)];
                    for link in 0..3 + drawn.below(3) {
                        let of = match drawn.below(8) {
                            0 => drawn.below(made_since.len()),
                            _ => {
                                let one = 100 + 300 * seed as u16 + made_since.len() as u16;
                                made_since.push(identity_of(one));
                                made_since.len() - 1
                            }
                        };
                        let mut key = made_since[of].public_key();
                        if drawn.below(8) == 0 {
                            key = Twin::of_key(&key);
                        }
                        let by = &made_since[adder];
                        let device = Device::new(key, "a device").unwrap();
                        let record =
                            Addition::under(&statement, device, by.public_key(), now as u64)
                                .and_then(|record| record.sign(by));
                        // A key adds no key of its own.
                        let Ok(record) = record else { continue };
                        for to in 0..5 {
                            if to == n || drawn.below(2) == 0 {
                                let _ = see_addition(&s[to].conn, &record, now);
                            }
                        }
                        if link < chain {
                            adder = of;
                        }
                    }
                }
                // It is shown one of the last changes made anywhere.
                3..=5 if stands && !changes.is_empty() => {
                    let last = &changes[changes.len().saturating_sub(4)..];
                    let (entry, statement) = drawn.one(last);
                    let on = &s[n];
                    let follows = on.held().statement.statement.link().unwrap();
                    known[n].by_a_change.extend(&statement.removed);
                    know_what_is_shown(&on.conn, &on.identity, entry, now).unwrap();
                    let seen = shown(&on.conn, &on.identity, entry, now).unwrap();
                    assert!(!matches!(seen, Shown::Refused(_)), "{seen:?}: {at}");
                    let applies = statement.has_on_chain(&follows)
                        && statement.lists(&on.key())
                        && is_clear(&on.conn, statement, false).unwrap();
                    if applies {
                        let applied = matches!(seen, Shown::Applied(_) | Shown::Moved(_));
                        assert!(applied, "{seen:?}: {at}");
                        elsewhere += 1;
                    }
                }
                // It makes one: a removal, or a renewal.
                6..=8 if stands => {
                    let on = &s[n];
                    let handed = removed(on);
                    // Mostly a key that added another, and seldom one of
                    // the five.
                    let counts = who_counts(&on.conn).unwrap();
                    let kept = held_rows::additions(&on.conn).unwrap();
                    let five: Vec<[u8; 32]> = (0..5).map(|n| s.key(n)).collect();
                    let mut goes: Vec<[u8; 32]> = kept.iter().map(|one| one.adder).collect();
                    goes.retain(|key| !five.contains(key));
                    if goes.is_empty() || drawn.below(4) == 0 {
                        goes = counts.keys();
                    }
                    goes.retain(|key| counts.counts(key) && *key != on.key());
                    let goes = match goes.is_empty() || drawn.below(6) == 0 {
                        true => None,
                        false => Some(*drawn.one(&goes)),
                    };
                    let joins = !on.set_aside().is_empty();
                    let mut stays = |key: &[u8; 32]| five.contains(key) || drawn.below(3) > 0;
                    match make(on, &s.phrase, goes, handed.clone(), &mut stays, now) {
                        Ok(statement) => {
                            assert!(handed.iter().all(|key| statement.removes(key)), "{at}");
                            assert!(!handed.iter().any(|key| statement.lists(key)), "{at}");
                            assert!(follows_a_clear_change(&on.conn).unwrap(), "{at}");
                            made += 1;
                            settled += usize::from(joins);
                            swept += usize::from(removed(on).len() > handed.len() + 1);
                            known[n].by_a_change.extend(&statement.removed);
                            changes.push((on.latest(), statement));
                        }
                        // Its own key was removed, or a person kept a key
                        // whose twin is removed: refused as before.
                        Err(PersonError::RemovedAsKnown | PersonError::TwinInBothLists(_)) => {}
                        Err(e) => panic!("{e:?}: {at}"),
                    }
                }
                // Another adds it again under its own key, or, where it was
                // removed, is refused.
                9 => {
                    let by = (n + 1 + drawn.below(4)) % 5;
                    let (on, by) = (&s[n], &s[by]);
                    crate::several::knows_kem_of(&by.conn, &on.identity);
                    let removed = who_counts(&by.conn).unwrap().is_removed(&on.key());
                    let added = crate::adding::add_device(
                        &by.conn,
                        &by.identity,
                        &on.key(),
                        &on.label,
                        now,
                    );
                    assert!(!(removed && added.is_ok()), "{at}");
                    if let Ok(added) = added {
                        let brought = by.held().statement.statement.removed;
                        known[n].by_a_change.extend(brought);
                        let _ = crate::adding::accept(
                            &on.conn,
                            &on.identity,
                            &by.key(),
                            now,
                            false,
                            &added.handed(),
                            now,
                        );
                    }
                }
                _ => {}
            }
            for (n, known) in known.iter_mut().enumerate() {
                holds(&s[n], known, &before[n], &at);
            }
        }
    }
    let reached = (made, settled, swept, elsewhere);
    println!("changes made, joining heads, removing more than one, applied elsewhere: {reached:?}");
    // The sequences reach what they are for. The numbers differ a little
    // from run to run: of two heads at one number, the lower hash goes
    // first, and a hash is of a random secret.
    assert!(made > 40 && settled > 4 && swept > 4 && elsewhere > 4);
}
