//! A reset that a device sees and cannot read, as a later version writes one,
//! stops its writing in that channel (decision 2026-12-24 (no clean break),
//! rule 6): until its person updates, moves, resets or drops the channel, or
//! stays. The forms here are made up: no version writes them.

use super::*;
use crate::several::{entry_by, signed_in};
use crate::shared::tests::{given, message};
use crate::shared_pass;
use crate::take::{NotTaken, Taken};
use cordelia_core::protocol::{SHARED_ANEW_CONTENT_BYTES, SHARED_ANEW_VALUE_BYTES};

const LAPTOP: usize = 0;

fn stands(s: &Several, channel: &Shared) -> (bool, bool) {
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let row = row(s, LAPTOP, channel);
    (
        pause_of(conn, identity, &row).unwrap().is_some(),
        writes_there(conn, identity, &row).unwrap(),
    )
}

const PAUSED: (bool, bool) = (true, false);
const WRITES: (bool, bool) = (false, true);

/// The value of an offer of `maker` that this version reads, into the card of
/// `seed`, for `keys`.
fn offered(old: &Shared, seed: u8, keys: &[[u8; 32]], now: i64) -> Vec<u8> {
    let kem = crate::several::kem_for(keys);
    let offer = Offer::make(now as u64, &old.id, &new_card(seed), keys, &kem).unwrap();
    Anew::Offer(offer).to_value().unwrap()
}

/// The same with its form byte another: what a later version could write.
fn later_form(old: &Shared, keys: &[[u8; 32]], now: i64) -> Vec<u8> {
    let mut value = offered(old, 21, keys, now);
    value[0] = 7;
    value
}

/// What the status says of the channels that are paused, and the one command
/// of each, where it has one.
fn said(s: &Several, now: i64) -> Vec<(String, String, bool)> {
    let shared = crate::state::SharedSaid::default();
    let own = relays();
    let beside = crate::shared_status::Beside {
        own_relays: &own,
        connected: &[AT],
        said: &shared,
        next_read: None,
    };
    let status =
        crate::shared_status::status_of(&s[LAPTOP].conn, &s[LAPTOP].identity, &beside, now)
            .unwrap()
            .unwrap();
    let paused = status["paused"].as_array().unwrap().iter();
    paused
        .map(|one| {
            (
                one["says"].as_str().unwrap().to_string(),
                one["short"].as_str().unwrap().to_string(),
                one["command"].is_string(),
            )
        })
        .collect()
}

/// What this device would push of its own to the relay of these tests.
fn to_send(s: &Several, channel: &Shared) -> usize {
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let here = shared_pass::usable(conn, &channel.id, &AT)
        .unwrap()
        .unwrap();
    let most = crate::at_relays::Most {
        entries: 100,
        bytes: 1 << 20,
    };
    shared_pass::to_send(conn, identity, &here, &AT, most)
        .unwrap()
        .len()
}

/// The state in which a version before this one left a device that could not
/// read `entry`: noted with that version, whether or not the person stayed.
fn as_an_earlier_version_left_it(s: &Several, entry: &CheckedEntry, stayed: bool) {
    let left = serde_json::json!([{
        "channel": hex::encode(entry.channel),
        "maker": hex::encode(entry.author),
        "id": hex::encode(entry.id()),
        "stayed": stayed,
        "version": "0.2.0-alpha.30",
        "asked": "0.2.0-alpha.30",
    }]);
    meta::set(
        &s[LAPTOP].conn,
        meta::SHARED_RESETS_UNREAD,
        &left.to_string(),
    )
    .unwrap();
}

/// Alice's device resets "review" without her removed tablet, in a form that
/// Bob's laptop does not know. The laptop writes nothing more there, and what
/// waits there is not sent. The status says who reset it, in which channel,
/// and to update. It is so for each thing that a later version could change of
/// an offer: its form, more relays or more devices than one may have today, a
/// field after its last, another kind of value, or a content sealed another
/// way.
#[test]
fn a_reset_that_this_version_cannot_read_pauses_the_channel() {
    type Later = fn(&mut Vec<u8>);
    let forms: [(&str, Later); 4] = [
        ("another form", |value| value[0] = 7),
        ("three relays", |value| {
            value[41] = 3;
            value.splice(74..74, [[4u8; 32], [5; 32]].concat());
            value.truncate(SHARED_ANEW_VALUE_BYTES);
        }),
        ("49 devices", |value| value[74] = 49),
        ("a field more", |value| *value.last_mut().unwrap() = 1),
    ];
    type Writes = Box<dyn Fn(&Several, &Shared, i64) -> CheckedEntry>;
    let mut cases: Vec<(&str, Writes)> = Vec::new();
    for (what, later) in forms {
        cases.push((
            what,
            Box::new(move |s, channel, now| {
                let keys = [member(1).public_key(), s.key(LAPTOP)];
                let mut value = offered(channel, 21, &keys, now);
                later(&mut value);
                anew_of(&member(1), channel, 2, value)
            }),
        ));
    }
    cases.push((
        "another kind of value",
        Box::new(|_, channel, _| {
            let name = anew_name(&member(1).public_key()).unwrap();
            let text = Value::Text("x".repeat(SHARED_ANEW_VALUE_BYTES));
            entry_by(&member(1), &channel.secret, 2, &name, text, &[])
        }),
    ));
    cases.push((
        "sealed another way",
        Box::new(|_, channel, _| {
            let name = anew_name(&member(1).public_key()).unwrap();
            let slot = slot_id(&derive::slot_key(&channel.secret).unwrap(), &name);
            let content = vec![9; SHARED_ANEW_CONTENT_BYTES];
            signed_in(&channel.secret, &member(1), slot, 2, content)
        }),
    ));
    for (what, entry) in cases {
        let s = bob(1);
        let now = s.now + 10;
        let channel = holds(&s, LAPTOP, 7, "review", now);
        let (alices, tablet) = (member(1), member(2));
        written_by(&s, LAPTOP, &channel, &[&alices, &tablet], now);
        let waits = message(&s[LAPTOP].identity, &channel, 1, "waits", now);
        stores(&s, LAPTOP, &waits, now);
        assert_eq!(stands(&s, &channel), WRITES, "{what}");
        assert_eq!(to_send(&s, &channel), 1, "{what}");

        let entry = entry(&s, &channel, now);
        stores(&s, LAPTOP, &entry, now);
        assert_eq!(stands(&s, &channel), PAUSED, "{what}");
        assert_eq!(to_send(&s, &channel), 0, "{what}");
        let (says, short, command) = said(&s, now).remove(0);
        for part in [
            " reset \"review\" in a form that this version cannot read.",
            "This device sends nothing more there. Update Cordelia on this device.",
            "cordelia shared drop review",
            "cordelia shared stay review",
        ] {
            assert!(says.contains(part), "{what}: {says}");
        }
        assert_eq!(
            short,
            "\"review\" was reset in a form that this version cannot read. Update Cordelia on \
             this device."
        );
        assert!(!command, "{what}: an update is no command of Cordelia's");

        // Handed again, it is the same one. And what its maker writes over it
        // takes nothing back.
        given(&s, LAPTOP, &entry, now + 1);
        given(&s, LAPTOP, &anew(&alices, &channel, 3), now + 1);
        assert_eq!(stands(&s, &channel), PAUSED, "{what}");
        let pause = pause_of(
            &s[LAPTOP].conn,
            &s[LAPTOP].identity,
            &row(&s, LAPTOP, &channel),
        );
        assert_eq!(pause.unwrap().unwrap().unread.by, [alices.public_key()]);
    }
}

/// What is no reset of another's pauses nothing: an empty record; one of this
/// device's own; one by a device that the person removed; a record of another
/// size than today's, as every record of alpha.23 is; a delete; and one in a
/// slot that is not its signer's.
#[test]
fn what_is_no_reset_of_another_device_pauses_nothing() {
    let mut s = bob(2);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    s.change(LAPTOP, &[LAPTOP], &[1]);
    let now = s.now + 20;
    st(rows::clean(&s[LAPTOP].conn, &channel.id)).unwrap();
    let keys = [s.key(LAPTOP)];
    let value = later_form(&channel, &keys, now);
    let (own, tablet) = (&s[LAPTOP].identity, &s[1].identity);

    given(&s, LAPTOP, &anew(&member(1), &channel, 1), now);
    given(&s, LAPTOP, &anew_of(own, &channel, 9, value.clone()), now);
    given(
        &s,
        LAPTOP,
        &anew_of(tablet, &channel, 9, value.clone()),
        now,
    );
    // The size of a record of alpha.23: 16 KB.
    let small = Value::Other(vec![5; 16_274]);
    let name = |key: &NodeIdentity| anew_name(&key.public_key()).unwrap();
    let old = entry_by(
        &member(2),
        &channel.secret,
        2,
        &name(&member(2)),
        small,
        &[],
    );
    assert_eq!(old.content.len(), 16_384);
    let delete = entry_by(
        &member(3),
        &channel.secret,
        2,
        &name(&member(3)),
        Value::Delete,
        &[],
    );
    let value = Value::Other(value);
    let not_its_own = entry_by(
        &member(4),
        &channel.secret,
        2,
        &name(&member(5)),
        value,
        &[],
    );
    for entry in [old, delete, not_its_own] {
        let taken = given(&s, LAPTOP, &entry, now);
        assert_eq!(taken, Taken::Refused(NotTaken::NotAShared));
    }
    assert_eq!(stands(&s, &channel), WRITES);
}

/// Another device of the person's own is no exception (decision 2026-10-24
/// (removal), rule 26): Bob's desktop runs a later version, and resets the
/// channel in a form that his laptop cannot read. The laptop does not go on
/// in the old channel, where a removed device can read.
#[test]
fn an_unread_reset_by_another_device_of_yours_pauses_too() {
    let s = bob(2);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let value = later_form(&channel, &[s.key(LAPTOP), s.key(1)], now);
    stores(
        &s,
        LAPTOP,
        &anew_of(&s[1].identity, &channel, 2, value),
        now,
    );
    assert_eq!(stands(&s, &channel), PAUSED);
}

/// It is read whoever wrote it, and where the door does not store it: the
/// room for keys that Bob does not know is full.
#[test]
fn an_unread_reset_that_the_room_refuses_pauses_too() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    fill_to(&s, LAPTOP, &channel, FULL, now);
    let value = later_form(&channel, &[s.key(LAPTOP)], now);
    let taken = given(
        &s,
        LAPTOP,
        &anew_of(&member(1), &channel, 2, value),
        now + 1,
    );
    assert_eq!(taken, Taken::Refused(NotTaken::SharedFull));
    assert_eq!(stands(&s, &channel), PAUSED);
}

/// A stay ends it for that reset alone. The same one, handed again at the read
/// from the start that a stay asks for, changes nothing. A later one that
/// cannot be read pauses the channel again, by the same device or another. The
/// prompt says what is not known: whom the reset left out.
#[test]
fn a_stay_ends_the_pause_of_that_unread_reset_alone() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let keys = [s.key(LAPTOP)];
    let first = anew_of(&member(1), &channel, 2, later_form(&channel, &keys, now));
    stores(&s, LAPTOP, &first, now);
    let plan = stay_plan(conn, identity, "review", None).unwrap().unwrap();
    for part in [
        "in a form that this version cannot read.",
        "Update Cordelia on this device.",
        "This device cannot say which devices those are",
    ] {
        assert!(plan.asks.contains(part), "{}", plan.asks);
    }
    make_stay(conn, &plan.what, "review").unwrap();
    assert_eq!(stands(&s, &channel), WRITES);
    assert_eq!(
        shared_pass::begin_reads_again(conn, &s.key(LAPTOP), now + 1).unwrap(),
        [channel.id]
    );
    given(&s, LAPTOP, &first, now + 2);
    assert_eq!(stands(&s, &channel), WRITES);
    // They are still told that it was reset, where they write.
    let held = crate::person::held(conn).unwrap().unwrap();
    let wrote = sharing::who_wrote(conn, &held, &s.key(LAPTOP), &channel.id, "review", None);
    let wrote = wrote.unwrap().join("\n");
    assert!(wrote.contains("reset this channel in a form"), "{wrote}");

    let second = anew_of(
        &member(1),
        &channel,
        3,
        later_form(&channel, &keys, now + 3),
    );
    stores(&s, LAPTOP, &second, now + 3);
    assert_eq!(stands(&s, &channel), PAUSED);
    make_stay(conn, &channel.id, "review").unwrap();
    assert_eq!(stands(&s, &channel), WRITES);
    let of_another = anew_of(
        &member(2),
        &channel,
        2,
        later_form(&channel, &keys, now + 4),
    );
    stores(&s, LAPTOP, &of_another, now + 4);
    assert_eq!(stands(&s, &channel), PAUSED);
}

/// A reset that was read and one that could not be stand side by side: the
/// pause holds while either asks for it, the line says both, and no command is
/// given. The person can move by the one that was read, and is told of the
/// other last, before the yes: any device in the channel can write one that
/// reads.
#[test]
fn an_unread_reset_beside_one_that_was_read_is_said_and_holds_the_pause() {
    let mut s = bob(2);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let (alices, other) = (member(1), member(2));
    labels(&s, LAPTOP, &alices.public_key(), Some("alice"), now);
    let keys = [alices.public_key(), s.key(LAPTOP)];
    let reads = offer_by(&alices, &channel, 21, &keys, now, 2);
    stores(&s, LAPTOP, &reads, now);
    assert!(said(&s, now)[0].2, "alone, it has a command");
    stores(
        &s,
        LAPTOP,
        &anew_of(&other, &channel, 2, later_form(&channel, &keys, now)),
        now,
    );
    let (says, short, command) = said(&s, now).remove(0);
    assert!(says.contains("There is another reset."), "{says}");
    assert!(says.contains("cordelia shared move review"), "{says}");
    assert!(says.contains("Do that before you move."), "{says}");
    assert!(short.contains("Update Cordelia on this device."), "{short}");
    assert!(!command);
    let plan = move_plan(conn, identity, &relays(), "review", None, None, now).unwrap();
    let last = plan.asks.lines().last().unwrap();
    assert!(last.contains("There is another reset."), "{last}");
    assert!(last.contains("Update Cordelia on this device."), "{last}");
    let log = log_lines(conn, identity, &row(&s, LAPTOP, &channel), now).unwrap();
    assert!(
        log.iter()
            .any(|line| line.contains("this channel in a form that this version cannot read")),
        "{log:?}"
    );

    // The device whose reset was read is one that Bob removes: it asks for no
    // pause any more, and the other still does.
    st(rows::forget_offers_in(conn, &channel.id)).unwrap();
    assert_eq!(stands(&s, &channel), PAUSED);
    stores(
        &s,
        LAPTOP,
        &offer_by(&member(3), &channel, 22, &keys, now, 2),
        now,
    );
    // And a move leaves both.
    let plan = move_plan(conn, identity, &relays(), "review", None, None, now).unwrap();
    make_move(conn, identity, &plan.what, now).unwrap();
    out(&s, LAPTOP, now);
    assert_eq!(row(&s, LAPTOP, &channel).state, State::Moved);
    s.tick();
}

/// With an unread reset alone there is nothing to move to, and the refusal
/// says why. A drop forgets it: a channel held again is as one never seen, and
/// the reset pauses it again when a relay hands it.
#[test]
fn an_unread_reset_gives_no_move_and_goes_with_a_drop() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let value = later_form(&channel, &[s.key(LAPTOP)], now);
    let reset = anew_of(&member(1), &channel, 2, value);
    stores(&s, LAPTOP, &reset, now);
    let refused = move_plan(conn, identity, &relays(), "review", None, None, now);
    let Err(Failed::Refused(refusal)) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(refusal.word, "no_offer");
    assert!(
        refusal.line.contains("Update Cordelia on this device."),
        "{}",
        refusal.line
    );
    acts(&s, LAPTOP, Do::Drop(channel.id), now + 1);
    assert_eq!(meta::get(conn, meta::SHARED_RESETS_UNREAD).unwrap(), None);
    holds(&s, LAPTOP, 7, "review", now + 2);
    assert_eq!(stands(&s, &channel), WRITES);
    given(&s, LAPTOP, &reset, now + 3);
    assert_eq!(stands(&s, &channel), PAUSED);
}

/// At most 48 are kept of a channel, and the bound ends no pause: past it, one
/// that pauses nothing goes first, and then the last seen.
#[test]
fn the_unread_resets_kept_are_bounded_and_the_bound_ends_no_pause() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let other = holds(&s, LAPTOP, 8, "other", now);
    let (conn, own) = (&s[LAPTOP].conn, s.key(LAPTOP));
    let value = later_form(&channel, &[own], now);
    let reads = |maker: u32, rev: u64| {
        let reset = anew_of(&member(maker), &channel, rev, value.clone());
        unread::note(conn, &own, &reset).unwrap();
    };
    let kept = || -> Vec<[u8; 32]> {
        pause_of(conn, &s[LAPTOP].identity, &row(&s, LAPTOP, &channel))
            .unwrap()
            .map(|pause| pause.unread.by)
            .unwrap_or_default()
    };
    let elsewhere = anew_of(&member(1), &other, 2, later_form(&other, &[own], now));
    unread::note(conn, &own, &elsewhere).unwrap();
    for maker in 0..100 {
        reads(100 + maker, 2);
    }
    // One key can write many.
    for rev in 3..100 {
        reads(100, rev);
    }
    assert_eq!(kept().len(), SHARED_MAX_KEYS);
    assert_eq!(kept()[0], member(100).public_key(), "the first is kept");
    make_stay(conn, &channel.id, "review").unwrap();
    assert_eq!(stands(&s, &channel), WRITES);
    reads(300, 2);
    assert_eq!(kept(), [member(300).public_key()]);
    assert_eq!(stands(&s, &other), PAUSED, "another channel's is its own");
}

/// A removal resets each channel with no question, and keeps nobody that a
/// reset left out (decision 2026-10-24 (removal), rule 26). Of one that this
/// device could not read, it cannot tell: so it keeps none but its maker and
/// the person's own devices, and the person is told of the rest, with no
/// command that shares the channel with one. After a stay it keeps whom the
/// person named.
#[test]
fn a_removals_reset_keeps_none_that_an_unread_reset_can_have_left_out() {
    for stays in [false, true] {
        let mut s = bob(2);
        let now = s.now + 10;
        let channel = holds_at_line_at(&s, LAPTOP, 7, "review", now);
        let (alices, carols) = (member(1), member(2));
        written_by(&s, LAPTOP, &channel, &[&alices, &carols], now);
        for (key, label) in [(&alices, "alice"), (&carols, "carol")] {
            labels(&s, LAPTOP, &key.public_key(), Some(label), now);
        }
        let value = later_form(&channel, &[s.key(LAPTOP)], now);
        stores(&s, LAPTOP, &anew_of(&alices, &channel, 2, value), now);
        if stays {
            make_stay(&s[LAPTOP].conn, &channel.id, "review").unwrap();
        }
        s.change(LAPTOP, &[LAPTOP], &[1]);
        let now = s.now + 20;
        let conn = &s[LAPTOP].conn;
        anew_at_removal(conn, &s[LAPTOP].identity, &line_relays(), now).unwrap();
        let offer = st(rows::offer_from(conn, &channel.id, &s.key(LAPTOP)))
            .unwrap()
            .unwrap();
        assert!(offer.sealed_to.contains(&alices.public_key()));
        assert_eq!(offer.sealed_to.contains(&carols.public_key()), stays);
        let said = made_at_the_last_removal(conn, &s.key(LAPTOP), Some(0), &[]).unwrap();
        let said = said.join("\n");
        assert_eq!(
            said.contains("A reset that this device could not read can have left these out"),
            !stays,
            "{said}"
        );
        assert!(!said.contains("cordelia share review"), "{said}");
    }
}

/// A reset by hand asks about each device, and says before that this device
/// cannot tell whom the other reset left out.
#[test]
fn a_reset_by_hand_says_that_another_could_not_be_read() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let alices = member(1);
    written_by(&s, LAPTOP, &channel, &[&alices, &member(2)], now);
    let listed = |s: &Several| {
        let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
        let (listing, _) =
            anew_plan(conn, identity, &relays(), "review", None, &[], None, now).unwrap();
        listing
    };
    let says = |listing: &Listing| {
        let mut lines = listing.lines.iter();
        lines.any(|line| line.contains("This device could not read a reset of this channel."))
    };
    assert!(!says(&listed(&s)));
    let value = later_form(&channel, &[s.key(LAPTOP)], now);
    stores(&s, LAPTOP, &anew_of(&alices, &channel, 2, value), now);
    let listing = listed(&s);
    assert!(says(&listing), "{:?}", listing.lines);
    assert_eq!(listing.asked.len(), 2, "each is asked about");
    assert!(listing.left_out_before.is_empty(), "nothing is said of one");
}

/// **A device that updates reads the reset, and at once.** An earlier version
/// left it noted, with the entry not stored and the place at the relay past
/// it. The next whole pass has the channel read again from its start. Until the
/// relay hands the reset, the channel stays paused, and the words say to wait,
/// and not to update again. Then it is read, and is as any other: its person
/// moves by it. The channel is not read again a second time.
#[test]
fn after_an_update_the_reset_is_read_again_at_once_and_is_as_any_other() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let alices = member(1);
    labels(&s, LAPTOP, &alices.public_key(), Some("alice"), now);
    let own = s.key(LAPTOP);
    shared_pass::begin_reads_again(conn, &own, now).unwrap();
    let reset = offer_by(&alices, &channel, 21, &[alices.public_key(), own], now, 2);
    let here = shared_pass::usable(conn, &channel.id, &AT)
        .unwrap()
        .unwrap();
    let place = || shared_pass::place(conn, &here, &AT).unwrap();
    let hands = |entries: &[CheckedEntry], next: u64, at: i64| {
        let asked = place();
        let page = (entries, [5; 8], next);
        shared_pass::take_page(conn, identity, &here, &AT, asked, page, at)
            .unwrap()
            .unwrap()
    };
    hands(&[], 9, now);
    assert_eq!(place(), ([5; 8], 9));
    as_an_earlier_version_left_it(&s, &reset, false);
    assert_eq!(stands(&s, &channel), PAUSED);

    // The same day, though a channel is read again once a day at most.
    assert_eq!(
        shared_pass::begin_reads_again(conn, &own, now + 1).unwrap(),
        [channel.id]
    );
    assert_eq!(place().1, 0, "from its start");
    let (says, short, _) = said(&s, now + 1).remove(0);
    assert!(
        says.contains("This device asks its relays for it again."),
        "{says}"
    );
    assert!(!says.contains("Update"), "{says}");
    assert!(!short.contains("Update"), "{short}");
    assert_eq!(stands(&s, &channel), PAUSED);

    hands(std::slice::from_ref(&reset), 9, now + 2);
    assert_eq!(meta::get(conn, meta::SHARED_RESETS_UNREAD).unwrap(), None);
    assert_eq!(stands(&s, &channel), PAUSED);
    let (says, _, command) = said(&s, now + 2).remove(0);
    assert!(says.contains("cordelia shared move review"), "{says}");
    assert!(command, "it is as any other");
    assert!(
        shared_pass::begin_reads_again(conn, &own, now + 3)
            .unwrap()
            .is_empty()
    );
    let plan = move_plan(conn, identity, &relays(), "review", None, None, now + 3).unwrap();
    make_move(conn, identity, &plan.what, now + 3).unwrap();
    assert_eq!(
        filed_as(&s, LAPTOP, "review").id,
        new_card(21).channel_id().unwrap()
    );
}

/// A version that cannot read it either says so, once it saw it itself. One
/// that the person stayed after stays so once it is read: they said it of that
/// reset.
#[test]
fn after_an_update_that_does_not_read_it_the_words_say_to_update() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let own = s.key(LAPTOP);
    let conn = &s[LAPTOP].conn;
    let later = anew_of(&member(1), &channel, 2, later_form(&channel, &[own], now));
    as_an_earlier_version_left_it(&s, &later, false);
    shared_pass::begin_reads_again(conn, &own, now).unwrap();
    given(&s, LAPTOP, &later, now + 1);
    let (says, ..) = said(&s, now + 1).remove(0);
    assert!(says.contains("Update Cordelia on this device."), "{says}");
    assert!(
        shared_pass::begin_reads_again(conn, &own, now + 2)
            .unwrap()
            .is_empty(),
        "once for each version"
    );

    let reads = offer_by(&member(2), &channel, 21, &[own], now, 2);
    as_an_earlier_version_left_it(&s, &reads, true);
    given(&s, LAPTOP, &reads, now + 3);
    assert_eq!(stands(&s, &channel), WRITES);
    assert!(st(rows::offers_in(conn, &channel.id)).unwrap()[0].stayed);
}

/// The device leaves its person: what it noted goes with the rest.
#[test]
fn what_was_noted_goes_when_the_device_leaves_its_person() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let conn = &s[LAPTOP].conn;
    let value = later_form(&channel, &[s.key(LAPTOP)], now);
    stores(&s, LAPTOP, &anew_of(&member(1), &channel, 2, value), now);
    assert!(
        meta::get(conn, meta::SHARED_RESETS_UNREAD)
            .unwrap()
            .is_some()
    );
    st(rows::forget_all(conn)).unwrap();
    assert_eq!(meta::get(conn, meta::SHARED_RESETS_UNREAD).unwrap(), None);
}
