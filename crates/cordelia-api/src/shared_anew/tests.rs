//! Tests of making a shared channel anew, moving, a removal and a recovery
//! (decision 2026-10-10 §3.5, §7; decision 2026-10-24, rules 23 to 26),
//! in-process.

use super::*;
use crate::lists::tests::filing;
use crate::several::{Several, Twin};
use crate::shared::Read;
use crate::shared::tests::{
    FULL, Shared, acts, anew, anew_of, bob, fill_to, holds, labels, member, out, row, stores,
};
use crate::sharing::sender_form;
use cordelia_crypto::acts::{Label, Subscription};
use cordelia_crypto::shared::{Anew, Offer, Seal};

mod by_itself;
mod not_read;
mod one_move;
mod pause_stays;
mod removed_names;
mod unread_resets;

/// `lines`, less where each new channel line goes, and who reads the keys in
/// it: a removal says those at its end in words of its own.
fn but_where_to_put_it(lines: Vec<String>) -> Vec<String> {
    let of_a_line = |line: &String| line.ends_with(" request:") || line == LINE_IS_READ;
    lines.into_iter().filter(|line| !of_a_line(line)).collect()
}

/// The relay of these tests' channels, known by its key.
const AT: [u8; 32] = [3; 32];

fn relays() -> Vec<OwnRelay> {
    vec![OwnRelay {
        name: "relay.example.org:9474".into(),
        key: AT,
    }]
}

/// The card of a new channel, made from `seed`, at the relay of these
/// tests.
fn new_card(seed: u8) -> Card {
    filing(seed, "x").card
}

/// The offer of `maker` that makes `old` anew as the card of `seed`, sealed
/// to `keys`, at revision `rev`.
fn offer_by(
    maker: &NodeIdentity,
    old: &Shared,
    seed: u8,
    keys: &[[u8; 32]],
    made: i64,
    rev: u64,
) -> CheckedEntry {
    let offer = Offer::make(
        made as u64,
        &old.id,
        &new_card(seed),
        keys,
        &crate::several::kem_for(keys),
    )
    .unwrap();
    anew_of(maker, old, rev, Anew::Offer(offer).to_value().unwrap())
}

mod what_others_see;

/// `keys` in the order of their bytes, as an offer and a channel line have
/// them.
fn sorted(keys: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut keys = keys.to_vec();
    keys.sort_unstable();
    keys
}

/// Each member of `members` writes its empty anew record in `channel`, and
/// device `n` stores it: the device then shows each key.
pub(crate) fn written_by(
    s: &Several,
    n: usize,
    channel: &Shared,
    members: &[&NodeIdentity],
    now: i64,
) {
    for member in members {
        stores(s, n, &anew(member, channel, 1), now);
    }
}

/// The anew record that device `n` wrote in `channel`, as it holds it.
fn offer_written(s: &Several, n: usize, channel: &Shared) -> CheckedEntry {
    let own = s.key(n);
    let slot = slot_id(
        &derive::slot_key(&channel.secret).unwrap(),
        &anew_name(&own).unwrap(),
    );
    let stored = entries::author_entry(&s[n].conn, &channel.id, &slot, &own).unwrap();
    stored.unwrap().entry.check().unwrap()
}

/// What device `n` makes of each offer in `channel`, by maker.
fn what_is(s: &Several, n: usize, channel: &Shared, now: i64) -> Vec<([u8; 32], OfferIs)> {
    judged(&s[n].conn, &s[n].identity, &row(s, n, channel), Some(now))
        .unwrap()
        .into_iter()
        .map(|judged| (judged.offer.maker, judged.is))
        .collect()
}

/// The keys `shared anew` lists and asks about in the channel named `name`
/// on the device of `identity`, each as `cordelia id` writes it.
fn asked_of(conn: &Connection, identity: &NodeIdentity, name: &str, now: i64) -> Vec<String> {
    let (listing, _) = anew_plan(conn, identity, &relays(), name, None, &[], None, now).unwrap();
    listing
        .asked
        .iter()
        .map(|key| encode_public_key(key).unwrap())
        .collect()
}

fn refusal_word<T: std::fmt::Debug>(done: Out<T>) -> &'static str {
    match done {
        Err(Failed::Refused(refusal)) => refusal.word,
        other => panic!("{other:?}"),
    }
}

/// An offer leaves out, or is a fault, by its seals and the reader's own
/// statement alone (decision 2026-10-10 §7): one that seals to no device of
/// Bob's is "without you"; one whose seal for Bob's device does not open,
/// and one by a key Bob's statement removed, are faults naming their maker,
/// and `shared move` then refuses with `no_offer`; an offer of the old
/// channel itself, of another channel Bob holds, and of a channel Bob
/// dropped whose drop is kept, are each the fault `held`, also where they
/// seal to no device of Bob's, and none is "without you"; one that seals to
/// Bob's desktop and not his laptop is refused on the laptop with
/// `sealed_elsewhere`.
#[test]
fn an_offer_leaves_out_or_is_a_fault_by_its_seals_and_your_statement_alone() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let other = holds(&s, 0, 8, "other", now);
    let dropped = holds(&s, 0, 9, "gone", now);
    acts(&s, 0, Do::Drop(dropped.id), now);
    let laptop = s.key(0);
    let desktop = s.key(1);
    // The tablet offers, sealed to the laptop, and is then removed by Bob's
    // statement: its offer is a fault.
    let tablet = crate::several::identity_of(2);
    stores(&s, 0, &anew(&tablet, &channel, 1), now);
    stores(
        &s,
        0,
        &offer_by(&tablet, &channel, 22, &[laptop], now, 2),
        now,
    );
    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    let (alice, carol, broken, same, held, was_dropped) = (
        member(1),
        member(2),
        member(3),
        member(5),
        member(6),
        member(7),
    );
    written_by(
        &s,
        0,
        &channel,
        &[&alice, &carol, &broken, &same, &held, &was_dropped],
        now,
    );

    // Without you: sealed to Alice and Carol alone.
    stores(
        &s,
        0,
        &offer_by(
            &carol,
            &channel,
            20,
            &[carol.public_key(), alice.public_key()],
            now,
            2,
        ),
        now,
    );
    // A seal for the laptop that does not open.
    let mut offer = Offer::make(
        now as u64,
        &channel.id,
        &new_card(21),
        &[laptop],
        &crate::several::kem_for(&[laptop]),
    )
    .unwrap();
    offer.seals[0].sealed[40] ^= 1;
    stores(
        &s,
        0,
        &anew_of(&broken, &channel, 2, Anew::Offer(offer).to_value().unwrap()),
        now,
    );
    // Of the old channel itself, of another channel held, of one dropped:
    // each sealed to nobody of Bob's.
    let into = |new_channel: [u8; 32]| {
        Anew::Offer(Offer {
            made: now as u64,
            new_channel,
            relays: Relays::new(&[AT]).unwrap(),
            seals: vec![Seal {
                key: alice.public_key(),
                sealed: [1; SEALED_SECRET_BYTES],
            }],
        })
        .to_value()
        .unwrap()
    };
    stores(&s, 0, &anew_of(&same, &channel, 2, into(channel.id)), now);
    stores(&s, 0, &anew_of(&held, &channel, 2, into(other.id)), now);
    stores(
        &s,
        0,
        &anew_of(&was_dropped, &channel, 2, into(dropped.id)),
        now,
    );

    let is = what_is(&s, 0, &channel, now);
    let of = |key: [u8; 32]| {
        is.iter()
            .find(|(maker, _)| *maker == key)
            .map(|(_, is)| is.clone())
            .unwrap_or_else(|| panic!("no offer of that key: {is:?}"))
    };
    assert_eq!(of(carol.public_key()), OfferIs::WithoutYou);
    assert_eq!(of(broken.public_key()), OfferIs::Fault(Fault::DidNotOpen));
    assert_eq!(of(tablet.public_key()), OfferIs::Fault(Fault::MakerRemoved));
    for key in [same, held, was_dropped].map(|m| m.public_key()) {
        assert_eq!(of(key), OfferIs::Fault(Fault::Held));
    }
    // Each is listed with its maker.
    let lines = offer_lines(
        &s[0].conn,
        &s[0].identity,
        &judged(&s[0].conn, &s[0].identity, &row(&s, 0, &channel), Some(now)).unwrap(),
    )
    .unwrap();
    assert_eq!(lines.len(), 6, "{lines:?}");
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("into a channel that you have or had: a fault, not a move"))
            .count(),
        3,
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|line| line.ends_with("without you")),
        "{lines:?}"
    );
    // The channel is not clean on the laptop, which applied the removal of
    // the tablet: `shared move` is refused there (rule 25).
    let refused = move_plan(
        &s[0].conn,
        &s[0].identity,
        &relays(),
        "review",
        None,
        None,
        now,
    );
    assert_eq!(refusal_word(refused), "not_clean");
    st(rows::clean(&s[0].conn, &channel.id)).unwrap();
    // None of them is an offer to move to.
    let refused = move_plan(
        &s[0].conn,
        &s[0].identity,
        &relays(),
        "review",
        None,
        None,
        now,
    );
    assert_eq!(refusal_word(refused), "no_offer");

    // Sealed to the desktop and not the laptop: on the laptop, run it
    // there. Made here after the removal, so clean here (rule 23).
    let second = made_new(&s, 0, "second", now);
    written_by(&s, 0, &second, &[&alice], now);
    stores(
        &s,
        0,
        &offer_by(&alice, &second, 23, &[alice.public_key(), desktop], now, 2),
        now,
    );
    assert!(matches!(
        what_is(&s, 0, &second, now)[..],
        [(_, OfferIs::SealedElsewhere(key))] if key == desktop
    ));
    let refused = move_plan(
        &s[0].conn,
        &s[0].identity,
        &relays(),
        "second",
        None,
        None,
        now,
    );
    assert_eq!(refusal_word(refused), "sealed_elsewhere");
}

/// A move lists the mover's own devices as following (decision 2026-10-10
/// §7): an offer that seals to Bob's desktop and not to his phone; the
/// desktop's `shared move` names the phone among the devices that follow
/// the move, and not among the keys left out.
#[test]
fn a_move_lists_your_own_devices_as_following() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    let (alice, carol) = (member(1), member(2));
    written_by(&s, 1, &channel, &[&alice, &carol], now);
    let phone = s.key(2);
    for device in [phone, s.key(0)] {
        stores(
            &s,
            1,
            &anew(
                &s[if device == phone { 2 } else { 0 }].identity,
                &channel,
                1,
            ),
            now,
        );
    }
    stores(
        &s,
        1,
        &offer_by(
            &alice,
            &channel,
            20,
            &[alice.public_key(), s.key(1)],
            now,
            2,
        ),
        now,
    );
    let plan = move_plan(
        &s[1].conn,
        &s[1].identity,
        &relays(),
        "review",
        None,
        None,
        now,
    )
    .unwrap();
    let held = crate::person::held(&s[1].conn).unwrap().unwrap();
    let phone_form = sender_form(&s[1].conn, &held, &s.key(1), &phone).unwrap();
    let carol_form = sender_form(&s[1].conn, &held, &s.key(1), &carol.public_key()).unwrap();
    let follow = plan
        .asks
        .lines()
        .find(|line| line.starts_with("Your own devices follow your move: "))
        .unwrap_or_else(|| panic!("{}", plan.asks));
    assert!(follow.contains(&phone_form), "{}", plan.asks);
    let left = plan
        .asks
        .lines()
        .find(|line| line.starts_with("These devices are left out: "))
        .unwrap_or_else(|| panic!("{}", plan.asks));
    assert!(!left.contains(&phone_form), "{}", plan.asks);
    assert!(left.contains(&carol_form), "{}", plan.asks);
    assert!(plan.asks.contains("No agent of yours subscribes to it."));
    assert!(
        plan.asks
            .contains("Offers that this device read: 1. Faults among them: 0."),
        "{}",
        plan.asks
    );
    // The offer's line says the one key it leaves out with its noun (§5.2).
    let lines = offer_lines(
        &s[1].conn,
        &s[1].identity,
        &judged(&s[1].conn, &s[1].identity, &row(&s, 1, &channel), Some(now)).unwrap(),
    )
    .unwrap();
    assert!(
        lines
            .iter()
            .any(|line| line.ends_with(", without 1 device")),
        "{lines:?}"
    );
}

/// A channel full at the device's room can still be made anew (decision
/// 2026-10-10 §6.3, T3): with the room of the keys Bob does not know full, a
/// member already there writes its offer over its empty anew record, at no
/// larger size, and it is taken and read.
#[test]
fn a_full_channel_can_still_be_made_anew() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    fill_to(&s, 0, &channel, FULL, now);
    let member = member(100_001);
    let offer = offer_by(
        &member,
        &channel,
        20,
        &[member.public_key(), s.key(0)],
        now,
        2,
    );
    assert!(matches!(
        stores(&s, 0, &offer, now),
        Some(Read::Anew(Anew::Offer(_)))
    ));
    assert!(matches!(
        what_is(&s, 0, &channel, now)[..],
        [(maker, OfferIs::ForThisDevice(_))] if maker == member.public_key()
    ));
}

/// What `shared anew` lists before it asks (decision 2026-10-10 §7): every
/// key of the table, a member's 100 keys and Dave's after them among them;
/// the person's own devices as staying and not asked about; a key Bob's
/// statement removed as left out and not asked about; the rows the table
/// let go, counted; and the line on labels. Of the answers, a `keep` past
/// 64 is refused, and the offer seals to exactly the keys answered `keep`
/// and Bob's own devices.
#[test]
fn out_for_the_rest_comes_only_after_the_whole_list() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    let tablet = crate::several::identity_of(2);
    stores(&s, 0, &anew(&tablet, &channel, 1), now);
    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    let members: Vec<NodeIdentity> = (0..100).map(|k| member(1_000 + k)).collect();
    let refs: Vec<&NodeIdentity> = members.iter().collect();
    written_by(&s, 0, &channel, &refs, now);
    let dave = member(9);
    written_by(&s, 0, &channel, &[&dave], now);
    let conn = &s[0].conn;
    conn.execute(
        "UPDATE shared_channels SET let_go = 3 WHERE channel = ?1",
        [&channel.id[..]],
    )
    .unwrap();

    let (listing, plan) = anew_plan(
        conn,
        &s[0].identity,
        &relays(),
        "review",
        None,
        &[],
        None,
        now,
    )
    .unwrap();
    assert!(plan.is_none(), "nothing is asked before the list is shown");
    let held = crate::person::held(conn).unwrap().unwrap();
    let form = |key: &[u8; 32]| sender_form(conn, &held, &s.key(0), key).unwrap();
    // Every key is in the list, Dave's among them, and asked about.
    assert_eq!(listing.asked.len(), 101, "{:?}", listing.lines);
    assert!(listing.asked.contains(&dave.public_key()));
    let dave_form = form(&dave.public_key());
    assert!(
        listing
            .lines
            .iter()
            .any(|line| line.starts_with(&format!("  {dave_form}: first on this device"))),
        "{:?}",
        listing.lines
    );
    // Bob's own devices stay and are not asked; the tablet is left out.
    assert_eq!(
        listing.own_devices.keys().copied().collect::<Vec<_>>(),
        vec![s.key(0), s.key(1)]
    );
    assert!(!listing.asked.contains(&s.key(1)));
    assert!(
        listing.lines.iter().any(|line| line
            == &format!(
                "  {}: left out, because you removed it",
                form(&tablet.public_key())
            )),
        "{:?}",
        listing.lines
    );
    assert!(!listing.asked.contains(&tablet.public_key()));
    assert!(
        listing.lines.contains(
            &"  no longer known on this device, so left out: up to 3 devices".to_string()
        )
    );
    assert_eq!(listing.lines.last().unwrap(), LABEL_FIRST);

    let listed: Vec<String> = listing
        .asked
        .iter()
        .map(|key| encode_public_key(key).unwrap())
        .collect();
    // A key it did not ask about is no answer: the tablet's, removed.
    let unasked = vec![encode_public_key(&tablet.public_key()).unwrap()];
    let refused = anew_plan(
        conn,
        &s[0].identity,
        &relays(),
        "review",
        None,
        &[],
        Some((&unasked, &listed)),
        now,
    );
    assert_eq!(
        refusal_word(refused.map(|(_, plan)| plan.map(|p| p.asks))),
        ""
    );
    // A keep past 64 staying is refused.
    let too_many: Vec<String> = listing.asked[..63]
        .iter()
        .map(|key| encode_public_key(key).unwrap())
        .collect();
    let refused = anew_plan(
        conn,
        &s[0].identity,
        &relays(),
        "review",
        None,
        &[],
        Some((&too_many, &listed)),
        now,
    );
    assert_eq!(
        refusal_word(refused.map(|(_, plan)| plan.map(|p| p.asks))),
        ""
    );
    // Dave kept, every other out: the offer seals to Dave and Bob's own
    // devices, and to nobody else.
    let keep = vec![encode_public_key(&dave.public_key()).unwrap()];
    let (_, plan) = anew_plan(
        conn,
        &s[0].identity,
        &relays(),
        "review",
        None,
        &[],
        Some((&keep, &listed)),
        now,
    )
    .unwrap();
    let plan = plan.unwrap();
    assert!(
        plan.asks.ends_with(
            "Devices that stay: 3, your own devices among them. Devices left out: up to 104."
        ),
        "{}",
        plan.asks
    );
    assert!(plan.asks.starts_with(A_PERSONS_DEVICES));
    make_anew(conn, &s[0].identity, &relays(), &plan.what, now).unwrap();
    let mine = st(rows::offer_from(conn, &channel.id, &s.key(0)))
        .unwrap()
        .unwrap();
    let mut sealed = mine.sealed_to.clone();
    sealed.sort();
    let mut expected = vec![s.key(0), s.key(1), dave.public_key()];
    expected.sort();
    assert_eq!(sealed, expected);
}

/// A removal makes each shared channel anew without the removed key
/// (decision 2026-10-24, rules 23 and 24; decision 2026-10-10 §3.5, §7):
/// on the device that makes it, with no question, sealed to its own
/// devices and to Alice, whom the laptop labelled, and its subscription
/// moved with its start; the old channel's entries stay until its offer is at each relay
/// of its card, and then go. The other device follows the filing, and its
/// old channel is moved from: neither is left not clean.
#[test]
fn a_removal_makes_each_shared_channel_anew_without_the_removed_key() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let subscription = Subscription {
        channel: channel.id,
        agent: "github.com/owner/repo".into(),
        subscribed: true,
    };
    acts(&s, 0, Do::Subscribe(subscription), now);
    labels(&s, 0, &member(1).public_key(), Some("alice"), now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    let start = crate::shared_messages::start_of(&s[0].conn, &channel.id, "github.com/owner/repo")
        .unwrap()
        .unwrap();
    let alice = member(1);
    written_by(&s, 0, &channel, &[&alice], now);
    let tablet = crate::several::identity_of(2);
    stores(&s, 0, &anew(&tablet, &channel, 1), now);
    // A message of the laptop's own there, not yet at the relay: after the
    // removal it is never sent there (rule 23).
    stores(
        &s,
        0,
        &crate::shared::tests::message(&s[0].identity, &channel, 1, "before", now),
        now,
    );

    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    let conn = &s[0].conn;
    assert!(is_not_clean(conn, &channel.id).unwrap(), "rule 23");
    let said = anew_at_removal(conn, &s[0].identity, &relays(), now).unwrap();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].starts_with("\"review\" is reset. It is channel "));
    assert!(!is_not_clean(conn, &channel.id).unwrap());
    assert!(
        st(rows::not_clean_of(conn, &channel.id)).unwrap().is_none(),
        "its mark goes"
    );
    let offer = st(rows::offer_from(conn, &channel.id, &s.key(0)))
        .unwrap()
        .unwrap();
    assert!(offer.sealed_to.contains(&alice.public_key()));
    assert!(offer.sealed_to.contains(&s.key(1)));
    assert!(!offer.sealed_to.contains(&tablet.public_key()), "rule 24");
    let new = sharing::filed(conn).unwrap();
    assert_eq!(new.len(), 1);
    assert_eq!(
        (new[0].name.as_str(), new[0].channel),
        ("review", offer.new_channel)
    );
    // The subscription moved, with its start.
    assert_eq!(
        crate::shared_messages::start_of(conn, &offer.new_channel, "github.com/owner/repo")
            .unwrap(),
        Some(start)
    );
    // The old channel's entries wait for the offer.
    let old_row = row(&s, 0, &channel);
    assert_eq!(old_row.state, State::Moved);
    out(&s, 0, now);
    assert!(!s[0].stored_in(&channel.secret).is_empty());
    let usable = crate::shared_pass::usable(conn, &channel.id, &AT)
        .unwrap()
        .unwrap();
    let most = crate::at_relays::Most {
        entries: 100,
        bytes: 1 << 20,
    };
    let batch = crate::shared_pass::to_send(conn, &s[0].identity, &usable, &AT, most).unwrap();
    assert_eq!(batch.len(), 1, "the offer alone");
    let made = st(rows::made_of_channel(conn, &channel.id))
        .unwrap()
        .unwrap();
    assert_eq!(
        (batch[0].rev, offer.new_channel),
        (made.rev, made.new_channel)
    );
    let answers = vec![crate::at_relays::Pushed::Holds];
    crate::shared_pass::pushed(conn, &s[0].identity, &usable, &AT, &batch, &answers, now).unwrap();
    out(&s, 0, now);
    assert!(
        s[0].stored_in(&channel.secret).is_empty(),
        "its entries went"
    );

    // The desktop applies the change and takes the filing: it moves too.
    s.pass(0, 1);
    let now = s.now + 30;
    crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
    out(&s, 1, now);
    assert_eq!(row(&s, 1, &channel).state, State::Moved);
    assert!(!is_not_clean(&s[1].conn, &channel.id).unwrap());
    let held_new = st(kept::channel(&s[1].conn, &offer.new_channel))
        .unwrap()
        .unwrap();
    assert_eq!(held_new.state, State::Held);
}

/// A channel not yet clean is written in by nobody (decision 2026-10-24,
/// rules 23 and 25): the device that made the removal is lost before its
/// offer; the desktop applies the removal, writes nothing of its own there,
/// names the channel in `cordelia devices` and in the status's
/// `removed_device_holds`, the fact the amber is read from (the amber
/// itself, from the node to the command, is checked in `shared_e2e.rs`,
/// `no_move_goes_into_a_channel_a_removed_key_reads`); `shared anew` there
/// goes through and ends both.
#[test]
fn a_channel_not_yet_clean_is_written_in_by_nobody() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    // The laptop removes the tablet, and is lost before its offer.
    s.change(0, &[0, 1], &[2]);
    s.pass(0, 1);
    let now = s.now + 20;
    let conn = &s[1].conn;
    let identity = &s[1].identity;
    assert!(is_not_clean(conn, &channel.id).unwrap());
    let held_row = row(&s, 1, &channel);
    assert!(!writes_there(conn, identity, &held_row).unwrap());
    // Its empty anew record is not written there, nor anything sent.
    let anew_slot = slot_id(
        &derive::slot_key(&channel.secret).unwrap(),
        &anew_name(&s.key(1)).unwrap(),
    );
    entries::remove_slot(conn, &channel.id, &anew_slot).unwrap();
    assert_eq!(
        sharing::write_empty_anew_records(conn, identity, now).unwrap(),
        0
    );
    let usable = crate::shared_pass::usable(conn, &channel.id, &AT)
        .unwrap()
        .unwrap();
    let most = crate::at_relays::Most {
        entries: 100,
        bytes: 1 << 20,
    };
    assert!(
        crate::shared_pass::to_send(conn, identity, &usable, &AT, most)
            .unwrap()
            .is_empty()
    );
    // The status says it as held by the removed device.
    assert_eq!(
        removed_device_holds(&s, 1, now),
        serde_json::json!([["review"]])
    );
    // `cordelia devices` names it, with the removed device that still
    // has it, by its words and name, and the command (decision 2026-11-11
    // (plain words), rules 2 to 4).
    let seen = crate::look::look(conn, identity, &Default::default(), now).unwrap();
    let tablet =
        crate::look::named_device("device 2", &cordelia_crypto::fingerprint::shown(&s.key(2)));
    let line = not_clean_named_line("review", std::slice::from_ref(&tablet), true);
    assert_eq!(
        line,
        format!(
            "\"review\": {tablet}, which you removed, can still read new messages there. This \
             device sends nothing there until you reset it. To stop that, run cordelia shared \
             reset review. \
             If you reset it on another of your devices, that reset is enough for this device. \
             If a device there is not updated, type out for it at the reset. Or \
             wait until it is updated before you reset."
        )
    );
    let notice = seen
        .notices
        .iter()
        .find(|notice| notice.says == line)
        .unwrap_or_else(|| panic!("{:?}", seen.notices));
    // Cleared, it is named no more, and a statement after does not bring
    // it back (§3.5: clearing ends the naming).
    let id: [u8; 32] = hex::decode(&notice.id).unwrap().try_into().unwrap();
    crate::look::clear(conn, identity, &id, now)
        .unwrap()
        .unwrap();
    s.change(1, &[0, 1], &[]);
    let conn = &s[1].conn;
    let identity = &s[1].identity;
    let seen = crate::look::look(conn, identity, &Default::default(), now).unwrap();
    assert!(
        !seen.notices.iter().any(|notice| notice.says == line),
        "{:?}",
        seen.notices
    );
    assert!(is_not_clean(conn, &channel.id).unwrap());
    // `shared anew` goes through, and ends it.
    let listed = asked_of(conn, identity, "review", now);
    let (_, plan) = anew_plan(
        conn,
        identity,
        &relays(),
        "review",
        None,
        &[],
        Some((&[], &listed)),
        now,
    )
    .unwrap();
    make_anew(conn, identity, &relays(), &plan.unwrap().what, now).unwrap();
    assert!(!is_not_clean(conn, &channel.id).unwrap());
    assert_eq!(removed_device_holds(&s, 1, now), serde_json::json!([]));
}

/// The status's `shared` object on device `n` of `s` at `now`.
fn shared_status(s: &Several, n: usize, now: i64) -> serde_json::Value {
    let own = relays();
    let said = crate::state::SharedSaid::default();
    let beside = crate::shared_status::Beside {
        own_relays: &own,
        connected: &[AT],
        said: &said,
    };
    crate::shared_status::status_of(&s[n].conn, &s[n].identity, &beside, now)
        .unwrap()
        .unwrap()
}

/// The channels of each group of the status's `removed_device_holds` on
/// device `n` of `s` at `now`.
fn removed_device_holds(s: &Several, n: usize, now: i64) -> serde_json::Value {
    let shared = shared_status(s, n, now);
    shared["removed_device_holds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| group["channels"].clone())
        .collect()
}

/// A recovery takes and names the acts of a device in someone else's hands
/// (decision 2026-10-10 §3.5, T23): the laptop files a channel, subscribes
/// an agent and labels a key, and the desktop holds a copy; told the laptop
/// is in someone else's hands and the desktop still had, the recovery names
/// each of the laptop's acts with its undoing, passes over the desktop's,
/// and the new machine takes the laptop's; the desktop, once added again,
/// holds the same items in force.
#[test]
fn a_recovery_takes_and_names_the_acts_of_a_device_in_someone_elses_hands() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    acts(
        &s,
        0,
        Do::Subscribe(Subscription {
            channel: channel.id,
            agent: "github.com/owner/repo".into(),
            subscribed: true,
        }),
        now,
    );
    let alice = member(1);
    acts(
        &s,
        0,
        Do::Label(Label {
            key: alice.public_key(),
            label: Some("alice".into()),
        }),
        now,
    );
    // The desktop files a channel of its own.
    holds(&s, 1, 8, "desk", now);
    s.meet(&[0, 1]);
    crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
    let personal = s[0].personal();
    let handed: Vec<CheckedEntry> = s[0].stored().into_iter().chain(s[1].stored()).collect();
    let lists = crate::lists::lists_in(&handed, &personal, &[s.key(0), s.key(1)]).unwrap();
    assert_eq!(lists.len(), 2);
    let gone = vec![(s.key(0), "laptop".to_string())];
    let have = vec![(s.key(1), "desktop".to_string())];
    let hands = [s.key(0)];
    let said = shared_at_a_recovery(&lists, &gone, &[], &hands, &have).unwrap();
    // Before the yes, what comes back, once, and nothing of how to undo it.
    let brings = said.brings.join("\n");
    assert_eq!(said.brings[0], "  1 shared channel: \"review\"");
    let alices = encode_public_key(&alice.public_key()).unwrap();
    for named in [
        "  github.com/owner/repo subscribed to \"review\"".to_string(),
        format!("named \"alice\": {alices}"),
    ] {
        assert!(brings.contains(&named), "{named}: {brings}");
    }
    assert!(!brings.contains("undo it"), "{brings}");
    // At the end, each act of the device in someone else's hands, with what
    // undoes it.
    assert_eq!(said.undone[0], HANDS_DID);
    let undone = said.undone.join("\n");
    for named in [
        "\"review\" filed (channel",
        "undo it with cordelia shared drop review",
        "undo it with cordelia unsubscribe review --agent github.com/owner/repo",
        "--none, or cordelia label",
    ] {
        assert!(undone.contains(named), "{named}: {undone}");
    }
    // Passed over, the desktop's is neither brought back nor named with its
    // undoing.
    assert_eq!(said.waits[0], HAVE_DID);
    assert!(said.waits[1].contains("\"desk\" filed"), "{:?}", said.waits);
    assert!(!brings.contains("desk") && !undone.contains("desk"));
    // Where the laptop is lost, what it did is the person's own.
    let lost = shared_at_a_recovery(&lists, &gone, &[], &[], &have).unwrap();
    assert_eq!((&lost.brings, &lost.waits), (&said.brings, &said.waits));
    assert!(lost.undone.is_empty(), "{:?}", lost.undone);
    // The new machine takes the laptop's acts, and not the desktop's.
    let (written, _) = lists::recovered(&lists, |key| (*key == s.key(0)).then_some(Maker::Removed));
    let filed: Vec<String> = lists::acts_of(&written)
        .iter()
        .filter_map(|act| match act {
            AnyAct::Filing(filing) => Some(filing.item.name.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(filed, ["review"]);
    // Once the desktop is added again, its own list brings its acts back:
    // the two hold the same.
    let (both, _) = lists::recovered(&lists, |key| match *key == s.key(0) {
        true => Some(Maker::Removed),
        false => Some(Maker::Counts),
    });
    let mut names: Vec<String> = lists::acts_of(&both)
        .iter()
        .filter_map(|act| match act {
            AnyAct::Filing(filing) => Some(filing.item.name.clone()),
            _ => None,
        })
        .collect();
    names.sort();
    assert_eq!(names, ["desk", "review"]);
}

/// Another person's device pauses after an offer, until its person moves or
/// stays (decision 2026-10-24, rule 26): its own entries wait, and a stay
/// ends the pause on this device. So it does after one that leaves Bob out:
/// he is told whom to ask for the new channel.
#[test]
fn another_persons_offer_pauses_this_device_until_it_moves_or_stays() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, carol, dave) = (member(1), member(2), member(3));
    written_by(&s, 0, &channel, &[&alice, &carol], now);
    let conn = &s[0].conn;
    let identity = &s[0].identity;
    // Without Bob, in another channel.
    let notes = holds(&s, 0, 8, "notes", now);
    let without = offer_by(&carol, &notes, 20, &[carol.public_key()], now, 2);
    stores(&s, 0, &without, now);
    assert!(!writes_there(conn, identity, &row(&s, 0, &notes)).unwrap());
    let asks = stay_plan(conn, identity, "notes", None)
        .unwrap()
        .unwrap()
        .asks;
    assert!(asks.contains(ASK_FOR_IT), "{asks}");
    make_stay(conn, &notes.id, "notes").unwrap();
    assert!(writes_there(conn, identity, &row(&s, 0, &notes)).unwrap());
    // Sealed to Bob, without Carol: paused.
    stores(
        &s,
        0,
        &offer_by(
            &alice,
            &channel,
            21,
            &[alice.public_key(), s.key(0), dave.public_key()],
            now,
            2,
        ),
        now,
    );
    let pause = pause_of(conn, identity, &row(&s, 0, &channel))
        .unwrap()
        .unwrap();
    assert_eq!(pause.by, [(alice.public_key(), now as u64)]);
    assert_eq!(pause.left_out, vec![carol.public_key()]);
    assert!(!writes_there(conn, identity, &row(&s, 0, &channel)).unwrap());
    // The lines of §5.4 say it was made anew and Bob has not moved.
    let held = crate::person::held(conn).unwrap().unwrap();
    let said = sharing::who_wrote(conn, &held, &s.key(0), &channel.id, "review", None).unwrap();
    assert!(
        said.iter()
            .any(|line| line.contains(" reset this channel on ")
                && line.contains("without 1 device. You did not move.")),
        "{said:?}"
    );
    // A stay ends it here.
    let plan = stay_plan(conn, identity, "review", None).unwrap().unwrap();
    assert!(
        plan.asks
            .contains("without 1 device. Your devices send nothing more")
    );
    make_stay(conn, &channel.id, "review").unwrap();
    assert!(
        pause_of(conn, identity, &row(&s, 0, &channel))
            .unwrap()
            .is_none()
    );
    assert!(writes_there(conn, identity, &row(&s, 0, &channel)).unwrap());
    // Bob moves. Alice's offer counts among the keys not moved yet only
    // once she, its maker, has written in the new channel: until then the
    // new channel lists nobody as not moved yet (#291's reviews).
    let plan = move_plan(conn, identity, &relays(), "review", None, None, now).unwrap();
    let said = make_move(conn, identity, &plan.what, now).unwrap();
    assert!(
        said[0].starts_with("Moved \"review\" to channel "),
        "{said:?}"
    );
    assert!(
        !said.iter().any(|line| line.contains("not moved yet")),
        "{said:?}"
    );
    let new_channel = plan.what.to.channel;
    assert!(
        not_moved_yet(conn, &s.key(0), &new_channel)
            .unwrap()
            .is_empty()
    );
    let new = Shared {
        secret: plan.what.to.card.secret().unwrap(),
        id: new_channel,
    };
    // Alice writes there: Dave, sealed to and not yet there, is not moved
    // yet, until he writes there too.
    stores(&s, 0, &anew(&alice, &new, 1), now);
    assert_eq!(
        not_moved_yet(conn, &s.key(0), &new_channel).unwrap(),
        vec![dave.public_key()]
    );
    // A command that writes there says so, on a line of its own (§5.4).
    let dave_form = sender_form(conn, &held, &s.key(0), &dave.public_key()).unwrap();
    assert_eq!(
        after_who_wrote(conn, &held, &s.key(0), &new_channel, "review").unwrap(),
        [format!("not moved yet: {dave_form}")]
    );
    stores(&s, 0, &anew(&dave, &new, 1), now);
    assert!(
        not_moved_yet(conn, &s.key(0), &new_channel)
            .unwrap()
            .is_empty()
    );
}

/// Alice makes "review" anew without Carol, sealed to herself, Bob and
/// Dave, writes in the new channel, and Bob moves. Dave has not written
/// there yet: no table row holds him, and `shared anew` lists and asks
/// about him like any other key (#291). Kept, he is sealed to. A removal,
/// which keeps the table alone (rule 24), does not keep him.
#[test]
fn shared_anew_asks_about_a_key_not_moved_yet() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, carol, dave) = (member(1), member(2), member(3));
    written_by(&s, 0, &channel, &[&alice, &carol], now);
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    stores(
        &s,
        0,
        &offer_by(
            &alice,
            &channel,
            21,
            &[alice.public_key(), s.key(0), dave.public_key()],
            now,
            2,
        ),
        now,
    );
    let plan = move_plan(conn, identity, &relays(), "review", None, None, now).unwrap();
    make_move(conn, identity, &plan.what, now).unwrap();
    let new = Shared {
        secret: plan.what.to.card.secret().unwrap(),
        id: plan.what.to.channel,
    };
    stores(&s, 0, &anew(&alice, &new, 1), now);
    assert_eq!(
        not_moved_yet(conn, &s.key(0), &new.id).unwrap(),
        vec![dave.public_key()]
    );
    let (alice_key, dave_key) = (
        encode_public_key(&alice.public_key()).unwrap(),
        encode_public_key(&dave.public_key()).unwrap(),
    );
    let asked = asked_of(conn, identity, "review", now);
    assert_eq!(asked, vec![alice_key.clone(), dave_key.clone()]);
    let keep = [alice_key, dave_key];
    let (listing, plan) = anew_plan(
        conn,
        identity,
        &relays(),
        "review",
        None,
        &[],
        Some((&keep, &asked)),
        now,
    )
    .unwrap();
    assert!(
        listing.lines.iter().any(|line| line
            == "The last reset of \"review\" was for these devices. They did not move here yet:"),
        "{:?}",
        listing.lines
    );
    assert_eq!(listing.not_moved, vec![dave.public_key()]);
    let what = plan.unwrap().what;
    assert!(what.stay.contains(&dave.public_key()), "{:?}", what.stay);
    assert_eq!(what.left_out, 0);
    // A removal keeps a key labelled by a device that counts, Dave, though
    // he has not moved, and not Alice, whom no label names, though she
    // wrote there (rule 24).
    labels(&s, 0, &dave.public_key(), Some("dave"), now);
    let held = crate::person::held(conn).unwrap().unwrap();
    let (stay, ..) =
        staying_with_no_question(conn, &held, &s.key(0), &row(&s, 0, &new), true).unwrap();
    assert_eq!(stay, vec![s.key(0), dave.public_key()]);
}

/// An offer whose maker has not written in the channel it names counts for
/// nothing among its keys not moved yet (#291's reviews). Mallory, left
/// out, still holds the old channel, and writes there an offer that names
/// Alice's new channel, sealed to herself and Eve. Its seals are never
/// looked at, so one copied from another offer would change nothing:
/// Mallory has not written in the new channel and cannot, and only Dave,
/// from Alice's offer, is not moved yet.
#[test]
fn an_offer_whose_maker_is_not_in_the_channel_counts_for_nothing() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, mallory, eve, dave) = (member(1), member(2), member(3), member(4));
    written_by(&s, 0, &channel, &[&alice, &mallory], now);
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    let genuine = Offer::make(
        now as u64,
        &channel.id,
        &new_card(21),
        &[alice.public_key(), s.key(0), dave.public_key()],
        &crate::several::kem_for(&[alice.public_key(), s.key(0), dave.public_key()]),
    )
    .unwrap();
    let forged = Offer {
        made: genuine.made,
        new_channel: genuine.new_channel,
        relays: genuine.relays.clone(),
        seals: vec![
            Seal {
                key: mallory.public_key(),
                sealed: [7; SEALED_SECRET_BYTES],
            },
            Seal {
                key: eve.public_key(),
                sealed: [9; SEALED_SECRET_BYTES],
            },
        ],
    };
    stores(
        &s,
        0,
        &anew_of(
            &mallory,
            &channel,
            2,
            Anew::Offer(forged).to_value().unwrap(),
        ),
        now,
    );
    stores(
        &s,
        0,
        &anew_of(
            &alice,
            &channel,
            2,
            Anew::Offer(genuine).to_value().unwrap(),
        ),
        now,
    );
    let plan = move_plan(conn, identity, &relays(), "review", None, None, now).unwrap();
    make_move(conn, identity, &plan.what, now).unwrap();
    let new = Shared {
        secret: plan.what.to.card.secret().unwrap(),
        id: plan.what.to.channel,
    };
    stores(&s, 0, &anew(&alice, &new, 1), now);
    assert_eq!(
        not_moved_yet(conn, &s.key(0), &new.id).unwrap(),
        vec![dave.public_key()]
    );
    assert_eq!(
        asked_of(conn, identity, "review", now),
        vec![
            encode_public_key(&alice.public_key()).unwrap(),
            encode_public_key(&dave.public_key()).unwrap()
        ]
    );
}

/// A removed device of the person's that an offer sealed to and that has
/// not moved yet is listed as left out, is not asked about, and is counted
/// among those left out (#291's review). Bob's laptop moves by Alice's
/// offer, which seals to his tablet too, and to the tablet's twin. The
/// tablet has not written in the new channel when the laptop removes it.
#[test]
fn a_removed_device_not_moved_yet_is_left_out_and_counted() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let alice = member(1);
    written_by(&s, 0, &channel, &[&alice], now);
    let tablet = s.key(2);
    let twin = Twin::of(&crate::several::identity_of(2)).key;
    stores(
        &s,
        0,
        &offer_by(
            &alice,
            &channel,
            21,
            &[alice.public_key(), s.key(0), tablet, twin],
            now,
            2,
        ),
        now,
    );
    {
        let (conn, identity) = (&s[0].conn, &s[0].identity);
        let plan = move_plan(conn, identity, &relays(), "review", None, None, now).unwrap();
        make_move(conn, identity, &plan.what, now).unwrap();
        let new = Shared {
            secret: plan.what.to.card.secret().unwrap(),
            id: plan.what.to.channel,
        };
        stores(&s, 0, &anew(&alice, &new, 1), now);
        assert!(
            not_moved_yet(conn, &s.key(0), &new.id)
                .unwrap()
                .contains(&tablet)
        );
    }
    s.change(0, &[0, 1], &[2]);
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    let tablet_key = encode_public_key(&tablet).unwrap();
    let alice_key = encode_public_key(&alice.public_key()).unwrap();
    let asked = asked_of(conn, identity, "review", now);
    assert!(!asked.contains(&tablet_key), "{asked:?}");
    assert!(
        !asked.contains(&encode_public_key(&twin).unwrap()),
        "{asked:?}"
    );
    let keep = [alice_key];
    let (listing, plan) = anew_plan(
        conn,
        identity,
        &relays(),
        "review",
        None,
        &[],
        Some((&keep, &asked)),
        now,
    )
    .unwrap();
    assert_eq!(listing.removed, 2, "{:?}", listing.lines);
    assert!(
        listing
            .lines
            .iter()
            .any(|line| line.ends_with(": left out, because you removed it")),
        "{:?}",
        listing.lines
    );
    let what = plan.unwrap().what;
    assert!(!what.stay.contains(&tablet), "{:?}", what.stay);
}

// ── The fix round of slice 8 ─────────────────────────────────────────

/// The channel that device `n` files as `name` now, as a `Shared`.
/// Device `n` makes the shared channel `name` with `shared new`, at the
/// relay of these tests.
fn made_new(s: &Several, n: usize, name: &str, now: i64) -> Shared {
    let new = sharing::New {
        name: name.into(),
        relays: relays(),
    };
    sharing::make_new(&s[n].conn, &s[n].identity, &new, now).unwrap();
    filed_as(s, n, name)
}

/// Device `n` makes the channel filed as `name` anew with `shared anew`,
/// keeping every key it is asked about, and returns the new channel.
fn made_anew_on(s: &Several, n: usize, name: &str, now: i64) -> Shared {
    let (conn, identity) = (&s[n].conn, &s[n].identity);
    let listed = asked_of(conn, identity, name, now);
    let (_, plan) = anew_plan(
        conn,
        identity,
        &relays(),
        name,
        None,
        &[],
        Some((&[], &listed)),
        now,
    )
    .unwrap();
    make_anew(conn, identity, &relays(), &plan.unwrap().what, now).unwrap();
    out(s, n, now);
    filed_as(s, n, name)
}

/// Device `to` is given what device `from` holds, follows the lists and
/// ends the take-outs it began, at `now`.
fn follows(s: &mut Several, from: usize, to: usize, now: i64) {
    s.pass(from, to);
    crate::lists::follow(&s[to].conn, &s[to].identity, now).unwrap();
    out(s, to, now);
}

pub(crate) fn filed_as(s: &Several, n: usize, name: &str) -> Shared {
    let filing = sharing::filed(&s[n].conn)
        .unwrap()
        .into_iter()
        .find(|filing| filing.name == name)
        .unwrap();
    Shared {
        secret: filing.card.secret().unwrap(),
        id: filing.channel,
    }
}

/// Bob's three devices hold "review", each following the others' lists,
/// with Alice's key shown on device `n`; and the laptop then removes the
/// tablet. Returns the channel and Alice.
fn removed_the_tablet(s: &mut Several, n: usize) -> (Shared, NodeIdentity) {
    let now = s.now + 10;
    let channel = holds(s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for k in 0..3 {
        crate::lists::follow(&s[k].conn, &s[k].identity, now).unwrap();
        out(s, k, now);
    }
    let alice = member(1);
    written_by(s, n, &channel, &[&alice], now);
    let tablet = crate::several::identity_of(2);
    stores(s, n, &anew(&tablet, &channel, 1), now);
    s.change(0, &[0, 1], &[2]);
    (channel, alice)
}

/// A move never takes a device into a channel that a key its statement
/// removed reads (the review of slice 8, high 1; decision 2026-10-24,
/// rules 4 and 23): Bob's laptop removes his tablet and the channel is
/// made anew at the removal; Alice, who does not know of the removal, makes
/// the new channel anew sealed to the tablet as well as to the laptop. On
/// the laptop her offer is the fault `seals_removed`, named with its maker,
/// and `shared move` is refused `no_offer`; Carol's offer, which seals to
/// no removed key, is one to move to.
#[test]
fn a_move_never_takes_a_device_into_a_channel_that_a_removed_key_reads() {
    let mut s = bob(3);
    let (_, alice) = removed_the_tablet(&mut s, 0);
    let now = s.now + 20;
    let tablet = crate::several::identity_of(2);
    anew_at_removal(&s[0].conn, &s[0].identity, &relays(), now).unwrap();
    let new = filed_as(&s, 0, "review");
    let carol = member(2);
    written_by(&s, 0, &new, &[&alice, &carol], now);
    stores(
        &s,
        0,
        &offer_by(
            &alice,
            &new,
            30,
            &[alice.public_key(), s.key(0), tablet.public_key()],
            now,
            2,
        ),
        now,
    );
    assert_eq!(
        what_is(&s, 0, &new, now),
        vec![(alice.public_key(), OfferIs::Fault(Fault::SealsRemoved))]
    );
    let lines = offer_lines(
        &s[0].conn,
        &s[0].identity,
        &judged(&s[0].conn, &s[0].identity, &row(&s, 0, &new), Some(now)).unwrap(),
    )
    .unwrap();
    assert!(
        lines[0].ends_with("for a device that you removed: a fault, not a move"),
        "{lines:?}"
    );
    let refused = move_plan(
        &s[0].conn,
        &s[0].identity,
        &relays(),
        "review",
        None,
        None,
        now,
    );
    assert_eq!(refusal_word(refused), "no_offer");
    // And a command that writes there does not tell Bob to move to it. It
    // says that the channel was reset, which pauses it.
    let held = crate::person::held(&s[0].conn).unwrap().unwrap();
    let said = after_who_wrote(&s[0].conn, &held, &s.key(0), &new.id, "review").unwrap();
    assert!(!said[0].contains("shared move"), "{said:?}");
    let ways = "This device cannot move to the new channel.";
    assert!(
        said[0].contains(" reset this channel on ") && said[0].contains(ways),
        "{said:?}"
    );
    // An offer that seals to no removed key is one to move to.
    stores(
        &s,
        0,
        &offer_by(&carol, &new, 31, &[carol.public_key(), s.key(0)], now, 2),
        now,
    );
    let plan = move_plan(
        &s[0].conn,
        &s[0].identity,
        &relays(),
        "review",
        None,
        None,
        now,
    )
    .unwrap();
    assert!(
        plan.asks.contains("Faults among them: 1 (seals_removed)."),
        "{}",
        plan.asks
    );
}

/// `shared move` is refused in a channel not yet clean (the review of
/// slice 8, high 1; decision 2026-10-24, rule 25): the laptop removes the
/// tablet and is lost before its offer; the desktop applies the removal,
/// and reads Alice's offer, which seals to no removed key; its `shared
/// move` is refused `not_clean`, the offer listed above the line that
/// names the command that makes the channel anew.
#[test]
fn shared_move_is_refused_in_a_channel_not_yet_clean() {
    let mut s = bob(3);
    let (channel, alice) = removed_the_tablet(&mut s, 1);
    s.pass(0, 1);
    let now = s.now + 20;
    assert!(is_not_clean(&s[1].conn, &channel.id).unwrap());
    stores(
        &s,
        1,
        &offer_by(
            &alice,
            &channel,
            30,
            &[alice.public_key(), s.key(1)],
            now,
            2,
        ),
        now,
    );
    assert!(matches!(
        what_is(&s, 1, &channel, now)[..],
        [(_, OfferIs::ForThisDevice(_))]
    ));
    match move_plan(
        &s[1].conn,
        &s[1].identity,
        &relays(),
        "review",
        None,
        None,
        now,
    ) {
        Err(Failed::Refused(refusal)) => {
            assert_eq!(refusal.word, "not_clean");
            let lines: Vec<&str> = refusal.line.lines().collect();
            assert_eq!(lines.len(), 2, "{}", refusal.line);
            assert!(lines[0].contains("reset by"), "{}", refusal.line);
            assert_eq!(lines[1], not_clean_line("review"));
        }
        other => panic!("{other:?}"),
    }
}

/// A refused `shared anew` writes and sends nothing, at a removal too (the
/// review of slice 8, medium 2): the desktop, which counts, holds the
/// filing of "review" at the time bound with the highest count; the laptop
/// removes the tablet, and the channel could not be made anew: no offer is
/// stored, no row of what was made is kept, the channel stays filed and not
/// clean, and the pass has nothing of the laptop's to push there; `shared
/// anew` after it is refused `held_at_bound` the same way.
#[test]
fn a_refused_anew_writes_and_sends_nothing() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for k in 0..3 {
        crate::lists::follow(&s[k].conn, &s[k].identity, now).unwrap();
        out(&s, k, now);
    }
    crate::lists::held_at_the_bound(&s[1].conn, &s[1].identity, filing(7, "review"), now).unwrap();
    s.meet(&[0, 1]);
    crate::lists::follow(&s[0].conn, &s[0].identity, now).unwrap();
    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    let conn = &s[0].conn;
    let identity = &s[0].identity;
    let slot = slot_id(
        &derive::slot_key(&channel.secret).unwrap(),
        &anew_name(&s.key(0)).unwrap(),
    );
    let rev_of = || {
        entries::author_entry(conn, &channel.id, &slot, &s.key(0))
            .unwrap()
            .map(|held| held.entry.rev)
    };
    let before = rev_of();
    let nothing_written = || {
        assert_eq!(rev_of(), before, "no offer is stored");
        assert!(
            st(rows::offer_from(conn, &channel.id, &s.key(0)))
                .unwrap()
                .is_none()
        );
        assert!(
            st(rows::made_of_channel(conn, &channel.id))
                .unwrap()
                .is_none()
        );
        assert_eq!(sharing::filed(conn).unwrap()[0].channel, channel.id);
        assert!(is_not_clean(conn, &channel.id).unwrap());
        let usable = crate::shared_pass::usable(conn, &channel.id, &AT)
            .unwrap()
            .unwrap();
        let most = crate::at_relays::Most {
            entries: 100,
            bytes: 1 << 20,
        };
        assert!(
            crate::shared_pass::to_send(conn, identity, &usable, &AT, most)
                .unwrap()
                .iter()
                .all(|entry| entry.slot != slot),
            "nothing of the laptop's to push"
        );
    };
    let said = anew_at_removal(conn, identity, &relays(), now).unwrap();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with("This device could not reset \"review\": "),
        "{said:?}"
    );
    nothing_written();
    let listed = asked_of(conn, identity, "review", now);
    let (_, plan) = anew_plan(
        conn,
        identity,
        &relays(),
        "review",
        None,
        &[],
        Some((&[], &listed)),
        now,
    )
    .unwrap();
    let refused = make_anew(conn, identity, &relays(), &plan.unwrap().what, now);
    assert_eq!(refusal_word(refused), "held_at_bound");
    nothing_written();
}

/// A removal leaves a channel it does not reach not clean, and names it,
/// rather than making it anew (the review of slice 8, medium 3; decision
/// 2026-10-24, rules 24 and 25): the laptop, whose relays are not the
/// channel's, removes the tablet; nothing is written in the channel, it
/// stays filed and not clean, and `cordelia devices` names it with the
/// command to run on a device that reaches its relays.
#[test]
fn a_removal_leaves_a_channel_it_does_not_reach_not_clean() {
    let mut s = bob(3);
    let (channel, _) = removed_the_tablet(&mut s, 0);
    let now = s.now + 20;
    let conn = &s[0].conn;
    let identity = &s[0].identity;
    let elsewhere = vec![OwnRelay {
        name: "elsewhere.example.org:9474".into(),
        key: [9; 32],
    }];
    let said = anew_at_removal(conn, identity, &elsewhere, now).unwrap();
    assert_eq!(said, vec![unreached_line("review")]);
    let tablet =
        crate::look::named_device("device 2", &cordelia_crypto::fingerprint::shown(&s.key(2)));
    assert!(is_not_clean(conn, &channel.id).unwrap());
    assert_eq!(sharing::filed(conn).unwrap()[0].channel, channel.id);
    assert!(
        st(rows::offer_from(conn, &channel.id, &s.key(0)))
            .unwrap()
            .is_none()
    );
    assert!(
        st(rows::made_of_channel(conn, &channel.id))
            .unwrap()
            .is_none()
    );
    let seen = crate::look::look(conn, identity, &Default::default(), now).unwrap();
    assert!(
        seen.notices
            .iter()
            .any(|notice| notice.says
                == unreached_named_line("review", std::slice::from_ref(&tablet))),
        "{:?}",
        seen.notices
    );
    assert!(
        unreached_line("review")
            .ends_with("Run cordelia shared reset review on a device of yours that reaches them")
    );
}

/// The subscriptions a move moves do not fill the room of the old ones
/// (the review of slice 8, medium 4; decision 2026-10-10 §3.4, §7): 17
/// agents subscribe to "review", and Bob makes it anew; the 17 move with
/// it, and an 18th agent's subscribe to the new channel is made, not
/// refused for room.
#[test]
fn moved_subscriptions_leave_room_for_a_new_one() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    for k in 0..17 {
        let subscription = Subscription {
            channel: channel.id,
            agent: format!("github.com/owner/repo{k}"),
            subscribed: true,
        };
        acts(&s, 0, Do::Subscribe(subscription), now + 1 + k);
    }
    let now = now + 100;
    let conn = &s[0].conn;
    let identity = &s[0].identity;
    let listed = asked_of(conn, identity, "review", now);
    let (_, plan) = anew_plan(
        conn,
        identity,
        &relays(),
        "review",
        None,
        &[],
        Some((&[], &listed)),
        now,
    )
    .unwrap();
    make_anew(conn, identity, &relays(), &plan.unwrap().what, now).unwrap();
    let new = filed_as(&s, 0, "review");
    let in_new = || {
        crate::shared_messages::in_force(conn)
            .unwrap()
            .into_iter()
            .filter(|(channel, _)| *channel == new.id)
            .count()
    };
    assert_eq!(in_new(), 17);
    let one_more = Subscription {
        channel: new.id,
        agent: "github.com/owner/another".into(),
        subscribed: true,
    };
    acts(&s, 0, Do::Subscribe(one_more), now + 1);
    assert_eq!(in_new(), 18);
}

/// The line of a removal says how many keys the cap and the rows let go
/// left out (the review of slice 8, medium 5; decision 2026-10-10,
/// property 7): with 100 keys of members, 63 of them labelled, and 3 rows
/// let go, the laptop's removal of the tablet keeps its two devices and 62
/// labelled keys, and leaves out the other labelled one past the 64 that
/// stay, and 3 no longer known; `remove-device` says so at its end. (With
/// 64 labelled, the laptop would show none of its own devices there.)
#[test]
fn a_removal_says_how_many_keys_the_cap_and_the_rows_let_go_left_out() {
    let mut s = bob(3);
    let (channel, _) = removed_the_tablet(&mut s, 0);
    let now = s.now + 20;
    let members: Vec<NodeIdentity> = (0..99).map(|k| member(1_000 + k)).collect();
    let refs: Vec<&NodeIdentity> = members.iter().collect();
    written_by(&s, 0, &channel, &refs, now);
    for member in &members[..SHARED_MAX_KEYS - 1] {
        labels(&s, 0, &member.public_key(), Some("a member"), now);
    }
    let conn = &s[0].conn;
    conn.execute(
        "UPDATE shared_channels SET let_go = 3 WHERE channel = ?1",
        [&channel.id[..]],
    )
    .unwrap();
    let said = anew_at_removal(conn, &s[0].identity, &relays(), now).unwrap();
    let besides = "Also left out: 1 device past the 48 that stay, and up to 3 devices no longer \
                   known on this device.";
    assert!(said[0].ends_with(besides), "{said:?}");
    let at_the_end = made_at_the_last_removal(conn, &s.key(0), Some(0), &[]).unwrap();
    assert_eq!(but_where_to_put_it(at_the_end), but_where_to_put_it(said));
    let offer = st(rows::offer_from(conn, &channel.id, &s.key(0)))
        .unwrap()
        .unwrap();
    assert_eq!(offer.sealed_to.len(), SHARED_MAX_KEYS);
}

/// A removal's reset leaves out a key whose ML-KEM key this device does
/// not hold before it counts the 48 that stay, so that the key takes no
/// place among them (decision 2026-12-16 (post-quantum seals), rules 9 and
/// 15): with 47 labelled keys, one of them a stranger's whose key the
/// laptop has not read, the laptop's two devices and the 46 others stay,
/// none is past the 48, and the stranger is named; the offer is sealed to
/// 48, not 47 with one more past them.
#[test]
fn a_removal_leaves_out_a_key_with_no_kem_key_before_it_counts_the_48() {
    use crate::sharing::six_words;
    let mut s = bob(3);
    let (channel, _) = removed_the_tablet(&mut s, 0);
    let now = s.now + 20;
    // No device of the tests: no ML-KEM key of it is at the relays.
    let stranger = NodeIdentity::generate().unwrap();
    let members: Vec<NodeIdentity> = (0..SHARED_MAX_KEYS as u32 - 2)
        .map(|k| member(1_000 + k))
        .collect();
    let mut labelled: Vec<&NodeIdentity> = vec![&stranger];
    labelled.extend(members.iter());
    written_by(&s, 0, &channel, &labelled, now);
    for member in &labelled {
        labels(&s, 0, &member.public_key(), Some("a member"), now);
    }
    let conn = &s[0].conn;
    let said = anew_at_removal(conn, &s[0].identity, &relays(), now).unwrap();
    assert!(!said[0].contains("past the 48"), "{said:?}");
    let named = said
        .iter()
        .find(|line| {
            line.contains("So the new channel is not for it. Update it, or give it those relays.")
        })
        .unwrap_or_else(|| panic!("{said:?}"));
    assert!(
        named.contains(&six_words(&stranger.public_key())),
        "{named}"
    );
    let offer = st(rows::offer_from(conn, &channel.id, &s.key(0)))
        .unwrap()
        .unwrap();
    assert_eq!(offer.sealed_to.len(), SHARED_MAX_KEYS);
    assert!(!offer.sealed_to.contains(&stranger.public_key()));
}

/// The asked keys of `shared anew` are those it listed (the review of
/// slice 8, low 8; property 7): Dave writes in the channel after the
/// listing, and the answers to the keys listed are refused, with nothing
/// done, rather than leaving Dave out unasked.
#[test]
fn shared_anew_refuses_where_a_key_came_after_the_listing() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let alice = member(1);
    written_by(&s, 0, &channel, &[&alice], now);
    let conn = &s[0].conn;
    let identity = &s[0].identity;
    let listed = asked_of(conn, identity, "review", now);
    assert_eq!(listed.len(), 1);
    let dave = member(9);
    written_by(&s, 0, &channel, &[&dave], now);
    match anew_plan(
        conn,
        identity,
        &relays(),
        "review",
        None,
        &[],
        Some((&listed, &listed)),
        now,
    ) {
        Err(Failed::Refused(refusal)) => assert_eq!(refusal.line, sharing::CHANGED_KEYS),
        other => panic!("{:?}", other.map(|(_, plan)| plan.map(|plan| plan.asks))),
    }
    assert_eq!(sharing::filed(conn).unwrap()[0].channel, channel.id);
}

/// A relay that holds another entry at the offer's revision does not hold
/// the offer (the review of slice 8, low 6; §7): the old channel's entries
/// stay until a relay holds the record written again above it.
#[test]
fn an_offer_is_delivered_only_where_a_relay_holds_it() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let conn = &s[0].conn;
    let identity = &s[0].identity;
    let listed = asked_of(conn, identity, "review", now);
    let (_, plan) = anew_plan(
        conn,
        identity,
        &relays(),
        "review",
        None,
        &[],
        Some((&[], &listed)),
        now,
    )
    .unwrap();
    make_anew(conn, identity, &relays(), &plan.unwrap().what, now).unwrap();
    out(&s, 0, now);
    let usable = crate::shared_pass::usable(conn, &channel.id, &AT)
        .unwrap()
        .unwrap();
    let most = crate::at_relays::Most {
        entries: 100,
        bytes: 1 << 20,
    };
    let batch = crate::shared_pass::to_send(conn, identity, &usable, &AT, most).unwrap();
    assert_eq!(batch.len(), 1, "the offer alone");
    let another = vec![crate::at_relays::Pushed::HoldsAnother];
    crate::shared_pass::pushed(conn, identity, &usable, &AT, &batch, &another, now).unwrap();
    out(&s, 0, now);
    assert!(
        !s[0].stored_in(&channel.secret).is_empty(),
        "its entries wait for the offer"
    );
    let batch = crate::shared_pass::to_send(conn, identity, &usable, &AT, most).unwrap();
    assert_eq!(batch.len(), 1, "the record written again");
    let holds = vec![crate::at_relays::Pushed::Holds];
    crate::shared_pass::pushed(conn, identity, &usable, &AT, &batch, &holds, now).unwrap();
    out(&s, 0, now);
    assert!(
        s[0].stored_in(&channel.secret).is_empty(),
        "its entries went"
    );
}

/// A notice of a channel not yet clean is named again at a later removal
/// (the review of slice 8, low 9; §3.5): the desktop clears it, a second
/// removal comes while the channel is still not clean, and `cordelia
/// devices` names it again.
#[test]
fn a_notice_of_a_channel_not_clean_is_named_again_at_a_later_removal() {
    let mut s = bob(4);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2, 3]);
    for k in 0..4 {
        crate::lists::follow(&s[k].conn, &s[k].identity, now).unwrap();
        out(&s, k, now);
    }
    s.change(0, &[0, 1, 3], &[2]);
    s.pass(0, 1);
    let now = s.now + 20;
    assert!(is_not_clean(&s[1].conn, &channel.id).unwrap());
    let named = |s: &Several| {
        crate::look::look(&s[1].conn, &s[1].identity, &Default::default(), now)
            .unwrap()
            .notices
            .into_iter()
            .find(|notice| notice.kind == "not_clean" && notice.says.starts_with("\"review\""))
    };
    let notice = named(&s).unwrap();
    let id: [u8; 32] = hex::decode(&notice.id).unwrap().try_into().unwrap();
    crate::look::clear(&s[1].conn, &s[1].identity, &id, now)
        .unwrap()
        .unwrap();
    assert!(named(&s).is_none());
    s.change(0, &[0, 1], &[3]);
    s.pass(0, 1);
    assert!(is_not_clean(&s[1].conn, &channel.id).unwrap());
    assert!(named(&s).is_some(), "named again at the second removal");
}

/// The machine of a recovery makes a channel anew only once it has read
/// it since it started (decision 2026-10-10 §3.5; §19 item 67).
#[test]
fn a_recovery_makes_a_channel_anew_only_once_it_has_read_it() {
    let mut s = bob(2);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    s.change(0, &[0], &[1]);
    let now = s.now + 20;
    let conn = &s[0].conn;
    recovered(conn, &[], now).unwrap();
    assert_eq!(make_owed(conn, &s[0].identity, now, &|_| false).unwrap(), 0);
    assert!(
        st(rows::made_of_channel(conn, &channel.id))
            .unwrap()
            .is_none()
    );
    assert!(is_not_clean(conn, &channel.id).unwrap());
    assert_eq!(make_owed(conn, &s[0].identity, now, &|_| true).unwrap(), 1);
    assert!(
        st(rows::made_of_channel(conn, &channel.id))
            .unwrap()
            .is_some()
    );
}

/// A device that comes to know of a removal before it applies it, on any
/// branch, sends nothing in a shared channel from that moment, and leaves
/// the removed key out of a channel it makes anew (decision 2026-10-24
/// (removal), rules 2, 23 and 24): the laptop is shown a change that
/// removes the tablet, and keeps the key as removed without applying the
/// change. Each shared channel it holds is then not clean, and the key is
/// no key that stays in the listing of `shared anew`, though the statement
/// the laptop applies does not list it.
#[test]
fn a_removal_known_before_it_is_applied_makes_each_shared_channel_not_clean() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for k in 0..3 {
        crate::lists::follow(&s[k].conn, &s[k].identity, now).unwrap();
        out(&s, k, now);
    }
    let tablet = crate::several::identity_of(2);
    stores(&s, 0, &anew(&tablet, &channel, 1), now);
    let conn = &s[0].conn;
    let own = s[0].identity.public_key();
    let held = crate::person::held(conn).unwrap().unwrap();
    // The keys that stay with no question: the person's own devices, and
    // those asked of.
    let listed = |conn: &Connection| {
        let held = crate::person::held(conn).unwrap().unwrap();
        let listing = listing_of(conn, &held, &own, &row(&s, 0, &channel)).unwrap();
        [listing.own_devices.keys().copied().collect(), listing.asked].concat()
    };
    assert!(!is_not_clean(conn, &channel.id).unwrap());
    assert!(listed(conn).contains(&tablet.public_key()));

    // A change made apart that removes the tablet, shown and not applied.
    let mut apart = held.statement.statement.clone();
    apart.removed.push(tablet.public_key());
    crate::person::know_removed(conn, &apart, &own, now + 1, false).unwrap();
    assert!(
        !crate::person::held(conn)
            .unwrap()
            .unwrap()
            .statement
            .statement
            .removes(&tablet.public_key()),
        "the statement applied does not list it"
    );
    assert!(is_not_clean(conn, &channel.id).unwrap(), "rule 23");
    assert!(
        !listed(conn).contains(&tablet.public_key()),
        "rule 24: a key known to be removed does not stay"
    );
    assert_eq!(
        removed_at(conn, now + 1).unwrap(),
        Some(vec![tablet.public_key()])
    );
}

// ── The fix round of the removal build, joined (#277) ────────────────

/// A channel that a device first holds while it knows of a removal is not
/// clean (the review of #277, high 1; decision 2026-10-24, rule 23, as the
/// person ruled on 2 November): the desktop removes the tablet; before the
/// laptop hears of it, the laptop files "notes" under the change before,
/// which the tablet reads and holds; the laptop applies the removal, and
/// the desktop then reads the laptop's list. The desktop holds "notes" not
/// clean, and sends nothing there. A channel the desktop files itself is
/// not clean either; one it makes with `shared new` is. The laptop makes
/// "notes" anew: the new channel is clean on the laptop, and on the
/// desktop too, with no reset there (decision 2026-12-19 (one reset), rule
/// 2). A reset on the desktop after that is clean on both.
#[test]
fn a_channel_first_held_while_a_removal_is_known_is_not_clean() {
    let mut s = bob(3);
    let now = s.now + 10;
    s.meet(&[0, 1, 2]);
    s.change(1, &[0, 1], &[2]);
    let channel = holds(&s, 0, 9, "notes", now);
    s.pass(0, 2);
    crate::lists::follow(&s[2].conn, &s[2].identity, now).unwrap();
    assert_eq!(
        row(&s, 2, &channel).state,
        State::Held,
        "the tablet holds it"
    );

    s.pass(1, 0);
    let now = s.now + 20;
    crate::lists::follow(&s[0].conn, &s[0].identity, now).unwrap();
    out(&s, 0, now);
    assert!(is_not_clean(&s[0].conn, &channel.id).unwrap(), "rule 23");
    follows(&mut s, 0, 1, now);
    let desktop = row(&s, 1, &channel);
    assert_eq!(desktop.state, State::Held);
    assert!(is_not_clean(&s[1].conn, &channel.id).unwrap(), "rule 23");
    assert!(!writes_there(&s[1].conn, &s[1].identity, &desktop).unwrap());

    // A channel the desktop files itself is not clean: its own filing
    // shows nothing of where the card was before. One it makes is.
    let own = holds(&s, 1, 11, "own", now);
    assert!(is_not_clean(&s[1].conn, &own.id).unwrap(), "own filing");
    let made = made_new(&s, 1, "made", now);
    assert!(!is_not_clean(&s[1].conn, &made.id).unwrap(), "made here");

    // The laptop makes "notes" anew: clean there, and on the desktop.
    let new = made_anew_on(&s, 0, "notes", now);
    assert!(
        !is_not_clean(&s[0].conn, &new.id).unwrap(),
        "made anew here"
    );
    follows(&mut s, 0, 1, now);
    assert_eq!(row(&s, 1, &new).state, State::Held);
    assert!(!is_not_clean(&s[1].conn, &new.id).unwrap(), "one reset");
    assert!(
        !is_not_clean(&s[1].conn, &channel.id).unwrap(),
        "moved from"
    );

    // The desktop makes it anew: clean there, and on the laptop.
    let newer = made_anew_on(&s, 1, "notes", now);
    assert!(!is_not_clean(&s[1].conn, &newer.id).unwrap());
    follows(&mut s, 1, 0, now);
    assert_eq!(row(&s, 0, &newer).state, State::Held);
    assert!(!is_not_clean(&s[0].conn, &newer.id).unwrap());
    assert!(writes_there(&s[0].conn, &s[0].identity, &row(&s, 0, &newer)).unwrap());
}

// ── The person's ruling of 2 November: made anew once, no exemptions ─

/// A channel moved to before a removal is not clean on a device that
/// first holds it after one (the short review of #277, its high): the
/// laptop makes "notes" anew before the removal, and the tablet holds the
/// new channel; the desktop removes the tablet, and nobody makes "notes"
/// anew. The laptop holds it not clean, and so does the phone, which
/// follows the lists for the first time after the removal.
#[test]
fn a_channel_moved_to_before_a_removal_is_not_clean_where_it_is_first_held() {
    let mut s = bob(4);
    let now = s.now + 10;
    holds(&s, 0, 9, "notes", now);
    let new = made_anew_on(&s, 0, "notes", now);
    follows(&mut s, 0, 2, now);
    assert_eq!(row(&s, 2, &new).state, State::Held, "the tablet holds it");

    s.change(1, &[0, 1, 3], &[2]);
    let now = s.now + 20;
    follows(&mut s, 1, 0, now);
    assert!(is_not_clean(&s[0].conn, &new.id).unwrap(), "rule 23");
    follows(&mut s, 0, 3, now);
    let phone = row(&s, 3, &new);
    assert_eq!(phone.state, State::Held);
    assert!(
        is_not_clean(&s[3].conn, &new.id).unwrap(),
        "moved, but before"
    );
    assert!(!writes_there(&s[3].conn, &s[3].identity, &phone).unwrap());
}

/// A channel taken again after a removal is not clean (the short review
/// of #277, its medium): the laptop holds "notes" when the desktop removes
/// the tablet, makes it anew and moves from it; someone else stays in the
/// old channel and shares it again, and the laptop's filing of it, as a
/// take files it, is its own. It is not clean, and nothing is sent there.
#[test]
fn a_channel_taken_again_after_a_removal_is_not_clean() {
    let mut s = bob(3);
    let now = s.now + 10;
    let old = holds(&s, 0, 9, "notes", now);
    s.change(1, &[0, 1], &[2]);
    follows(&mut s, 1, 0, now);
    let new = made_anew_on(&s, 0, "notes", now);
    assert!(!is_not_clean(&s[0].conn, &new.id).unwrap());
    assert_eq!(row(&s, 0, &old).state, State::Moved);

    let mut again = filing(9, "notes-again");
    again.came = Came::Taken(member(1).public_key());
    acts(&s, 0, Do::File(again), now + 1);
    let laptop = row(&s, 0, &old);
    assert_eq!(laptop.state, State::Held);
    assert!(is_not_clean(&s[0].conn, &old.id).unwrap(), "taken again");
    assert!(!writes_there(&s[0].conn, &s[0].identity, &laptop).unwrap());
}

/// A channel made anew by a device that had not heard of the removal is
/// not clean on the devices that follow it (the gap the first fix round of
/// #277 stated): the desktop removes the tablet and makes nothing anew;
/// the laptop, not knowing, makes "notes" anew under the change before,
/// which the tablet reads. The desktop held "notes" when it applied the
/// removal, so the channel made anew out of it is not clean there; nor on
/// the laptop, once it hears.
#[test]
fn a_channel_made_anew_by_a_device_that_had_not_heard_is_not_clean() {
    let mut s = bob(3);
    let now = s.now + 10;
    holds(&s, 0, 9, "notes", now);
    s.meet(&[0, 1, 2]);
    for n in 1..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
    }
    s.change(1, &[0, 1], &[2]);
    let new = made_anew_on(&s, 0, "notes", now);
    follows(&mut s, 0, 2, now);
    assert_eq!(row(&s, 2, &new).state, State::Held, "the tablet holds it");

    let now = s.now + 20;
    follows(&mut s, 1, 0, now);
    assert!(is_not_clean(&s[0].conn, &new.id).unwrap(), "rule 23");
    follows(&mut s, 0, 1, now);
    let desktop = row(&s, 1, &new);
    assert_eq!(desktop.state, State::Held);
    assert!(
        is_not_clean(&s[1].conn, &new.id).unwrap(),
        "made by one not knowing"
    );
    assert!(!writes_there(&s[1].conn, &s[1].identity, &desktop).unwrap());
}

/// A second channel made anew out of one this device moved from is not
/// clean, though the mark of the one moved from is gone: the desktop
/// removes the tablet and makes "notes" anew itself; the laptop, not
/// knowing, makes "notes" anew too, under the change before, which the
/// tablet reads. The desktop then holds the laptop's channel, and holds it
/// not clean.
#[test]
fn a_second_channel_made_anew_out_of_one_moved_from_is_not_clean() {
    let mut s = bob(3);
    let now = s.now + 10;
    let old = holds(&s, 0, 9, "notes", now);
    s.meet(&[0, 1, 2]);
    for n in 1..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
    }
    s.change(1, &[0, 1], &[2]);
    let desktops = made_anew_on(&s, 1, "notes", now);
    assert_eq!(row(&s, 1, &old).state, State::Moved);
    assert!(!is_not_clean(&s[1].conn, &desktops.id).unwrap());
    let laptops = made_anew_on(&s, 0, "notes", now);
    assert_ne!(laptops.id, desktops.id);

    let now = s.now + 20;
    follows(&mut s, 1, 0, now);
    follows(&mut s, 0, 1, now);
    let desktop = row(&s, 1, &laptops);
    assert_eq!(desktop.state, State::Held, "the desktop holds it");
    assert!(
        is_not_clean(&s[1].conn, &laptops.id).unwrap(),
        "made out of one moved from"
    );
    assert!(!writes_there(&s[1].conn, &s[1].identity, &desktop).unwrap());
}

/// One reset after a removal is clean on each device of the person
/// (decision 2026-12-19 (one reset), rules 1 and 2): the desktop removes
/// the tablet and makes "notes" anew at the removal, writing beside it the
/// entry `made/` that names change 2. The laptop and the phone hold the new
/// channel clean, with no reset of their own, and write there.
#[test]
fn one_reset_after_a_removal_is_clean_on_each_device_of_the_person() {
    let mut s = bob(4);
    let now = s.now + 10;
    let old = holds(&s, 0, 9, "notes", now);
    s.meet(&[0, 1, 2, 3]);
    for n in 1..4 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        assert_eq!(row(&s, n, &old).state, State::Held);
    }
    s.change(1, &[0, 1, 3], &[2]);
    let said = anew_at_removal(&s[1].conn, &s[1].identity, &relays(), now).unwrap();
    assert_eq!(said.len(), 1, "{said:?}");
    out(&s, 1, now);
    let new = filed_as(&s, 1, "notes");
    assert!(
        !is_not_clean(&s[1].conn, &new.id).unwrap(),
        "made at the removal"
    );
    assert_eq!(
        made_entries(&s, 1),
        [(
            crate::shared::made_name(&new.id),
            Value::Other(crate::shared::made_value(&followed(&s, 1)))
        )],
        "rule 1"
    );
    for n in [0, 3] {
        follows(&mut s, 1, n, now);
        let held = row(&s, n, &new);
        assert_eq!(held.state, State::Held, "device {n}");
        assert!(!is_not_clean(&s[n].conn, &new.id).unwrap(), "device {n}");
        assert!(
            writes_there(&s[n].conn, &s[n].identity, &held).unwrap(),
            "device {n}"
        );
    }
}

/// A recovery takes by the person's word the acts of the devices the
/// person named at the terminal alone, and seals without every key it
/// removes (the review of #277, high 2; decision 2026-10-24 (removal),
/// rules 6, 22 and 24): the laptop, said to be lost, files "review"; the
/// tablet, which another change removed, files "thief" after its removal.
/// The recovered machine holds "review", not clean and owed its making
/// anew, and nothing of the tablet's: its acts are passed over.
#[test]
fn a_recovery_takes_no_act_of_a_device_another_change_removed() {
    let mut s = bob(3);
    let now = s.now + 10;
    let review = holds(&s, 1, 7, "review", now);
    let thief = holds(&s, 2, 9, "thief", now);
    let personal = s[1].personal();
    let handed: Vec<CheckedEntry> = s[1].stored().into_iter().chain(s[2].stored()).collect();
    let lists = crate::lists::lists_in(&handed, &personal, &[s.key(1), s.key(2)]).unwrap();
    assert_eq!(lists.len(), 2);
    s.change(0, &[0], &[1, 2]);
    let now = s.now + 20;
    let conn = &s[0].conn;
    let shown = crate::recover::Shown {
        gone: vec![(s.key(1), "laptop".into())],
        removed_apart: vec![(s.key(2), "tablet".into())],
        ..Default::default()
    };
    in_one(conn, || {
        crate::recover::shared_recovered(conn, &s[0].identity, &lists, (&shown, &[]), now)
    })
    .unwrap();
    let filed: Vec<String> = sharing::filed(conn)
        .unwrap()
        .into_iter()
        .map(|filing| filing.name)
        .collect();
    assert_eq!(filed, ["review"], "the tablet's acts are passed over");
    assert!(st(kept::channel(conn, &thief.id)).unwrap().is_none());
    assert!(is_not_clean(conn, &review.id).unwrap(), "rule 24");
    assert!(
        st(rows::not_clean_of(conn, &review.id))
            .unwrap()
            .unwrap()
            .owed
    );
}

/// A device that does not follow a clear change works its lists out
/// again, closed or not yet closed (the review of #277, low 3; decision
/// 2026-10-24 (removal), rules 4 and 10): it writes no list, and the table
/// of shared channels still follows the lists it holds, as on a device
/// that is stopped. The laptop drops "review", and the desktop stores its
/// list; the desktop then knows the tablet, which its change lists, to be
/// removed, and works its lists out before it is closed (`NotClear`): it
/// holds "review" no more. Closed (`Stopped`), it does the same.
#[test]
fn a_device_on_a_change_not_clear_follows_the_lists_and_writes_none() {
    for closed in [false, true] {
        let mut s = bob(3);
        let now = s.now + 10;
        let channel = holds(&s, 0, 7, "review", now);
        s.meet(&[0, 1]);
        crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
        assert_eq!(row(&s, 1, &channel).state, State::Held);
        acts(&s, 0, Do::Drop(channel.id), now);
        s.pass(0, 1);
        assert_eq!(row(&s, 1, &channel).state, State::Held, "not yet followed");
        let conn = &s[1].conn;
        cordelia_storage::person::keep_removed(conn, &[s.key(2)], now).unwrap();
        assert!(!crate::person::follows_a_clear_change(conn).unwrap());
        if closed {
            cordelia_storage::person::set_state(conn, cordelia_storage::person::State::Fork)
                .unwrap();
        }
        let wrote = crate::lists::follow(conn, &s[1].identity, now).unwrap();
        assert!(!wrote, "it writes no list");
        out(&s, 1, now);
        assert_ne!(row(&s, 1, &channel).state, State::Held, "closed: {closed}");
    }
}

/// An act is stamped as taken no earlier than the newest time of taking
/// kept (the review of #277, low 2; decision 2026-10-24 (removal), rule 7,
/// as an arrival is): the desktop takes the laptop's act; its clock is then
/// stepped back an hour, and the act it makes then is kept as taken no
/// earlier than the laptop's.
#[test]
fn an_act_taken_on_a_clock_stepped_back_is_taken_no_earlier_than_the_last() {
    let mut s = bob(2);
    let now = s.now + 10;
    holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1]);
    crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
    let first = cordelia_storage::shared_lists::taken(&s[1].conn).unwrap();
    let newest = first
        .iter()
        .map(|(_, row)| row.taken.taken_at)
        .max()
        .unwrap();
    let back = newest - 3600;
    let done = crate::lists::act(
        &s[1].conn,
        &s[1].identity,
        Do::File(filing(8, "desk")),
        back,
    )
    .unwrap();
    let crate::lists::Done::Made(made) = done else {
        panic!("{done:?}")
    };
    let kept = cordelia_storage::shared_lists::taken(&s[1].conn).unwrap();
    let (_, own) = kept
        .iter()
        .find(|(taking, _)| *taking == made[0].taking())
        .unwrap();
    assert_eq!(own.taken.taken_at, newest, "not {back}");
}

// ── The review of #281 ───────────────────────────────────────────────

/// What `share` says of the channel named `name` on device `n` for Alice:
/// the word of its refusal, or "ok".
fn share_word(s: &Several, n: usize, name: &str, now: i64) -> &'static str {
    let alice = encode_public_key(&member(1).public_key()).unwrap();
    match sharing::share_plan(
        &s[n].conn,
        &s[n].identity,
        &relays(),
        name,
        &alice,
        None,
        now,
    ) {
        Ok(_) => "ok",
        Err(Failed::Refused(refusal)) => refusal.word,
        Err(Failed::Error(e)) => panic!("{e}"),
    }
}

/// `share` hands out no channel a removed key may read (the review of
/// #281, high 2; §5.5): after the laptop removes the tablet, the desktop
/// refuses to share "review" (`not_clean`), a share planned before the
/// removal and made after it is refused where it is written, and a share
/// made before the removal that waits to be sent is not sent. Once the
/// desktop makes the channel anew, the new one is shared.
#[test]
fn share_hands_out_no_channel_that_is_not_clean() {
    let mut s = bob(3);
    let now = s.now + 10;
    holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    // Before the removal, the desktop makes a share, and plans another.
    let alice = encode_public_key(&member(1).public_key()).unwrap();
    let (conn, identity) = (&s[1].conn, &s[1].identity);
    let to = sharing::share_plan(conn, identity, &relays(), "review", &alice, None, now).unwrap();
    sharing::make_share(conn, identity, &relays(), &to.what, false, now).unwrap();
    assert_eq!(
        sharing::shares_to_push(conn, identity, &AT).unwrap().len(),
        1
    );
    let carol = encode_public_key(&member(2).public_key()).unwrap();
    let later =
        sharing::share_plan(conn, identity, &relays(), "review", &carol, None, now).unwrap();

    s.change(0, &[0, 1], &[2]);
    s.pass(0, 1);
    let now = s.now + 20;
    let (conn, identity) = (&s[1].conn, &s[1].identity);
    assert_eq!(share_word(&s, 1, "review", now), "not_clean");
    assert_eq!(
        refusal_word(sharing::make_share(
            conn,
            identity,
            &relays(),
            &later.what,
            false,
            now
        )),
        "not_clean"
    );
    assert!(
        sharing::shares_to_push(conn, identity, &AT)
            .unwrap()
            .is_empty()
    );
    // Made anew here, the new channel is shared.
    made_anew_on(&s, 1, "review", now);
    assert_eq!(share_word(&s, 1, "review", now), "ok");
}

/// `share` hands out no channel paused by an offer (the review of #281,
/// high 2; §5.5): Alice makes "review" anew without Carol, sealed to Bob;
/// Bob's device refuses to share it (`paused`) until he stays.
#[test]
fn share_hands_out_no_channel_that_is_paused() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, carol) = (member(1), member(2));
    written_by(&s, 0, &channel, &[&alice, &carol], now);
    assert_eq!(share_word(&s, 0, "review", now), "ok");
    stores(
        &s,
        0,
        &offer_by(
            &alice,
            &channel,
            21,
            &[alice.public_key(), s.key(0)],
            now,
            2,
        ),
        now,
    );
    assert_eq!(share_word(&s, 0, "review", now), "paused");
    make_stay(&s[0].conn, &channel.id, "review").unwrap();
    assert_eq!(share_word(&s, 0, "review", now), "ok");
}

/// The signers of what device `n` shows in `channel` at `now`.
fn shown_signers(s: &Several, n: usize, channel: &Shared, now: i64) -> Vec<[u8; 32]> {
    crate::shared::shown(&s[n].conn, &s[n].identity, &channel.id, now)
        .unwrap()
        .into_iter()
        .map(|shown| shown.signer)
        .collect()
}

/// While an offer pauses a device, it shows nothing of the keys the offer
/// leaves out, and after a move nothing of those the offer moved to leaves
/// out (the review of #281, medium 1): Alice makes "review" anew without
/// Carol (a device Carol removed, say), sealed to Bob. Carol's messages,
/// before the offer and after it, are not shown on Bob's device; `shared
/// stay` brings them back. A later offer without Carol pauses it again,
/// and once Bob moves to it, the old channel shows nothing of Carol's.
#[test]
fn a_paused_device_shows_nothing_of_a_key_its_offer_leaves_out() {
    use crate::shared::tests::message;
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, carol) = (member(1), member(2));
    written_by(&s, 0, &channel, &[&alice, &carol], now);
    stores(&s, 0, &message(&carol, &channel, 1, "before", now), now);
    stores(&s, 0, &message(&alice, &channel, 1, "hello", now), now);
    let both = vec![alice.public_key(), carol.public_key()];
    let mut seen = shown_signers(&s, 0, &channel, now);
    seen.sort();
    let mut want = both.clone();
    want.sort();
    assert_eq!(seen, want);
    let without_carol = |seed: u8, rev: u64| {
        offer_by(
            &alice,
            &channel,
            seed,
            &[alice.public_key(), s.key(0)],
            now,
            rev,
        )
    };
    stores(&s, 0, &without_carol(21, 2), now);
    stores(
        &s,
        0,
        &message(&carol, &channel, 2, "after", now + 1),
        now + 1,
    );
    assert_eq!(
        shown_signers(&s, 0, &channel, now + 1),
        vec![alice.public_key()]
    );
    make_stay(&s[0].conn, &channel.id, "review").unwrap();
    let shown = shown_signers(&s, 0, &channel, now + 1);
    assert_eq!(
        shown
            .iter()
            .filter(|key| **key == carol.public_key())
            .count(),
        2
    );
    // A later offer of hers into another channel pauses it again; Bob moves
    // to that one.
    stores(&s, 0, &without_carol(22, 3), now + 2);
    assert_eq!(
        shown_signers(&s, 0, &channel, now + 2),
        vec![alice.public_key()]
    );
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    let to = channel_words(&new_card(22).channel_id().unwrap());
    let plan = move_plan(
        conn,
        identity,
        &relays(),
        "review",
        None,
        Some(&to),
        now + 2,
    );
    make_move(conn, identity, &plan.unwrap().what, now + 2).unwrap();
    assert_eq!(row(&s, 0, &channel).state, State::Moved);
    assert_eq!(
        shown_signers(&s, 0, &channel, now + 2),
        vec![alice.public_key()]
    );
}

/// A closed device's door takes nothing in a shared channel (the review of
/// #281, low 1; decision 2026-10-24 (removal), rule 10): the device keeps
/// a key as removed that holds its change's secret, and Alice's message is
/// refused as `Closed`, not stored.
#[test]
fn a_closed_device_takes_nothing_in_a_shared_channel() {
    use crate::shared::tests::{given, message};
    use crate::take::{NotTaken, Taken};
    let s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let alice = member(1);
    written_by(&s, 0, &channel, &[&alice], now);
    let conn = &s[0].conn;
    cordelia_storage::person::keep_removed(conn, &[s.key(2)], now).unwrap();
    assert!(!crate::person::follows_a_clear_change(conn).unwrap());
    assert_eq!(
        given(&s, 0, &message(&alice, &channel, 1, "hello", now), now),
        Taken::Refused(NotTaken::Closed)
    );
}

/// `shared move` checks again after its yes (the review of #281, low 3):
/// the desktop plans a move to Alice's offer before it has read the
/// laptop's removal of the tablet; it reads the removal before the yes,
/// and the move is refused `not_clean`.
#[test]
fn shared_move_checks_again_after_its_yes() {
    let mut s = bob(3);
    let (channel, alice) = removed_the_tablet(&mut s, 1);
    let now = s.now + 20;
    stores(
        &s,
        1,
        &offer_by(
            &alice,
            &channel,
            30,
            &[alice.public_key(), s.key(1)],
            now,
            2,
        ),
        now,
    );
    let plan = move_plan(
        &s[1].conn,
        &s[1].identity,
        &relays(),
        "review",
        None,
        None,
        now,
    )
    .unwrap();
    s.pass(0, 1);
    assert!(is_not_clean(&s[1].conn, &channel.id).unwrap());
    assert_eq!(
        refusal_word(make_move(&s[1].conn, &s[1].identity, &plan.what, now)),
        "not_clean"
    );
    assert_eq!(row(&s, 1, &channel).state, State::Held);
}

/// The status names no device for a channel first held after a removal
/// (issue #279, its first part): the laptop removes the tablet, holding no
/// shared channel; an hour on it files one, which is not clean, and the
/// status's `removed_device_holds` lists it with no `device` field.
#[test]
fn the_status_names_no_device_for_a_channel_first_held_after_a_removal() {
    let mut s = bob(3);
    s.meet(&[0, 1, 2]);
    s.change(0, &[0, 1], &[2]);
    let now = s.now + HOUR_SECS;
    let channel = holds(&s, 0, 9, "later", now);
    assert!(is_not_clean(&s[0].conn, &channel.id).unwrap());
    let own = relays();
    let said = crate::state::SharedSaid::default();
    let beside = crate::shared_status::Beside {
        own_relays: &own,
        connected: &[AT],
        said: &said,
    };
    let shared = crate::shared_status::status_of(&s[0].conn, &s[0].identity, &beside, now)
        .unwrap()
        .unwrap();
    let groups = shared["removed_device_holds"].as_array().unwrap();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0]["channels"], serde_json::json!(["later"]));
    assert!(groups[0].get("device").is_none(), "{groups:?}");
    assert_eq!(groups[0]["devices"], serde_json::json!([]), "{groups:?}");
}

const HOUR_SECS: i64 = 3600;

/// A paused device hides the keys every offer that pauses it leaves out,
/// not the first offer's alone (the review of #282, medium 2): Alice
/// removes her tablet and makes "review" anew without it; later Carol
/// removes hers and makes it anew without hers. Bob stays on neither:
/// what either tablet sends is shown on Bob's device no more.
#[test]
fn a_paused_device_hides_what_every_offer_that_pauses_it_leaves_out() {
    use crate::shared::tests::message;
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, carol) = (member(1), member(2));
    let (alice_tablet, carol_tablet) = (member(3), member(4));
    let all = [&alice, &carol, &alice_tablet, &carol_tablet];
    written_by(&s, 0, &channel, &all, now);
    for (n, key) in all.iter().enumerate() {
        stores(&s, 0, &message(key, &channel, 1, "before", now), now);
        assert_eq!(shown_signers(&s, 0, &channel, now).len(), n + 1);
    }
    let without = |maker: &NodeIdentity, left_out: &NodeIdentity, seed: u8, at: i64| {
        let keys: Vec<[u8; 32]> = all
            .iter()
            .map(|key| key.public_key())
            .filter(|key| *key != left_out.public_key())
            .chain([s.key(0)])
            .collect();
        offer_by(maker, &channel, seed, &keys, at, 2)
    };
    stores(&s, 0, &without(&alice, &alice_tablet, 21, now), now);
    stores(&s, 0, &without(&carol, &carol_tablet, 22, now + 1), now + 1);
    stores(
        &s,
        0,
        &message(&carol_tablet, &channel, 2, "after", now + 2),
        now + 2,
    );
    let mut seen = shown_signers(&s, 0, &channel, now + 2);
    seen.sort();
    let mut want = vec![alice.public_key(), carol.public_key()];
    want.sort();
    assert_eq!(seen, want);
}

mod reset_held;

// ── The review of #282 ───────────────────────────────────────────────

/// Device `n` shares "review" with `to` at `now`.
fn shares_review(s: &Several, n: usize, to: &NodeIdentity, now: i64) {
    let to = encode_public_key(&to.public_key()).unwrap();
    let (conn, identity) = (&s[n].conn, &s[n].identity);
    let plan = sharing::share_plan(conn, identity, &relays(), "review", &to, None, now).unwrap();
    sharing::make_share(conn, identity, &relays(), &plan.what, false, now).unwrap();
}

/// Device `n`'s pass writes over the shares it does not send, and then
/// sends only deletes: one for each share of `shares`.
fn writes_over_its_shares(s: &Several, n: usize, shares: usize, now: i64) {
    let (conn, identity) = (&s[n].conn, &s[n].identity);
    assert_eq!(
        sharing::drop_old_shares(conn, identity, now).unwrap(),
        shares
    );
    let pushed = sharing::shares_to_push(conn, identity, &AT).unwrap();
    assert_eq!(pushed.len(), shares);
    assert!(pushed.iter().all(|(_, _, entry)| entry.delete));
}

/// A share waiting when its channel becomes not clean is written over
/// with a delete, which is sent (the review of #282, low 2): the desktop
/// shares "review" with Alice, the laptop removes the tablet, and the
/// desktop's next pass deletes the share at its relays, though its two
/// hours have not ended, so a removed device's channel is not taken.
#[test]
fn a_share_waiting_at_a_removal_is_written_over() {
    let mut s = bob(3);
    let now = s.now + 10;
    holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    shares_review(&s, 1, &member(1), now);
    let (conn, identity) = (&s[1].conn, &s[1].identity);
    assert_eq!(sharing::drop_old_shares(conn, identity, now).unwrap(), 0);
    s.change(0, &[0, 1], &[2]);
    s.pass(0, 1);
    writes_over_its_shares(&s, 1, 1, s.now + 20);
}

/// A share waiting when an offer pauses its channel is written over with
/// a delete, which is sent (the review of #282, low 2): Bob shares
/// "review" with Dave; Alice makes it anew without Carol, sealed to Bob.
#[test]
fn a_share_waiting_at_a_pause_is_written_over() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, carol) = (member(1), member(2));
    written_by(&s, 0, &channel, &[&alice, &carol], now);
    shares_review(&s, 0, &member(3), now);
    let without_carol = &[alice.public_key(), s.key(0)];
    stores(
        &s,
        0,
        &offer_by(&alice, &channel, 21, without_carol, now, 2),
        now,
    );
    writes_over_its_shares(&s, 0, 1, now);
}

/// **An offer made past the bound is no offer, and stops nothing** (the
/// read of #281 for the shared gate, high): Carol's offer says it was made
/// at u64::MAX. Before, the door stored it as a negative time, which the
/// store's check refused: the take failed, the shared pass stopped at that
/// relay before its pushes, and every later pass failed there the same
/// way. Now the reader refuses it as no anew record: the entry is stored
/// and counted, nothing is kept of it as an offer, and the door takes what
/// follows.
#[test]
fn an_offer_made_past_the_bound_is_no_offer_and_stops_nothing() {
    use crate::shared::tests::{given, message};
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let carol = member(2);
    stores(&s, 0, &anew(&carol, &channel, 1), now);
    let mut value = Anew::Offer(
        Offer::make(
            9,
            &channel.id,
            &new_card(20),
            &[carol.public_key()],
            &crate::several::kem_for(&[carol.public_key()]),
        )
        .unwrap(),
    )
    .to_value()
    .unwrap();
    value[1..9].copy_from_slice(&u64::MAX.to_be_bytes());
    let late = anew_of(&carol, &channel, 2, value);
    let taken = given(&s, 0, &late, now);
    assert!(
        matches!(
            taken,
            crate::take::Taken::Shared {
                stored: cordelia_storage::entries::Outcome::Stored,
                read: Some(Read::NotAMessage(_)),
            }
        ),
        "{taken:?}"
    );
    assert!(
        st(rows::offers_in(&s[0].conn, &channel.id))
            .unwrap()
            .is_empty()
    );
    let after = message(&carol, &channel, 1, "after", now);
    assert!(stores(&s, 0, &after, now).is_some());
}

/// **A share picked before a removal is not pushed after it** (the read of
/// #281 for the shared gate, medium): the desktop's pass picks its share of
/// "review" for Alice to push; before the push, another relay's turn
/// applies the laptop's removal of the tablet. The check the push makes
/// under the lock, and again once its stream is open, now refuses the
/// share; the delete written over it is still pushed.
#[test]
fn a_share_picked_before_a_removal_is_not_pushed_after_it() {
    let mut s = bob(3);
    let now = s.now + 10;
    holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    let alice = member(1).public_key();
    shares_review(&s, 1, &member(1), now);
    let picked = sharing::shares_to_push(&s[1].conn, &s[1].identity, &AT).unwrap();
    let [(key, channel, share)] = &picked[..] else {
        panic!("{picked:?}");
    };
    assert_eq!(*key, alice);
    assert!(!share.delete);
    let may = |s: &Several, entry: &CheckedEntry| {
        sharing::may_push_share(&s[1].conn, &s[1].identity, key, channel, entry).unwrap()
    };
    assert!(may(&s, share));
    // Not for another channel than the one it hands.
    let elsewhere = [9; 32];
    assert!(!sharing::may_push_share(&s[1].conn, &s[1].identity, key, &elsewhere, share).unwrap());

    s.change(0, &[0, 1], &[2]);
    s.pass(0, 1);
    assert!(is_not_clean(&s[1].conn, channel).unwrap());
    assert!(!may(&s, share));
    // The delete over it, at the next pass, is pushed.
    writes_over_its_shares(&s, 1, 1, s.now + 20);
    let pushed = sharing::shares_to_push(&s[1].conn, &s[1].identity, &AT).unwrap();
    let [(_, _, delete)] = &pushed[..] else {
        panic!("{pushed:?}");
    };
    assert!(may(&s, delete));
}

/// **A shared push picked before a removal is not sent after it** (the
/// read of #281 for the shared gate, low 2): the desktop's pass picks what
/// waits of its own in "review"; before the push's stream is open, another
/// relay's turn applies the laptop's removal of the tablet. The check made
/// once the stream is open (`still_sends`) now refuses the batch.
#[test]
fn a_shared_push_picked_before_a_removal_is_not_sent_after_it() {
    use crate::shared_pass::{still_sends, to_send, usable};
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    let most = crate::at_relays::Most {
        entries: 100,
        bytes: 1 << 20,
    };
    let (conn, identity) = (&s[1].conn, &s[1].identity);
    let here = usable(conn, &channel.id, &AT).unwrap().unwrap();
    crate::take::take(conn, identity, &anew(identity, &channel, 1), now).unwrap();
    let batch = to_send(conn, identity, &here, &AT, most).unwrap();
    assert!(!batch.is_empty());
    assert!(still_sends(conn, identity, &channel.id, &AT, &batch).unwrap());
    s.change(0, &[0, 1], &[2]);
    s.pass(0, 1);
    let (conn, identity) = (&s[1].conn, &s[1].identity);
    assert!(is_not_clean(conn, &channel.id).unwrap());
    assert!(!still_sends(conn, identity, &channel.id, &AT, &batch).unwrap());
    assert!(
        to_send(conn, identity, &here, &AT, most)
            .unwrap()
            .is_empty()
    );
}

// ── The new channel line (decision 2026-11-06 (joining), rule 5) ─────

/// The relay of the channels of these tests whose new channel line is
/// printed: a key that can be used, as a relay's is, since a line names
/// only such a key. [`AT`] is not one, so its channels print no line.
pub(crate) fn line_at() -> [u8; 32] {
    NodeIdentity::from_seed([0x52; 32]).unwrap().public_key()
}

pub(crate) fn line_relays() -> Vec<OwnRelay> {
    vec![OwnRelay {
        name: "relay.example.org:9474".into(),
        key: line_at(),
    }]
}

/// The card made from `seed`, at [`line_at`].
pub(crate) fn card_at_line_at(seed: u8) -> Card {
    let mut bytes = vec![seed; 32];
    bytes.extend_from_slice(&Relays::new(&[line_at()]).unwrap().to_bytes());
    Card::from_bytes(&bytes).unwrap()
}

/// The channel of the card made from `seed`, at [`line_at`].
pub(crate) fn at_line_at(seed: u8) -> Shared {
    let card = card_at_line_at(seed);
    Shared {
        secret: card.secret().unwrap(),
        id: card.channel_id().unwrap(),
    }
}

/// `key` with its top bit flipped: another key to Ed25519, the same to
/// X25519.
fn twin(key: [u8; 32]) -> [u8; 32] {
    let mut twin = key;
    twin[31] ^= 0x80;
    twin
}

/// Device `n` files the channel of the card made from `seed`, at
/// [`line_at`], as `name`.
pub(crate) fn holds_at_line_at(s: &Several, n: usize, seed: u8, name: &str, now: i64) -> Shared {
    let channel = at_line_at(seed);
    let filing = Filing {
        channel: channel.id,
        card: card_at_line_at(seed),
        name: name.into(),
        came: Came::Made,
    };
    acts(s, n, Do::File(filing), now);
    channel
}

/// Device `n` follows `repository`, whose list read at `at` has the
/// channel line of `channel` with `without`, and a line for each of
/// `devices`, and whose yes named no channel.
pub(crate) fn follows_a_list_with_no_yes(
    s: &Several,
    n: usize,
    repository: &str,
    channel: &[u8; 32],
    without: &[[u8; 32]],
    devices: &[[u8; 32]],
    at: i64,
) {
    let mut list = ChannelLine {
        channel: *channel,
        relays: vec![line_at()],
        without: without.to_vec(),
    }
    .to_line()
    .unwrap();
    list.push('\n');
    for (k, key) in devices.iter().enumerate() {
        list.push_str(&format!("{}   d{k}\n", encode_public_key(key).unwrap()));
    }
    let conn = &s[n].conn;
    follows::follow(conn, repository, "origin", "/home/bob/Work/project", at).unwrap();
    let read = follows::LastRead {
        commit: "c".repeat(40),
        at,
        from_clone: true,
    };
    follows::read_done(conn, repository, &read, list.as_bytes(), None).unwrap();
}

/// [`follows_a_list_with_no_yes`], where the yes named `channel`, or the
/// channel that the person moved from to it since.
pub(crate) fn follows_a_list(
    s: &Several,
    n: usize,
    repository: &str,
    channel: &[u8; 32],
    without: &[[u8; 32]],
    devices: &[[u8; 32]],
    at: i64,
) {
    follows_a_list_with_no_yes(s, n, repository, channel, without, devices, at);
    let conn = &s[n].conn;
    let own = sharing::filed(conn)
        .unwrap()
        .into_iter()
        .map(|filing| filing.channel)
        .find(|filed| {
            let back = crate::following::back_along_moves(conn, filed).unwrap();
            back.contains(channel)
        })
        .unwrap_or(*channel);
    follows::set_channel(conn, repository, &own).unwrap();
}

/// Device `n` makes the channel `name` anew with `shared anew`, keeping the
/// keys of `keep` and leaving out every other key it is asked about.
/// Returns what it said, and the keys it left out in the order asked.
pub(crate) fn anew_keeping(
    s: &Several,
    n: usize,
    name: &str,
    keep: &[[u8; 32]],
    now: i64,
) -> (Vec<String>, Vec<[u8; 32]>) {
    let (conn, identity) = (&s[n].conn, &s[n].identity);
    let as_typed = |keys: &[[u8; 32]]| -> Vec<String> {
        keys.iter()
            .map(|key| encode_public_key(key).unwrap())
            .collect()
    };
    let (listing, _) =
        anew_plan(conn, identity, &line_relays(), name, None, &[], None, now).unwrap();
    let listed = as_typed(&listing.asked);
    let typed = as_typed(keep);
    let (listing, plan) = anew_plan(
        conn,
        identity,
        &line_relays(),
        name,
        None,
        &[],
        Some((&typed, &listed)),
        now,
    )
    .unwrap();
    let said = make_anew(conn, identity, &line_relays(), &plan.unwrap().what, now).unwrap();
    out(s, n, now);
    let left = listing
        .asked
        .into_iter()
        .filter(|key| !keep.contains(key))
        .collect();
    (said, left)
}

/// The new channel line said in `said`: the line after [`PUT_THE_LINE`],
/// read as a list reads it.
pub(crate) fn line_in(said: &[String]) -> (String, ChannelLine) {
    let at = said
        .iter()
        .position(|line| line == PUT_THE_LINE)
        .unwrap_or_else(|| panic!("no new channel line in {said:?}"));
    let line = said[at + 1].clone();
    let read = crate::members::read(line.as_bytes()).unwrap();
    assert!(read.devices.is_empty(), "{line}");
    (line, read.channel.unwrap())
}

/// What device `n` kept of its making anew of `channel`.
pub(crate) fn kept_of(s: &Several, n: usize, channel: &Shared) -> follows::MadeLine {
    follows::made_lines(&s[n].conn)
        .unwrap()
        .into_iter()
        .find(|made| made.channel == channel.id)
        .unwrap()
}

/// `shared anew` on a channel a follow's list names (rule 5): its line
/// names after `without` the keys it left out that the list names, Carol's
/// and not Dave's, which the list does not name; and carries over the
/// current line's `without` keys that the list still names, Erin's,
/// whose line is still there, and not Frank's, whose line went. Alice
/// stays and is named nowhere. The line is printed after the line that
/// says where to put it, reads back as the same channel line, and is kept
/// with every key left out.
#[test]
fn shared_anew_names_the_listed_keys_it_left_out_and_carries_the_current_ones() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds_at_line_at(&s, 0, 7, "review", now);
    let (alice, carol, dave) = (member(1), member(2), member(3));
    let (erin, frank) = (member(4).public_key(), member(5).public_key());
    written_by(&s, 0, &channel, &[&alice, &carol, &dave], now);
    let listed = [s.key(0), alice.public_key(), carol.public_key(), erin];
    follows_a_list(
        &s,
        0,
        "example.org/team/project",
        &channel.id,
        &[erin, frank],
        &listed,
        now,
    );
    // Another follow's list, of another channel, changes nothing here.
    let other = Shared::of(9).id;
    let dave_key = dave.public_key();
    follows_a_list(
        &s,
        0,
        "example.org/team/other",
        &other,
        &[dave_key],
        &[dave_key],
        now,
    );

    let (said, left) = anew_keeping(&s, 0, "review", &[alice.public_key()], now);
    let new = filed_as(&s, 0, "review");
    let (line, read) = line_in(&said);
    assert!(said[0].starts_with("Reset \"review\"."), "{said:?}");
    assert_eq!(said[1], PUT_THE_LINE);
    assert_eq!(
        read,
        ChannelLine {
            channel: new.id,
            relays: vec![line_at()],
            without: sorted(&[erin, carol.public_key()]),
        }
    );
    assert_eq!(read.to_line().unwrap(), line);
    // Kept, with every key it left out.
    let kept = kept_of(&s, 0, &channel);
    assert_eq!(kept.new_channel, new.id);
    assert_eq!(kept.line.as_deref(), Some(line.as_str()));
    assert_eq!(kept.left_out, left);
    let mut out = left.clone();
    out.sort();
    let mut expected = vec![carol.public_key(), dave_key];
    expected.sort();
    assert_eq!(out, expected);
}

/// `shared anew` on a channel no follow's list names (rule 5): its line
/// names every key it left out, as listed, and nothing else: a follow of
/// another repository, whose list names another channel, neither cuts it
/// nor adds to it.
#[test]
fn shared_anew_where_no_list_names_the_channel_names_every_key_left_out() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds_at_line_at(&s, 0, 7, "review", now);
    let (alice, carol, dave) = (member(1), member(2), member(3));
    written_by(&s, 0, &channel, &[&alice, &carol, &dave], now);
    let other = Shared::of(9).id;
    let erin = member(4).public_key();
    follows_a_list(
        &s,
        0,
        "example.org/team/other",
        &other,
        &[erin],
        &[erin, alice.public_key()],
        now,
    );

    let (said, left) = anew_keeping(&s, 0, "review", &[alice.public_key()], now);
    let (line, read) = line_in(&said);
    assert_eq!(left.len(), 2);
    assert_eq!(read.without, sorted(&left), "{line}");
    assert_eq!(read.channel, filed_as(&s, 0, "review").id);
    assert_eq!(
        kept_of(&s, 0, &channel).line.as_deref(),
        Some(line.as_str())
    );
}

/// A twin counts as its key (rule 5): the current line names Carol's twin
/// after `without`, and `shared anew` leaves Carol out again, so the new
/// line names her once, by the key left out now; it names Alice's twin, and
/// Alice stays, so the new line does not name her at all.
#[test]
fn a_twin_is_named_once() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds_at_line_at(&s, 0, 7, "review", now);
    let (alice, carol) = (member(1), member(2));
    written_by(&s, 0, &channel, &[&alice, &carol], now);
    let (alice_key, carol_key) = (alice.public_key(), carol.public_key());
    let without = [twin(carol_key), twin(alice_key)];
    let listed = [s.key(0), alice_key, carol_key];
    follows_a_list(
        &s,
        0,
        "example.org/team/project",
        &channel.id,
        &without,
        &listed,
        now,
    );

    let (said, left) = anew_keeping(&s, 0, "review", &[alice_key], now);
    assert_eq!(left, [carol_key]);
    let (line, read) = line_in(&said);
    assert_eq!(read.without, [carol_key], "{line}");
    assert_eq!(kept_of(&s, 0, &channel).left_out, [carol_key]);
}

/// A key and its twin left out are one key, kept and named once (rule 5):
/// Bob's laptop moves by Alice's offer, which seals to Carol and to her
/// twin, neither of which has moved yet; `shared anew` there asks about
/// both, and leaves both out.
#[test]
fn a_key_and_its_twin_left_out_are_kept_once() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds_at_line_at(&s, 0, 7, "review", now);
    let (alice, carol) = (member(1), member(2).public_key());
    written_by(&s, 0, &channel, &[&alice], now);
    let card = card_at_line_at(21);
    let sealed_to = [alice.public_key(), s.key(0), carol, twin(carol)];
    let offer = Offer::make(
        now as u64,
        &channel.id,
        &card,
        &sealed_to,
        &crate::several::kem_for(&sealed_to),
    )
    .unwrap();
    let value = Anew::Offer(offer).to_value().unwrap();
    stores(&s, 0, &anew_of(&alice, &channel, 2, value), now);
    {
        let (conn, identity) = (&s[0].conn, &s[0].identity);
        let plan = move_plan(conn, identity, &line_relays(), "review", None, None, now).unwrap();
        make_move(conn, identity, &plan.what, now).unwrap();
    }
    let new = Shared {
        secret: card.secret().unwrap(),
        id: card.channel_id().unwrap(),
    };
    stores(&s, 0, &anew(&alice, &new, 1), now);

    let (said, left) = anew_keeping(&s, 0, "review", &[alice.public_key()], now);
    let both = sorted(&[carol, twin(carol)]);
    assert_eq!(left, both, "both are asked about");
    let (line, read) = line_in(&said);
    assert_eq!(read.without, both[..1], "{line}");
    assert_eq!(kept_of(&s, 0, &new).left_out, both[..1]);
}

/// A removal's making anew names the removed device after `without` (rule
/// 5), whether or not it wrote in the channel, as it held every seed of the
/// person's; and whatever the list says, so that a line that later lists
/// it again does not let it in. The tablet wrote in `review` and not in
/// `design`; Bob's laptop follows a list naming `review` that still lists
/// the tablet, and one naming `notes` that does not; no list names
/// `design`. The removal says each line, after the line it says of each
/// channel, and the end of the removal says the same, from what was kept.
#[test]
fn a_removal_names_the_device_it_removed_after_without() {
    let mut s = bob(3);
    let now = s.now + 10;
    let review = holds_at_line_at(&s, 0, 7, "review", now);
    let design = holds_at_line_at(&s, 0, 8, "design", now);
    let notes = holds_at_line_at(&s, 0, 9, "notes", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    let alice = member(1);
    for channel in [&review, &design, &notes] {
        written_by(&s, 0, channel, &[&alice], now);
    }
    let tablet = crate::several::identity_of(2).public_key();
    stores(
        &s,
        0,
        &anew(&crate::several::identity_of(2), &review, 1),
        now,
    );
    let mut listed = vec![s.key(0), s.key(1), alice.public_key()];
    follows_a_list(
        &s,
        0,
        "example.org/team/notes",
        &notes.id,
        &[],
        &listed,
        now,
    );
    listed.push(tablet);
    follows_a_list(
        &s,
        0,
        "example.org/team/project",
        &review.id,
        &[],
        &listed,
        now,
    );

    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    let conn = &s[0].conn;
    let said = anew_at_removal(conn, &s[0].identity, &line_relays(), now).unwrap();
    for (channel, name, named) in [
        (&review, "review", vec![tablet]),
        (&design, "design", vec![tablet]),
        (&notes, "notes", vec![tablet]),
    ] {
        let at = said
            .iter()
            .position(|line| line.starts_with(&format!("\"{name}\" is reset")))
            .unwrap_or_else(|| panic!("{said:?}"));
        assert_eq!(said[at + 1], PUT_THE_LINE, "{said:?}");
        let (line, read) = line_in(&said[at..]);
        assert_eq!(read.without, named, "{name}: {line}");
        assert_eq!(read.channel, filed_as(&s, 0, name).id);
        let kept = kept_of(&s, 0, channel);
        assert_eq!(kept.line.as_deref(), Some(line.as_str()));
        assert_eq!(kept.left_out, named);
    }
    // The end of the removal says where each line goes: in the list of the
    // repository that this device follows, by its name, or in one that names
    // the channel. Who reads the keys in a line is said once.
    let at_the_end = made_at_the_last_removal(conn, &s.key(0), Some(0), &[]).unwrap();
    let of = |repository: &str| {
        format!(
            "Put this in place of its channel line in .cordelia/members of {repository}, in a pull \
             request:"
        )
    };
    for put in [
        of("example.org/team/project"),
        of("example.org/team/notes"),
        "If the list of a repository names \"design\", put this in place of its channel line, in a \
         pull request:"
            .to_string(),
    ] {
        assert_eq!(
            at_the_end.iter().filter(|line| **line == put).count(),
            1,
            "{at_the_end:?}"
        );
    }
    let read_by = at_the_end.iter().filter(|line| *line == LINE_IS_READ);
    assert_eq!(read_by.count(), 1, "{at_the_end:?}");
    let (mut at_the_end, mut said) = (but_where_to_put_it(at_the_end), but_where_to_put_it(said));
    at_the_end.sort();
    said.sort();
    assert_eq!(at_the_end, said);
}

/// Who stays at a removal is not decided by a list whose yes did not name
/// the channel (decision 2026-11-06 (joining), rule 2.8; decision
/// 2026-10-24, rule 24). A list this device follows names `review`, shared
/// by hand, and Carol's key, but no yes there named `review`: the removal's
/// reset keeps Alice, whom Bob labelled, and not Carol.
#[test]
fn a_removal_keeps_no_key_of_a_list_whose_yes_did_not_name_the_channel() {
    let mut s = bob(3);
    let now = s.now + 10;
    let review = holds_at_line_at(&s, 0, 7, "review", now);
    labels(&s, 0, &member(1).public_key(), Some("alice"), now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    let (alice, carol) = (member(1), member(2).public_key());
    written_by(&s, 0, &review, &[&alice, &member(2)], now);
    follows_a_list_with_no_yes(
        &s,
        0,
        "example.org/team/other",
        &review.id,
        &[],
        &[s.key(0), s.key(1), carol],
        now,
    );

    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    let conn = &s[0].conn;
    anew_at_removal(conn, &s[0].identity, &line_relays(), now).unwrap();
    let offer = st(rows::offer_from(conn, &review.id, &s.key(0)))
        .unwrap()
        .unwrap();
    let mut kept = offer.sealed_to.clone();
    kept.sort();
    let mut expected = vec![s.key(0), s.key(1), alice.public_key()];
    expected.sort();
    assert_eq!(kept, expected);
}

/// Who stays at a removal, and what a list hands over, never come from what
/// the removed device wrote (decision 2026-10-24, rule 24; decision
/// 2026-11-06 (joining), rule 2.8). Bob shares `review` by hand, with Alice
/// labelled, and follows a list, with Mallory on it, whose own channel is
/// `team/project`. An hour before he removes his tablet, it files `review`
/// again, as one moved to from `team/project`. The laptop held `review`
/// before that, so the list has nothing to do with it, though the list
/// names it before the removal, and though Bob renames it, which files it
/// again by a device that counts. The removal's reset keeps Alice, and not
/// Mallory. A list that names the new channel counts for nothing.
#[test]
fn a_filing_of_a_device_removed_later_ties_no_channel_to_a_list() {
    use crate::members_read::Done;
    use crate::members_read::tests::{READ, REPOSITORY, commit, follows_at, list_of, reads};
    let needs_a_yes = |done: Done| matches!(done, Done::NotRead(not) if not.word == "yes_needed");
    for (named_before, renamed) in [(false, false), (true, false), (false, true)] {
        let mut s = bob(3);
        let now = s.now + 10;
        let review = holds_at_line_at(&s, 0, 7, "review", now);
        let team = holds_at_line_at(&s, 0, 8, "team/project", now);
        let (alice, mallory) = (member(1), member(2).public_key());
        labels(&s, 0, &alice.public_key(), Some("alice"), now);
        s.meet(&[0, 1, 2]);
        for n in 0..3 {
            crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
            out(&s, n, now);
        }
        written_by(&s, 0, &review, &[&alice], now);
        let devices = [
            (s.key(0), "bob-laptop"),
            (mallory, "mallory"),
            (member(3).public_key(), "dave"),
        ];
        let list = |channel: &[u8; 32]| list_of(Some((channel, &[])), &devices);
        follows_at(&s, &list(&team.id), &commit('a'), now);

        let mut name = "review";
        let as_moved = |name: &str| Filing {
            channel: review.id,
            card: card_at_line_at(7),
            name: name.into(),
            came: Came::Moved(team.id),
        };
        acts(&s, 2, Do::File(as_moved(name)), now + 60);
        s.pass(2, 0);
        crate::lists::follow(&s[0].conn, &s[0].identity, now + 60).unwrap();
        let in_force = sharing::filed(&s[0].conn).unwrap();
        assert!(in_force.contains(&as_moved(name)), "{in_force:?}");
        if named_before {
            let read = reads(&s, &list(&review.id), &commit('b'), now + 70);
            assert!(needs_a_yes(read));
        }
        if renamed {
            name = "chat";
            acts(&s, 0, Do::File(as_moved(name)), now + 80);
        }

        s.now += 3_600;
        s.change(0, &[0, 1], &[2]);
        let now = s.now + 20;
        let conn = &s[0].conn;
        anew_at_removal(conn, &s[0].identity, &line_relays(), now).unwrap();
        let kept = |channel: &Shared| {
            let offer = st(rows::offer_from(conn, &channel.id, &s.key(0))).unwrap();
            offer.unwrap().sealed_to
        };
        assert!(kept(&review).contains(&alice.public_key()));
        assert!(
            !kept(&review).contains(&mallory),
            "{named_before} {renamed}"
        );
        assert!(kept(&team).contains(&mallory), "her list's own channel");
        let own = follows::follow_of(conn, REPOSITORY).unwrap().unwrap();
        assert_eq!(own.channel, Some(filed_as(&s, 0, "team/project").id));

        let new = filed_as(&s, 0, name);
        assert_ne!(new.id, review.id);
        let read = reads(&s, &list(&new.id), &commit('c'), now + READ);
        assert!(needs_a_yes(read));
        let shares = follows::shares_by_node(conn).unwrap();
        assert!(shares.iter().all(|share| share.channel != new.id));
    }
}

/// A channel that a device moved the person to is no list's once that
/// device counts no more (decision 2026-11-06 (joining), rule 2.8; decision
/// 2026-10-24, rule 24). Bob shares `review` by hand, with Alice labelled,
/// and follows a list, with Mallory on it, whose own channel is
/// `team/project`. His tablet drops both, and files a new channel as
/// `review`, moved to from `team/project`: every device first hears of that
/// one so. An hour later he removes the tablet. The removal's reset keeps
/// Alice, and not Mallory, though it was another of his devices that reset
/// the channel in between. Where that list names the new channel, it counts
/// for nothing, and says why in amber. Bob's laptop makes the removal, or
/// his desktop does. So it is too where a fourth device moved him, and the
/// removal of the tablet neither removes that one nor lists it.
#[test]
fn a_channel_that_a_device_removed_later_moved_you_to_follows_no_list() {
    use crate::members_read::Done;
    use crate::members_read::tests::{READ, REPOSITORY, commit, follows_at, list_of, reads};
    for (removes, reset_between, mover) in
        [(0, false, 2), (1, false, 2), (0, true, 2), (0, true, 3)]
    {
        let mut s = bob(4);
        let now = s.now + 10;
        let review = holds_at_line_at(&s, 0, 7, "review", now);
        let team = holds_at_line_at(&s, 0, 8, "team/project", now);
        let (alice, mallory) = (member(1), member(2).public_key());
        labels(&s, 0, &alice.public_key(), Some("alice"), now);
        s.meet(&[0, 1, 2, 3]);
        for n in 0..4 {
            crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
            out(&s, n, now);
        }
        let devices = [(s.key(0), "bob-laptop"), (mallory, "mallory")];
        let list = |channel: &[u8; 32]| list_of(Some((channel, &[])), &devices);
        follows_at(&s, &list(&team.id), &commit('a'), now);

        acts(&s, mover, Do::Drop(review.id), now + 60);
        let to = Filing {
            channel: at_line_at(9).id,
            card: card_at_line_at(9),
            name: "review".into(),
            came: Came::Moved(team.id),
        };
        acts(&s, mover, Do::Move { from: team.id, to }, now + 61);
        for n in 0..2 {
            s.pass(mover, n);
            crate::lists::follow(&s[n].conn, &s[n].identity, now + 62).unwrap();
            written_by(&s, n, &at_line_at(9), &[&alice], now + 63);
        }
        let own = |s: &Several| follows::follow_of(&s[0].conn, REPOSITORY).unwrap().unwrap();
        assert_eq!(own(&s).channel, Some(at_line_at(9).id));
        assert_eq!(own(&s).moved_by, [s.key(mover)]);
        if reset_between {
            anew_keeping(&s, 0, "review", &[alice.public_key()], now + 64);
            written_by(&s, 0, &filed_as(&s, 0, "review"), &[&alice], now + 65);
            assert_eq!(own(&s).moved_by, [s.key(mover), s.key(0)]);
            s.pass(0, 1);
            crate::lists::follow(&s[1].conn, &s[1].identity, now + 66).unwrap();
        }
        let before = filed_as(&s, removes, "review");
        let line = crate::following::ties_a_removal_ends(&s[0].conn).unwrap();
        assert_eq!(line[0].0, s.key(mover));
        assert_eq!(
            line[0].1,
            format!(
                "The removed device had moved you to \"review\". So the list of {REPOSITORY} does \
                 not decide who stays there. To share it with that list again, first put the new \
                 channel line in the list. Then run cordelia subscribe in your clone at \
                 /home/bob/Work/project."
            )
        );

        s.now += 3_600;
        s.change(removes, &[0, 1], &[2]);
        let now = s.now + 20;
        let (conn, identity) = (&s[removes].conn, &s[removes].identity);
        anew_at_removal(conn, identity, &line_relays(), now).unwrap();
        let offer = st(rows::offer_from(conn, &before.id, &s.key(removes))).unwrap();
        let kept = offer.unwrap().sealed_to;
        assert!(kept.contains(&alice.public_key()));
        assert!(
            !kept.contains(&mallory),
            "{removes} {reset_between} {mover}"
        );
        if removes == 1 {
            s.pass(1, 0);
            crate::lists::follow(&s[0].conn, &s[0].identity, now).unwrap();
        }
        assert_eq!(own(&s).channel, None, "{removes} {reset_between} {mover}");

        let new = filed_as(&s, 0, "review");
        assert_ne!(new.id, before.id);
        let why = "Your yes here ended, because a device that is no longer yours had moved your \
                   devices to another channel since.";
        for (channel, word) in [(&before, "names_moved"), (&new, "yes_needed")] {
            let read = reads(&s, &list(&channel.id), &commit('c'), now + READ);
            match read {
                Done::NotRead(not) => {
                    assert_eq!(not.word, word);
                    assert!(not.why.contains(why), "{}", not.why);
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(follows::shares_by_node(&s[0].conn).unwrap().is_empty());
    }
}

/// A person who replaces a device that reset a list's channel keeps the
/// devices of that list by a yes before the removal (decision 2026-11-06
/// (joining), rule 2.8), as the removal says where the list names the
/// channel now. Without that yes the removal's reset keeps neither Alice nor
/// Dave, whom no device of Bob's labelled.
#[test]
fn a_yes_before_the_removal_keeps_the_devices_of_the_list() {
    use crate::members_read::tests::{REPOSITORY, commit, follows_at, list_of};
    for yes_first in [false, true] {
        let mut s = bob(2);
        let now = s.now + 10;
        let old = holds_at_line_at(&s, 0, 7, "team/project", now);
        s.meet(&[0, 1]);
        crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
        let (alice, dave) = (member(1), member(2));
        let devices = [
            (s.key(0), "bob-laptop"),
            (alice.public_key(), "alice"),
            (dave.public_key(), "dave"),
        ];
        let list = |channel: &[u8; 32]| list_of(Some((channel, &[])), &devices);
        follows_at(&s, &list(&old.id), &commit('a'), now);
        anew_keeping(&s, 1, "team/project", &[], now + 1);
        s.pass(1, 0);
        crate::lists::follow(&s[0].conn, &s[0].identity, now + 2).unwrap();
        let new = filed_as(&s, 0, "team/project");
        written_by(&s, 0, &new, &[&alice, &dave], now + 3);
        let conn = &s[0].conn;
        let read = follows::LastRead {
            commit: commit('b'),
            at: now + 4,
            from_clone: true,
        };
        follows::read_done(conn, REPOSITORY, &read, list(&new.id).as_bytes(), None).unwrap();
        let ends = || crate::following::ties_a_removal_ends(&s[0].conn).unwrap();
        assert_eq!(
            ends(),
            [(
                s.key(1),
                format!(
                    "The removed device had moved you to \"team/project\". So the list of \
                     {REPOSITORY} does not decide who stays there. To keep the devices of that \
                     list, stop. Run cordelia subscribe in your clone at /home/bob/Work/project, \
                     then run this again."
                )
            )]
        );
        if yes_first {
            follows_at(&s, &list(&new.id), &commit('b'), now + 5);
            assert!(ends().is_empty());
        }
        s.now += 3_600;
        s.change(0, &[0], &[1]);
        let (conn, identity) = (&s[0].conn, &s[0].identity);
        anew_at_removal(conn, identity, &line_relays(), s.now + 20).unwrap();
        let offer = st(rows::offer_from(conn, &new.id, &s.key(0))).unwrap();
        let mut kept = offer.unwrap().sealed_to;
        kept.sort();
        let mut expected = vec![s.key(0)];
        if yes_first {
            expected.extend([alice.public_key(), dave.public_key()]);
        }
        expected.sort();
        assert_eq!(kept, expected, "{yes_first}");
    }
}

/// A device that comes to know of a removal ends each tie that the removed
/// device's move made, in that act (decision 2026-11-06 (joining), rule
/// 2.8): so no reset goes by a list before the lists are read again. It
/// keeps which devices moved it, to say why. A tie that only a device that
/// counts moved is as it was.
#[test]
fn a_removal_ends_the_ties_that_a_removed_device_moved() {
    let s = bob(3);
    let conn = &s[0].conn;
    let (desktop, tablet) = (s.key(1), s.key(2));
    let moved = [
        ("a/b/c", 1, vec![desktop, tablet]),
        ("a/b/d", 3, vec![desktop]),
    ];
    for (repository, n, by) in &moved {
        follows::follow(conn, repository, "origin", "/work", s.now).unwrap();
        follows::set_channel(conn, repository, &[*n; 32]).unwrap();
        follows::moved(conn, Some(&[*n; 32]), &[n + 1; 32], by).unwrap();
    }
    cordelia_storage::person::keep_removed(conn, &[tablet], s.now + 1).unwrap();
    removal_applied(conn, &[tablet], s.now + 1).unwrap();
    let own: Vec<_> = follows::follows(conn)
        .unwrap()
        .into_iter()
        .map(|follow| (follow.channel, follow.moved_by))
        .collect();
    assert_eq!(
        own,
        [
            (None, vec![desktop, tablet]),
            (Some([4; 32]), vec![desktop])
        ]
    );
}

/// A move that this device works out only once it has applied the removal of
/// the device that made it takes no follow on (decision 2026-11-06
/// (joining), rule 2.8). The laptop had the tablet's list before, and hears
/// of the removal from the desktop, whose list still has the move. It holds
/// the channel moved to, which is no list's.
#[test]
fn a_move_worked_out_after_its_device_was_removed_ties_no_list() {
    use crate::members_read::tests::{REPOSITORY, commit, follows_at, list_of};
    let mut s = bob(3);
    let now = s.now + 10;
    let team = holds_at_line_at(&s, 0, 8, "team/project", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    let list = list_of(Some((&team.id, &[])), &[(s.key(0), "bob-laptop")]);
    follows_at(&s, &list, &commit('a'), now);
    let to = Filing {
        channel: at_line_at(9).id,
        card: card_at_line_at(9),
        name: "team/project".into(),
        came: Came::Moved(team.id),
    };
    acts(&s, 2, Do::Move { from: team.id, to }, now + 60);
    s.pass(2, 0);
    s.pass(2, 1);
    crate::lists::follow(&s[1].conn, &s[1].identity, now + 61).unwrap();
    let own = |s: &Several| follows::follow_of(&s[0].conn, REPOSITORY).unwrap().unwrap();
    assert_eq!(own(&s).channel, Some(team.id), "not worked out yet");
    s.now += 3_600;
    s.change(1, &[0, 1], &[2]);
    s.meet(&[0, 1]);
    crate::lists::follow(&s[0].conn, &s[0].identity, s.now + 1).unwrap();
    assert_eq!(filed_as(&s, 0, "team/project").id, at_line_at(9).id);
    assert_eq!(own(&s).channel, None);
}

/// After a recovery, a channel made anew in the background keeps its new
/// channel line, for the status to show (rule 5): nothing hears it at a
/// terminal. It names the device the recovery removed.
#[test]
fn a_channel_made_anew_after_a_recovery_keeps_its_line() {
    let mut s = bob(2);
    let now = s.now + 10;
    let channel = holds_at_line_at(&s, 0, 7, "review", now);
    s.change(0, &[0], &[1]);
    let now = s.now + 20;
    let conn = &s[0].conn;
    recovered(conn, &[s.key(1)], now).unwrap();
    assert_eq!(make_owed(conn, &s[0].identity, now, &|_| true).unwrap(), 1);
    let kept = kept_of(&s, 0, &channel);
    let new = filed_as(&s, 0, "review");
    assert_eq!(kept.new_channel, new.id);
    assert_eq!(kept.left_out, [s.key(1)]);
    let line = kept.line.unwrap();
    let read = crate::members::read(line.as_bytes())
        .unwrap()
        .channel
        .unwrap();
    assert_eq!(
        read,
        ChannelLine {
            channel: new.id,
            relays: vec![line_at()],
            without: vec![s.key(1)],
        }
    );
}

// ── The fix round of slice 6 ─────────────────────────────────────────

/// Bob's three devices hold `review` at [`line_at`], each following the
/// others' lists, with Alice's key shown and labelled on the laptop, and
/// the laptop removes the tablet and makes `review` anew (decision
/// 2026-10-24, rule 24). Returns the channel made anew, C1, and Alice; the
/// laptop then holds C2 as `review`.
fn removed_at_line_at(s: &mut Several) -> (Shared, NodeIdentity) {
    let now = s.now + 10;
    let c1 = holds_at_line_at(s, 0, 7, "review", now);
    labels(s, 0, &member(1).public_key(), Some("alice"), now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(s, n, now);
    }
    let alice = member(1);
    written_by(s, 0, &c1, &[&alice], now);
    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    anew_at_removal(&s[0].conn, &s[0].identity, &line_relays(), now).unwrap();
    out(s, 0, now);
    (c1, alice)
}

/// A later making anew still names a removed device that the list names
/// (the review of slice 6, high 1, probe A; §12: "a removed device that is
/// still listed is never handed the new channel"): the laptop removes the
/// tablet, which never wrote in `review`, and makes C1 into C2. The desktop
/// follows the filing, holds C2 clean (decision 2026-12-19 (one reset),
/// rule 2), and makes it anew itself, while the list still names C1 and
/// lists the tablet. Its line names the tablet.
#[test]
fn a_making_anew_on_another_device_after_a_removal_names_the_removed_device() {
    let mut s = bob(3);
    let (c1, alice) = removed_at_line_at(&mut s);
    let tablet = s.key(2);
    let now = s.now + 30;
    follows(&mut s, 0, 1, now);
    let c2 = filed_as(&s, 1, "review");
    assert_ne!(c2.id, c1.id);
    assert!(!is_not_clean(&s[1].conn, &c2.id).unwrap(), "one reset");
    let listed = [s.key(0), s.key(1), tablet, alice.public_key()];
    follows_a_list(&s, 1, "example.org/team/project", &c1.id, &[], &listed, now);

    let (said, _) = anew_keeping(&s, 1, "review", &[], now);
    let (line, read) = line_in(&said);
    assert_eq!(read.without, [tablet], "{line}");
    assert_eq!(kept_of(&s, 1, &c2).left_out, [tablet]);
}

/// A second `shared anew` before the removal's line is merged names the
/// removed device again (the review of slice 6, high 1, probe B): the list
/// still names C1, and lists the tablet and Carol; the laptop makes C2 anew
/// and leaves Carol out. Its line names both.
#[test]
fn a_second_making_anew_before_the_removals_line_is_merged_names_the_removed_device() {
    let mut s = bob(3);
    let (c1, alice) = removed_at_line_at(&mut s);
    let tablet = s.key(2);
    let now = s.now + 30;
    let c2 = filed_as(&s, 0, "review");
    let carol = member(2);
    written_by(&s, 0, &c2, &[&alice, &carol], now);
    let listed = [
        s.key(0),
        s.key(1),
        tablet,
        alice.public_key(),
        carol.public_key(),
    ];
    follows_a_list(&s, 0, "example.org/team/project", &c1.id, &[], &listed, now);

    let (said, left) = anew_keeping(&s, 0, "review", &[alice.public_key()], now);
    assert_eq!(left, [carol.public_key()]);
    let (line, read) = line_in(&said);
    let both = sorted(&[tablet, carol.public_key()]);
    assert_eq!(read.without, both, "{line}");
    assert_eq!(kept_of(&s, 0, &c2).left_out, [tablet, carol.public_key()]);
}

/// A key removed at an earlier removal is named by a later making anew only
/// where the list names it (rule 5): after the laptop removed the tablet,
/// it makes C2 anew with `shared anew`, under a list naming C1 that does
/// not list the tablet. Its line does not name it.
#[test]
fn a_later_making_anew_names_an_earlier_removed_key_only_where_listed() {
    let mut s = bob(3);
    let (c1, alice) = removed_at_line_at(&mut s);
    let now = s.now + 30;
    let listed = [s.key(0), s.key(1), alice.public_key()];
    follows_a_list(&s, 0, "example.org/team/project", &c1.id, &[], &listed, now);

    let (said, _) = anew_keeping(&s, 0, "review", &[alice.public_key()], now);
    let (line, read) = line_in(&said);
    assert!(read.without.is_empty(), "{line}");
}

/// A key the list names stays at a removal though it has not moved, and is
/// not named (the review of slice 6, medium 1; decision 2026-10-24, rule
/// 24, as the person ruled on 7 November): Bob keeps Carol when he makes C0
/// into C1, and removes the tablet before Carol moves. The list, which
/// lists Carol, keeps her in C2, and the line names the tablet alone, so
/// the list is not held back by her.
#[test]
fn a_key_a_removal_leaves_out_only_as_not_moved_is_not_named() {
    let mut s = bob(3);
    let now = s.now + 10;
    let c0 = holds_at_line_at(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    let carol = member(2).public_key();
    written_by(&s, 0, &c0, &[&member(2)], now);
    let tablet = s.key(2);
    let listed = [s.key(0), s.key(1), tablet, carol];
    follows_a_list(&s, 0, "example.org/team/project", &c0.id, &[], &listed, now);
    anew_keeping(&s, 0, "review", &[carol], now);
    let c1 = filed_as(&s, 0, "review");
    assert!(
        not_moved_yet(&s[0].conn, &s.key(0), &c1.id)
            .unwrap()
            .contains(&carol)
    );

    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    let conn = &s[0].conn;
    let said = anew_at_removal(conn, &s[0].identity, &line_relays(), now).unwrap();
    let offer = st(rows::offer_from(conn, &c1.id, &s.key(0)))
        .unwrap()
        .unwrap();
    assert!(
        offer.sealed_to.contains(&carol),
        "rule 24 keeps the keys the list names"
    );
    let (line, read) = line_in(&said);
    assert_eq!(read.without, [tablet], "{line}");
    assert_eq!(kept_of(&s, 0, &c1).left_out, [tablet]);
}

/// A chain of makings anew carries the keys left out on purpose (the review
/// of slice 6, medium 2): the list names C0, with Frank after `without`,
/// and still lists Erin and Frank. Bob leaves Erin out of C1, then makes C1
/// and C2 anew again, each before the line of the one before is merged.
/// Each line names Frank, from the list's line, and Erin, from what this
/// device left out back along the moves.
#[test]
fn a_chain_of_makings_anew_carries_the_keys_left_out_along_it() {
    let s = bob(1);
    let now = s.now + 10;
    let c0 = holds_at_line_at(&s, 0, 7, "review", now);
    let (dave, erin) = (member(3), member(4));
    let frank = member(5).public_key();
    written_by(&s, 0, &c0, &[&dave, &erin], now);
    let listed = [s.key(0), dave.public_key(), erin.public_key(), frank];
    follows_a_list(
        &s,
        0,
        "example.org/team/project",
        &c0.id,
        &[frank],
        &listed,
        now,
    );

    let (said, left) = anew_keeping(&s, 0, "review", &[dave.public_key()], now);
    assert_eq!(left, [erin.public_key()]);
    let both = sorted(&[frank, erin.public_key()]);
    assert_eq!(line_in(&said).1.without, both);
    for _ in 0..2 {
        let (said, left) = anew_keeping(&s, 0, "review", &[dave.public_key()], now);
        assert!(left.is_empty(), "{left:?}");
        let (line, read) = line_in(&said);
        assert_eq!(read.without, both, "{line}");
    }
}

/// A line too long for a list is cut, and says so (the review of slice
/// 6, low 1): with 250 keys left out and no list (as many as a channel's
/// 16 MiB holds the anew records of, at 64 KiB each), the line names as many as
/// fit in half of a list, the first of those left out, and says how many it
/// does not.
#[test]
fn a_line_too_long_for_a_list_is_cut_and_says_so() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds_at_line_at(&s, 0, 7, "review", now);
    let members: Vec<NodeIdentity> = (0..250).map(|k| member(1_000 + k)).collect();
    let refs: Vec<&NodeIdentity> = members.iter().collect();
    written_by(&s, 0, &channel, &refs, now);

    let (said, left) = anew_keeping(&s, 0, "review", &[], now);
    assert_eq!(left.len(), 250);
    let (line, read) = line_in(&said);
    assert!(line.len() <= MEMBERS_LINE_MAX_BYTES, "{}", line.len());
    assert!(line.len() + 71 > MEMBERS_LINE_MAX_BYTES, "as many as fit");
    let cut = 250 - read.without.len();
    assert!(cut > 0);
    assert_eq!(read.without, sorted(&left[..read.without.len()]));
    let at = said.iter().position(|said| *said == line).unwrap();
    assert_eq!(said[at + 1], LINE_IS_READ);
    assert_eq!(
        said[at + 2],
        format!(
            "The line is cut. It does not name {cut} devices that the reset leaves out. If the \
             list names one of them, delete its line."
        )
    );
    let kept = kept_of(&s, 0, &channel);
    assert_eq!((kept.cut, kept.left_out.len()), (cut as u64, 250));
}

// ── A removed key's twin, and a key a thief made ─────────────────────

/// Whether a seal of the offer that device `n` wrote in `channel` opens
/// with the X25519 secret of `holder`, whatever key the seal names: the
/// new channel's card where one does. A thief who holds that secret tries
/// each seal so.
fn a_seal_opens_for(
    s: &Several,
    n: usize,
    channel: &Shared,
    holder: &NodeIdentity,
) -> Option<Card> {
    let own = s.key(n);
    let slot = slot_id(
        &derive::slot_key(&channel.secret).unwrap(),
        &anew_name(&own).unwrap(),
    );
    let stored = entries::author_entry(&s[n].conn, &channel.id, &slot, &own)
        .unwrap()
        .unwrap();
    let inside = stored.entry.check().unwrap().open(&channel.secret).unwrap();
    let Anew::Offer(offer) = Anew::from_value(&inside.value).unwrap() else {
        panic!("no offer");
    };
    offer.seals.iter().find_map(|seal| {
        let one = Offer {
            made: offer.made,
            new_channel: offer.new_channel,
            relays: offer.relays.clone(),
            seals: vec![Seal {
                key: holder.public_key(),
                sealed: seal.sealed,
            }],
        };
        one.open(holder, &channel.id).ok()
    })
}

/// Message `number` of the twin `twin` in `channel`, saying `body`, as a
/// relay takes it from the wire: the relay's door checks it as every
/// entry is checked ([`Entry::check`]).
fn twin_says(twin: &Twin, channel: &Shared, number: u64, body: &str, sent: i64) -> CheckedEntry {
    let value = crate::shared::tests::says(body, sent).to_value().unwrap();
    let name = cordelia_crypto::message::message_name(&twin.key, number).unwrap();
    let rev = cordelia_crypto::message::message_rev(number).unwrap();
    let entry = twin.entry(&channel.secret, rev, &name, Value::Other(value));
    cordelia_storage::relay::check(&entry.to_wire()).unwrap()
}

/// Bob's three devices hold "review", each following the others' lists,
/// and Alice, whom the laptop labelled, and the tablet wrote there; then a
/// thief with the tablet writes there `wrote`, which device 0, the laptop,
/// stores, before it knows of any removal. Returns the channel.
fn a_thief_wrote(s: &mut Several, wrote: &dyn Fn(&Shared, i64) -> CheckedEntry) -> Shared {
    let now = s.now + 10;
    let channel = holds(s, 0, 7, "review", now);
    labels(s, 0, &member(1).public_key(), Some("alice"), now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(s, n, now);
    }
    written_by(s, 0, &channel, &[&member(1)], now);
    let tablet = crate::several::identity_of(2);
    stores(s, 0, &anew(&tablet, &channel, 1), now);
    stores(s, 0, &wrote(&channel, now), now);
    channel
}

/// The twin of a removed key is the removed key (decision 2026-10-24,
/// property 4 and rule 24; decision 2026-10-10 §2.4, §3.5): a thief with
/// Bob's tablet writes in "review" as the tablet's twin, the tablet's key
/// with its top bit flipped, signed with the tablet's secret negated. The
/// check that a relay and a device make takes it, and the door stores and
/// shows it as any key's; it is labelled. The laptop then removes
/// the tablet: it shows nothing of the twin, here or in the channel once
/// moved from, holds its label for nothing, lists it as a device removed
/// and asks nothing of it, and its making anew at the removal seals
/// nothing that the tablet's own X25519 secret opens.
#[test]
fn a_removal_leaves_out_the_twin_of_the_key_it_removes() {
    let mut s = bob(3);
    let tablet = crate::several::identity_of(2);
    let twin = Twin::of(&tablet);
    let channel = a_thief_wrote(&mut s, &|channel, now| {
        twin_says(&twin, channel, 1, "from the tablet's twin", now)
    });
    let shown = crate::shared::shown_keys(&s[0].conn, &channel.id).unwrap();
    assert!(shown.contains(&twin.key), "the door takes it as any key's");
    // It is labelled, as the stolen tablet could label it before its
    // removal.
    crate::shared::tests::labels(&s, 0, &twin.key, Some("alice"), s.now + 10);

    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    let shown = crate::shared::shown_keys(conn, &channel.id).unwrap();
    assert!(!shown.contains(&twin.key), "shown nothing");
    assert!(!shown_signers(&s, 0, &channel, now).contains(&twin.key));
    let held = crate::person::held(conn).unwrap().unwrap();
    let knows = crate::shared::Knows::of(conn, &held).unwrap();
    assert!(!knows.knows(&twin.key), "its label counts for nothing");
    let said = log_lines(conn, identity, &row(&s, 0, &channel), now).unwrap();
    assert!(!said.iter().any(|line| line.contains("no longer shown")));
    let (listing, _) =
        anew_plan(conn, identity, &relays(), "review", None, &[], None, now).unwrap();
    assert!(!listing.asked.contains(&twin.key), "{:?}", listing.lines);
    assert_eq!(listing.removed, 2, "{:?}", listing.lines);
    anew_at_removal(conn, identity, &relays(), now).unwrap();
    let offer = st(rows::offer_from(conn, &channel.id, &s.key(0)))
        .unwrap()
        .unwrap();
    assert!(offer.sealed_to.contains(&member(1).public_key()));
    assert!(!offer.sealed_to.contains(&twin.key), "rule 24");
    assert!(
        a_seal_opens_for(&s, 0, &channel, &tablet).is_none(),
        "property 4"
    );
    // The channel moved from shows nothing of it either.
    assert_eq!(row(&s, 0, &channel).state, State::Moved);
    assert!(!shown_signers(&s, 0, &channel, now).contains(&twin.key));
}

/// An offer by a removed key's twin, and one that seals to it, are each a
/// fault, as they are of the removed key (decision 2026-10-10 §7): the
/// desktop reads the twin's offer, sealed to it, before it knows of the
/// laptop's removal of the tablet; once it applies the removal, that offer
/// is `maker_removed`, and Alice's, which seals to the twin, is
/// `seals_removed`.
#[test]
fn an_offer_by_or_to_a_removed_keys_twin_is_a_fault() {
    let mut s = bob(3);
    let (channel, alice) = removed_the_tablet(&mut s, 1);
    let now = s.now + 20;
    let twin = Twin::of(&crate::several::identity_of(2));
    let offer = Offer::make(
        now as u64,
        &channel.id,
        &new_card(30),
        &[s.key(1)],
        &crate::several::kem_for(&[s.key(1)]),
    )
    .unwrap();
    let value = Anew::Offer(offer).to_value().unwrap();
    let name = anew_name(&twin.key).unwrap();
    let by_twin = twin.entry(&channel.secret, 1, &name, Value::Other(value));
    stores(&s, 1, &by_twin.check().unwrap(), now);
    s.pass(0, 1);
    stores(
        &s,
        1,
        &offer_by(
            &alice,
            &channel,
            31,
            &[alice.public_key(), s.key(1), twin.key],
            now,
            2,
        ),
        now,
    );
    let mut is = what_is(&s, 1, &channel, now);
    is.sort_by_key(|(maker, _)| *maker != twin.key);
    assert_eq!(
        is,
        vec![
            (twin.key, OfferIs::Fault(Fault::MakerRemoved)),
            (alice.public_key(), OfferIs::Fault(Fault::SealsRemoved)),
        ]
    );
}

/// A key that a thief made with the stolen device's seed, before the
/// removal, does not stay at the removal's making anew (decision
/// 2026-10-24, rule 24, as the person ruled on 7 November): the thief
/// writes in "review" under a key of its own, which is in the laptop's
/// table, is no removed key and is not the person's. Who stays comes only
/// from what the removed device could not write, never from who wrote, so
/// the laptop's making anew seals nothing that key opens; Alice, whom the
/// laptop labelled, stays.
#[test]
fn a_removal_leaves_out_a_key_the_thief_made() {
    let mut s = bob(3);
    let made = NodeIdentity::from_seed([0x7e; 32]).unwrap();
    let channel = a_thief_wrote(&mut s, &|channel, now| {
        crate::shared::tests::message(&made, channel, 1, "from a key the thief made", now)
    });
    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    anew_at_removal(&s[0].conn, &s[0].identity, &relays(), now).unwrap();
    assert!(
        a_seal_opens_for(&s, 0, &channel, &made).is_none(),
        "the thief opens the new seed with the key it made"
    );
    assert!(a_seal_opens_for(&s, 0, &channel, &member(1)).is_some());
}

/// The keys that device `n`'s making anew of `channel` sealed to, in order.
fn sealed_to(s: &Several, n: usize, channel: &Shared) -> Vec<[u8; 32]> {
    st(rows::offer_from(&s[n].conn, &channel.id, &s.key(n)))
        .unwrap()
        .unwrap()
        .sealed_to
}

/// A channel shared by hand keeps, at a removal, the person's own devices
/// and the keys labelled by a device that counts, and no other key
/// (decision 2026-10-24, rule 24, as the person ruled on 7 November): Bob's
/// laptop labelled Alice and Erin, and his tablet labelled Dave, before the
/// laptop removes the tablet. Alice, Carol and Dave wrote in "review". The
/// making anew seals to the laptop, the desktop and Alice: not to Carol,
/// whom no label names; not to Dave, whose label the removed tablet made,
/// though it is in force; and not to Erin, labelled but never in the
/// channel as far as the laptop knows.
#[test]
fn a_removal_keeps_own_devices_and_keys_labelled_by_a_device_that_counts() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, carol, dave, erin) = (member(1), member(2), member(3), member(4));
    labels(&s, 0, &alice.public_key(), Some("alice"), now);
    labels(&s, 0, &erin.public_key(), Some("erin"), now);
    labels(&s, 2, &dave.public_key(), Some("dave"), now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    written_by(&s, 0, &channel, &[&alice, &carol, &dave], now);
    let dave_label = crate::lists::holds(&s[0].conn)
        .unwrap()
        .labels
        .into_iter()
        .find(|(act, _)| act.item.key == dave.public_key())
        .unwrap();
    assert_eq!(dave_label.0.maker, s.key(2), "the tablet labelled Dave");

    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    anew_at_removal(&s[0].conn, &s[0].identity, &relays(), now).unwrap();
    assert_eq!(
        sealed_to(&s, 0, &channel),
        sorted(&[s.key(0), s.key(1), alice.public_key()])
    );
}

/// A channel that follows a repository keeps, at a removal, the person's
/// own devices and the keys its list names, and no other key (decision
/// 2026-10-24, rule 24, as the person ruled on 7 November): the laptop
/// follows a list that names "review", Alice and Dave, Erin, whom the
/// channel line names after `without`, and the tablet's twin, whose line is
/// not deleted yet. Alice and Carol wrote there, and a thief with
/// the tablet wrote under a key it made. Once the laptop removes the
/// tablet, its making anew seals to the laptop, the desktop, Alice and
/// Dave, who never wrote there: not to Carol, whom the list does not name,
/// though she wrote; not to Erin, left out before; and not to the tablet,
/// its twin or the thief's key.
#[test]
fn a_removal_keeps_the_keys_a_repositorys_list_names() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds_at_line_at(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    let (alice, carol, dave, erin) = (member(1), member(2), member(3), member(4));
    let made = NodeIdentity::from_seed([0x7e; 32]).unwrap();
    written_by(&s, 0, &channel, &[&alice, &carol, &made], now);
    let tablet = s.key(2);
    let listed = [
        s.key(0),
        s.key(1),
        twin(tablet),
        alice.public_key(),
        dave.public_key(),
        erin.public_key(),
    ];
    follows_a_list(
        &s,
        0,
        "example.org/team/project",
        &channel.id,
        &[erin.public_key()],
        &listed,
        now,
    );

    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    anew_at_removal(&s[0].conn, &s[0].identity, &line_relays(), now).unwrap();
    assert_eq!(
        sealed_to(&s, 0, &channel),
        sorted(&[s.key(0), s.key(1), alice.public_key(), dave.public_key()])
    );
}

/// A device that does not follow the repository a channel follows keeps,
/// at a removal, what a channel shared by hand keeps, and never the table
/// (decision 2026-10-24, rule 24, condition 2 of the person's ruling of 7
/// November): the desktop follows a list that names "review", Alice and
/// Carol, and the laptop does not. Both wrote there, and the laptop labelled
/// Alice. The laptop removes the tablet: its making anew seals to its own
/// devices and Alice, and not to Carol, whom only a list it does not
/// follow names.
#[test]
fn a_device_that_does_not_follow_keeps_what_a_channel_shared_by_hand_keeps() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds_at_line_at(&s, 0, 7, "review", now);
    let (alice, carol) = (member(1), member(2));
    labels(&s, 0, &alice.public_key(), Some("alice"), now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    written_by(&s, 0, &channel, &[&alice, &carol], now);
    let listed = [s.key(0), s.key(1), alice.public_key(), carol.public_key()];
    follows_a_list(
        &s,
        1,
        "example.org/team/project",
        &channel.id,
        &[],
        &listed,
        now,
    );

    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    anew_at_removal(&s[0].conn, &s[0].identity, &line_relays(), now).unwrap();
    assert_eq!(
        sealed_to(&s, 0, &channel),
        sorted(&[s.key(0), s.key(1), alice.public_key()])
    );
}

/// The machine of a recovery makes a channel anew with what a removal
/// keeps (decision 2026-10-24, rule 24): its own devices alone, where the
/// labeller no longer counts. Device 1 labelled Alice, and device 0, the
/// machine of the recovery, holds that label; the recovery removes device
/// 1, so its label keeps no one, and neither Alice nor Carol, who wrote
/// there, is sealed to. A label of device 0's own, Dave's, keeps him.
#[test]
fn a_recovery_makes_a_channel_anew_with_what_a_removal_keeps() {
    let mut s = bob(2);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, carol, dave) = (member(1), member(2), member(3));
    labels(&s, 1, &alice.public_key(), Some("alice"), now);
    labels(&s, 0, &dave.public_key(), Some("dave"), now);
    s.meet(&[0, 1]);
    for n in 0..2 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    written_by(&s, 0, &channel, &[&alice, &carol, &dave], now);
    let alice_label = crate::lists::holds(&s[0].conn)
        .unwrap()
        .labels
        .into_iter()
        .find(|(act, _)| act.item.key == alice.public_key())
        .unwrap();
    assert_eq!(alice_label.0.maker, s.key(1), "device 1 labelled Alice");
    s.change(0, &[0], &[1]);
    let now = s.now + 20;
    let conn = &s[0].conn;
    recovered(conn, &[s.key(1)], now).unwrap();
    assert_eq!(make_owed(conn, &s[0].identity, now, &|_| true).unwrap(), 1);
    assert_eq!(
        sealed_to(&s, 0, &channel),
        sorted(&[s.key(0), dave.public_key()])
    );
}

// ── Decision 2026-10-24 (removal), rule 25, amended 13 November ─────

use cordelia_core::protocol::PERSONAL_MADE_PREFIX;
use cordelia_core::revision::next_under;
use cordelia_crypto::statement::Link as ChangeLink;

/// Bob's laptop (0), desktop (1) and tablet (2) meet; the desktop removes
/// the tablet (change 2), and the laptop follows that change. The time
/// after.
fn the_desktop_removed_the_tablet(s: &mut Several) -> i64 {
    s.meet(&[0, 1, 2]);
    s.change(1, &[0, 1], &[2]);
    s.pass(1, 0);
    assert_eq!(s[0].number(), 2, "the laptop follows the removal");
    s.now + 10
}

/// The change that device `n` follows.
fn followed(s: &Several, n: usize) -> ChangeLink {
    s[n].held().statement.statement.link().unwrap()
}

/// Each entry `made/` that device `n`'s store holds in the personal
/// channel of the change it follows, with what it holds.
fn made_entries(s: &Several, n: usize) -> Vec<(String, Value)> {
    let personal = s[n].personal();
    s[n].stored_in(&personal)
        .into_iter()
        .filter_map(|entry| entry.open(&personal).ok())
        .filter(|inside| inside.name.starts_with(PERSONAL_MADE_PREFIX))
        .map(|inside| (inside.name, inside.value))
        .collect()
}

/// Whether `entry`, of the personal channel whose secret is `personal`,
/// is an entry `made/`.
fn is_made(entry: &CheckedEntry, personal: &[u8; 32]) -> bool {
    entry
        .open(personal)
        .is_ok_and(|inside| inside.name.starts_with(PERSONAL_MADE_PREFIX))
}

/// The entry `made/<channel>` that `author` signs in the personal channel
/// of the change device `n` follows, naming `change`, put straight in
/// device `n`'s store.
fn writes_made(
    s: &Several,
    n: usize,
    author: &NodeIdentity,
    channel: &Shared,
    change: &ChangeLink,
    now: i64,
) {
    let entry = crate::several::entry_by(
        author,
        &s[n].personal(),
        next_under(None, s[n].number()).unwrap(),
        &crate::shared::made_name(&channel.id),
        Value::Other(crate::shared::made_value(change)),
        &[],
    );
    entries::store(&s[n].conn, &entry, now).unwrap();
}

/// A channel made after a removal is clean on each device that follows
/// the change it was made under (decision 2026-10-24 (removal), rule 25,
/// amended 13 November): the desktop removes the tablet, and the laptop,
/// on that change, makes "notes" with `shared new`, writing beside it the
/// entry `made/` that names change 2. The desktop first holds "notes"
/// clean, and writes there. No list that the tablet reads, of change 1,
/// files "notes", in what either device holds.
#[test]
fn a_channel_made_after_a_removal_is_clean_on_each_device_of_its_change() {
    let mut s = bob(3);
    let now = the_desktop_removed_the_tablet(&mut s);
    let notes = made_new(&s, 0, "notes", now);
    assert_eq!(
        made_entries(&s, 0),
        [(
            crate::shared::made_name(&notes.id),
            Value::Other(crate::shared::made_value(&followed(&s, 0)))
        )]
    );
    assert!(!is_not_clean(&s[0].conn, &notes.id).unwrap());
    follows(&mut s, 0, 1, now);
    let desktop = row(&s, 1, &notes);
    assert_eq!(desktop.state, State::Held);
    assert!(!is_not_clean(&s[1].conn, &notes.id).unwrap(), "rule 25");
    assert!(writes_there(&s[1].conn, &s[1].identity, &desktop).unwrap());
    let mut held = s[0].stored();
    held.extend(s[1].stored());
    let tablet_reads =
        crate::lists::lists_in(&held, &s[2].personal(), &[s.key(0), s.key(1), s.key(2)]).unwrap();
    assert!(
        !filings_of(&tablet_reads).contains(&notes.id),
        "the tablet reads no list that files it"
    );
}

/// A channel made before its maker read the removal is not clean where it
/// is first held after it (rule 25, amended 13 November): the laptop makes
/// "notes" with `shared new` before it is shown the desktop's removal of
/// the tablet, so it writes no entry `made/`, and the card is in a list of
/// change 1, which the tablet reads. Once the laptop applies the removal,
/// "notes" is not clean there, and the desktop holds it not clean.
#[test]
fn a_channel_made_before_its_maker_read_the_removal_is_not_clean() {
    let mut s = bob(3);
    s.meet(&[0, 1, 2]);
    s.change(1, &[0, 1], &[2]);
    let now = s.now + 10;
    let notes = made_new(&s, 0, "notes", now);
    assert!(made_entries(&s, 0).is_empty(), "it knows of no removal");
    s.pass(1, 0);
    assert_eq!(s[0].number(), 2);
    assert!(is_not_clean(&s[0].conn, &notes.id).unwrap(), "rule 23");
    follows(&mut s, 0, 1, now);
    assert_eq!(row(&s, 1, &notes).state, State::Held);
    assert!(is_not_clean(&s[1].conn, &notes.id).unwrap());
}

/// An entry `made/` counts only where it names the change this device
/// follows (rule 25, amended 13 November): after the removal the laptop
/// files three channels with no `shared new`, and writes for each an entry
/// `made/` of its own in the personal channel of change 2: one naming a
/// change made apart with the same number, one naming change 1, as a copy
/// carried from it would, and one naming change 2. The desktop holds the
/// third alone clean.
#[test]
fn an_entry_made_counts_only_where_it_names_the_change_followed() {
    let mut s = bob(3);
    let before = followed(&s, 0);
    let now = the_desktop_removed_the_tablet(&mut s);
    let change = followed(&s, 0);
    let apart = ChangeLink {
        number: change.number,
        hash: [0xab; 16],
    };
    let laptop = crate::several::identity_of(0);
    let mut channels = Vec::new();
    for (seed, name, names) in [
        (21, "apart", &apart),
        (22, "copied", &before),
        (23, "named", &change),
    ] {
        let channel = holds(&s, 0, seed, name, now);
        writes_made(&s, 0, &laptop, &channel, names, now);
        channels.push(channel);
    }
    follows(&mut s, 0, 1, now);
    let conn = &s[1].conn;
    assert!(is_not_clean(conn, &channels[0].id).unwrap(), "made apart");
    assert!(is_not_clean(conn, &channels[1].id).unwrap(), "carried");
    assert!(!is_not_clean(conn, &channels[2].id).unwrap(), "named");
}

/// The entry `made/` ends at the next change, and a channel made before a
/// renewal is not clean where it is first held after it (rule 25, amended
/// 13 November, a cost it states): the laptop makes "notes" under change
/// 2; the desktop renews before it reads the laptop's list, and the laptop
/// carries its list into change 3, and not its entry `made/`. The desktop
/// holds "notes" not clean; the laptop, which made it, clean.
#[test]
fn a_channel_made_before_a_renewal_is_not_clean_where_first_held_after_it() {
    let mut s = bob(3);
    let now = the_desktop_removed_the_tablet(&mut s);
    let notes = made_new(&s, 0, "notes", now);
    assert_eq!(made_entries(&s, 0).len(), 1);
    s.change(1, &[0, 1], &[2]);
    s.pass(1, 0);
    assert_eq!(s[0].number(), 3, "the laptop follows the renewal");
    assert!(made_entries(&s, 0).is_empty(), "not carried");
    assert!(!is_not_clean(&s[0].conn, &notes.id).unwrap(), "made here");
    follows(&mut s, 0, 1, now);
    assert_eq!(row(&s, 1, &notes).state, State::Held);
    assert!(is_not_clean(&s[1].conn, &notes.id).unwrap());
}

/// An entry `made/` counts only where a device that counts there signed
/// it, as this device asks when it judges the channel, and not only as the
/// door asked when it stored it (rule 25, amended 13 November): after the
/// removal the laptop files three channels with no `shared new`, and the
/// desktop's store is given an entry `made/` naming change 2 for each, as
/// no door of this version stores one: signed by the tablet, which the
/// desktop knows to be removed; by a key that was never a device of
/// Bob's; and by the laptop. The desktop holds the third alone clean.
#[test]
fn an_entry_made_by_a_key_that_does_not_count_holds_nothing_clean() {
    let mut s = bob(3);
    let now = the_desktop_removed_the_tablet(&mut s);
    let change = followed(&s, 1);
    let (tablet, stranger, laptop) = (
        crate::several::identity_of(2),
        member(1),
        crate::several::identity_of(0),
    );
    let mut channels = Vec::new();
    for (seed, name) in [(21, "tablets"), (22, "strangers"), (23, "laptops")] {
        channels.push(holds(&s, 0, seed, name, now));
    }
    s.pass(0, 1);
    for (channel, by) in channels.iter().zip([&tablet, &stranger, &laptop]) {
        writes_made(&s, 1, by, channel, &change, now);
    }
    crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
    out(&s, 1, now);
    let conn = &s[1].conn;
    assert!(is_not_clean(conn, &channels[0].id).unwrap(), "the tablet");
    assert!(is_not_clean(conn, &channels[1].id).unwrap(), "a stranger");
    assert!(!is_not_clean(conn, &channels[2].id).unwrap(), "the laptop");
}

/// A filing taken never counts, and a rename does not make it count (rule
/// 25, amended 13 November): after the removal the laptop makes "notes"
/// with `shared new`, with its entry `made/`, and then files it again as
/// taken from a key, as an accept does. That marks it there, and a rename
/// of it is refused (decision 2026-12-19 (one reset), rule 2). It files
/// "drafts" with no entry `made/`, and then as moved to from a channel
/// that is not held (rule 2). The desktop holds neither clean.
#[test]
fn a_channel_taken_or_moved_to_is_not_clean_and_a_rename_does_not_make_it_so() {
    let mut s = bob(3);
    let now = the_desktop_removed_the_tablet(&mut s);
    let notes = made_new(&s, 0, "notes", now);
    let drafts = holds(&s, 0, 31, "drafts", now);
    assert_eq!(made_entries(&s, 0).len(), 1);
    let notes_filed = sharing::filed(&s[0].conn)
        .unwrap()
        .into_iter()
        .find(|filing| filing.name == "notes")
        .unwrap();
    let taken = Filing {
        came: Came::Taken(member(1).public_key()),
        ..notes_filed
    };
    acts(&s, 0, Do::File(taken), now + 1);
    assert_eq!(
        refusal_word(sharing::rename(
            &s[0].conn,
            &s[0].identity,
            "notes",
            "design",
            None,
            now + 2
        )),
        "not_clean"
    );
    let drafts_filed = sharing::filed(&s[0].conn)
        .unwrap()
        .into_iter()
        .find(|filing| filing.name == "drafts")
        .unwrap();
    let moved = Filing {
        came: Came::Moved([0x5e; 32]),
        ..drafts_filed
    };
    acts(&s, 0, Do::File(moved), now + 3);
    follows(&mut s, 0, 1, now + 3);
    let conn = &s[1].conn;
    assert_eq!(row(&s, 1, &notes).name, "notes");
    assert!(is_not_clean(conn, &notes.id).unwrap(), "taken");
    assert!(is_not_clean(conn, &drafts.id).unwrap(), "moved to");
}

/// A channel held clean by the test is marked not clean once the filing in
/// force of it is no longer one made, and stays so (rule 25, amended 13
/// November): the desktop holds "notes" clean; the laptop then files it as
/// taken, as a take by a device that had not read the removal would be,
/// and the desktop marks it once it reads that list. A filing made again
/// does not clear it: only a making anew does.
#[test]
fn a_channel_held_clean_is_marked_once_its_filing_is_no_longer_made() {
    let mut s = bob(3);
    let now = the_desktop_removed_the_tablet(&mut s);
    let notes = made_new(&s, 0, "notes", now);
    follows(&mut s, 0, 1, now);
    assert!(!is_not_clean(&s[1].conn, &notes.id).unwrap());
    let filed = sharing::filed(&s[0].conn).unwrap().remove(0);
    let taken = Filing {
        came: Came::Taken(member(1).public_key()),
        ..filed.clone()
    };
    acts(&s, 0, Do::File(taken), now + 1);
    follows(&mut s, 0, 1, now + 1);
    assert!(is_not_clean(&s[1].conn, &notes.id).unwrap(), "taken now");
    acts(&s, 0, Do::File(filed), now + 2);
    follows(&mut s, 0, 1, now + 2);
    assert!(is_not_clean(&s[1].conn, &notes.id).unwrap(), "for good");
}

/// Where the list comes before the entry `made/`, the mark set at first
/// holding is cleared at the next read of the lists (rule 25, amended 13
/// November): the desktop is given the laptop's list of "notes" alone, and
/// holds "notes" not clean; then the entry `made/`, and once it reads the
/// lists again it holds "notes" clean, and writes there.
#[test]
fn a_list_that_comes_before_its_entry_made_is_cleared_at_the_next_read() {
    let mut s = bob(3);
    let now = the_desktop_removed_the_tablet(&mut s);
    let notes = made_new(&s, 0, "notes", now);
    let personal = s[0].personal();
    let (made, rest): (Vec<_>, Vec<_>) = s[0]
        .stored()
        .into_iter()
        .partition(|entry| is_made(entry, &personal));
    assert_eq!(made.len(), 1);
    for entry in &rest {
        crate::shared::tests::given(&s, 1, entry, now);
    }
    crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
    out(&s, 1, now);
    assert_eq!(row(&s, 1, &notes).state, State::Held);
    assert!(is_not_clean(&s[1].conn, &notes.id).unwrap(), "no entry yet");
    crate::shared::tests::given(&s, 1, &made[0], now + 1);
    crate::lists::follow(&s[1].conn, &s[1].identity, now + 1).unwrap();
    out(&s, 1, now + 1);
    assert!(!is_not_clean(&s[1].conn, &notes.id).unwrap(), "cleared");
    assert!(writes_there(&s[1].conn, &s[1].identity, &row(&s, 1, &notes)).unwrap());
}

/// A new removal ends it (rule 25, amended 13 November; rule 23): the
/// desktop first holds "notes" before the laptop's entry `made/` comes,
/// and "drafts" whole, clean. It then comes to know of a removal on
/// another branch, of a key that holds nothing of change 2, so its change
/// is still clear: both are marked, and once the entry `made/` of "notes"
/// comes and the lists are read again, neither is cleared.
#[test]
fn a_removal_known_after_first_holding_is_not_undone_by_an_entry_made() {
    let mut s = bob(3);
    let now = the_desktop_removed_the_tablet(&mut s);
    let notes = made_new(&s, 0, "notes", now);
    let drafts = made_new(&s, 0, "drafts", now);
    let personal = s[0].personal();
    let notes_made = crate::shared::made_name(&notes.id);
    let (late, rest): (Vec<_>, Vec<_>) = s[0].stored().into_iter().partition(|entry| {
        entry
            .open(&personal)
            .is_ok_and(|inside| inside.name == notes_made)
    });
    assert_eq!(late.len(), 1);
    for entry in &rest {
        crate::shared::tests::given(&s, 1, entry, now);
    }
    crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
    out(&s, 1, now);
    let conn = &s[1].conn;
    assert!(is_not_clean(conn, &notes.id).unwrap());
    assert!(!is_not_clean(conn, &drafts.id).unwrap());

    let held = crate::person::held(conn).unwrap().unwrap();
    let mut apart = held.statement.statement.clone();
    apart.removed.push(member(9).public_key());
    crate::person::know_removed(conn, &apart, &s.key(1), now + 1, false).unwrap();
    assert!(crate::person::follows_a_clear_change(conn).unwrap());
    assert!(is_not_clean(conn, &drafts.id).unwrap(), "rule 23");
    crate::shared::tests::given(&s, 1, &late[0], now + 2);
    crate::lists::follow(conn, &s[1].identity, now + 2).unwrap();
    out(&s, 1, now + 2);
    assert!(is_not_clean(conn, &notes.id).unwrap(), "not cleared");
    assert!(is_not_clean(conn, &drafts.id).unwrap());
}

/// A device whose change stops being clear, where a key it knows to be
/// removed comes to hold its secret, marks every shared channel it holds
/// not clean, whether it is closed at the door or moves or closes after
/// (rules 3 and 25, amended 13 November): the desktop holds "notes" clean.
/// An entry that the tablet signed, which opens under the secret of change
/// 2, shows that the tablet holds that secret, and closes the desktop at
/// the door. Or the tablet is kept as a holder of change 2 with no close,
/// as a device of the version before left it, and the desktop is closed at
/// its next move. Either way "notes" is not clean.
#[test]
fn a_device_whose_change_stops_being_clear_marks_each_channel_it_holds() {
    for at_the_door in [true, false] {
        let mut s = bob(3);
        let now = the_desktop_removed_the_tablet(&mut s);
        let notes = made_new(&s, 0, "notes", now);
        follows(&mut s, 0, 1, now);
        let conn = &s[1].conn;
        assert!(!is_not_clean(conn, &notes.id).unwrap());
        let tablet = crate::several::identity_of(2);
        if at_the_door {
            let entry = crate::several::entry_by(
                &tablet,
                &s[1].personal(),
                next_under(None, 2).unwrap(),
                "name/late",
                crate::several::text("late"),
                &[],
            );
            crate::take::take(conn, &s[1].identity, &entry, now + 1).unwrap();
        } else {
            let change = followed(&s, 1);
            cordelia_storage::person::keep_holder(
                conn,
                change.number,
                &change.hash,
                &tablet.public_key(),
            )
            .unwrap();
            crate::person::move_to_a_clear_change(conn, &s[1].identity, now + 1).unwrap();
        }
        assert!(!crate::person::follows_a_clear_change(conn).unwrap());
        assert!(
            is_not_clean(conn, &notes.id).unwrap(),
            "at the door: {at_the_door}"
        );
    }
}

/// A device that does not stand applied under a clear change holds no
/// channel clean by the test (rule 25, amended 13 November): the desktop
/// is given the laptop's list of "notes" and its entry `made/`, and then
/// keeps the tablet as a holder of change 2, or is closed, before it reads
/// the lists. It holds "notes" not clean.
#[test]
fn a_device_not_clear_or_closed_holds_no_channel_made_clean() {
    for closed in [false, true] {
        let mut s = bob(3);
        let now = the_desktop_removed_the_tablet(&mut s);
        let notes = made_new(&s, 0, "notes", now);
        s.pass(0, 1);
        let conn = &s[1].conn;
        if closed {
            cordelia_storage::person::set_state(conn, cordelia_storage::person::State::Fork)
                .unwrap();
        } else {
            let change = followed(&s, 1);
            let tablet = crate::several::identity_of(2).public_key();
            cordelia_storage::person::keep_holder(conn, change.number, &change.hash, &tablet)
                .unwrap();
        }
        crate::lists::follow(conn, &s[1].identity, now).unwrap();
        out(&s, 1, now);
        assert_eq!(row(&s, 1, &notes).state, State::Held);
        assert!(is_not_clean(conn, &notes.id).unwrap(), "closed: {closed}");
    }
}

/// A device of the version before stores an entry `made/` and reads
/// nothing of it (rule 25, amended 13 November): the door, which reads the
/// personal channel as that version does, stores the laptop's entry
/// `made/` as no record, and the desktop takes every act of the laptop's
/// list, as the laptop holds them.
#[test]
fn the_door_stores_an_entry_made_as_no_record_and_every_act_is_taken() {
    let mut s = bob(3);
    let now = the_desktop_removed_the_tablet(&mut s);
    made_new(&s, 0, "notes", now);
    labels(&s, 0, &member(1).public_key(), Some("alice"), now);
    let personal = s[0].personal();
    let mut made = 0;
    for entry in s[0].stored() {
        let taken = crate::take::take(&s[1].conn, &s[1].identity, &entry, now).unwrap();
        if is_made(&entry, &personal) {
            made += 1;
            assert!(
                matches!(
                    taken,
                    crate::take::Taken::Own {
                        stored: cordelia_storage::entries::Outcome::Stored,
                        record: None,
                        came_to_count: 0,
                        came_to_add: 0,
                    }
                ),
                "{taken:?}"
            );
        }
    }
    assert_eq!(made, 1);
    crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
    out(&s, 1, now);
    let acts = |n: usize| {
        let holds = crate::lists::holds(&s[n].conn).unwrap();
        let filings: Vec<_> = holds.filings.into_iter().map(|(act, _)| act).collect();
        let labels: Vec<_> = holds.labels.into_iter().map(|(act, _)| act).collect();
        (filings, labels)
    };
    assert_eq!(acts(1), acts(0));
    assert_eq!(acts(1).0.len(), 1);
    assert_eq!(acts(1).1.len(), 1);
}

/// The test of a channel made clears no mark of a recovery (rule 25,
/// amended 13 November; decision 2026-10-10 §3.5): the machine of a
/// recovery brings back "review", and holds it not clean, owed its making
/// anew. An entry `made/` of its own that names the recovery's change
/// does not clear it at the next read of the lists.
#[test]
fn the_test_of_a_channel_made_clears_no_mark_of_a_recovery() {
    let mut s = bob(2);
    let now = s.now + 10;
    let review = holds(&s, 1, 7, "review", now);
    let personal = s[1].personal();
    let handed = s[1].stored();
    let lists = crate::lists::lists_in(&handed, &personal, &[s.key(1)]).unwrap();
    s.change(0, &[0], &[1]);
    let now = s.now + 20;
    let conn = &s[0].conn;
    let shown = crate::recover::Shown {
        gone: vec![(s.key(1), "laptop".into())],
        ..Default::default()
    };
    in_one(conn, || {
        crate::recover::shared_recovered(conn, &s[0].identity, &lists, (&shown, &[]), now)
    })
    .unwrap();
    assert!(is_not_clean(conn, &review.id).unwrap());
    let identity = crate::several::identity_of(0);
    writes_made(&s, 0, &identity, &review, &followed(&s, 0), now);
    crate::lists::follow(conn, &s[0].identity, now + 1).unwrap();
    out(&s, 0, now + 1);
    assert!(is_not_clean(conn, &review.id).unwrap(), "owed");
    assert!(
        st(rows::not_clean_of(conn, &review.id))
            .unwrap()
            .unwrap()
            .owed
    );
}

/// The test is asked again only while the device follows the change it
/// first held the channel under (rule 25, amended 13 November): the
/// desktop first holds "notes" before the laptop's entry `made/` comes,
/// and then renews. An entry `made/` that names the renewal, put in its
/// store, does not clear the mark set under change 2.
#[test]
fn a_mark_set_under_one_change_is_not_asked_again_under_the_next() {
    let mut s = bob(3);
    let now = the_desktop_removed_the_tablet(&mut s);
    let notes = made_new(&s, 0, "notes", now);
    let personal = s[0].personal();
    for entry in s[0].stored() {
        if !is_made(&entry, &personal) {
            crate::shared::tests::given(&s, 1, &entry, now);
        }
    }
    crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
    out(&s, 1, now);
    assert!(is_not_clean(&s[1].conn, &notes.id).unwrap());
    s.change(1, &[0, 1], &[2]);
    assert_eq!(s[1].number(), 3);
    let laptop = crate::several::identity_of(0);
    writes_made(&s, 1, &laptop, &notes, &followed(&s, 1), now + 1);
    crate::lists::follow(&s[1].conn, &s[1].identity, now + 1).unwrap();
    out(&s, 1, now + 1);
    assert!(is_not_clean(&s[1].conn, &notes.id).unwrap());
}

/// The removed key's act, copied and carried, is not clean where it is
/// first held after the removal (rule 25, amended 13 November): the tablet
/// files "thief", and the laptop takes its list and copies the act into
/// its own; the desktop takes the tablet's list too, before the removal,
/// and does not read the lists. The desktop removes the tablet, and the
/// laptop carries its copy into change 2, with an entry `made/` of its own
/// that names change 1, as a copy carried from there would. The desktop
/// first holds "thief" under the tablet's filing, and holds it not clean.
#[test]
fn the_removed_keys_act_copied_and_carried_is_not_clean() {
    let mut s = bob(3);
    let now = s.now + 10;
    s.meet(&[0, 1, 2]);
    let thief = holds(&s, 2, 31, "thief", now);
    s.pass(2, 0);
    crate::lists::follow(&s[0].conn, &s[0].identity, now).unwrap();
    out(&s, 0, now);
    s.pass(2, 1);
    // Taken past the removal's margin before it, so the act stays
    // (decision 2026-10-24 (removal), rule 6).
    s.now += cordelia_core::protocol::REMOVAL_TAKEN_MARGIN_SECS as i64 + 1;
    let before = followed(&s, 0);
    s.change(1, &[0, 1], &[2]);
    s.pass(1, 0);
    assert_eq!(s[0].number(), 2);
    let now = s.now + 10;
    let laptop = crate::several::identity_of(0);
    writes_made(&s, 0, &laptop, &thief, &before, now);
    follows(&mut s, 0, 1, now);
    let desktop = row(&s, 1, &thief);
    assert_eq!(
        desktop.state,
        State::Held,
        "the act stays, taken before its cut"
    );
    assert!(is_not_clean(&s[1].conn, &thief.id).unwrap());
}

/// A filing that is not made is not cleared when its entry `made/` comes
/// after it (rule 25, amended 13 November): the laptop makes "notes" with
/// `shared new`, and then files it as taken from a key. The desktop is
/// given the laptop's list first, and holds "notes" not clean; then the
/// entry `made/`, and the test asked again does not clear it.
#[test]
fn a_channel_taken_is_not_cleared_when_its_entry_made_comes_after() {
    let mut s = bob(3);
    let now = the_desktop_removed_the_tablet(&mut s);
    let notes = made_new(&s, 0, "notes", now);
    let filed = sharing::filed(&s[0].conn).unwrap().remove(0);
    let taken = Filing {
        came: Came::Taken(member(1).public_key()),
        ..filed
    };
    acts(&s, 0, Do::File(taken), now + 1);
    let personal = s[0].personal();
    let (made, rest): (Vec<_>, Vec<_>) = s[0]
        .stored()
        .into_iter()
        .partition(|entry| is_made(entry, &personal));
    for entry in &rest {
        crate::shared::tests::given(&s, 1, entry, now + 1);
    }
    crate::lists::follow(&s[1].conn, &s[1].identity, now + 1).unwrap();
    out(&s, 1, now + 1);
    assert!(is_not_clean(&s[1].conn, &notes.id).unwrap());
    crate::shared::tests::given(&s, 1, &made[0], now + 2);
    crate::lists::follow(&s[1].conn, &s[1].identity, now + 2).unwrap();
    out(&s, 1, now + 2);
    assert!(is_not_clean(&s[1].conn, &notes.id).unwrap(), "taken");
}

// ── Rule 25, amended 13 November: the fix round after its review ────

/// Bob's laptop (0), desktop (1), tablet (2) and phone (3) meet; the
/// desktop removes the tablet (change 2), and the laptop follows that
/// change. The phone is off, on change 1. The time after.
fn the_desktop_removed_the_tablet_with_the_phone_off(s: &mut Several) -> i64 {
    s.meet(&[0, 1, 2, 3]);
    s.change(1, &[0, 1, 3], &[2]);
    s.pass(1, 0);
    assert_eq!(s[0].number(), 2, "the laptop follows the removal");
    assert_eq!(s[3].number(), 1, "the phone is off");
    s.now + 10
}

/// The phone, on change 1, takes the channel the laptop filed as `name`
/// from a share at `now`, so its card is in a list the tablet reads; it
/// then applies the removal, and carries its list into change 2.
fn the_phone_takes_before_it_reads_the_removal(s: &mut Several, name: &str, now: i64) {
    let filed = sharing::filed(&s[0].conn)
        .unwrap()
        .into_iter()
        .find(|filing| filing.name == name)
        .unwrap();
    let channel = filed.channel;
    let taken = Filing {
        came: Came::Taken(member(1).public_key()),
        ..filed
    };
    acts(s, 3, Do::File(taken), now);
    let tablet_reads =
        crate::lists::lists_in(&s[3].stored(), &s[2].personal(), &[s.key(3)]).unwrap();
    assert!(
        filings_of(&tablet_reads).contains(&channel),
        "the window: the tablet reads the phone's list"
    );
    s.pass(1, 3);
    assert_eq!(s[3].number(), 2, "the phone applies the removal");
}

/// The channels that the filings of `lists` name.
fn filings_of(lists: &[([u8; 32], cordelia_crypto::acts::SharedList)]) -> Vec<[u8; 32]> {
    lists
        .iter()
        .flat_map(|(_, list)| crate::lists::acts_of(list))
        .filter_map(|act| match act {
            crate::lists::AnyAct::Filing(filing) => Some(filing.item.channel),
            _ => None,
        })
        .collect()
}

/// A mark set where the filing in force is not one made is kept, though a
/// newer filing made comes after it (rule 25, amended 13 November, as its
/// review found): the laptop makes "notes" after the removal; the phone,
/// which has not read it, takes "notes" from a share, and its card is in a
/// list the tablet reads. The phone applies the removal and carries its
/// list, and the desktop first holds "notes" under the phone's filing, and
/// marks it. The laptop, which has not read the phone's list, renames
/// "notes": a newer filing made, with its entry `made/`. The desktop keeps
/// the mark, as a device that first held "notes" clean and then saw the
/// take does. So it does where it first held "notes" under the laptop's
/// filing, before its entry `made/` came, and then read the take.
#[test]
fn a_mark_set_under_a_take_is_kept_though_a_filing_made_comes_after() {
    for made_first in [false, true] {
        let mut s = bob(4);
        let now = the_desktop_removed_the_tablet_with_the_phone_off(&mut s);
        let notes = made_new(&s, 0, "notes", now);
        if made_first {
            let personal = s[0].personal();
            for entry in s[0].stored() {
                if !is_made(&entry, &personal) {
                    crate::shared::tests::given(&s, 1, &entry, now);
                }
            }
            crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
            out(&s, 1, now);
            assert_eq!(row(&s, 1, &notes).state, State::Held);
            assert!(is_not_clean(&s[1].conn, &notes.id).unwrap(), "no entry");
        }
        the_phone_takes_before_it_reads_the_removal(&mut s, "notes", now + 1);
        follows(&mut s, 3, 1, now + 1);
        assert_eq!(row(&s, 1, &notes).state, State::Held);
        assert!(is_not_clean(&s[1].conn, &notes.id).unwrap(), "taken");
        sharing::rename(&s[0].conn, &s[0].identity, "notes", "design", None, now + 2).unwrap();
        follows(&mut s, 0, 1, now + 2);
        let desktop = row(&s, 1, &notes);
        assert_eq!(desktop.name, "design", "the filing made is in force");
        assert!(
            is_not_clean(&s[1].conn, &notes.id).unwrap(),
            "kept; made first: {made_first}"
        );
        assert!(!writes_there(&s[1].conn, &s[1].identity, &desktop).unwrap());
    }
}

/// The maker too marks a channel it made once the filing in force of it is
/// no longer one made (rule 25, amended 13 November, as its review found):
/// the laptop makes "notes" after the removal, and holds it clean at its
/// next read of the lists. The phone, which has not read the removal,
/// takes "notes", and carries its list into change 2 once it applies the
/// removal. The laptop reads that list, marks "notes" not clean, and
/// writes nothing there.
#[test]
fn the_maker_marks_a_channel_it_made_once_its_filing_is_no_longer_made() {
    let mut s = bob(4);
    let now = the_desktop_removed_the_tablet_with_the_phone_off(&mut s);
    let notes = made_new(&s, 0, "notes", now);
    crate::lists::follow(&s[0].conn, &s[0].identity, now).unwrap();
    out(&s, 0, now);
    assert!(!is_not_clean(&s[0].conn, &notes.id).unwrap(), "made here");
    the_phone_takes_before_it_reads_the_removal(&mut s, "notes", now + 1);
    follows(&mut s, 3, 0, now + 1);
    let laptop = row(&s, 0, &notes);
    assert_eq!(laptop.state, State::Held);
    assert!(is_not_clean(&s[0].conn, &notes.id).unwrap(), "taken");
    assert!(!writes_there(&s[0].conn, &s[0].identity, &laptop).unwrap());
}

/// A record of the channels first held that cannot be read marks every
/// channel held not clean, as a removal does, so a channel held clean does
/// not lose its mark to come (rule 25, amended 13 November): the laptop
/// makes "notes" after the removal and holds it clean; its record is then
/// spoilt, and at its next read of the lists "notes" is not clean there.
#[test]
fn an_unreadable_record_of_the_channels_first_held_marks_them_not_clean() {
    let mut s = bob(4);
    let now = the_desktop_removed_the_tablet_with_the_phone_off(&mut s);
    let notes = made_new(&s, 0, "notes", now);
    crate::lists::follow(&s[0].conn, &s[0].identity, now).unwrap();
    out(&s, 0, now);
    assert!(!is_not_clean(&s[0].conn, &notes.id).unwrap(), "made here");
    cordelia_storage::meta::set(&s[0].conn, cordelia_storage::meta::SHARED_FIRST_HELD, "[{")
        .unwrap();
    crate::lists::follow(&s[0].conn, &s[0].identity, now + 1).unwrap();
    assert!(is_not_clean(&s[0].conn, &notes.id).unwrap(), "unreadable");
    let laptop = row(&s, 0, &notes);
    assert!(!writes_there(&s[0].conn, &s[0].identity, &laptop).unwrap());
    assert_eq!(
        cordelia_storage::meta::get(&s[0].conn, cordelia_storage::meta::SHARED_FIRST_HELD).unwrap(),
        None
    );
}

/// An act of the removed key's taken inside the removal's margin counts
/// for nothing, and the channel it filed is not held later by a rename
/// from a device that took the act earlier (rule 25, amended 13 November;
/// rule 6): the tablet files "thief". The laptop takes its list and copies
/// the act; the desktop takes it inside the ten minutes before the
/// removal, which then cuts it there. The laptop holds "thief" not clean,
/// and so its rename is refused (decision 2026-12-19 (one reset), rule
/// 2). The desktop does not hold "thief".
#[test]
fn an_act_inside_the_margin_is_not_held_later_by_a_rename() {
    let mut s = bob(3);
    let now = s.now + 10;
    s.meet(&[0, 1, 2]);
    let thief = holds(&s, 2, 31, "thief", now);
    s.pass(2, 0);
    crate::lists::follow(&s[0].conn, &s[0].identity, now).unwrap();
    out(&s, 0, now);
    s.now += cordelia_core::protocol::REMOVAL_TAKEN_MARGIN_SECS as i64 + 1;
    s.pass(2, 1);
    s.change(1, &[0, 1], &[2]);
    s.pass(1, 0);
    assert_eq!(s[0].number(), 2);
    let now = s.now + 10;
    assert_eq!(
        row(&s, 0, &thief).state,
        State::Held,
        "taken before its cut"
    );
    follows(&mut s, 0, 1, now);
    assert!(
        kept::channel(&s[1].conn, &thief.id)
            .unwrap()
            .is_none_or(|row| row.state != State::Held),
        "cut on the desktop"
    );
    assert!(is_not_clean(&s[0].conn, &thief.id).unwrap(), "rule 23");
    assert_eq!(
        refusal_word(sharing::rename(
            &s[0].conn,
            &s[0].identity,
            "thief",
            "loot",
            None,
            now + 1
        )),
        "not_clean"
    );
    follows(&mut s, 0, 1, now + 1);
    assert!(
        kept::channel(&s[1].conn, &thief.id)
            .unwrap()
            .is_none_or(|row| row.state != State::Held),
        "still cut on the desktop"
    );
}

/// Decision 2026-12-16 (post-quantum seals), rule 9: a device seals nothing
/// to a key whose ML-KEM key it does not hold, at any of the four places a
/// secret goes to a device, and never falls back to X25519 alone. The
/// hand-over to a new device is refused, with nothing written; a share to
/// another person's device is refused in the rule's words, with nothing
/// written; a change whose device that stays has none is refused before
/// the phrase, naming it, and no entry is built; a reset by hand that keeps
/// a key with none is refused, naming it, and a removal's reset leaves it
/// out and names it. Each, with the key read, goes on.
#[test]
fn a_device_seals_nothing_to_a_key_with_no_kem_key() {
    use crate::adding::add_device;
    use crate::several::{Machine, all_kem, knows_kem_of};
    use crate::sharing::{NO_NEW_KEY, make_share, share_plan, six_words};
    use cordelia_crypto::bech32::encode_public_key;
    use cordelia_crypto::change_entry::{ChangeEntryError, ForPhrase};

    crate::several::only_what_was_read();
    let mut s = bob(2);
    let now = s.now + 10;
    let refused_in = |out: Result<Vec<String>, Failed>| match out {
        Err(Failed::Refused(refusal)) => (refusal.word, refusal.line),
        other => panic!("{other:?}"),
    };

    // The hand-over: a new install whose key device 0 has not read.
    let new = Machine::new(7);
    let before = s[0].everything();
    let added = add_device(&s[0].conn, &s[0].identity, &new.key(), "phone", now);
    assert!(
        matches!(&added, Err(PersonError::NoKemKey(keys)) if keys == &[new.key()]),
        "{added:?}"
    );
    assert_eq!(s[0].everything(), before);

    // A share: to Alice, whose key device 0 has not read.
    let channel = holds(&s, 0, 7, "review", now);
    let alice = member(1);
    let alice_typed = encode_public_key(&alice.public_key()).unwrap();
    let plan = share_plan(
        &s[0].conn,
        &s[0].identity,
        &relays(),
        "review",
        &alice_typed,
        None,
        now,
    )
    .unwrap();
    let before = s[0].everything();
    let (word, line) = refused_in(make_share(
        &s[0].conn,
        &s[0].identity,
        &relays(),
        &plan.what,
        false,
        now,
    ));
    assert_eq!(word, NO_NEW_KEY);
    assert_eq!(
        line,
        format!(
            "This device did not find the device ({}) at {}. \"review\" lives only there. \
             Nothing was done. Update that device. Make sure that its configuration has that \
             relay, and start it. Then try again.",
            six_words(&alice.public_key()),
            relay_shown(&relays(), &AT)
        )
    );
    assert_eq!(s[0].everything(), before);

    // A change: device 1 stays, and device 0 holds no ML-KEM key of it.
    let applied = s[0].held().statement;
    let mut without_1 = all_kem().clone();
    without_1.remove(&s.key(1));
    let refused =
        crate::change::prepare_change(&applied, &s.key(0), s.listed(&[0, 1]), &[], &without_1);
    assert!(
        matches!(&refused, Err(PersonError::NoKemKey(keys)) if keys == &[s.key(1)]),
        "{refused:?}"
    );
    let secret = cordelia_crypto::statement::new_secret().unwrap();
    let next = applied
        .statement
        .next(s.key(0), &secret, s.listed(&[0, 1]), &[])
        .unwrap()
        .sign(&s.phrase.signing_key().unwrap())
        .unwrap();
    assert_eq!(
        cordelia_crypto::change_entry::entry_of(
            &s.phrase,
            &next,
            &ForPhrase::first(secret),
            &without_1,
            1
        )
        .map(|_| ()),
        Err(ChangeEntryError::NoKemKey(1))
    );

    // A reset by hand that keeps Alice: refused, naming her; nothing is
    // made anew.
    written_by(&s, 0, &channel, &[&alice], now);
    let asked = asked_of(&s[0].conn, &s[0].identity, "review", now);
    assert!(asked.contains(&alice_typed), "{asked:?}");
    let keeps = |keep: &[String]| {
        anew_plan(
            &s[0].conn,
            &s[0].identity,
            &relays(),
            "review",
            None,
            &[],
            Some((keep, &asked)),
            now,
        )
        .unwrap()
        .1
        .unwrap()
    };
    let before = s[0].everything();
    let (word, line) = refused_in(make_anew(
        &s[0].conn,
        &s[0].identity,
        &relays(),
        &keeps(std::slice::from_ref(&alice_typed)).what,
        now,
    ));
    assert_eq!(word, NO_NEW_KEY);
    assert!(
        line.contains(&six_words(&alice.public_key()))
            && line.contains("is not updated. Nothing was done"),
        "{line}"
    );
    assert_eq!(s[0].everything(), before);

    // With the keys read, each goes on.
    knows_kem_of(&s[0].conn, &new.identity);
    assert!(add_device(&s[0].conn, &s[0].identity, &new.key(), "phone", now).is_ok());
    knows_kem_of(&s[0].conn, &alice);
    make_anew(
        &s[0].conn,
        &s[0].identity,
        &relays(),
        &keeps(std::slice::from_ref(&alice_typed)).what,
        now,
    )
    .unwrap();

    // A removal's reset: the channel made anew is shared with Alice, and
    // Carol, whose key device 0 has not read, is left out and named.
    let review = holds(&s, 0, 8, "design", now);
    let carol = member(3);
    knows_kem_of(&s[0].conn, &alice);
    written_by(&s, 0, &review, &[&alice, &carol], now);
    for n in 0..2 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
    }
    labels(&s, 0, &alice.public_key(), Some("alice"), now);
    labels(&s, 0, &carol.public_key(), Some("carol"), now);
    s.change(0, &[0], &[1]);
    let said = anew_at_removal(&s[0].conn, &s[0].identity, &relays(), s.now).unwrap();
    let named = said
        .iter()
        .find(|line| {
            line.contains("So the new channel is not for it. Update it, or give it those relays.")
        })
        .unwrap_or_else(|| panic!("{said:?}"));
    assert!(named.contains(&six_words(&carol.public_key())), "{named}");
    assert!(!named.contains(&six_words(&alice.public_key())), "{named}");
}

/// `shared reset` checks before it asks (decision 2026-12-19 (one model),
/// rule 3): its listing asks for each key it keeps or asks about whose
/// ML-KEM key this device does not hold, says of each key it asks about
/// whether it is updated, and names each of the person's own devices that
/// is not, which the command refuses on before its first question. As
/// each key is read, the listing says so.
#[actix_web::test]
async fn the_listing_of_a_reset_says_which_devices_are_updated() {
    use crate::several::knows_kem_of;
    use actix_web::{App, test};
    use cordelia_crypto::bech32::encode_public_key;

    crate::several::only_what_was_read();
    let s = bob(2);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let alice = member(1);
    written_by(&s, 0, &channel, &[&alice], now);
    forgets_kem_of(&s, 0, &s.key(1));
    let desktop = NodeIdentity::from_seed(*s[1].identity.seed()).unwrap();
    let state = actix_web::web::Data::new(crate::several::state_of(
        s.machines.into_iter().next().unwrap(),
    ));
    *state.relays.write().unwrap() = vec![crate::state::RelaySnapshot {
        host: "relay.example.org:9474".into(),
        key: Some(encode_public_key(&AT).unwrap()),
        state: "connected".into(),
        unreachable_secs: None,
        last_tried_secs: None,
        error: None,
        another_version: false,
        tried: Default::default(),
        connection: None,
    }];
    let personal = test::init_service(
        App::new()
            .app_data(state.clone())
            .configure(crate::configure_device_routes),
    )
    .await;
    let listing = || {
        test::TestRequest::post()
            .uri("/api/v1/shared/anew")
            .set_json(serde_json::json!({ "name": "review" }))
            .to_request()
    };
    let alice_typed = encode_public_key(&alice.public_key()).unwrap();

    // The person's other device, and Alice's, are not updated: the desktop
    // is named, and Alice is asked about as not updated.
    let listed: serde_json::Value = test::call_and_read_body_json(&personal, listing()).await;
    let own = listed["own_not_updated"].as_array().unwrap();
    assert_eq!(own.len(), 1, "{listed}");
    let desktop_words = sharing::six_words(&desktop.public_key());
    assert!(
        own[0].as_str().unwrap().contains(&desktop_words),
        "{listed}"
    );
    assert_eq!(listed["ask"][0]["key"], alice_typed.as_str());
    assert_eq!(listed["ask"][0]["updated"], false, "{listed}");
    // Each key it lacks is asked for at the relays, as a command asks.
    let asked: Vec<Vec<u8>> = {
        let conn = state.db.lock().unwrap();
        let mut rows = conn
            .prepare("SELECT key FROM kem_keys WHERE signed IS NULL AND asked_at > 0")
            .unwrap();
        rows.query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert!(asked.contains(&desktop.public_key().to_vec()), "{asked:?}");
    assert!(asked.contains(&alice.public_key().to_vec()), "{asked:?}");

    // The desktop's key is read: no own device is named.
    knows_kem_of(&state.db.lock().unwrap(), &desktop);
    let listed: serde_json::Value = test::call_and_read_body_json(&personal, listing()).await;
    assert_eq!(listed["own_not_updated"], serde_json::json!([]), "{listed}");
    assert_eq!(listed["ask"][0]["updated"], false, "{listed}");

    // And Alice's: she is updated.
    knows_kem_of(&state.db.lock().unwrap(), &alice);
    let listed: serde_json::Value = test::call_and_read_body_json(&personal, listing()).await;
    assert_eq!(listed["ask"][0]["updated"], true, "{listed}");
}

/// Device `n` owes the channel `channel` a reset after the switch, as
/// schema step 36 notes each channel held when this version took a
/// database over (decision 2026-12-16 (post-quantum seals), rule 13).
fn owes_the_switch(s: &Several, n: usize, channel: &Shared) {
    s[n].conn
        .execute(
            "INSERT INTO shared_switch_owed (channel) VALUES (?1)",
            [&channel.id[..]],
        )
        .unwrap();
}

/// Where each channel owed a reset after the switch stands on device `n`,
/// by name.
fn after_the_switch_on(s: &Several, n: usize) -> Vec<(String, &'static str)> {
    after_the_switch(&s[n].conn, &s[n].identity)
        .unwrap()
        .into_iter()
        .map(|owed| match owed {
            AfterTheSwitch::Resets(row) => (row.name, "resets"),
            AfterTheSwitch::Waits(row, _) => (row.name, "waits"),
            AfterTheSwitch::ForItsMaker(row) => (row.name, "for_its_maker"),
        })
        .collect()
}

/// After the switch only the person who made a shared channel resets it,
/// once (decision 2026-12-16 (post-quantum seals), rule 13). Bob made
/// "ours", and took "theirs" from Alice's share before the switch. His
/// laptop resets "ours" with no key asked about, sealed to each key that
/// stays; his desktop, which follows the lists, resets nothing again. He
/// is never asked to reset "theirs", whose status line says that its maker
/// resets it until her offer reaches him, and he moves to it; he is asked
/// nothing of the channel made anew, or of one shared after the switch.
#[test]
fn only_the_maker_resets_a_shared_channel_after_the_switch() {
    let mut s = bob(2);
    let now = s.now + 10;
    let alice = member(1);
    let ours = made_new(&s, 0, "ours", now);
    let mut taken = filing(8, "theirs");
    taken.came = Came::Taken(alice.public_key());
    acts(&s, 0, Do::File(taken), now);
    let theirs = Shared::of(8);
    labels(&s, 0, &alice.public_key(), Some("alice"), now);
    written_by(&s, 0, &ours, &[&alice], now);
    written_by(&s, 0, &theirs, &[&alice], now);
    s.meet(&[0, 1]);
    for n in 0..2 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
        owes_the_switch(&s, n, &ours);
        owes_the_switch(&s, n, &theirs);
    }
    // A channel shared after the switch is owed nothing.
    holds(&s, 0, 9, "after", now);

    let mut owed = after_the_switch_on(&s, 0);
    owed.sort();
    assert_eq!(
        owed,
        [
            ("ours".to_string(), "resets"),
            ("theirs".to_string(), "for_its_maker")
        ]
    );
    let shared = shared_status(&s, 0, now);
    assert_eq!(
        shared["reset_by_its_maker"][0]["says"],
        "\"theirs\" waits for the person who made it. They must reset it after the update. If \
         they left it, run cordelia shared reset theirs"
    );
    assert_eq!(shared["reset_by_its_maker"].as_array().unwrap().len(), 1);
    assert_eq!(shared["reset_waits"], serde_json::json!([]));

    let conn = &s[0].conn;
    let all = |_: &Channel| true;
    assert_eq!(
        reset_after_the_switch(conn, &s[0].identity, now, &all).unwrap(),
        1
    );
    let offer = st(rows::offer_from(conn, &ours.id, &s.key(0)))
        .unwrap()
        .unwrap();
    assert!(offer.sealed_to.contains(&alice.public_key()));
    assert!(offer.sealed_to.contains(&s.key(1)));
    assert_eq!(row(&s, 0, &ours).state, State::Moved);
    let new = filed_as(&s, 0, "ours");
    assert_ne!(new.id, ours.id);
    // Once: nothing is owed of "ours", or of the channel made anew.
    assert_eq!(
        after_the_switch_on(&s, 0),
        [("theirs".to_string(), "for_its_maker")]
    );
    assert_eq!(
        reset_after_the_switch(conn, &s[0].identity, now, &all).unwrap(),
        0
    );
    // The desktop follows the laptop's lists, and resets nothing.
    follows(&mut s, 0, 1, now);
    assert_eq!(
        reset_after_the_switch(&s[1].conn, &s[1].identity, now, &all).unwrap(),
        0
    );
    assert_eq!(filed_as(&s, 1, "ours").id, new.id);
    assert_eq!(
        after_the_switch_on(&s, 1),
        [("theirs".to_string(), "for_its_maker")]
    );

    // Alice resets "theirs": Bob moves to her offer, and is owed nothing.
    stores(
        &s,
        0,
        &offer_by(
            &alice,
            &theirs,
            20,
            &[alice.public_key(), s.key(0), s.key(1)],
            now,
            2,
        ),
        now,
    );
    // Once the offer is read, nothing more is said of the reset.
    assert!(after_the_switch_on(&s, 0).is_empty());
    let conn = &s[0].conn;
    let plan = move_plan(conn, &s[0].identity, &relays(), "theirs", None, None, now).unwrap();
    make_move(conn, &s[0].identity, &plan.what, now).unwrap();
    assert_eq!(
        reset_after_the_switch(conn, &s[0].identity, now, &all).unwrap(),
        0
    );
    assert!(after_the_switch_on(&s, 0).is_empty());
    assert!(st(rows::switch_owed(conn)).unwrap().is_empty());
    let shared = shared_status(&s, 0, now);
    assert_eq!(shared["reset_by_its_maker"], serde_json::json!([]));
}

/// The reset that a device makes on its own after the switch waits while a
/// list that names the channel waits for the person's yes (decision
/// 2026-11-06 (joining), rule 2.8; decision 2026-12-16 (post-quantum
/// seals), rule 13): without the yes it would keep only the keys the person
/// labelled. Once they say yes, it keeps the keys the list names.
#[test]
fn a_reset_after_the_switch_waits_for_the_yes_to_the_list() {
    let s = bob(1);
    let now = s.now + 10;
    let ours = made_new(&s, 0, "ours", now);
    let alice = member(1);
    written_by(&s, 0, &ours, &[&alice], now);
    owes_the_switch(&s, 0, &ours);
    let repository = "example.org/team/project";
    let listed = [s.key(0), alice.public_key()];
    follows_a_list_with_no_yes(&s, 0, repository, &ours.id, &[], &listed, now);
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    let resets = || reset_after_the_switch(conn, identity, now, &|_: &Channel| true).unwrap();
    assert!(after_the_switch_on(&s, 0).is_empty());
    assert_eq!(resets(), 0);
    assert_eq!(filed_as(&s, 0, "ours").id, ours.id, "not reset");

    follows::set_channel(conn, repository, &ours.id).unwrap();
    assert_eq!(resets(), 1);
    let offer = st(rows::offer_from(conn, &ours.id, &s.key(0)))
        .unwrap()
        .unwrap();
    assert!(offer.sealed_to.contains(&alice.public_key()));
}

/// The person who made a shared channel resets it after the switch only
/// once every key that stays has an ML-KEM key (decision 2026-12-16
/// (post-quantum seals), rules 9 and 13): until then it waits, and the
/// maker's devices name each key that has none, in an amber line. Dave's
/// key has none at the relays: nothing is reset, and no offer is written;
/// once it has one, the reset seals to him.
#[test]
fn the_maker_waits_for_every_kem_key() {
    use crate::sharing::six_words;
    let s = bob(1);
    let now = s.now + 10;
    let ours = made_new(&s, 0, "ours", now);
    let alice = member(1);
    // No device of the tests: no ML-KEM key of it is at the relays.
    let dave = NodeIdentity::generate().unwrap();
    for member in [&alice, &dave] {
        labels(&s, 0, &member.public_key(), Some("a member"), now);
    }
    written_by(&s, 0, &ours, &[&alice, &dave], now);
    owes_the_switch(&s, 0, &ours);
    let (conn, identity) = (&s[0].conn, &s[0].identity);

    let owed = after_the_switch(conn, identity).unwrap();
    assert!(
        matches!(&owed[..], [AfterTheSwitch::Waits(row, keys)]
            if row.name == "ours" && keys == &[dave.public_key()]),
        "{owed:?}"
    );
    let all = |_: &Channel| true;
    assert_eq!(
        reset_after_the_switch(conn, identity, now, &all).unwrap(),
        0
    );
    assert!(
        st(rows::offer_from(conn, &ours.id, &s.key(0)))
            .unwrap()
            .is_none()
    );
    assert_eq!(row(&s, 0, &ours).state, State::Held);
    let shared = shared_status(&s, 0, now);
    let dave_form = format!("({}) \"a member\"", six_words(&dave.public_key()));
    assert_eq!(
        shared["reset_waits"],
        serde_json::json!([{
            "channel": "ours",
            "devices": [dave_form],
            "waits_for": [{ "device": dave_form, "own": false }],
            "says": format!("\"ours\" is not reset yet: {dave_form} is not updated"),
        }])
    );
    assert_eq!(
        reset_waits_line("ours", &["a".into(), "b".into()]),
        "\"ours\" is not reset yet: a and b are not updated"
    );

    // Dave updates: his key is at the relays, and the reset seals to him.
    crate::several::known(&dave);
    assert_eq!(
        reset_after_the_switch(conn, identity, now, &all).unwrap(),
        1
    );
    let offer = st(rows::offer_from(conn, &ours.id, &s.key(0)))
        .unwrap()
        .unwrap();
    assert!(offer.sealed_to.contains(&dave.public_key()));
    assert!(offer.sealed_to.contains(&alice.public_key()));
}

/// Device `n` holds no ML-KEM key of the device whose key is `key`: as
/// before that device updated.
fn forgets_kem_of(s: &Several, n: usize, key: &[u8; 32]) {
    s[n].conn
        .execute("DELETE FROM kem_keys WHERE key = ?1", [&key[..]])
        .unwrap();
}

/// The status says of each device a reset after the switch waits for
/// whether it is one of the person's own (decision 2026-12-19 (one model),
/// rule 2): only then can the person end the wait, and the hold keeps its
/// level. The desktop, and Alice, have no ML-KEM key at the relays.
#[test]
fn a_reset_that_waits_says_which_devices_are_the_persons_own() {
    use crate::sharing::six_words;
    crate::several::only_what_was_read();
    let s = bob(2);
    let now = s.now + 10;
    let ours = made_new(&s, 0, "ours", now);
    let alice = member(1);
    labels(&s, 0, &alice.public_key(), Some("alice"), now);
    written_by(&s, 0, &ours, &[&alice], now);
    owes_the_switch(&s, 0, &ours);
    forgets_kem_of(&s, 0, &s.key(1));
    let shared = shared_status(&s, 0, now);
    let waits = &shared["reset_waits"][0];
    let waits_for = waits["waits_for"].as_array().unwrap();
    assert_eq!(waits_for.len(), 2, "{shared}");
    assert_eq!(
        waits["devices"],
        serde_json::json!(
            waits_for
                .iter()
                .map(|one| &one["device"])
                .collect::<Vec<_>>()
        )
    );
    let of = |key: &[u8; 32]| {
        waits_for
            .iter()
            .find(|one| one["device"].as_str().unwrap().contains(&six_words(key)))
            .unwrap_or_else(|| panic!("{shared}"))
    };
    assert_eq!(of(&s.key(1))["own"], true, "{shared}");
    assert!(
        of(&s.key(1))["device"]
            .as_str()
            .unwrap()
            .starts_with("your own device"),
        "{shared}"
    );
    assert_eq!(of(&alice.public_key())["own"], false, "{shared}");
}

/// A reset after the switch that waits for a key's ML-KEM key asks for it
/// as a command asks, the first time this device finds it waiting
/// (decision 2026-12-16 (post-quantum seals), rules 9 and 13). The node
/// read Dave's key channel just before his device wrote its key there, and
/// would read it again only in ten minutes; from the reset's first wait it
/// is read at each pass for an hour, and then every ten minutes again: a
/// later wait asks no more. Once it is read, the reset is made.
#[test]
fn a_reset_that_waits_reads_its_keys_at_each_pass_for_an_hour() {
    use cordelia_core::protocol::{KEM_KEY_READ_AGAIN_SECS, PAIR_KEY_TYPED_SECS};
    use std::collections::HashMap;
    let s = bob(1);
    let now = s.now + 10;
    let ours = made_new(&s, 0, "ours", now);
    let dave = NodeIdentity::generate().unwrap();
    let key = dave.public_key();
    labels(&s, 0, &key, Some("a member"), now);
    written_by(&s, 0, &ours, &[&dave], now);
    owes_the_switch(&s, 0, &ours);
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    // The node asks for each key a channel shows, and read his: none.
    let node_asks = |at: i64| cordelia_storage::kem_keys::ask(conn, &key, false, at).unwrap();
    node_asks(now - 1);
    crate::kem::not_found(conn, &key, now - 1).unwrap();
    // What the node reads at the channel's relay.
    let wanted =
        |at: i64| crate::kem::wanted_at(conn, identity, &HashMap::new(), Some(&AT), at).unwrap();
    assert!(wanted(now).is_empty());

    let all = |_: &Channel| true;
    assert_eq!(
        reset_after_the_switch(conn, identity, now, &all).unwrap(),
        0
    );
    assert_eq!(wanted(now + 1), [key]);
    crate::kem::not_found(conn, &key, now + 60).unwrap();
    assert_eq!(wanted(now + 61), [key]);

    // After the hour, every ten minutes: the reset, waiting still, asks no
    // more.
    let later = now + PAIR_KEY_TYPED_SECS + 1;
    node_asks(later);
    assert_eq!(
        reset_after_the_switch(conn, identity, later, &all).unwrap(),
        0
    );
    crate::kem::not_found(conn, &key, later).unwrap();
    assert!(wanted(later + 1).is_empty());
    assert_eq!(wanted(later + KEM_KEY_READ_AGAIN_SECS), [key]);

    // His key is read: the reset is made.
    crate::several::known(&dave);
    assert_eq!(
        reset_after_the_switch(conn, identity, later, &all).unwrap(),
        1
    );
}

/// Each of the person's devices whose ML-KEM key this device does not
/// hold has not updated yet, and the look names it (decision 2026-12-16
/// (post-quantum seals), rule 9), until its key is read; this device does
/// not name itself. A device on a hybrid change has no update to finish
/// (rule 12).
#[test]
fn a_device_with_no_new_key_is_named_until_it_updates() {
    use crate::look::{Shown, look};
    use crate::several::knows_kem_of;
    use crate::state::AtRelays;

    crate::several::only_what_was_read();
    let s = bob(2);
    let now = s.now + 10;
    // The laptop read the desktop's in the personal channel: it is as if
    // the desktop had not updated yet.
    s[0].conn
        .execute("DELETE FROM kem_keys WHERE key = ?1", [&s.key(1)[..]])
        .unwrap();
    let seen = look(&s[0].conn, &s[0].identity, &AtRelays::default(), now).unwrap();
    assert!(!seen.finish_update);
    // The desktop was added since the statement, and counts.
    let desktop: &Shown = &seen
        .added
        .iter()
        .find(|device| device.device.key == encode_public_key(&s.key(1)).unwrap())
        .unwrap()
        .device;
    assert_eq!(seen.not_updated, std::slice::from_ref(desktop));
    knows_kem_of(&s[0].conn, &s[1].identity);
    let seen = look(&s[0].conn, &s[0].identity, &AtRelays::default(), now).unwrap();
    assert!(seen.not_updated.is_empty());
}

/// What a command refused on a device on a change of an old layout says.
fn finish_update_first<T: std::fmt::Debug>(out: Out<T>, what: &str) {
    match out {
        Err(Failed::Refused(refusal)) => {
            assert_eq!(refusal.word, "finish_update", "{what}");
            assert_eq!(refusal.line, sharing::FINISH_UPDATE_FIRST, "{what}");
        }
        other => panic!("{what}: {other:?}"),
    }
}

/// A share by `from` of `card` for `to`, made at `made`, in their share
/// pair channel.
fn share_of(from: &NodeIdentity, to: &[u8; 32], card: &Card, made: i64) -> CheckedEntry {
    let (_, secret) = crate::shared_pass::share_pair(from, to).unwrap();
    let share = cordelia_crypto::share::Share {
        made: u64::try_from(made).unwrap(),
        for_key: *to,
        card: card.clone(),
    };
    let name = cordelia_crypto::share::share_name(&card.channel_id().unwrap());
    let value = share
        .to_value(&from.public_key(), &crate::several::kem_of(to))
        .unwrap();
    crate::several::entry_by(from, &secret, 1, &name, Value::Other(value), &[])
}

/// A device still on a change of an old layout files no shared channel's
/// card, and resets none (decision 2026-12-16 (post-quantum seals), rules
/// 12 and 13): its personal channel's secret was sealed with X25519 alone,
/// which a harvest opens, and so would the card. `shared new`, `accept
/// --channel`, `shared reset` and `shared move` refuse, before the yes and
/// at it, in the record's words; a share typed for before is found and
/// not taken; a channel owed its reset after the switch is neither reset
/// nor said to wait. Each filing is as it was. Once the person renews, the
/// move is made, the share is taken, and the reset is owed.
#[test]
fn on_an_old_change_no_card_is_filed() {
    let mut s = bob(1);
    let now = s.now + 10;
    let alice = member(1);
    let ours = made_new(&s, 0, "ours", now);
    let mut taken = filing(8, "theirs");
    taken.came = Came::Taken(alice.public_key());
    acts(&s, 0, Do::File(taken), now);
    let theirs = Shared::of(8);
    labels(&s, 0, &alice.public_key(), Some("alice"), now);
    written_by(&s, 0, &ours, &[&alice], now);
    written_by(&s, 0, &theirs, &[&alice], now);
    owes_the_switch(&s, 0, &ours);
    // Alice resets "theirs": Bob may move to her offer.
    let keys = [alice.public_key(), s.key(0)];
    stores(&s, 0, &offer_by(&alice, &theirs, 20, &keys, now, 2), now);
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    // Planned on the hybrid change, and made on the old; and a key typed
    // for a channel, whose share is found on the old.
    let moving = move_plan(conn, identity, &relays(), "theirs", None, None, now).unwrap();
    let listed = asked_of(conn, identity, "ours", now);
    let keep = Some((&[][..], &listed[..]));
    let (_, anew) = anew_plan(conn, identity, &relays(), "ours", None, &[], keep, now).unwrap();
    let anew = anew.unwrap();
    let typed = sharing::TypeFor {
        key: alice.public_key(),
        name: "hers".into(),
    };
    sharing::type_for_a_channel(conn, &typed, now).unwrap();
    let typing = cordelia_storage::shared_sharing::typed_key(conn, &typed.key)
        .unwrap()
        .unwrap();
    let share = share_of(&alice, &s.key(0), &new_card(30), now);
    let before = sharing::filed(conn).unwrap();

    s.on_an_old_change(0);
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    let new = sharing::New {
        name: "later".into(),
        relays: relays(),
    };
    finish_update_first(sharing::new_plan(conn, &relays(), "later", &[]), "new_plan");
    finish_update_first(sharing::make_new(conn, identity, &new, now), "make_new");
    let key = encode_public_key(&alice.public_key()).unwrap();
    finish_update_first(
        sharing::accept_plan(conn, identity, &relays(), &key, "hers", now),
        "accept_plan",
    );
    finish_update_first(
        sharing::type_for_a_channel(conn, &typed, now),
        "type_for_a_channel",
    );
    let found = std::slice::from_ref(&share);
    assert_eq!(
        sharing::take_share(conn, identity, &typing, found, &relays(), now).unwrap(),
        sharing::Became::Refused("finish_update")
    );
    finish_update_first(
        anew_plan(conn, identity, &relays(), "ours", None, &[], keep, now),
        "anew_plan",
    );
    finish_update_first(
        make_anew(conn, identity, &relays(), &anew.what, now),
        "make_anew",
    );
    finish_update_first(
        move_plan(conn, identity, &relays(), "theirs", None, None, now),
        "move_plan",
    );
    finish_update_first(make_move(conn, identity, &moving.what, now), "make_move");

    // Nothing owed is reset, or said to wait.
    assert!(after_the_switch_on(&s, 0).is_empty());
    let all = |_: &Channel| true;
    assert_eq!(
        reset_after_the_switch(conn, identity, now, &all).unwrap(),
        0
    );
    assert_eq!(st(rows::switch_owed(conn)).unwrap(), [ours.id]);
    assert!(
        st(rows::offer_from(conn, &ours.id, &s.key(0)))
            .unwrap()
            .is_none()
    );
    assert_eq!(sharing::filed(conn).unwrap(), before);

    // The person renews: the move is made, the share is taken, and the
    // reset is owed.
    s.change(0, &[0], &[]);
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    crate::lists::follow(conn, identity, now).unwrap();
    out(&s, 0, now);
    make_move(conn, identity, &moving.what, now).unwrap();
    assert_eq!(filed_as(&s, 0, "theirs").id, moving.what.to.channel);
    assert!(matches!(
        sharing::take_share(conn, identity, &typing, found, &relays(), now).unwrap(),
        sharing::Became::Taken(_)
    ));
    assert_eq!(
        filed_as(&s, 0, "hers").id,
        new_card(30).channel_id().unwrap()
    );
    assert_eq!(after_the_switch_on(&s, 0), [("ours".to_string(), "resets")]);
}

/// A channel the person made anew before the switch, at a removal or with
/// `shared reset`, is filed as moved to, on the device that made it too;
/// it is still the person's to reset after the switch (decision 2026-12-16
/// (post-quantum seals), rule 13, as built), once the person has renewed:
/// the device that made it anew keeps that it did, and the desktop, which
/// held the channel and read the laptop's offer there before it moved by
/// the person's list, knows the offer is by the laptop's key. A channel
/// another person made anew, which the person moved to, is that person's
/// to reset, whoever made it first: Alice's offer is in her own slot.
#[test]
fn a_channel_made_anew_before_the_switch_is_reset_by_whoever_made_it_anew() {
    let mut s = bob(2);
    let now = s.now + 10;
    let alice = member(1);
    labels(&s, 0, &alice.public_key(), Some("alice"), now);
    // Bob made "ours" and "mine", and each device holds both.
    let first = made_new(&s, 0, "ours", now);
    let mine = made_new(&s, 0, "mine", now);
    for channel in [&first, &mine] {
        written_by(&s, 0, channel, &[&alice], now);
    }
    follows(&mut s, 0, 1, now);
    // Before the switch the laptop made "ours" anew, and Alice made "mine"
    // anew: the laptop moved to hers.
    let ours = made_anew_on(&s, 0, "ours", now);
    assert_ne!(ours.id, first.id);
    assert!(matches!(row(&s, 0, &ours).came, kept::Came::Moved(from) if from == first.id));
    let keys = [alice.public_key(), s.key(0), s.key(1)];
    stores(&s, 0, &offer_by(&alice, &mine, 21, &keys, now, 2), now);
    let conn = &s[0].conn;
    let plan = move_plan(conn, &s[0].identity, &relays(), "mine", None, None, now).unwrap();
    make_move(conn, &s[0].identity, &plan.what, now).unwrap();
    out(&s, 0, now);
    let hers = filed_as(&s, 0, "mine");
    assert_ne!(hers.id, mine.id);
    // Then the person renewed, on the laptop, and the desktop follows.
    s.change(0, &[0, 1], &[]);
    let now = s.now + 10;
    for n in 0..2 {
        if n == 1 {
            follows(&mut s, 0, 1, now);
        }
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
        assert_eq!(filed_as(&s, n, "ours").id, ours.id);
        assert_eq!(filed_as(&s, n, "mine").id, hers.id);
        owes_the_switch(&s, n, &ours);
        owes_the_switch(&s, n, &hers);
        let mut owed = after_the_switch_on(&s, n);
        owed.sort();
        assert_eq!(
            owed,
            [
                ("mine".to_string(), "for_its_maker"),
                ("ours".to_string(), "resets"),
            ],
            "{n}"
        );
    }
    let all = |_: &Channel| true;
    assert_eq!(
        reset_after_the_switch(&s[0].conn, &s[0].identity, now, &all).unwrap(),
        1
    );
    assert_ne!(filed_as(&s, 0, "ours").id, ours.id);
    assert_eq!(
        after_the_switch_on(&s, 0),
        [("mine".to_string(), "for_its_maker")]
    );
}

// ── Decision 2026-12-19 (one reset) ──────────────────────────────────

/// Bob's laptop holds "notes", which his desktop and tablet follow; the
/// desktop removes the tablet, the laptop follows that change, and the
/// laptop makes "notes" anew, writing its entry `made/` (rule 1). Returns
/// the new channel and the time after.
fn the_laptop_reset_notes(s: &mut Several) -> (Shared, i64) {
    let old = holds(s, 0, 9, "notes", s.now + 10);
    let now = the_desktop_removed_the_tablet(s);
    assert!(is_not_clean(&s[0].conn, &old.id).unwrap(), "rule 23");
    let new = made_anew_on(s, 0, "notes", now);
    assert_eq!(
        made_entries(s, 0),
        [(
            crate::shared::made_name(&new.id),
            Value::Other(crate::shared::made_value(&followed(s, 0)))
        )],
        "rule 1"
    );
    (new, now)
}

/// Device `to` is given what device `from` holds, but for each entry
/// `made/` that `author` signed; it follows the lists. Returns those
/// entries.
fn given_but_made_by(
    s: &Several,
    from: usize,
    to: usize,
    author: &[u8; 32],
    now: i64,
) -> Vec<CheckedEntry> {
    let personal = s[from].personal();
    let (made, rest): (Vec<_>, Vec<_>) = s[from]
        .stored()
        .into_iter()
        .partition(|entry| is_made(entry, &personal) && entry.author == *author);
    for entry in &rest {
        crate::shared::tests::given(s, to, entry, now);
    }
    crate::lists::follow(&s[to].conn, &s[to].identity, now).unwrap();
    out(s, to, now);
    made
}

/// Device `n` is given `entries` and follows the lists.
fn given_then_follows(s: &Several, n: usize, entries: &[CheckedEntry], now: i64) {
    for entry in entries {
        crate::shared::tests::given(s, n, entry, now);
    }
    crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
    out(s, n, now);
}

/// Where the list of a reset comes before its entry `made/`, the channel is
/// not clean until the entry comes, then clean (rule 2): the desktop is
/// given the laptop's list of the new "notes" alone, and then the entry.
#[test]
fn a_reset_whose_list_comes_before_its_entry_is_clean_once_the_entry_comes() {
    let mut s = bob(3);
    let (new, now) = the_laptop_reset_notes(&mut s);
    let laptop = s.key(0);
    let made = given_but_made_by(&s, 0, 1, &laptop, now);
    assert_eq!(made.len(), 1);
    assert_eq!(row(&s, 1, &new).state, State::Held);
    assert!(is_not_clean(&s[1].conn, &new.id).unwrap(), "no entry yet");
    given_then_follows(&s, 1, &made, now + 1);
    assert!(!is_not_clean(&s[1].conn, &new.id).unwrap(), "cleared");
    assert!(writes_there(&s[1].conn, &s[1].identity, &row(&s, 1, &new)).unwrap());
}

/// A channel made anew counts only where the device that made the act in
/// force wrote its own entry `made/` (rule 2): the laptop resets "notes"
/// and the desktop holds it clean. The desktop then files it again, as
/// made anew and with no entry of its own, as a move to the offer under an
/// earlier change would. The laptop, which made it, marks it once it reads
/// that list, though its own entry is there, and refuses to rename it: its
/// own entry would vouch for its act. The phone, which first holds it
/// then, holds it not clean.
#[test]
fn a_channel_made_anew_is_clean_only_by_the_entry_of_the_maker_of_its_act() {
    let mut s = bob(4);
    let old = holds(&s, 0, 9, "notes", s.now + 10);
    s.meet(&[0, 1, 2, 3]);
    s.change(1, &[0, 1, 3], &[2]);
    s.pass(1, 0);
    assert_eq!(s[0].number(), 2);
    let now = s.now + 10;
    assert!(is_not_clean(&s[0].conn, &old.id).unwrap(), "rule 23");
    let new = made_anew_on(&s, 0, "notes", now);
    follows(&mut s, 0, 1, now);
    assert!(!is_not_clean(&s[1].conn, &new.id).unwrap(), "one reset");

    let filed = sharing::filed(&s[1].conn)
        .unwrap()
        .into_iter()
        .find(|filing| filing.name == "notes")
        .unwrap();
    assert_eq!(filed.came, Came::Moved(old.id));
    acts(&s, 1, Do::File(filed), now + 1);
    follows(&mut s, 1, 0, now + 1);
    assert!(is_not_clean(&s[0].conn, &new.id).unwrap(), "the laptop");
    assert_eq!(
        refusal_word(sharing::rename(
            &s[0].conn,
            &s[0].identity,
            "notes",
            "design",
            None,
            now + 2
        )),
        "not_clean"
    );
    follows(&mut s, 1, 3, now + 1);
    assert_eq!(row(&s, 3, &new).state, State::Held);
    assert!(is_not_clean(&s[3].conn, &new.id).unwrap(), "the phone");
}

/// A rename keeps a channel made anew clean, and is refused where the
/// channel is not clean (rule 2): the laptop resets "notes". The desktop
/// holds it clean and renames it, writing an entry `made/` of its own
/// first. The laptop holds the channel not clean until that entry comes,
/// then clean. On a desktop given the list before the entry, which holds
/// it not clean, the rename is refused, and the laptop's act stays in
/// force.
#[test]
fn a_rename_keeps_a_channel_made_anew_clean_and_is_refused_where_it_is_not() {
    for clean_there in [true, false] {
        let mut s = bob(3);
        let (new, now) = the_laptop_reset_notes(&mut s);
        let (laptop, desktop) = (s.key(0), s.key(1));
        if clean_there {
            follows(&mut s, 0, 1, now);
        } else {
            given_but_made_by(&s, 0, 1, &laptop, now);
        }
        assert_eq!(
            !is_not_clean(&s[1].conn, &new.id).unwrap(),
            clean_there,
            "{clean_there}"
        );
        let renamed = sharing::rename(&s[1].conn, &s[1].identity, "notes", "design", None, now + 1);
        if !clean_there {
            assert_eq!(refusal_word(renamed), "not_clean");
            assert_eq!(row(&s, 1, &new).name, "notes");
            continue;
        }
        renamed.unwrap();
        let made = given_but_made_by(&s, 1, 0, &desktop, now + 1);
        assert_eq!(made.len(), 1);
        assert_eq!(row(&s, 0, &new).name, "design");
        assert!(
            is_not_clean(&s[0].conn, &new.id).unwrap(),
            "the entry has not come"
        );
        given_then_follows(&s, 0, &made, now + 2);
        assert!(!is_not_clean(&s[0].conn, &new.id).unwrap(), "it came");
    }
}

/// What the version before left of each reset on device `n`: no entry
/// `made/`, and no record of first holding.
fn as_the_version_before(s: &Several, n: usize) {
    let personal = s[n].personal();
    for entry in s[n].stored() {
        if is_made(&entry, &personal) {
            s[n].conn
                .execute(
                    "DELETE FROM entries WHERE channel_id = ?1 AND slot = ?2 AND author = ?3",
                    rusqlite::params![&entry.channel[..], &entry.slot[..], &entry.author[..]],
                )
                .unwrap();
        }
    }
    meta::remove(&s[n].conn, meta::SHARED_FIRST_HELD).unwrap();
}

/// After the upgrade, a reset made before it is clean on the person's
/// other devices (rules 3 and 4): the laptop resets "notes" under the
/// version before, which writes no entry `made/`; the desktop holds the new
/// channel not clean, and keeps no record of it. The desktop's steps after
/// the upgrade keep one, and clear nothing. The laptop's write its entry,
/// once. Once the desktop has it, it holds the channel clean.
#[test]
fn after_the_upgrade_a_reset_made_before_is_clean_on_the_other_devices() {
    let mut s = bob(3);
    let (new, now) = the_laptop_reset_notes(&mut s);
    as_the_version_before(&s, 0);
    follows(&mut s, 0, 1, now);
    assert!(
        is_not_clean(&s[1].conn, &new.id).unwrap(),
        "the version before"
    );
    meta::remove(&s[1].conn, meta::SHARED_FIRST_HELD).unwrap();

    assert_eq!(
        once_after_the_upgrade(&s[1].conn, &s[1].identity, now + 1).unwrap(),
        0
    );
    assert!(once_after_the_upgrade_done(&s[1].conn));
    crate::lists::follow(&s[1].conn, &s[1].identity, now + 1).unwrap();
    assert!(is_not_clean(&s[1].conn, &new.id).unwrap(), "no entry yet");

    assert_eq!(
        once_after_the_upgrade(&s[0].conn, &s[0].identity, now + 1).unwrap(),
        1,
        "rule 3"
    );
    assert_eq!(
        made_entries(&s, 0),
        [(
            crate::shared::made_name(&new.id),
            Value::Other(crate::shared::made_value(&followed(&s, 0)))
        )]
    );
    assert_eq!(
        once_after_the_upgrade(&s[0].conn, &s[0].identity, now + 2).unwrap(),
        0,
        "once"
    );
    follows(&mut s, 0, 1, now + 2);
    assert!(!is_not_clean(&s[1].conn, &new.id).unwrap(), "rule 4");
    assert!(writes_there(&s[1].conn, &s[1].identity, &row(&s, 1, &new)).unwrap());
}

/// Rule 3 writes no late entry for a reset at a removal, which may leave
/// out a device with no ML-KEM key, nor for one made before the removal:
/// the removal marks it (rule 23), and its offer seals to the removed key.
/// The desktop removes the tablet and makes "notes" anew at the removal;
/// or the laptop makes "notes" anew before it, and then follows it.
#[test]
fn no_late_entry_for_a_reset_at_or_before_a_removal() {
    for at_the_removal in [true, false] {
        let mut s = bob(3);
        let now = s.now + 10;
        holds(&s, 0, 9, "notes", now);
        s.meet(&[0, 1, 2]);
        for n in 1..3 {
            crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        }
        let n = if at_the_removal {
            s.change(1, &[0, 1], &[2]);
            anew_at_removal(&s[1].conn, &s[1].identity, &relays(), now).unwrap();
            out(&s, 1, now);
            assert!(!is_not_clean(&s[1].conn, &filed_as(&s, 1, "notes").id).unwrap());
            1
        } else {
            let new = made_anew_on(&s, 0, "notes", now);
            s.change(1, &[0, 1], &[2]);
            s.pass(1, 0);
            assert!(is_not_clean(&s[0].conn, &new.id).unwrap(), "rule 23");
            0
        };
        as_the_version_before(&s, n);
        assert_eq!(
            once_after_the_upgrade(&s[n].conn, &s[n].identity, now + 1).unwrap(),
            0,
            "{at_the_removal}"
        );
        assert!(made_entries(&s, n).is_empty(), "{at_the_removal}");
    }
}

/// The steps after the upgrade wait for a clear change: the laptop resets
/// "notes" under the version before, and its change is not clear, since a
/// key it knows is removed holds its secret. It writes nothing, and runs
/// the steps at a later pass.
#[test]
fn the_steps_after_the_upgrade_wait_for_a_clear_change() {
    let mut s = bob(3);
    let (_, now) = the_laptop_reset_notes(&mut s);
    as_the_version_before(&s, 0);
    let change = followed(&s, 0);
    cordelia_storage::person::keep_holder(&s[0].conn, change.number, &change.hash, &s.key(2))
        .unwrap();
    assert!(!crate::person::follows_a_clear_change(&s[0].conn).unwrap());
    assert_eq!(
        once_after_the_upgrade(&s[0].conn, &s[0].identity, now + 1).unwrap(),
        0
    );
    assert!(made_entries(&s, 0).is_empty());
    assert!(!once_after_the_upgrade_done(&s[0].conn));
}

/// Bob's laptop, desktop, tablet and phone; the desktop removes the tablet
/// (change 2), and the laptop resets "notes", which the desktop and the
/// phone then hold clean. Returns the new channel and the time after.
fn the_laptop_reset_notes_for_three(s: &mut Several) -> (Shared, i64) {
    let old = holds(s, 0, 9, "notes", s.now + 10);
    s.meet(&[0, 1, 2, 3]);
    s.change(1, &[0, 1, 3], &[2]);
    s.pass(1, 0);
    let now = s.now + 10;
    assert!(is_not_clean(&s[0].conn, &old.id).unwrap(), "rule 23");
    let new = made_anew_on(s, 0, "notes", now);
    for n in [1, 3] {
        follows(s, 0, n, now);
        assert!(!is_not_clean(&s[n].conn, &new.id).unwrap(), "device {n}");
    }
    (new, now)
}

/// Device `n` files "notes" again as it is filed, made anew, by an act of
/// its own and with no entry `made/`: as a move to the offer that it made
/// while it had not read the removal would be, once carried.
fn files_notes_again(s: &Several, n: usize, now: i64) {
    let filed = sharing::filed(&s[n].conn)
        .unwrap()
        .into_iter()
        .find(|filing| filing.name == "notes")
        .unwrap();
    assert!(matches!(filed.came, Came::Moved(_)));
    acts(s, n, Do::File(filed), now);
}

/// A move by a device with no entry is asked of after a change that
/// removes nobody, too (rule 2; the review of the build, high 1): the
/// laptop resets "notes", and the desktop and the phone hold it clean
/// under change 2. A renewal follows (change 3), and the desktop still
/// holds it clean. The phone then files it again with no entry of its
/// own, and the desktop marks it.
#[test]
fn a_move_with_no_entry_is_asked_of_after_a_change_that_removes_nobody() {
    let mut s = bob(4);
    let (new, now) = the_laptop_reset_notes_for_three(&mut s);
    s.change(1, &[0, 1, 3], &[2]);
    s.pass(1, 0);
    s.pass(1, 3);
    for n in [0, 1, 3] {
        assert_eq!(s[n].number(), 3, "device {n}");
    }
    crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
    assert!(!is_not_clean(&s[1].conn, &new.id).unwrap(), "a renewal");
    files_notes_again(&s, 3, now + 1);
    follows(&mut s, 3, 1, now + 1);
    assert!(
        is_not_clean(&s[1].conn, &new.id).unwrap(),
        "the phone's act"
    );
}

/// A mark set where a move with no entry was in force is not cleared by a
/// later act of another device (rule 2; the review of the build, high 2):
/// the laptop resets "notes", and the desktop and the phone hold it clean.
/// The phone files it again with no entry of its own, and the desktop
/// marks it. The laptop, which has not read the phone's list, renames it
/// and writes its entry, and its act is the one in force. The desktop
/// keeps the mark: the phone's act put the card where the laptop's does
/// not take it out.
#[test]
fn a_mark_set_under_a_move_is_not_cleared_by_a_later_rename() {
    let mut s = bob(4);
    let (new, now) = the_laptop_reset_notes_for_three(&mut s);
    files_notes_again(&s, 3, now + 1);
    follows(&mut s, 3, 1, now + 1);
    assert!(
        is_not_clean(&s[1].conn, &new.id).unwrap(),
        "the phone's act"
    );
    sharing::rename(&s[0].conn, &s[0].identity, "notes", "design", None, now + 2).unwrap();
    follows(&mut s, 0, 1, now + 2);
    assert_eq!(row(&s, 1, &new).name, "design", "the laptop's act");
    assert!(is_not_clean(&s[1].conn, &new.id).unwrap(), "kept");
}

// ── Another person's key that a removed device added (decision
// 2026-10-24 (removal), rule 6, the person's ruling of 23 December) ───

/// The record of `key` that `adder` signs under the change device 0
/// follows.
fn adds_the_key(
    s: &Several,
    adder: &NodeIdentity,
    key: [u8; 32],
) -> cordelia_crypto::addition::SignedAddition {
    let statement = s[0].held().statement.statement;
    let device = cordelia_crypto::statement::Device::new(key, "tv").unwrap();
    cordelia_crypto::addition::Addition::under(&statement, device, adder.public_key(), s.now as u64)
        .unwrap()
        .sign(adder)
        .unwrap()
}

/// What device `n` knows to be removed, in order.
fn known_removed(s: &Several, n: usize) -> Vec<[u8; 32]> {
    cordelia_storage::person::removed_keys(&s[n].conn).unwrap()
}

/// Whether the secret of the change that device 0 follows opens for
/// `identity`.
fn opens_the_change(s: &Several, identity: &NodeIdentity) -> bool {
    use cordelia_crypto::change_entry::{DeviceSecret, open_for_device};
    let following = s[0].held().following;
    open_for_device(
        &s[0].latest(),
        &following.phrase_key,
        &following.phrase_channel,
        &following.statement_key,
        identity,
        crate::person::stands_on(&s[0].conn).unwrap(),
    )
    .is_ok_and(|opened| matches!(opened.secret, DeviceSecret::Opened(_)))
}

fn in_order(mut keys: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    keys.sort_unstable();
    keys
}

/// **A removed device does not take another person with it.** The person
/// named Alice's key in shared channels. The tablet signs a record that
/// adds it as a device, which counts, and the laptop removes the tablet. On
/// each device that took the record, Alice is no removed key: the person
/// shares with her, names her and resets a channel that she stays in as
/// before. She is no device either: she is in neither list of the change,
/// and its secret opens for no key of hers.
#[test]
fn another_persons_key_that_a_removed_device_added_is_passed_over() {
    let mut s = bob(3);
    s.change(0, &[0, 1, 2], &[]);
    s.meet(&[0, 1, 2]);
    let now = s.now + 10;
    let alice = member(1);
    let key = alice.public_key();
    let channel = holds(&s, 0, 7, "review", now);
    labels(&s, 0, &key, Some("alice"), now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    written_by(&s, 0, &channel, &[&alice], now);
    assert_eq!(share_word(&s, 0, "review", now), "ok");
    let record = adds_the_key(&s, &crate::several::identity_of(2), key);
    for n in 0..2 {
        let seen = crate::person::see_addition(&s[n].conn, &record, now).unwrap();
        assert_eq!(seen, crate::person::AdditionSeen::Counted);
    }

    s.change(0, &[0, 1], &[2]);
    s.pass(0, 1);
    let made = s[0].held().statement.statement;
    assert!(!made.lists(&key) && !made.removes(&key));
    assert!(opens_the_change(&s, &crate::several::identity_of(1)));
    assert!(!opens_the_change(&s, &alice));
    for n in 0..2 {
        assert_eq!(known_removed(&s, n), [s.key(2)], "{n}");
        assert!(!s[n].counts(&key));
    }
    let now = s.now + 20;
    anew_at_removal(&s[0].conn, &s[0].identity, &relays(), now).unwrap();
    let offer = st(rows::offer_from(&s[0].conn, &channel.id, &s.key(0)))
        .unwrap()
        .unwrap();
    assert!(offer.sealed_to.contains(&key));
    s.pass(0, 1);
    crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
    out(&s, 1, now);
    let typed = encode_public_key(&key).unwrap();
    for n in 0..2 {
        assert_ne!(share_word(&s, n, "review", now), "removed_key", "{n}");
        let on = &s[n];
        let plan = sharing::label_plan(&on.conn, &on.identity, &typed, Some("alice k"), now);
        assert!(plan.is_ok(), "{n}");
    }
}

/// **A name that a removed device, or one it added, gave says nothing.** The
/// tablet adds a second device of its holder's, which adds a third, and
/// each is named as another person's by one of the three. The change
/// removes the tablet alone, as one made where nobody took the records
/// does: the laptop removes the two with it all the same. So it does where
/// the phone, a device of the last change that the same change removes,
/// named them.
#[test]
fn a_name_that_a_removed_device_gave_spares_no_key() {
    for by_the_phone in [false, true] {
        let mut s = bob(3);
        s.machines.push(crate::several::Machine::new(5));
        s.add(0, 3);
        s.change(0, &[0, 1, 2, 3], &[]);
        s.meet(&[0, 1, 2, 3]);
        for n in [3, 4] {
            s.machines.push(crate::several::Machine::new(n));
        }
        let (phone, second, third) = (3, 4, 5);
        s.add(2, second);
        s.add(second, third);
        let now = s.now + 10;
        let (key_2, key_3) = (s.key(second), s.key(third));
        match by_the_phone {
            true => {
                labels(&s, phone, &key_2, Some("alice"), now);
                labels(&s, phone, &key_3, Some("carol"), now);
            }
            false => {
                labels(&s, 2, &key_2, Some("alice"), now);
                labels(&s, third, &key_2, Some("alice"), now + 1);
                labels(&s, second, &key_3, Some("carol"), now + 1);
            }
        }
        s.now = now + 5;
        s.meet(&[0, 1, 2, 3, 4, 5]);
        crate::lists::follow(&s[0].conn, &s[0].identity, s.now).unwrap();
        out(&s, 0, s.now);
        let named: Vec<[u8; 32]> = crate::lists::anothers(&s[0].conn)
            .unwrap()
            .iter()
            .map(|one| one.key)
            .collect();
        assert_eq!(in_order(named), in_order(vec![key_2, key_3]));
        assert!(s[0].counts(&key_2) && s[0].counts(&key_3));

        let mut gone = vec![s.key(2), key_2, key_3];
        match by_the_phone {
            true => {
                s.change(0, &[0, 1], &[2, phone]);
                gone.push(s.key(phone));
            }
            false => {
                s.change(0, &[0, 1, phone], &[2]);
            }
        }
        assert_eq!(known_removed(&s, 0), in_order(gone), "{by_the_phone}");
        for lost in [second, third] {
            assert!(!opens_the_change(&s, &s[lost].identity));
        }
    }
}

/// **What a key passed over did as a device is cut with its adder.** A
/// person is misled, and names as Alice's a key (3) that the tablet's
/// holder has too. The tablet adds it, and it counts: it writes a file, the
/// desktop edits it, and it adds a device more (4). The laptop removes the
/// tablet. The key is passed over, as the person named it, and holds no
/// secret of the new change. What it wrote before the laptop knew is not
/// carried, though the desktop wrote over it (rule 7), and the device it
/// added is removed.
#[test]
fn what_a_key_passed_over_wrote_and_added_as_a_device_is_cut() {
    let mut s = bob(3);
    s.change(0, &[0, 1, 2], &[]);
    s.meet(&[0, 1, 2]);
    for n in [3, 4] {
        s.machines.push(crate::several::Machine::new(n));
    }
    labels(&s, 0, &s.key(3), Some("alice"), s.now + 1);
    s.now += 2;
    s.add(2, 3);
    s.add(3, 4);
    s.meet(&[0, 1, 2, 3, 4]);
    s.hold(&[0, 1, 2, 3, 4], "notes");
    s.write(0, "notes", "a.md", "by the laptop");
    s.write(3, "notes", "k.md", "by the key");
    s.pass(3, 1);
    s.write(1, "notes", "k.md", "by the key, and the desktop");
    s.pass(1, 0);
    assert_eq!(
        s[0].text("notes", "k.md").as_deref(),
        Some("by the key, and the desktop")
    );
    assert!(s[0].counts(&s.key(3)) && s[0].counts(&s.key(4)));

    s.change(0, &[0, 1], &[2]);
    assert_eq!(known_removed(&s, 0), in_order(vec![s.key(2), s.key(4)]));
    assert!(!s[0].counts(&s.key(3)));
    assert!(!opens_the_change(&s, &s[3].identity));
    assert_eq!(s[0].text("notes", "k.md"), None);
    assert_eq!(s[0].text("notes", "a.md").as_deref(), Some("by the laptop"));
    // Under the new change nothing more is cut: the device that it added is
    // known with the tablet, which the change removes.
    let now = crate::cut::CutNow::read(&s[0].conn, s.now).unwrap();
    assert!(!now.any());
}

/// A key that the person named as another person's is not added as a device
/// until the name is taken away: a removal would pass over it.
#[test]
fn a_key_named_as_another_persons_is_not_added_as_a_device() {
    let s = bob(2);
    let now = s.now + 10;
    let on = &s[0];
    let new = crate::several::identity_of(9);
    crate::several::knows_kem_of(&on.conn, &new);
    for typed in [new.public_key(), Twin::of(&new).key] {
        labels(&s, 0, &typed, Some("alice"), now);
        let key = new.public_key();
        let would = crate::adding::would_add(&on.conn, &on.identity, &key, "watch");
        let Err(refused @ crate::person::PersonError::AnotherPersons(_)) = would else {
            panic!("{would:?}");
        };
        let said = refused.to_string();
        assert!(
            said.contains("\"alice\"") && said.contains("--none"),
            "{said}"
        );
        let added = crate::adding::add_device(&on.conn, &on.identity, &key, "watch", now);
        assert!(matches!(
            added,
            Err(crate::person::PersonError::AnotherPersons(_))
        ));
        assert!(!on.counts(&key));
        labels(&s, 0, &typed, None, now + 1);
        assert!(crate::adding::would_add(&on.conn, &on.identity, &key, "watch").is_ok());
    }
    crate::adding::add_device(&on.conn, &on.identity, &new.public_key(), "watch", now).unwrap();
    assert!(on.counts(&new.public_key()));
}

/// A key passed over leaves nothing behind that a later removal reads. The
/// person took its name away, added it as their own device, and it was
/// stolen and removed: on a device that hears late, what it added is
/// removed, and its late text is cut, as any device's is.
#[test]
fn a_key_passed_over_and_later_a_device_is_removed_as_any() {
    let mut s = bob(3);
    s.change(0, &[0, 1, 2], &[]);
    s.meet(&[0, 1, 2]);
    s.machines.extend([3, 4].map(crate::several::Machine::new));
    labels(&s, 0, &s.key(3), Some("alice"), s.now + 1);
    s.now += 2;
    s.add(2, 3);
    s.meet(&[0, 1, 2]);
    crate::lists::follow(&s[1].conn, &s[1].identity, s.now).unwrap();
    out(&s, 1, s.now);
    s.change(0, &[0, 1], &[2]);
    s.pass(0, 1);
    for n in 0..2 {
        assert_eq!(known_removed(&s, n), [s.key(2)], "{n}");
    }

    labels(&s, 0, &s.key(3), None, s.now + 1);
    s.now += 2;
    s.add(0, 3);
    s.meet(&[0, 1, 3]);
    s.hold(&[0, 1, 3], "notes");
    s.change(0, &[0, 1, 3], &[]);
    s.pass(0, 1);
    s.pass(0, 3);
    s.now += 10_000;
    s.change(0, &[0, 1], &[3]);
    s.write(3, "notes", "late.md", "late, by the stolen device");
    s.add(3, 4);
    s.pass(3, 1);
    assert!(s[1].counts(&s.key(4)) && s[1].text("notes", "late.md").is_some());
    s.pass(0, 1);
    let gone = in_order(vec![s.key(2), s.key(3), s.key(4)]);
    assert_eq!(known_removed(&s, 1), gone);
    assert_eq!(s[1].text("notes", "late.md"), None);
}

/// **A removal names who it keeps in each shared channel, before its yes.**
/// The person shared "review" with a friend, whom they named, and "plans"
/// with nobody. The friend writes in both, as the removed device gave them
/// the other's seed: they are named in both, with the device whose label
/// keeps them, so that the person can see it. So they are where the tablet
/// added them as a device besides.
#[test]
fn a_removal_names_who_it_keeps_in_each_channel() {
    for as_a_device in [false, true] {
        let mut s = bob(3);
        s.change(0, &[0, 1, 2], &[]);
        s.meet(&[0, 1, 2]);
        let now = s.now + 10;
        let (friend, stranger) = (member(1), member(2));
        let key = friend.public_key();
        let review = holds(&s, 0, 7, "review", now);
        let plans = holds(&s, 0, 8, "plans", now);
        holds(&s, 0, 9, "alone", now);
        labels(&s, 0, &key, Some("alice"), now);
        written_by(&s, 0, &review, &[&friend, &stranger], now);
        written_by(&s, 0, &plans, &[&friend], now);
        if as_a_device {
            let record = adds_the_key(&s, &crate::several::identity_of(2), key);
            crate::person::see_addition(&s[0].conn, &record, now).unwrap();
            assert!(s[0].counts(&key));
        }
        let (.., kept) = at_a_removal(&s[0].conn, &s.key(0), &relays()).unwrap();
        let stays = StaysThere {
            key,
            shown: format!("({}) \"alice\"", crate::sharing::six_words(&key)),
            by: Some(s.key(0)),
            unnamed: false,
        };
        let mut found: Vec<(String, usize)> = Vec::new();
        for on in kept {
            assert_eq!((on.by_the_list, on.movers.len()), (None, 0));
            let stay = on.by_labels;
            assert!(stay.iter().all(|one| *one == stays), "{stay:?}");
            found.push((on.name, stay.len()));
        }
        found.sort();
        let named = |name: &str, n: usize| (name.to_string(), n);
        assert_eq!(
            found,
            [named("alone", 0), named("plans", 1), named("review", 1)],
            "{as_a_device}"
        );
    }
}

/// Who a removal names in a channel of a repository is who its reset keeps
/// (decision 2026-10-24, rule 24): each key that the list names, with the
/// name the person gave it, or the one that the list does. One that the
/// person named, and that the tablet added as a device, is among them, as
/// kept by its label alone. A key of the list that the tablet added, and
/// that has no name from the person, is not: the removal removes it.
#[test]
fn a_removal_names_who_a_repositorys_list_keeps() {
    let mut s = bob(3);
    s.change(0, &[0, 1, 2], &[]);
    s.meet(&[0, 1, 2]);
    let now = s.now + 10;
    let [alice, colleague, added] = [1, 2, 3].map(member);
    let keys = [&alice, &colleague, &added].map(|one| one.public_key());
    let review = holds_at_line_at(&s, 0, 7, "review", now);
    labels(&s, 0, &keys[0], Some("alice"), now);
    written_by(&s, 0, &review, &[&alice, &colleague, &added], now);
    let listed = [s.key(0), s.key(1), s.key(2), keys[0], keys[1], keys[2]];
    let repository = "example.org/team/project";
    follows_a_list(&s, 0, repository, &review.id, &[], &listed, now);
    for key in [keys[0], keys[2]] {
        let record = adds_the_key(&s, &crate::several::identity_of(2), key);
        crate::person::see_addition(&s[0].conn, &record, now).unwrap();
        assert!(s[0].counts(&key));
    }
    let (.., kept) = at_a_removal(&s[0].conn, &s.key(0), &line_relays()).unwrap();
    let mut named = kept[0].by_the_list.clone().unwrap();
    named.sort_by_key(|one| one.by.is_none());
    let six = crate::sharing::six_words;
    let stays = [
        StaysThere {
            key: keys[0],
            shown: format!("({}) \"alice\"", six(&keys[0])),
            by: Some(s.key(0)),
            unnamed: false,
        },
        StaysThere {
            key: keys[1],
            shown: format!(
                "({}) with no name from you, \"d4\" in the repository's list",
                six(&keys[1])
            ),
            by: None,
            unnamed: true,
        },
    ];
    assert_eq!((kept.len(), &named[..]), (1, &stays[..]));

    s.change(0, &[0, 1], &[2]);
    let conn = &s[0].conn;
    anew_at_removal(conn, &s[0].identity, &line_relays(), s.now + 20).unwrap();
    let offer = st(rows::offer_from(conn, &review.id, &s.key(0)))
        .unwrap()
        .unwrap();
    assert!(offer.sealed_to.contains(&keys[0]) && offer.sealed_to.contains(&keys[1]));
    assert!(!offer.sealed_to.contains(&keys[2]));
}

/// **A removal names who its reset keeps, by the list or by the labels**
/// (decision 2026-10-24 (removal), rule 24; decision 2026-11-06 (joining),
/// rule 2.8). Bob's desktop reset the channel of a list, and so moved him to
/// the new one. The list names Alice and Dave; Bob labelled Alice, and
/// Carol, who writes there and is not on the list. The node hands over both
/// answers and who moved him. Where the tablet goes, the list decides:
/// Alice and Dave stay. Where the desktop goes, it decides no longer, and
/// the labels do: Alice and Carol stay. The reset keeps those very devices.
#[test]
fn a_removal_names_who_its_reset_keeps_by_the_list_or_the_labels() {
    use crate::members_read::tests::{REPOSITORY, commit, follows_at, list_of};
    let (desktop, tablet) = (1, 2);
    for goes in [desktop, tablet] {
        let mut s = bob(3);
        let now = s.now + 10;
        let old = holds_at_line_at(&s, 0, 7, "team/project", now);
        let [alice, carol, dave] = [1, 2, 3].map(member);
        let keys = [&alice, &carol, &dave].map(|one| one.public_key());
        labels(&s, 0, &keys[0], Some("alice"), now);
        labels(&s, 0, &keys[1], Some("carol"), now);
        s.meet(&[0, 1, 2]);
        for n in 1..3 {
            crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
            out(&s, n, now);
        }
        let devices = [
            (s.key(0), "bob-laptop"),
            (keys[0], "alice"),
            (keys[2], "dave"),
        ];
        let list = |channel: &[u8; 32]| list_of(Some((channel, &[])), &devices);
        follows_at(&s, &list(&old.id), &commit('a'), now);
        anew_keeping(&s, desktop, "team/project", &[], now + 1);
        s.pass(desktop, 0);
        crate::lists::follow(&s[0].conn, &s[0].identity, now + 2).unwrap();
        let new = filed_as(&s, 0, "team/project");
        written_by(&s, 0, &new, &[&alice, &carol, &dave], now + 3);
        let conn = &s[0].conn;
        let read = follows::LastRead {
            commit: commit('b'),
            at: now + 4,
            from_clone: true,
        };
        follows::read_done(conn, REPOSITORY, &read, list(&new.id).as_bytes(), None).unwrap();

        let (.., kept) = at_a_removal(conn, &s.key(0), &line_relays()).unwrap();
        let [on] = &kept[..] else { panic!("{kept:?}") };
        assert_eq!(on.name, "team/project");
        assert_eq!(on.movers, [s.key(desktop)]);
        let sorted = |stay: &[StaysThere]| {
            let mut keys: Vec<[u8; 32]> = stay.iter().map(|one| one.key).collect();
            keys.sort_unstable();
            keys
        };
        let of = |mut keys: Vec<[u8; 32]>| {
            keys.sort_unstable();
            keys
        };
        let by_the_list = on.by_the_list.as_deref().unwrap();
        assert_eq!(sorted(by_the_list), of(vec![keys[0], keys[2]]));
        assert!(by_the_list.iter().all(|one| one.by.is_none()));
        assert_eq!(sorted(&on.by_labels), of(vec![keys[0], keys[1]]));
        let laptop = s.key(0);
        assert!(on.by_labels.iter().all(|one| one.by == Some(laptop)));
        let named = match goes == desktop {
            true => sorted(&on.by_labels),
            false => sorted(by_the_list),
        };

        s.now += 3_600;
        let stay = desktop + tablet - goes;
        s.change(0, &[0, stay], &[goes]);
        let (conn, identity) = (&s[0].conn, &s[0].identity);
        anew_at_removal(conn, identity, &line_relays(), s.now + 20).unwrap();
        let offer = st(rows::offer_from(conn, &new.id, &laptop)).unwrap();
        let sealed_to = offer.unwrap().sealed_to;
        let own = [laptop, s.key(stay)];
        let others = sealed_to.into_iter().filter(|key| !own.contains(key));
        assert_eq!(of(others.collect()), named, "{goes} goes");
    }
}

/// **A person can say, before the removal, that a key is a friend's**
/// (decision 2026-10-24 (removal), rule 6): the tablet added a friend's key
/// as a device, once it had named it itself in the place of the person's
/// name, or where the friend had no name. The person names the key on the
/// laptop, and removes the tablet: the friend is removed on neither device.
/// A key that this device added, or that the last change lists, is no
/// friend's: it is refused, as before.
#[test]
fn a_key_that_another_device_added_can_be_named_before_the_removal() {
    for renamed in [false, true] {
        let mut s = bob(3);
        s.change(0, &[0, 1, 2], &[]);
        s.meet(&[0, 1, 2]);
        let hears = |s: &mut Several, who: &[usize]| {
            s.meet(who);
            for n in who {
                crate::lists::follow(&s[*n].conn, &s[*n].identity, s.now).unwrap();
                out(s, *n, s.now);
            }
        };
        let key = member(1).public_key();
        if renamed {
            labels(&s, 0, &key, Some("alice"), s.now + 1);
            s.now += 10;
            hears(&mut s, &[0, 1, 2]);
            labels(&s, 2, &key, Some("alice"), s.now + 1);
            s.now += 10;
        }
        hears(&mut s, &[0, 1, 2]);
        let record = adds_the_key(&s, &crate::several::identity_of(2), key);
        for n in 0..2 {
            crate::person::see_addition(&s[n].conn, &record, s.now).unwrap();
            assert!(s[n].counts(&key));
        }

        s.now += 10;
        let typed = encode_public_key(&key).unwrap();
        let on = &s[0];
        let plan = sharing::label_plan(&on.conn, &on.identity, &typed, Some("alice"), s.now);
        let Ok(Ok(plan)) = plan else {
            panic!("{plan:?}");
        };
        let said = "\"device 2\" added this device ID as one of yours, and gave it the name \
                    \"tv\". That name can be false. Compare the device ID with the one that the \
                    person reads to you. If you name it here, you say that it is another \
                    person's device.";
        assert!(plan.asks.contains(said), "{}", plan.asks);
        sharing::make_label(&on.conn, &on.identity, &plan.what, s.now).unwrap();
        // Its own devices stay its own: one that the change lists, and one
        // that this device added.
        let nine = crate::several::identity_of(9);
        crate::several::knows_kem_of(&on.conn, &nine);
        let new = nine.public_key();
        crate::adding::add_device(&on.conn, &on.identity, &new, "watch", s.now).unwrap();
        for own in [s.key(1), new] {
            let typed = encode_public_key(&own).unwrap();
            let refused = sharing::label_plan(&on.conn, &on.identity, &typed, Some("bob"), s.now);
            let Err(Failed::Refused(refused)) = refused else {
                panic!("{refused:?}");
            };
            assert_eq!(refused.word, "own_device");
        }

        hears(&mut s, &[0, 1]);
        s.change(0, &[0, 1], &[2]);
        s.pass(0, 1);
        for n in 0..2 {
            assert_eq!(known_removed(&s, n), [s.key(2)], "{renamed} {n}");
            assert!(!s[n].counts(&key));
        }
    }
}

/// **A thief's key that the person was misled into naming as a friend's**
/// (decision 2026-10-24 (removal), rule 6, "What is still open"). The
/// tablet's holder has a key of their own, which writes in "plans", and the
/// tablet adds it under a name that it chose. The person takes it for
/// Alice's, and names it so on the laptop.
/// The removal passes over it, and it gets no secret of the person's. It
/// stays in the channel where it wrote, and the removal names it there
/// before its yes, with its device ID. Once its name is taken away it stays
/// in none.
#[test]
fn a_thiefs_key_named_as_a_friends_is_shown_where_it_stays() {
    let mut s = bob(3);
    s.change(0, &[0, 1, 2], &[]);
    s.meet(&[0, 1, 2]);
    let now = s.now + 10;
    let thiefs = member(1);
    let key = thiefs.public_key();
    let review = holds(&s, 0, 7, "review", now);
    let plans = holds(&s, 0, 8, "plans", now);
    written_by(&s, 0, &plans, &[&thiefs], now);
    let record = adds_the_key(&s, &crate::several::identity_of(2), key);
    crate::person::see_addition(&s[0].conn, &record, now).unwrap();
    let who_stays = |s: &Several| -> Vec<(String, Vec<[u8; 32]>)> {
        let (.., kept) = at_a_removal(&s[0].conn, &s.key(0), &relays()).unwrap();
        let ids = |on: &KeptIn| on.by_labels.iter().map(|one| one.key).collect();
        assert!(kept.iter().all(|on| on.by_the_list.is_none()));
        let mut kept: Vec<_> = kept.iter().map(|on| (on.name.clone(), ids(on))).collect();
        kept.sort();
        kept
    };
    let nobody = |name: &str| (name.to_string(), Vec::new());
    assert_eq!(who_stays(&s), [nobody("plans"), nobody("review")]);

    let typed = encode_public_key(&key).unwrap();
    let on = &s[0];
    let plan = sharing::label_plan(&on.conn, &on.identity, &typed, Some("alice"), now);
    let plan = plan.unwrap().unwrap();
    sharing::make_label(&on.conn, &on.identity, &plan.what, now).unwrap();
    let stays = [("plans".to_string(), vec![key]), nobody("review")];
    assert_eq!(who_stays(&s), stays);

    s.change(0, &[0, 1], &[2]);
    assert_eq!(known_removed(&s, 0), [s.key(2)]);
    assert!(!opens_the_change(&s, &thiefs));
    let now = s.now + 20;
    let on = &s[0];
    anew_at_removal(&on.conn, &on.identity, &relays(), now).unwrap();
    let sealed_to_it = |channel: &Shared| {
        let offer = st(rows::offer_from(&s[0].conn, &channel.id, &s.key(0)));
        offer.unwrap().unwrap().sealed_to.contains(&key)
    };
    assert!(sealed_to_it(&plans) && !sealed_to_it(&review));
    let new = filed_as(&s, 0, "plans");
    written_by(&s, 0, &new, &[&thiefs], now);
    assert_eq!(who_stays(&s), stays);

    let plan = sharing::label_plan(&on.conn, &on.identity, &typed, None, now);
    let plan = plan.unwrap().unwrap();
    sharing::make_label(&on.conn, &on.identity, &plan.what, now).unwrap();
    assert_eq!(who_stays(&s), [nobody("plans"), nobody("review")]);
}

/// **What a laptop did in the shared channels that was replaced before the recovery
/// comes back** (decision 2026-10-10 §3.5). It named Alice's key and subscribed an agent,
/// and was removed on the desktop, whose list has both acts in force. Then the desktop
/// is lost. Where a device can be in someone else's hands, each is said at the end with
/// what undoes it.
#[test]
fn a_recovery_brings_back_the_acts_of_a_device_removed_before_it() {
    let mut s = bob(3);
    let now = s.now + 10;
    let desk = holds(&s, 1, 8, "desk", now);
    s.meet(&[0, 1]);
    crate::lists::follow(&s[0].conn, &s[0].identity, now).unwrap();
    let alice = Label {
        key: member(1).public_key(),
        label: Some("alice".into()),
    };
    acts(&s, 0, Do::Label(alice), now);
    let agent = Subscription {
        channel: desk.id,
        agent: "github.com/owner/repo".into(),
        subscribed: true,
    };
    acts(&s, 0, Do::Subscribe(agent), now);
    s.meet(&[0, 1]);
    crate::lists::follow(&s[1].conn, &s[1].identity, now).unwrap();
    s.now += 86_400;
    let at = s.now;
    s.change(1, &[1, 2], &[0]);
    crate::lists::follow(&s[1].conn, &s[1].identity, at + 5).unwrap();

    let personal = s[1].personal();
    let lists = crate::lists::lists_in(&s[1].stored(), &personal, &[s.key(1)]).unwrap();
    let desktop = [(s.key(1), "desktop".to_string())];
    let laptop = [s.key(0)];
    let said = shared_at_a_recovery(&lists, &desktop, &laptop, &[], &[]).unwrap();
    let brings = said.brings.join("\n");
    for one in ["desk", "alice", "github.com/owner/repo"] {
        assert!(brings.contains(one), "{one}: {brings}");
    }
    assert!(said.undone.is_empty(), "{:?}", said.undone);
    let hands = [s.key(1)];
    let said = shared_at_a_recovery(&lists, &desktop, &laptop, &hands, &[]).unwrap();
    // The words before them, the desktop's own act and the laptop's two.
    assert_eq!(said.undone.len(), 4, "{:?}", said.undone);

    // The machine that makes the recovery's change has them in its own list.
    s.meet(&[1, 2]);
    s.change(2, &[2], &[1]);
    let (now, on) = (s.now + 20, &s[2]);
    let shown = crate::recover::Shown {
        gone: desktop.to_vec(),
        ..Default::default()
    };
    in_one(&on.conn, || {
        crate::recover::shared_recovered(&on.conn, &on.identity, &lists, (&shown, &laptop), now)
    })
    .unwrap();
    let own = crate::lists::lists_in(&on.stored(), &on.personal(), &[on.key()]).unwrap();
    let by_the_laptop = |act: &&AnyAct| act.maker() == laptop[0];
    let written = lists::acts_of(&own[0].1);
    assert_eq!(written.iter().filter(by_the_laptop).count(), 2);
}
