//! Offers into one channel are one move (decision 2026-10-10 §7, amended 23
//! December), and a channel whose filing in force is a take is not clean
//! once a removal is known (decision 2026-12-19 (one reset), rule 7).

use super::*;
use crate::shared::tests::message;

/// Alice's offer that makes `old` anew as the card of `seed`, sealed to
/// `keys`.
fn offered(old: &Shared, seed: u8, keys: &[[u8; 32]], made: i64) -> Offer {
    Offer::make(
        made as u64,
        &old.id,
        &new_card(seed),
        keys,
        &crate::several::kem_for(keys),
    )
    .unwrap()
}

/// `offer` in the slot of `writer`, at revision 2.
fn in_the_slot_of(writer: &NodeIdentity, old: &Shared, offer: &Offer) -> CheckedEntry {
    anew_of(
        writer,
        old,
        2,
        Anew::Offer(offer.clone()).to_value().unwrap(),
    )
}

/// What a key that `offer` leaves out can write of it: the same channel,
/// with the seal of `to` alone taken over, its own key named beside it, and
/// a time of its choosing.
fn taken_over(offer: &Offer, writer: &NodeIdentity, to: &[u8; 32], made: i64) -> Offer {
    let mut seals: Vec<Seal> = offer
        .seals
        .iter()
        .filter(|seal| seal.key == *to)
        .cloned()
        .collect();
    seals.push(Seal {
        key: writer.public_key(),
        sealed: [7; SEALED_SECRET_BYTES],
    });
    Offer {
        made: made as u64,
        seals,
        ..offer.clone()
    }
}

/// The form of `key` on device `n`, as a line names it.
fn form(s: &Several, n: usize, key: &[u8; 32]) -> String {
    let held = crate::person::held(&s[n].conn).unwrap().unwrap();
    sender_form(&s[n].conn, &held, &s.key(n), key).unwrap()
}

/// The lines that `asks`, the prompt of `shared move`, lists as staying.
fn staying(asks: &str) -> Vec<String> {
    asks.lines()
        .skip_while(|line| !line.starts_with("These devices stay if they can open their part."))
        .skip(1)
        .take_while(|line| line.starts_with("  "))
        .map(|line| line.trim().to_string())
        .collect()
}

/// Bob's device holds "review" with Alice, Mallory and Carol. Alice makes
/// it anew without Mallory, who writes the offer over in her own slot, with
/// Bob's seal alone and her own key beside it. Bob's device reads both, the
/// second `copy_first` or last. Returns the channel, Alice's offer, and the
/// three.
fn both_read(copy_first: bool) -> (Several, Shared, Offer, [NodeIdentity; 3], i64) {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, mallory, carol) = (member(1), member(2), member(3));
    written_by(&s, 0, &channel, &[&alice, &mallory, &carol], now);
    for key in [&alice, &mallory, &carol] {
        stores(&s, 0, &message(key, &channel, 1, "before", now), now);
    }
    // Each is shown, and so has its place, before any offer comes.
    assert_eq!(shown_signers(&s, 0, &channel, now).len(), 3);
    let offer = offered(
        &channel,
        21,
        &[alice.public_key(), s.key(0), carol.public_key()],
        now,
    );
    let copy = taken_over(&offer, &mallory, &s.key(0), now + 5);
    let mut both = [
        in_the_slot_of(&alice, &channel, &offer),
        in_the_slot_of(&mallory, &channel, &copy),
    ];
    if copy_first {
        both.reverse();
    }
    for (after, entry) in both.iter().enumerate() {
        stores(&s, 0, entry, now + after as i64);
    }
    (s, channel, offer, [alice, mallory, carol], now + 2)
}

/// Offers into one channel are one move (decision 2026-10-10 §7, amended 23
/// December; #298): each is for Bob's device, and opens to the one card, so
/// `shared move` has one channel to move to, with `--to` and without it, by
/// its words and by its ID. The prompt names each device that says it reset
/// the channel. It lists as staying each device that any of them is for, and
/// as left out each that any of them leaves out: Mallory by Alice's offer,
/// though her own keeps her. Bob moves to Alice's channel.
#[test]
fn offers_into_one_channel_are_one_move() {
    for copy_first in [false, true] {
        let (s, channel, offer, [alice, mallory, carol], now) = both_read(copy_first);
        let (conn, identity) = (&s[0].conn, &s[0].identity);
        for (maker, is) in what_is(&s, 0, &channel, now) {
            let OfferIs::ForThisDevice(card) = is else {
                panic!("{maker:?}: {is:?}");
            };
            assert_eq!(card, new_card(21), "the one card");
        }
        let words = channel_words(&offer.new_channel);
        let id = hex::encode(offer.new_channel);
        let upper = id.to_uppercase();
        for to in [None, Some(words.as_str()), Some(&id), Some(&upper)] {
            let plan = move_plan(conn, identity, &relays(), "review", None, to, now)
                .unwrap_or_else(|e| panic!("copy first {copy_first}, {to:?}: {e:?}"));
            assert_eq!(plan.what.to.channel, offer.new_channel);
            assert_eq!(plan.what.to.card, new_card(21));
            let line_of = |start: &str| {
                plan.asks
                    .lines()
                    .find(|line| line.starts_with(start))
                    .unwrap_or_else(|| panic!("no {start:?} in {}", plan.asks))
                    .to_string()
            };
            let by = line_of("2 devices say that they reset \"review\": ");
            for key in [&alice, &mallory] {
                assert!(by.contains(&form(&s, 0, &key.public_key())), "{by}");
            }
            let left = line_of("At least one of these offers leaves out these devices: ");
            let mut stay = Vec::new();
            for key in [&alice, &mallory, &carol] {
                let form = form(&s, 0, &key.public_key());
                assert!(left.contains(&form), "{left}");
                stay.push(form);
            }
            let mut listed = staying(&plan.asks);
            listed.sort();
            stay.sort();
            assert_eq!(listed, stay, "{}", plan.asks);
        }
        let plan = move_plan(conn, identity, &relays(), "review", None, None, now).unwrap();
        make_move(conn, identity, &plan.what, now).unwrap();
        assert_eq!(filed_as(&s, 0, "review").id, offer.new_channel);
        assert_eq!(row(&s, 0, &channel).state, State::Moved);
    }
}

/// Offers into two channels are two moves still (decision 2026-10-10 §7,
/// amended 23 December; #298): Mallory also makes a channel of her own under
/// another key, sealed to Bob. `shared move` alone is refused with
/// `two_offers`, and never picks one. `--to` with the words of Alice's
/// channel, or its ID, moves Bob there, though two offers name it.
#[test]
fn offers_into_two_channels_wait_for_the_persons_word() {
    let (s, channel, offer, _, now) = both_read(true);
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    let other = member(9);
    written_by(&s, 0, &channel, &[&other], now);
    let own = offered(&channel, 40, &[other.public_key(), s.key(0)], now);
    stores(&s, 0, &in_the_slot_of(&other, &channel, &own), now);
    let refused = move_plan(conn, identity, &relays(), "review", None, None, now);
    assert_eq!(refusal_word(refused), "two_offers");
    let words = channel_words(&offer.new_channel);
    let id = hex::encode(offer.new_channel);
    for to in [&words, &id] {
        let plan = move_plan(conn, identity, &relays(), "review", None, Some(to), now).unwrap();
        assert_eq!(plan.what.to.channel, offer.new_channel, "{to}");
    }
    let refused = move_plan(
        conn,
        identity,
        &relays(),
        "review",
        None,
        Some(&id[1..]),
        now,
    );
    assert_eq!(refusal_word(refused), "no_offer", "a part of an ID");
}

/// No offer takes a device out of what the prompt lists as staying
/// (decision 2026-10-10 §7, amended 23 December): Alice's offer keeps Bob,
/// Carol and Eve, and Eve writes it over with Bob's seal alone, so that it
/// names none of the others. The prompt still lists all three as staying,
/// since each may read the new channel.
#[test]
fn a_second_offer_hides_nobody_who_stays() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, carol, eve) = (member(1), member(2), member(3));
    written_by(&s, 0, &channel, &[&alice, &carol, &eve], now);
    let keys = [&alice, &carol, &eve].map(|key| key.public_key());
    let offer = offered(&channel, 21, &[&keys[..], &[s.key(0)]].concat(), now);
    stores(&s, 0, &in_the_slot_of(&alice, &channel, &offer), now);
    let asks = || {
        let (conn, identity) = (&s[0].conn, &s[0].identity);
        move_plan(conn, identity, &relays(), "review", None, None, now)
            .unwrap()
            .asks
    };
    let mut want: Vec<String> = keys.iter().map(|key| form(&s, 0, key)).collect();
    want.sort();
    let sorted = |asks: &str| {
        let mut listed = staying(asks);
        listed.sort();
        listed
    };
    assert_eq!(sorted(&asks()), want, "Alice's alone");
    let mut fewer = offer.clone();
    fewer.seals.retain(|seal| seal.key == s.key(0));
    stores(&s, 0, &in_the_slot_of(&eve, &channel, &fewer), now + 1);
    assert_eq!(sorted(&asks()), want, "{}", asks());
}

/// An offer opens to no channel but the one its seals were made for
/// (decision 2026-10-10 §2.1, §7): a channel's ID is worked out from its
/// seed and its relays. Alice's seal for Bob, in another slot beside another
/// channel's ID, or beside another relay, is the fault `did_not_open`, and
/// Bob still moves by Alice's offer.
#[test]
fn a_seal_beside_another_channel_or_relay_does_not_open() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, mallory, eve) = (member(1), member(2), member(3));
    written_by(&s, 0, &channel, &[&alice, &mallory, &eve], now);
    let offer = offered(&channel, 21, &[alice.public_key(), s.key(0)], now);
    let copy = taken_over(&offer, &mallory, &s.key(0), now);
    let elsewhere = Offer {
        new_channel: new_card(40).channel_id().unwrap(),
        ..copy.clone()
    };
    let at_another_relay = Offer {
        relays: Relays::new(&[[8; 32]]).unwrap(),
        ..copy
    };
    stores(&s, 0, &in_the_slot_of(&alice, &channel, &offer), now);
    stores(&s, 0, &in_the_slot_of(&mallory, &channel, &elsewhere), now);
    stores(
        &s,
        0,
        &in_the_slot_of(&eve, &channel, &at_another_relay),
        now,
    );
    for (maker, is) in what_is(&s, 0, &channel, now) {
        match maker == alice.public_key() {
            true => assert_eq!(is, OfferIs::ForThisDevice(new_card(21))),
            false => assert_eq!(is, OfferIs::Fault(Fault::DidNotOpen)),
        }
    }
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
    assert_eq!(plan.what.to.card, new_card(21));
}

/// After a move, the old channel shows nothing of a key that the reset
/// leaves out, though that key wrote the offer over with its own key beside
/// it (decision 2026-10-10 §7, amended 23 December; #298). Until a maker has
/// written in the new channel, the old one shows nothing of a key that any
/// offer into it leaves out, Carol by Mallory's among them. Once Alice has
/// written there, her offer alone counts: Carol is shown again, and Mallory,
/// who cannot write there, is not.
#[test]
fn a_key_left_out_stays_hidden_after_a_move_whatever_it_offers() {
    for copy_first in [true, false] {
        let (s, channel, _, [alice, mallory, carol], now) = both_read(copy_first);
        let (conn, identity) = (&s[0].conn, &s[0].identity);
        let to = MoveTo {
            from: channel.id,
            to: Filing {
                channel: new_card(21).channel_id().unwrap(),
                card: new_card(21),
                name: "review".into(),
                came: Came::Moved(channel.id),
            },
            agents: Vec::new(),
        };
        make_move(conn, identity, &to, now).unwrap();
        assert_eq!(row(&s, 0, &channel).state, State::Moved);
        let shown = shown_signers(&s, 0, &channel, now);
        assert!(!shown.contains(&mallory.public_key()), "{copy_first}");
        assert!(!shown.contains(&carol.public_key()), "{copy_first}");

        let new = filed_as(&s, 0, "review");
        stores(&s, 0, &anew(&alice, &new, 1), now + 1);
        let shown = shown_signers(&s, 0, &channel, now + 1);
        assert!(!shown.contains(&mallory.public_key()), "{copy_first}");
        assert!(shown.contains(&carol.public_key()), "{copy_first}");
        assert!(shown.contains(&alice.public_key()), "{copy_first}");
    }
}

/// What `shared stay` asks, and what a send and the lines of §5.4 say of the
/// pause, is of every offer that pauses the channel (decision 2026-10-24,
/// rule 26; #298): Mallory's, read first, keeps her own key, and the prompt
/// still names her among the devices left out, who read what is written
/// there.
#[test]
fn a_stay_names_every_device_that_any_offer_leaves_out() {
    for copy_first in [false, true] {
        let (s, channel, _, three, _) = both_read(copy_first);
        let (conn, identity) = (&s[0].conn, &s[0].identity);
        let plan = stay_plan(conn, identity, "review", None).unwrap().unwrap();
        let (_, left) = plan
            .asks
            .split_once("the devices left out can read what your agents write there: ")
            .unwrap_or_else(|| panic!("{}", plan.asks));
        for key in &three {
            assert!(left.contains(&form(&s, 0, &key.public_key())), "{left}");
        }
        assert!(plan.asks.contains("without 3 devices."), "{}", plan.asks);
        let held = crate::person::held(conn).unwrap().unwrap();
        let said = after_who_wrote(conn, &held, &s.key(0), &channel.id, "review").unwrap();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("without 3 devices."), "{said:?}");
    }
}

/// `shared move` says so where another offer into the channel is for a
/// device the person removed (decision 2026-10-24, rules 4 and 23; #298):
/// Bob's laptop removes his tablet, and "review" is made anew without it.
/// Alice, who does not know of the removal, makes the new channel anew for
/// the tablet too, which is a fault, and no move. Mallory writes her offer
/// over without the tablet's seal. The move is Bob's to make, and its prompt
/// says that a device he removed may read there.
#[test]
fn a_move_says_where_another_offer_is_for_a_device_you_removed() {
    let mut s = bob(3);
    let (_, alice) = removed_the_tablet(&mut s, 0);
    let mallory = member(2);
    let now = s.now + 20;
    let channel = made_anew_on(&s, 0, "review", now);
    written_by(&s, 0, &channel, &[&alice, &mallory], now);
    let offer = offered(&channel, 21, &[alice.public_key(), s.key(0), s.key(2)], now);
    stores(&s, 0, &in_the_slot_of(&alice, &channel, &offer), now);
    let refused = move_plan(
        &s[0].conn,
        &s[0].identity,
        &relays(),
        "review",
        None,
        None,
        now,
    );
    assert_eq!(refusal_word(refused), "no_offer", "Alice's alone");
    let copy = taken_over(&offer, &mallory, &s.key(0), now);
    stores(&s, 0, &in_the_slot_of(&mallory, &channel, &copy), now);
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
    assert_eq!(
        plan.asks.lines().last(),
        Some(
            "An offer into this channel is for a device that you removed. That device may read \
             what you write there."
        ),
        "beside the yes: {}",
        plan.asks
    );
    // Alice's offer still says who reset it and who may read there, though
    // it is a fault: Mallory's alone would keep Mallory and name nobody else.
    let first = plan.asks.lines().next().unwrap();
    assert!(
        first.starts_with("2 devices say that they reset \"review\": "),
        "{first}"
    );
    for key in [&alice, &mallory] {
        assert!(first.contains(&form(&s, 0, &key.public_key())), "{first}");
    }
    assert!(
        plan.asks
            .contains("\nThis device cannot check which of them did. "),
        "{}",
        plan.asks
    );
    let left = plan
        .asks
        .lines()
        .find(|line| line.starts_with("At least one of these offers leaves out these devices: "))
        .unwrap_or_else(|| panic!("{}", plan.asks));
    assert!(left.contains(&form(&s, 0, &mallory.public_key())), "{left}");
    let stay = staying(&plan.asks);
    for key in [alice.public_key(), s.key(2), mallory.public_key()] {
        assert!(stay.contains(&form(&s, 0, &key)), "{stay:?}");
    }
}

/// An offer by a maker that the person removed counts for nothing after a
/// move, though its maker wrote in the new channel (decision 2026-10-10 §7,
/// amended 23 December): Alice's offer keeps Bob's laptop and tablet, and
/// Dave. The tablet writes it over with Eve beside it, and both write in the
/// new channel, so Dave and Eve have not moved yet. Once the laptop removes
/// the tablet, Eve is asked about no more.
#[test]
fn an_offer_by_a_removed_device_counts_for_nothing_after_a_move() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, dave, eve) = (member(1), member(2), member(3));
    let tablet = crate::several::identity_of(2);
    written_by(&s, 0, &channel, &[&alice, &tablet], now);
    let keys = [
        alice.public_key(),
        s.key(0),
        tablet.public_key(),
        dave.public_key(),
    ];
    let offer = offered(&channel, 21, &keys, now);
    let mut more = offer.clone();
    more.seals.push(Seal {
        key: eve.public_key(),
        sealed: [7; SEALED_SECRET_BYTES],
    });
    stores(&s, 0, &in_the_slot_of(&alice, &channel, &offer), now);
    stores(&s, 0, &in_the_slot_of(&tablet, &channel, &more), now);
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
    make_move(&s[0].conn, &s[0].identity, &plan.what, now).unwrap();
    let new = filed_as(&s, 0, "review");
    written_by(&s, 0, &new, &[&alice, &tablet], now);
    let waits = |s: &Several| not_moved_yet(&s[0].conn, &s.key(0), &new.id).unwrap();
    assert_eq!(waits(&s), [dave.public_key(), eve.public_key()]);
    s.change(0, &[0, 1], &[2]);
    assert_eq!(waits(&s), [dave.public_key()]);
}

/// A line that a program reads names a few of the devices that say they
/// reset a channel, and counts the rest; a prompt names every one (decision
/// 2026-10-10 §7, amended 23 December): Mallory writes Alice's offer over
/// under five keys.
#[test]
fn a_prompt_names_every_offer_and_a_line_names_a_few() {
    let (s, channel, offer, _, now) = both_read(false);
    for n in 20..24 {
        let more = member(n);
        written_by(&s, 0, &channel, &[&more], now);
        let copy = taken_over(&offer, &more, &s.key(0), now);
        stores(&s, 0, &in_the_slot_of(&more, &channel, &copy), now);
    }
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    let held = crate::person::held(conn).unwrap().unwrap();
    let said = after_who_wrote(conn, &held, &s.key(0), &channel.id, "review").unwrap();
    assert!(
        said[0].starts_with("6 devices say that they reset this channel: ")
            && said[0].contains(" and 3 more, without 7 devices."),
        "{said:?}"
    );
    let moves = move_plan(conn, identity, &relays(), "review", None, None, now).unwrap();
    let stays = stay_plan(conn, identity, "review", None).unwrap().unwrap();
    for asks in [&moves.asks, &stays.asks] {
        let first = asks.lines().next().unwrap();
        for n in 20..24 {
            assert!(
                first.contains(&form(&s, 0, &member(n).public_key())),
                "{first}"
            );
        }
        assert!(!first.contains(" and 3 more"), "{first}");
    }
}

// ── Rule 7: a take in force is not clean ─────────────────────────────

/// Bob's laptop makes "notes" after the desktop removed the tablet, with
/// the phone off, and the desktop holds it clean. It is then made anew: by
/// the laptop, or by Alice, whose offer the laptop moves to. The desktop
/// follows, and holds the new channel clean, made anew out of a clean one.
/// Returns the new channel and the time after.
fn anew_out_of_a_clean_one(s: &mut Several, by_alice: bool) -> (Shared, i64) {
    let now = the_desktop_removed_the_tablet_with_the_phone_off(s);
    let notes = made_new(s, 0, "notes", now);
    follows(s, 0, 1, now);
    assert!(!is_not_clean(&s[1].conn, &notes.id).unwrap(), "made here");
    let new = if by_alice {
        let alice = member(1);
        written_by(s, 0, &notes, &[&alice], now);
        let offer = offered(&notes, 21, &[alice.public_key(), s.key(0), s.key(1)], now);
        stores(s, 0, &in_the_slot_of(&alice, &notes, &offer), now);
        let (conn, identity) = (&s[0].conn, &s[0].identity);
        let plan = move_plan(conn, identity, &relays(), "notes", None, None, now).unwrap();
        make_move(conn, identity, &plan.what, now).unwrap();
        out(s, 0, now);
        filed_as(s, 0, "notes")
    } else {
        made_anew_on(s, 0, "notes", now)
    };
    follows(s, 0, 1, now);
    for n in [0, 1] {
        assert_eq!(row(s, n, &new).state, State::Held, "device {n}");
        assert!(!is_not_clean(&s[n].conn, &new.id).unwrap(), "device {n}");
    }
    (new, now)
}

/// A channel held clean only as made anew out of a clean one is marked once
/// a take of it is in force (decision 2026-12-19 (one reset), rule 7): the
/// phone, which has not read the removal, takes the new "notes" from a
/// share, and its card is in a list the tablet reads. The phone applies the
/// removal and carries its list. The laptop and the desktop, once they read
/// it, hold "notes" not clean, and write nothing there; so they do whether
/// the laptop made it anew or moved to Alice's offer. The laptop's rename
/// is refused, and a reset ends it.
#[test]
fn a_channel_made_anew_out_of_a_clean_one_is_marked_once_a_take_is_in_force() {
    for by_alice in [false, true] {
        let mut s = bob(4);
        let (new, now) = anew_out_of_a_clean_one(&mut s, by_alice);
        let now = now + 10;
        the_phone_takes_before_it_reads_the_removal(&mut s, "notes", now);
        for n in [0, 1] {
            follows(&mut s, 3, n, now);
            let filed = sharing::filed(&s[n].conn).unwrap();
            assert!(
                filed
                    .iter()
                    .any(|one| one.channel == new.id && matches!(one.came, Came::Taken(_))),
                "the take is in force on device {n}: {filed:?}"
            );
            let held = row(&s, n, &new);
            assert_eq!(held.state, State::Held);
            assert!(
                is_not_clean(&s[n].conn, &new.id).unwrap(),
                "device {n}, by Alice: {by_alice}"
            );
            assert!(!writes_there(&s[n].conn, &s[n].identity, &held).unwrap());
        }
        let newer = made_anew_on(&s, 0, "notes", now + 2);
        follows(&mut s, 0, 1, now + 2);
        for n in [0, 1] {
            assert!(!is_not_clean(&s[n].conn, &newer.id).unwrap(), "device {n}");
        }
    }
}

/// A database of the version before is asked too (decision 2026-12-19 (one
/// reset), rule 7): the desktop read the phone's take there. Its next read of
/// the lists marks the channel, and a later rename by the laptop, which has
/// not read the take, does not clear the mark.
#[test]
fn after_the_upgrade_a_take_in_force_is_marked_at_the_next_read() {
    let mut s = bob(4);
    let (new, now) = anew_out_of_a_clean_one(&mut s, false);
    let now = now + 10;
    the_phone_takes_before_it_reads_the_removal(&mut s, "notes", now);
    follows(&mut s, 3, 1, now);
    st(rows::clean(&s[1].conn, &new.id)).unwrap();
    meta::remove(&s[1].conn, meta::SHARED_FIRST_HELD).unwrap();
    crate::lists::follow(&s[1].conn, &s[1].identity, now + 2).unwrap();
    assert!(is_not_clean(&s[1].conn, &new.id).unwrap(), "marked");
    sharing::rename(&s[0].conn, &s[0].identity, "notes", "design", None, now + 3).unwrap();
    follows(&mut s, 0, 1, now + 3);
    assert_eq!(row(&s, 1, &new).name, "design");
    assert!(is_not_clean(&s[1].conn, &new.id).unwrap(), "kept");
}

/// A mark kept already stays as it is (decision 2026-12-19 (one reset), rule
/// 7): the seven days of amber count from the read that set it, and not from
/// each read after.
#[test]
fn rule_7_keeps_the_time_of_a_mark() {
    let mut s = bob(4);
    let (new, now) = anew_out_of_a_clean_one(&mut s, false);
    let now = now + 10;
    the_phone_takes_before_it_reads_the_removal(&mut s, "notes", now);
    follows(&mut s, 3, 1, now);
    let since = |s: &Several| {
        st(rows::not_clean_of(&s[1].conn, &new.id))
            .unwrap()
            .unwrap()
            .since
    };
    assert_eq!(since(&s), now);
    follows(&mut s, 3, 1, now + 3 * 86_400);
    assert_eq!(since(&s), now, "three days on");
}

/// The limit of rule 7 (decision 2026-12-19 (one reset), section 4), and
/// where it ends: the phone, which has not read the removal, takes "notes"
/// from a share and moves to Alice's offer, so the new channel's card is in
/// a list the tablet reads. The laptop, which moved too, reads the phone's
/// act and holds the channel clean still. The phone, once it reads the
/// removal, holds it not clean, and sends nothing there until it is reset.
#[test]
fn a_move_in_the_window_is_marked_on_the_device_that_made_it() {
    let mut s = bob(4);
    let now = the_desktop_removed_the_tablet_with_the_phone_off(&mut s);
    let notes = made_new(&s, 0, "notes", now);
    let filed = sharing::filed(&s[0].conn).unwrap().remove(0);
    let taken = Filing {
        came: Came::Taken(member(1).public_key()),
        ..filed
    };
    acts(&s, 3, Do::File(taken), now);
    let alice = member(1);
    let offer = offered(
        &notes,
        21,
        &[alice.public_key(), s.key(0), s.key(1), s.key(3)],
        now,
    );
    for (n, at) in [(0, now + 10), (3, now + 20)] {
        written_by(&s, n, &notes, &[&alice], now);
        stores(&s, n, &in_the_slot_of(&alice, &notes, &offer), now);
        let (conn, identity) = (&s[n].conn, &s[n].identity);
        let plan = move_plan(conn, identity, &relays(), "notes", None, None, at).unwrap();
        make_move(conn, identity, &plan.what, at).unwrap();
        out(&s, n, at);
    }
    let tablet_reads =
        crate::lists::lists_in(&s[3].stored(), &s[2].personal(), &[s.key(3)]).unwrap();
    assert!(filings_of(&tablet_reads).contains(&offer.new_channel));
    let now = now + 30;
    follows(&mut s, 1, 3, now);
    assert_eq!(s[3].number(), 2, "the phone applies the removal");
    follows(&mut s, 3, 0, now);
    let new = filed_as(&s, 0, "notes");
    assert_eq!(new.id, offer.new_channel);
    assert!(!is_not_clean(&s[0].conn, &new.id).unwrap(), "the limit");
    let phone = row(&s, 3, &new);
    assert_eq!(phone.state, State::Held);
    assert!(is_not_clean(&s[3].conn, &new.id).unwrap(), "the phone");
    assert!(!writes_there(&s[3].conn, &s[3].identity, &phone).unwrap());
}

/// Rule 7 marks a take alone (decision 2026-12-19 (one reset)): a channel
/// taken before a removal is known is held clean; and once one is, two of
/// the person's devices that each move to Alice's offer hold the new channel
/// clean, whichever act is in force.
#[test]
fn rule_7_marks_no_take_before_a_removal_and_no_move_after_one() {
    let mut s = bob(4);
    let now = s.now + 10;
    let mut taken = filing(9, "taken");
    taken.came = Came::Taken(member(1).public_key());
    let before = taken.channel;
    acts(&s, 0, Do::File(taken), now);
    crate::lists::follow(&s[0].conn, &s[0].identity, now).unwrap();
    assert!(!is_not_clean(&s[0].conn, &before).unwrap(), "no removal");

    let now = the_desktop_removed_the_tablet_with_the_phone_off(&mut s);
    let notes = made_new(&s, 0, "notes", now);
    follows(&mut s, 0, 1, now);
    let alice = member(1);
    let offer = offered(&notes, 21, &[alice.public_key(), s.key(0), s.key(1)], now);
    for n in [0, 1] {
        written_by(&s, n, &notes, &[&alice], now);
        stores(&s, n, &in_the_slot_of(&alice, &notes, &offer), now);
        let (conn, identity) = (&s[n].conn, &s[n].identity);
        let at = now + 1 + n as i64;
        let plan = move_plan(conn, identity, &relays(), "notes", None, None, at).unwrap();
        make_move(conn, identity, &plan.what, at).unwrap();
        out(&s, n, at);
    }
    follows(&mut s, 0, 1, now + 3);
    follows(&mut s, 1, 0, now + 3);
    for n in [0, 1] {
        let new = filed_as(&s, n, "notes");
        assert_eq!(new.id, offer.new_channel);
        assert!(!is_not_clean(&s[n].conn, &new.id).unwrap(), "device {n}");
    }
}
