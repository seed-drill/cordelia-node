//! A reset that a device read pauses the old channel until its person moves,
//! drops it or stays (decision 2026-10-24 (removal), rule 26, amended 23
//! December). Nothing that anyone writes ends that, and nothing that the
//! device lets go: neither the keys that it shows, nor its room, nor the
//! bound on the offers that it keeps.

use super::*;
use crate::shared::tests::{DAY, fill_to, given, hourly, key_row, message};
use crate::take::{NotTaken, Taken};

const LAPTOP: usize = 0;
const DESKTOP: usize = 1;

/// Whether an offer pauses `channel` on device `n`, and whether it writes
/// there.
fn stands(s: &Several, n: usize, channel: &Shared) -> (bool, bool) {
    let (conn, identity) = (&s[n].conn, &s[n].identity);
    let row = row(s, n, channel);
    (
        pause_of(conn, identity, &row).unwrap().is_some(),
        writes_there(conn, identity, &row).unwrap(),
    )
}

const PAUSED: (bool, bool) = (true, false);
const WRITES: (bool, bool) = (false, true);

/// Whether device `n` shows `key` in `channel`.
fn shows(s: &Several, n: usize, channel: &Shared, key: &NodeIdentity) -> bool {
    crate::shared::shown_keys(&s[n].conn, &channel.id)
        .unwrap()
        .contains(&key.public_key())
}

fn moves_on(s: &Several, n: usize, name: &str, now: i64) -> Plan<MoveTo> {
    move_plan(&s[n].conn, &s[n].identity, &relays(), name, None, None, now).unwrap()
}

/// Alice's laptop resets "review" without her tablet, and writes nothing
/// more in the old channel: 30 days later Bob's device lets it go as quiet.
/// The tablet goes on there. The pause stands on, whatever the relays hand
/// again, and every line says so. Bob can move by the offer 60 days after
/// it, his whole device having shown nothing of its maker for a month; or
/// stay, which ends it.
#[test]
fn a_pause_lasts_when_the_device_that_made_the_reset_is_quiet() {
    for moves in [true, false] {
        let s = bob(1);
        let start = s.now + 10;
        let channel = holds(&s, LAPTOP, 7, "review", start);
        let (alices, tablet) = (member(1), member(2));
        written_by(&s, LAPTOP, &channel, &[&alices, &tablet], start);
        let keys = [alices.public_key(), s.key(LAPTOP)];
        let offer = offer_by(&alices, &channel, 21, &keys, start, 2);
        stores(&s, LAPTOP, &offer, start + 1);
        let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
        assert_eq!(stands(&s, LAPTOP, &channel), PAUSED);
        for week in 1..=8 {
            let at = start + week * 7 * DAY;
            let one = message(&tablet, &channel, week as u64, "still here", at);
            stores(&s, LAPTOP, &one, at);
            hourly(conn, &s.key(LAPTOP), at).unwrap();
            assert_eq!(shows(&s, LAPTOP, &channel, &alices), week < 5);
            assert_eq!(stands(&s, LAPTOP, &channel), PAUSED, "week {week}");
        }
        let at = start + 60 * DAY;
        let again = given(&s, LAPTOP, &offer, at);
        assert!(matches!(again, Taken::Refused(_)), "{again:?}");
        assert_eq!(stands(&s, LAPTOP, &channel), PAUSED);
        let held = crate::person::held(conn).unwrap().unwrap();
        let said = sharing::who_wrote(conn, &held, &s.key(LAPTOP), &channel.id, "review", None);
        let said = said.unwrap().join("\n");
        assert!(
            said.contains(", without 1 device. You did not move."),
            "{said}"
        );
        // What the tablet writes is shown to nobody here.
        assert!(shown_signers(&s, LAPTOP, &channel, at).is_empty());
        if moves {
            let plan = moves_on(&s, LAPTOP, "review", at);
            make_move(conn, identity, &plan.what, at).unwrap();
            assert_eq!(
                filed_as(&s, LAPTOP, "review").id,
                new_card(21).channel_id().unwrap()
            );
        } else {
            let plan = stay_plan(conn, identity, "review", None).unwrap().unwrap();
            make_stay(conn, &plan.what, "review").unwrap();
            assert_eq!(stands(&s, LAPTOP, &channel), WRITES);
        }
    }
}

/// The device that a reset leaves out read alone for a month, so Bob's
/// device lets it go as quiet. The offer leaves out nobody that this device
/// knows, and it pauses the channel as any other. No line says that nobody
/// is left out, and none says "without 0 devices".
#[test]
fn an_offer_pauses_whoever_it_leaves_out() {
    let s = bob(1);
    let start = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", start);
    let (alices, tablet) = (member(1), member(2));
    written_by(&s, LAPTOP, &channel, &[&alices, &tablet], start);
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let mut at = start;
    for n in 1..=4 {
        at = start + n * 10 * DAY;
        stores(
            &s,
            LAPTOP,
            &message(&alices, &channel, n as u64, "hello", at),
            at,
        );
        hourly(conn, &s.key(LAPTOP), at).unwrap();
    }
    assert!(!shows(&s, LAPTOP, &channel, &tablet));
    assert_eq!(stands(&s, LAPTOP, &channel), WRITES);
    let keys = [alices.public_key(), s.key(LAPTOP)];
    stores(
        &s,
        LAPTOP,
        &offer_by(&alices, &channel, 21, &keys, at, 2),
        at,
    );
    let row = row(&s, LAPTOP, &channel);
    let pause = pause_of(conn, identity, &row).unwrap().unwrap();
    assert_eq!(pause.left_out, Vec::<[u8; 32]>::new());
    assert!(!writes_there(conn, identity, &row).unwrap());

    let held = crate::person::held(conn).unwrap().unwrap();
    let wrote = sharing::who_wrote(conn, &held, &s.key(LAPTOP), &channel.id, "review", None);
    let stay = stay_plan(conn, identity, "review", None).unwrap().unwrap();
    let asks = moves_on(&s, LAPTOP, "review", at).asks;
    let offers = judged(conn, identity, &row, Some(at)).unwrap();
    let listed = offer_lines(conn, identity, &offers).unwrap().join("\n");
    let shared = sharing::share_plan(
        conn,
        identity,
        &relays(),
        "review",
        &encode_public_key(&member(9).public_key()).unwrap(),
        None,
        at,
    );
    assert_eq!(refusal_word(shared), "paused");
    for (said, says) in [
        (&wrote.unwrap().join("\n"), ". You did not move. Any device"),
        (&stay.asks, "This device shows none of them"),
        (&asks, "This device shows no device that is left out."),
        (&listed, "into channel "),
    ] {
        assert!(said.contains(says), "{said}");
        assert!(!said.contains(" 0 devices"), "{said}");
        assert!(!said.contains(", without "), "{said}");
    }
    // The tablet writes again: it is shown, and named as left out.
    stores(&s, LAPTOP, &message(&tablet, &channel, 1, "back", at), at);
    let pause = pause_of(conn, identity, &row).unwrap().unwrap();
    assert_eq!(pause.left_out, [tablet.public_key()]);
}

/// A device of Bob's that comes to the channel 40 days after the offer, or
/// that was off, reads it then, and pauses: the offer for it, and one for
/// his other device, which he moves on. It stays paused once it has let the
/// maker go too.
#[test]
fn a_device_that_reads_the_offer_late_pauses_too() {
    for for_it in [true, false] {
        let mut s = bob(2);
        let start = s.now + 10;
        let channel = holds(&s, LAPTOP, 7, "review", start);
        let alices = member(1);
        let mut keys = vec![alices.public_key(), s.key(LAPTOP)];
        keys.extend(for_it.then(|| s.key(DESKTOP)));
        let at = start + 40 * DAY;
        s.now = at;
        s.meet(&[LAPTOP, DESKTOP]);
        crate::lists::follow(&s[DESKTOP].conn, &s[DESKTOP].identity, at).unwrap();
        out(&s, DESKTOP, at);
        assert_eq!(stands(&s, DESKTOP, &channel), WRITES);
        stores(
            &s,
            DESKTOP,
            &offer_by(&alices, &channel, 21, &keys, start, 2),
            at,
        );
        assert_eq!(stands(&s, DESKTOP, &channel), PAUSED);
        let later = at + 31 * DAY;
        hourly(&s[DESKTOP].conn, &s.key(DESKTOP), later).unwrap();
        assert!(!shows(&s, DESKTOP, &channel, &alices));
        assert_eq!(stands(&s, DESKTOP, &channel), PAUSED);
    }
}

/// The offer of `maker`, which resets `channel` into the channel of `seed`,
/// for itself and the devices `to`.
fn resets(
    maker: &NodeIdentity,
    channel: &Shared,
    seed: u8,
    to: &[[u8; 32]],
    at: i64,
) -> CheckedEntry {
    let keys = [&[maker.public_key()], to].concat();
    offer_by(maker, channel, seed, &keys, at, 2)
}

/// Alice's device holds the new channel under another name, as "review" is
/// taken: someone shared it with her, whom the reset had left out, or she
/// accepted it where she could have moved. The old channel is paused, in
/// whichever order the two came, and was from when she read the reset. Where
/// it left her out, it is said whom to ask for the new one. The refused send and the status say that
/// she has the new one, and how she leaves the old one. A drop does it, and a
/// stay ends the pause.
#[test]
fn a_person_who_has_the_new_channel_is_paused_in_the_old_one() {
    for (left_out, has_it_first) in [(true, true), (true, false), (false, true), (false, false)] {
        let s = bob(1);
        let now = s.now + 10;
        let channel = holds(&s, LAPTOP, 7, "review", now);
        let maker = member(1);
        written_by(&s, LAPTOP, &channel, &[&maker, &member(2)], now);
        let own = s.key(LAPTOP);
        let to: &[[u8; 32]] = if left_out { &[] } else { &[own] };
        let offer = resets(&maker, &channel, 21, to, now);
        let accepts = |at: i64| {
            let mut new = filing(21, "review-2");
            new.came = Came::Taken(maker.public_key());
            acts(&s, LAPTOP, Do::File(new), at);
        };
        if has_it_first {
            accepts(now + 1);
            assert_eq!(stands(&s, LAPTOP, &channel), WRITES);
        }
        stores(&s, LAPTOP, &offer, now + 2);
        if !has_it_first {
            assert_eq!(stands(&s, LAPTOP, &channel), PAUSED);
            let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
            let stay = stay_plan(conn, identity, "review", None).unwrap().unwrap();
            let not_for_him = "The reset was without you. This can happen when the device that \
                               made it has no name for yours. Ask its person, or another member, \
                               to share the new channel with you. Then drop the old one with \
                               cordelia shared drop review.";
            assert_eq!(stay.asks.contains(not_for_him), left_out, "{}", stay.asks);
            accepts(now + 3);
        }
        assert_eq!(stands(&s, LAPTOP, &channel), PAUSED);
        let new = filed_as(&s, LAPTOP, "review-2");
        assert_eq!(stands(&s, LAPTOP, &new), WRITES);

        let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
        let id = encode_public_key(&member(9).public_key()).unwrap();
        let shares = sharing::share_plan(conn, identity, &relays(), "review", &id, None, now);
        let Err(Failed::Refused(refusal)) = shares else {
            panic!("{shares:?}");
        };
        let says = "reset \"review\" on 2027-01-15, without 1 device. Your devices send nothing more \
                    there. You have the new channel, as \"review-2\". To leave the old one, run \
                    cordelia shared drop review. Then subscribe your agent to the new one. Or stay \
                    with cordelia shared stay review, in a terminal.";
        assert!(refusal.line.contains(says), "{}", refusal.line);

        if left_out {
            let plan = sharing::drop_plan(conn, identity, "review", None, now + 4).unwrap();
            sharing::make_drop(conn, identity, &plan.what, "review", now + 4).unwrap();
            out(&s, LAPTOP, now + 4);
            assert_eq!(row(&s, LAPTOP, &channel).state, State::Dropped);
        } else {
            make_stay(conn, &channel.id, "review").unwrap();
            assert_eq!(stands(&s, LAPTOP, &channel), WRITES);
        }
    }
}

/// The tablet writes in the channel under 48 keys of its own before its
/// removal. The reset is then made by a device that is new to Bob, which
/// comes after them all, so he is shown nothing that it writes. Its offer is
/// read, and pauses the channel, and he can move by it.
#[test]
fn an_offer_is_read_however_many_keys_come_before_it() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let made_up: Vec<NodeIdentity> = (100..148).map(member).collect();
    written_by(
        &s,
        LAPTOP,
        &channel,
        &made_up.iter().collect::<Vec<_>>(),
        now,
    );
    let maker = member(1);
    let offer = resets(&maker, &channel, 21, &[s.key(LAPTOP)], now);
    assert_eq!(stores(&s, LAPTOP, &offer, now + 1), Some(Read::NotShown));
    assert!(!shows(&s, LAPTOP, &channel, &maker));
    assert_eq!(stands(&s, LAPTOP, &channel), PAUSED);
    let plan = moves_on(&s, LAPTOP, "review", now + 2);
    assert_eq!(plan.what.to.channel, new_card(21).channel_id().unwrap());
    // A record of a key that offers nothing is read as nothing, as before.
    let read = stores(&s, LAPTOP, &anew(&member(2), &channel, 1), now + 3);
    assert_eq!(read, Some(Read::NotShown));
    assert_eq!(
        rows::offers_in(&s[LAPTOP].conn, &channel.id).unwrap().len(),
        1
    );
}

/// Bob's device let the desktop that makes the reset go, as quiet, and the
/// room for keys that he does not know is full since. The door stores
/// nothing more of it. Its offer is read all the same, and pauses the
/// channel.
#[test]
fn an_offer_that_the_room_refuses_is_read() {
    let s = bob(1);
    let start = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", start);
    let maker = member(1);
    written_by(&s, LAPTOP, &channel, &[&maker], start);
    let now = start + 31 * DAY;
    hourly(&s[LAPTOP].conn, &s.key(LAPTOP), now).unwrap();
    fill_to(&s, LAPTOP, &channel, FULL, now);
    assert_eq!(stands(&s, LAPTOP, &channel), WRITES);
    let offer = resets(&maker, &channel, 21, &[s.key(LAPTOP)], now);
    let taken = given(&s, LAPTOP, &offer, now + 1);
    assert_eq!(taken, Taken::Refused(NotTaken::SharedFull));
    let stored = key_row(&s, LAPTOP, &channel, &maker.public_key()).unwrap();
    assert_eq!(stored.bytes_stored, 0);
    assert_eq!(stands(&s, LAPTOP, &channel), PAUSED);
    let plan = moves_on(&s, LAPTOP, "review", now + 2);
    assert_eq!(plan.what.to.channel, new_card(21).channel_id().unwrap());
}

/// Whoever holds the device that made a reset writes over it later: an empty
/// record, an offer into the same channel without Bob, and one into another
/// without him. The reset that he read stands, and he can move by it. An
/// offer into another channel, for him, stands beside it.
#[test]
fn nothing_that_its_maker_writes_later_ends_a_pause() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let (maker, other) = (member(1), member(2));
    let keys = [maker.public_key(), s.key(LAPTOP)];
    stores(
        &s,
        LAPTOP,
        &offer_by(&maker, &channel, 21, &keys, now, 2),
        now,
    );
    let without = [maker.public_key(), other.public_key()];
    for (n, later) in [
        anew(&maker, &channel, 3),
        offer_by(&maker, &channel, 21, &without, now, 4),
        offer_by(&maker, &channel, 22, &without, now, 5),
        anew(&maker, &channel, 6),
    ]
    .iter()
    .enumerate()
    {
        stores(&s, LAPTOP, later, now + 1);
        assert_eq!(stands(&s, LAPTOP, &channel), PAUSED, "{n}");
        let plan = moves_on(&s, LAPTOP, "review", now + 1);
        assert_eq!(plan.what.to.channel, new_card(21).channel_id().unwrap());
    }
    stores(
        &s,
        LAPTOP,
        &offer_by(&maker, &channel, 23, &keys, now, 7),
        now + 2,
    );
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let plan = move_plan(conn, identity, &relays(), "review", None, None, now + 2);
    let Err(Failed::Refused(refusal)) = plan else {
        panic!("{plan:?}");
    };
    assert_eq!(refusal.word, "two_offers");
    assert!(
        refusal
            .line
            .contains("Ask the person who reset it, by another way")
    );
}

/// An offer is a fault, so that no move goes by it, and it is a reset all the
/// same: one whose seal this device cannot open, and one that is for a
/// device that Bob removed too. Each pauses the channel, and says how he
/// leaves it. One by a device that he removed, and one into the channel that
/// it is in, are none.
#[test]
fn a_reset_that_no_move_can_go_by_pauses_too() {
    let mut s = bob(2);
    let removed = s.key(DESKTOP);
    let desktop = crate::several::identity_of(DESKTOP as u16);
    s.change(LAPTOP, &[LAPTOP], &[DESKTOP]);
    let now = s.now + 10;
    let own = s.key(LAPTOP);
    let maker = member(1);
    let keys = [maker.public_key(), own];
    let mut does_not_open = Offer::make(
        now as u64,
        &Shared::of(7).id,
        &new_card(21),
        &keys,
        &crate::several::kem_for(&keys),
    )
    .unwrap();
    for seal in &mut does_not_open.seals {
        seal.sealed[40] ^= 1;
    }
    for (n, pauses) in [true, true, false, false].into_iter().enumerate() {
        let name = format!("review{n}");
        let channel = made_new(&s, LAPTOP, &name, now);
        let offer = match n {
            0 => {
                let mut offer = does_not_open.clone();
                offer.made = now as u64;
                anew_of(&maker, &channel, 2, Anew::Offer(offer).to_value().unwrap())
            }
            1 => resets(&maker, &channel, 21, &[own, removed], now),
            2 => resets(&desktop, &channel, 21, &[own], now),
            _ => {
                let mut offer = does_not_open.clone();
                offer.new_channel = channel.id;
                anew_of(&maker, &channel, 2, Anew::Offer(offer).to_value().unwrap())
            }
        };
        given(&s, LAPTOP, &offer, now);
        let stands = stands(&s, LAPTOP, &channel);
        assert_eq!(stands, if pauses { PAUSED } else { WRITES }, "{n}");
    }
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let stay = stay_plan(conn, identity, "review1", None).unwrap().unwrap();
    let says = "This device cannot move to the new channel. To leave the old one, run cordelia \
                shared drop review1. Or reset it yourself with cordelia shared reset review1.";
    assert!(stay.asks.contains(says), "{}", stay.asks);
}

/// Keys that come and go write an offer each, before the reset and after it.
/// 48 are kept. What Bob stayed after goes first, and of what pauses the
/// channel, the last read of a maker whom he did not name. So the pause
/// stands, and so does the way out of it.
#[test]
fn the_offers_kept_are_bounded_and_the_bound_ends_no_pause() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let own = s.key(LAPTOP);
    let of_channel = row(&s, LAPTOP, &channel);
    let reads = |maker: &NodeIdentity, seed: u8, for_bob: bool, at: i64| {
        let mut keys = vec![maker.public_key()];
        keys.extend(for_bob.then_some(own));
        let kem = crate::several::kem_for(&keys);
        let offer = Offer::make(at as u64, &channel.id, &new_card(seed), &keys, &kem).unwrap();
        let offer = Anew::Offer(offer);
        let entry = anew_of(maker, &channel, 2, offer.to_value().unwrap());
        read(conn, &own, &of_channel, &entry, &offer, at).unwrap();
    };
    let kept = || -> Vec<[u8; 32]> {
        let offers = rows::offers_in(conn, &channel.id).unwrap();
        offers.iter().map(|offer| offer.maker).collect()
    };
    let most = SHARED_MAX_KEYS as u32;
    let alices = member(2);
    reads(&alices, 21, true, now + 1);
    for n in 0..most {
        reads(&member(100 + n), 30, false, now + 2);
    }
    assert_eq!(kept().len(), SHARED_MAX_KEYS);
    assert!(kept().contains(&alices.public_key()));
    assert_eq!(stands(&s, LAPTOP, &channel), PAUSED);
    for n in 0..100 {
        reads(&member(200 + n), 32, true, now + 3);
    }
    assert_eq!(kept().len(), SHARED_MAX_KEYS);
    assert_eq!(kept()[0], alices.public_key(), "the first read is kept");
    let to = channel_words(&new_card(21).channel_id().unwrap());
    let plan = move_plan(
        conn,
        identity,
        &relays(),
        "review",
        None,
        Some(&to),
        now + 4,
    );
    assert_eq!(
        plan.unwrap().what.to.channel,
        new_card(21).channel_id().unwrap()
    );
    // One key can write many, and each goes as another's does.
    for seed in 40..60 {
        reads(&member(400), seed, true, now + 4);
    }
    assert!(!kept().contains(&member(400).public_key()));
    // The reset of a device that he named is kept, however late it comes.
    let carols = member(3);
    labels(&s, LAPTOP, &carols.public_key(), Some("carol"), now + 5);
    reads(&carols, 33, true, now + 5);
    assert!(kept().contains(&carols.public_key()));
    assert_eq!(kept().len(), SHARED_MAX_KEYS);

    // He stays, and one more comes: it pauses the channel again.
    make_stay(conn, &channel.id, "review").unwrap();
    assert_eq!(stands(&s, LAPTOP, &channel), WRITES);
    reads(&member(300), 34, true, now + 6);
    assert!(kept().contains(&member(300).public_key()));
    assert_eq!(kept().len(), SHARED_MAX_KEYS);
    assert_eq!(stands(&s, LAPTOP, &channel), PAUSED);
}

/// Bob drops the channel after this device let the maker go, and another
/// device of his files it again, as one that was off can. The door takes no
/// record of the maker below the one it had. The offer in it is read all the
/// same, and pauses the channel.
#[test]
fn a_channel_held_again_after_a_drop_reads_its_offer_again() {
    let s = bob(1);
    let start = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", start);
    let alices = member(1);
    let offer = resets(&alices, &channel, 21, &[s.key(LAPTOP)], start);
    stores(&s, LAPTOP, &offer, start);
    let conn = &s[LAPTOP].conn;
    let quiet = start + 31 * DAY;
    hourly(conn, &s.key(LAPTOP), quiet).unwrap();
    acts(&s, LAPTOP, Do::Drop(channel.id), quiet + 1);
    assert_eq!(row(&s, LAPTOP, &channel).state, State::Dropped);
    assert!(rows::offers_in(conn, &channel.id).unwrap().is_empty());
    holds(&s, LAPTOP, 7, "review", quiet + 2);
    assert_eq!(stands(&s, LAPTOP, &channel), WRITES);
    let again = given(&s, LAPTOP, &offer, quiet + 3);
    assert_eq!(again, Taken::Refused(NotTaken::SharedFull));
    assert_eq!(stands(&s, LAPTOP, &channel), PAUSED);
}

/// A stay ends what this device read until then, and no other reset: the same
/// one handed again changes nothing, and an earlier one of the same maker, which
/// another relay hands later, pauses the channel. And one that the person moved
/// from is paused still where it is filed again.
#[test]
fn a_stay_or_a_move_ends_no_other_pause() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let alice = member(1);
    let keys = [alice.public_key(), s.key(LAPTOP)];
    let first = offer_by(&alice, &channel, 21, &keys, now, 2);
    let second = offer_by(&alice, &channel, 22, &keys, now + 1, 3);
    stores(&s, LAPTOP, &second, now + 2);
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    make_stay(conn, &channel.id, "review").unwrap();
    given(&s, LAPTOP, &second, now + 3);
    assert_eq!(stands(&s, LAPTOP, &channel), WRITES);
    given(&s, LAPTOP, &first, now + 3);
    assert_eq!(stands(&s, LAPTOP, &channel), PAUSED);

    let to = channel_words(&new_card(21).channel_id().unwrap());
    let own = relays();
    let plan = move_plan(conn, identity, &own, "review", None, Some(&to), now + 4).unwrap();
    make_move(conn, identity, &plan.what, now + 4).unwrap();
    out(&s, LAPTOP, now + 4);
    assert_eq!(row(&s, LAPTOP, &channel).state, State::Moved);
    holds(&s, LAPTOP, 7, "review-old", now + 5);
    assert_eq!(stands(&s, LAPTOP, &channel), PAUSED);
}
