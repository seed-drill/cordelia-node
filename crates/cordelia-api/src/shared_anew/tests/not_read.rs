//! A reset whose offer no relay stored: nobody else read it, and the person is
//! told so (decision 2026-10-24 (removal), rule 23, amended 23 December).

use super::*;
use crate::at_relays::{Most, Pushed};
use crate::shared::tests::given;
use crate::shared_pass::{offer_refused, pushed, to_send, usable};
use crate::state::OffersRefused;
use crate::take::Taken;

/// A second relay of the old channel's card.
const ALSO_AT: [u8; 32] = [5; 32];

fn both_relays() -> Vec<OwnRelay> {
    let mut both = relays();
    both.push(OwnRelay {
        name: "other.example.org:9474".into(),
        key: ALSO_AT,
    });
    both
}

/// Bob's laptop holds "review" at the relays of `at`, where Alice and Carol
/// wrote, and resets it, keeping `keep`.
fn resets(at: &[[u8; 32]], keep: &[&NodeIdentity]) -> (Several, Shared, i64) {
    let s = bob(1);
    let now = s.now + 10;
    let mut bytes = vec![7; 32];
    bytes.extend_from_slice(&Relays::new(at).unwrap().to_bytes());
    let card = Card::from_bytes(&bytes).unwrap();
    let channel = Shared {
        secret: card.secret().unwrap(),
        id: card.channel_id().unwrap(),
    };
    let filing = Filing {
        channel: channel.id,
        card,
        name: "review".into(),
        came: Came::Made,
    };
    acts(&s, 0, Do::File(filing), now);
    written_by(&s, 0, &channel, &[&member(1), &member(2)], now);
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    let asked = asked_of(conn, identity, "review", now);
    let keep: Vec<String> = keep
        .iter()
        .map(|key| encode_public_key(&key.public_key()).unwrap())
        .collect();
    let answered = Some((&keep[..], &asked[..]));
    let own = both_relays();
    let (_, plan) = anew_plan(conn, identity, &own, "review", None, &[], answered, now).unwrap();
    make_anew(conn, identity, &own, &plan.unwrap().what, now).unwrap();
    out(&s, 0, now);
    (s, channel, now)
}

/// The laptop's next push in `channel` at `relay`, which answers it with
/// `answer`: the offer alone. What it refused is kept in `refused`, as the
/// node keeps it.
fn answers(
    s: &Several,
    channel: &Shared,
    relay: [u8; 32],
    answer: Pushed,
    refused: &mut OffersRefused,
    now: i64,
) {
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    let here = usable(conn, &channel.id, &relay).unwrap().unwrap();
    let most = Most {
        entries: 100,
        bytes: 1 << 20,
    };
    let batch = to_send(conn, identity, &here, &relay, most).unwrap();
    assert_eq!(batch.len(), 1, "the offer alone, at each pass");
    let answer = [answer];
    pushed(conn, identity, &here, &relay, &batch, &answer, now).unwrap();
    let rev = offer_refused(identity, &here, &batch, &answer).unwrap();
    match rev {
        Some(rev) => refused.insert((channel.id, relay), rev),
        None => refused.remove(&(channel.id, relay)),
    };
    out(s, 0, now);
}

fn not_read(s: &Several, refused: &OffersRefused) -> Vec<NotRead> {
    resets_not_read(&s[0].conn, &s.key(0), &both_relays(), refused).unwrap()
}

/// The channel is at two relays. Nothing is said to be refused before one
/// answers, nor for an earlier record that one refused there, nor where one has
/// brought in too many new channels for this address: no relay has it yet. Each
/// that has no room for the offer is named, by the configuration's name for it,
/// and the offer is pushed again at the next pass. While the other is connected
/// and has not answered, it is waited for: it can store it. One of the two that
/// stores it is enough, as each member reads both.
#[test]
fn a_reset_is_said_not_to_be_read_until_one_relay_stores_it() {
    let (s, channel, now) = resets(&[AT, ALSO_AT], &[&member(1)]);
    let mut refused = OffersRefused::new();
    refused.insert((channel.id, AT), 0);
    let waits = &not_read(&s, &refused)[0];
    assert_eq!(waits.refused_by, Vec::<String>::new());
    assert!(waits.waits_for(&[AT]));
    assert!(!waits.waits_for(&[]));
    let none_yet = "\"review\": No relay has the reset yet. Until one does, the other people go on \
                    in the old channel. While it is on, this device goes on trying for 30 days.";
    assert_eq!(waits.line(), none_yet);
    answers(&s, &channel, AT, Pushed::OverAllowance, &mut refused, now);
    assert_eq!(not_read(&s, &refused)[0].line(), none_yet);

    answers(&s, &channel, AT, Pushed::NoRoom, &mut refused, now);
    let one = &not_read(&s, &refused)[0];
    let words = cordelia_crypto::fingerprint::shown(&AT);
    let named = format!("relay.example.org:9474 ({words})");
    assert_eq!(one.refused_by, [named.as_str()]);
    assert!(!one.waits_for(&[AT]));
    assert!(one.waits_for(&[AT, ALSO_AT]));
    let says = format!(
        "\"review\": {named} has no room for the reset, and did not store it. The other people in \
         the channel did not read it. They still write in the old one, where each device that you \
         left out can read. Ask one of them to reset it too, with cordelia shared \
         reset, without those devices. Ask them to share the new channel with you. While it is \
         on, this device goes on trying for 30 days."
    );
    assert_eq!(one.line(), says);

    answers(&s, &channel, ALSO_AT, Pushed::NoRoom, &mut refused, now);
    let both = &not_read(&s, &refused)[0];
    assert_eq!(both.refused_by.len(), 2);
    assert!(!both.waits_for(&[AT, ALSO_AT]));
    assert!(
        both.line().contains(") have no room for the reset"),
        "{both:?}"
    );

    answers(&s, &channel, ALSO_AT, Pushed::Holds, &mut refused, now);
    assert_eq!(refused.len(), 1, "one still refuses it");
    assert_eq!(not_read(&s, &refused), []);
    answers(&s, &channel, AT, Pushed::NoRoom, &mut refused, now);
    assert_eq!(not_read(&s, &refused), []);
}

/// A reset that keeps nobody else is said all the same, where it was refused:
/// those whom it leaves out stop when they read it, and read none. Only where
/// nobody else wrote in the old channel is nothing said, as the person's own
/// devices go by their list.
#[test]
fn a_refused_reset_that_keeps_nobody_else_is_said_too() {
    let (s, channel, now) = resets(&[AT], &[]);
    let mut refused = OffersRefused::new();
    answers(&s, &channel, AT, Pushed::NoRoom, &mut refused, now);
    assert_eq!(not_read(&s, &refused)[0].refused_by.len(), 1);
    // A reset of theirs does not end it: this device cannot tell who it is.
    let (alice, own) = (member(1), s.key(0));
    let theirs = offer_by(&alice, &channel, 23, &[alice.public_key(), own], now, 2);
    given(&s, 0, &theirs, now + 1);
    assert_eq!(not_read(&s, &refused).len(), 1);

    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    made_anew_on(&s, 0, "review", now);
    let mut refused = OffersRefused::new();
    answers(&s, &channel, AT, Pushed::NoRoom, &mut refused, now);
    assert_eq!(not_read(&s, &refused), []);
}

/// While its offer waits, a device reads the resets of others in the channel
/// that it left, and stores nothing of them. One by a member who stays, without
/// the device that this one left out, ends what is said: the others stop at it.
/// One by the device left out does not, nor one that keeps it. Once a relay has
/// the offer, the device reads nothing there.
#[test]
fn a_members_reset_without_the_same_devices_ends_what_a_refused_one_says() {
    let (alice, carol) = (member(1), member(2));
    let (s, channel, now) = resets(&[AT], &[&alice]);
    let mut refused = OffersRefused::new();
    answers(&s, &channel, AT, Pushed::NoRoom, &mut refused, now);
    let (alices, carols, bobs) = (alice.public_key(), carol.public_key(), s.key(0));
    let kept = |maker: &NodeIdentity, seed: u8| {
        let offers = rows::offers_in(&s[0].conn, &channel.id).unwrap();
        let new = new_card(seed).channel_id().unwrap();
        offers
            .iter()
            .any(|offer| offer.maker == maker.public_key() && offer.new_channel == new)
    };
    for (maker, seed, keys, rev, ends) in [
        (&carol, 21, vec![alices, bobs], 2, false),
        (&alice, 22, vec![alices, bobs, carols], 2, false),
        (&alice, 23, vec![alices, bobs], 3, true),
    ] {
        let offer = offer_by(maker, &channel, seed, &keys, now, rev);
        let taken = given(&s, 0, &offer, now + 1);
        assert!(matches!(taken, Taken::Refused(_)), "{seed}: {taken:?}");
        assert!(kept(maker, seed), "{seed}");
        let slot = slot_id(
            &derive::slot_key(&channel.secret).unwrap(),
            &anew_name(&maker.public_key()).unwrap(),
        );
        let held = entries::author_entry(&s[0].conn, &channel.id, &slot, &maker.public_key());
        assert_eq!(held.unwrap().unwrap().entry.rev, 1, "{seed}: not stored");
        assert_eq!(not_read(&s, &refused).is_empty(), ends, "{seed}");
    }

    answers(&s, &channel, AT, Pushed::Holds, &mut refused, now + 2);
    let late = offer_by(&alice, &channel, 24, &[alices, bobs], now, 4);
    given(&s, 0, &late, now + 3);
    assert!(!kept(&alice, 24));
}

/// What the end of a removal says of a channel whose offer no relay stored: that
/// it is reset on the person's own devices, and that no relay has it yet, or
/// what the relay did, in place of who moves. Nor does it say of those whom it
/// leaves out that they stop.
#[test]
fn the_end_of_a_removal_says_that_nobody_else_read_the_reset() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let alice = member(1);
    written_by(&s, 0, &channel, &[&alice, &member(2)], now);
    labels(&s, 0, &alice.public_key(), Some("alice"), now);
    s.change(0, &[0, 1], &[2]);
    let now = s.now + 1;
    anew_at_removal(&s[0].conn, &s[0].identity, &relays(), now).unwrap();
    out(&s, 0, now);
    let mut refused = OffersRefused::new();
    let (conn, own) = (&s[0].conn, s.key(0));
    let at_the_end = |refused: &OffersRefused| {
        let not_read = not_read(&s, refused);
        made_at_the_last_removal(conn, &own, Some(0), &not_read).unwrap()
    };
    let moves = "The people who stay move when they say yes, on a device of theirs.";
    let starts = "\"review\" is reset on your own devices. It is channel ";
    let goes_on = "These devices of other people are left out of \"review\". They did not read the \
                   reset, and go on in the old channel, where the removed device reads. To share \
                   it with one, run its command:";
    let stops = "These devices of other people are left out of \"review\". Each that is updated \
                 stops in the old channel, and waits for the new one. One that is not updated goes \
                 on there, where the removed device reads. To share it with one, run its command:";
    let has = |said: &[String], line: &str| said.iter().any(|one| one == line);
    let said = at_the_end(&refused);
    assert!(said[0].starts_with(starts), "{said:?}");
    assert!(
        said[0].contains(" now. No relay has the reset yet. "),
        "{said:?}"
    );
    assert!(has(&said, goes_on) && !has(&said, stops), "{said:?}");
    answers(&s, &channel, AT, Pushed::NoRoom, &mut refused, now);
    let said = at_the_end(&refused);
    assert!(has(&said, goes_on) && !has(&said, stops), "{said:?}");
    let first = &said[0];
    assert!(first.starts_with(starts), "{first}");
    let read = "They still write in the old one, where each device that you removed can read. ";
    assert!(first.contains(read), "{first}");
    assert!(
        first.contains(" now. relay.example.org:9474 (")
            && first.contains(") has no room for the reset, and did not store it. "),
        "{first}"
    );
    assert!(!first.contains(moves), "{first}");
    answers(&s, &channel, AT, Pushed::Holds, &mut refused, now);
    let said = at_the_end(&refused);
    assert!(said[0].starts_with("\"review\" is reset. It is channel "));
    assert!(said[0].ends_with(moves), "{said:?}");
    assert!(has(&said, stops) && !has(&said, goes_on), "{said:?}");
}
