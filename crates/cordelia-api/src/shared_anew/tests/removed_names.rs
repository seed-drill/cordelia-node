//! What a removed device said counts for nothing where a person decides
//! (decision 2026-10-24 (removal), rules 23 and 24, amended 23 December): the
//! names that it gave, at a reset by hand and in the places of a channel; and
//! whose reset it was that it moved the person to.

use super::reset_held::{
    DESKTOP, LAPTOP, TABLET, everyone_follows, notices_on, taken_out_line,
    the_desktop_removes_the_tablet, the_end_on_the_desktop, the_tablet_does, three_hold_review,
    with_its_id,
};
use super::*;
use crate::shared::tests::message;

/// The tablet names `who` as `name`, by an act of its own at `now`.
fn the_tablet_names(s: &mut Several, who: &NodeIdentity, name: &str, now: i64) {
    let label = Label {
        key: who.public_key(),
        label: Some(name.into()),
    };
    the_tablet_does(s, Do::Label(label), now);
}

/// The tablet wrote in "review" under a key of its own, named that key
/// "alice", and named the real Alice "old", an hour before its removal. The
/// device that makes the removal does not reach the channel's relays, so the
/// person resets it by hand on the laptop. The listing, each question and the
/// prompt of a move say of both that they have no name from the person. The
/// listing puts first only the ones that the person named, gives each device
/// ID, and says to compare it.
#[test]
fn a_reset_by_hand_shows_no_name_that_a_removed_device_gave() {
    let mut s = bob(3);
    let (review, alice, now) = three_hold_review(&mut s);
    let (thiefs, carol) = (member(66), member(3));
    labels(&s, LAPTOP, &carol.public_key(), Some("carol"), now);
    everyone_follows(&mut s, now);
    for n in [LAPTOP, DESKTOP, TABLET] {
        written_by(&s, n, &review, &[&thiefs, &carol], now);
    }
    the_tablet_names(&mut s, &thiefs, "alice", now + 1);
    the_tablet_names(&mut s, &alice, "old", now + 1);
    s.now = now + 3600;
    let change = the_desktop_removes_the_tablet(&mut s);
    let now = s.now + 1;
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &[], now).unwrap();
    crate::take::take(&s[LAPTOP].conn, &s[LAPTOP].identity, &change, now).unwrap();
    out(&s, LAPTOP, now);
    follows(&mut s, DESKTOP, LAPTOP, now + 1);
    let now = now + 2;
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let held = crate::person::held(conn).unwrap().unwrap();
    // In what is read, the name stands, as any act of its does.
    let read = sender_form(conn, &held, &s.key(LAPTOP), &thiefs.public_key()).unwrap();
    assert!(read.ends_with(" \"alice\""), "{read}");

    let listed = anew_plan(conn, identity, &relays(), "review", None, &[], None, now);
    let listing = listed.unwrap().0;
    assert_eq!(listing.asked[0], carol.public_key(), "whom Bob named");
    assert_eq!(listing.asked.len(), 3);
    for (who, name) in [
        (&carol, "\"carol\""),
        (&thiefs, "with no name from you"),
        (&alice, "with no name from you"),
    ] {
        let key = who.public_key();
        let form = form_to_decide(conn, &held, &s.key(LAPTOP), &key).unwrap();
        assert_eq!(form, format!("({}) {name}", six_words(&key)));
        let id = encode_public_key(&key).unwrap();
        let line = listing.lines.iter().find(|line| line.contains(&form));
        let line = line.unwrap_or_else(|| panic!("{:?}", listing.lines));
        assert!(line.ends_with(&format!(", device ID {id}")), "{line}");
    }
    let last = listing.lines.last().unwrap();
    assert!(last.contains("Compare the device ID"), "{last}");
    let said = listing.lines.join("\n");
    for given in ["\"alice\"", "\"old\""] {
        assert!(!said.contains(given), "{said}");
    }
}

/// The prompt of a move, and of a stay, names nobody by a removed device's
/// word: the person decides there who reads what they write.
#[test]
fn a_move_and_a_stay_show_no_name_that_a_removed_device_gave() {
    let mut s = bob(3);
    let (_, alice, now) = three_hold_review(&mut s);
    let thiefs = member(66);
    the_tablet_names(&mut s, &thiefs, "alice", now + 1);
    the_tablet_names(&mut s, &alice, "old", now + 1);
    s.now = now + 3600;
    the_desktop_removes_the_tablet(&mut s);
    let now = s.now + 1;
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &relays(), now).unwrap();
    let review = filed_as(&s, DESKTOP, "review");
    let dave = member(4);
    written_by(&s, DESKTOP, &review, &[&thiefs, &alice, &dave], now);
    let keys = [thiefs.public_key(), alice.public_key(), s.key(DESKTOP)];
    let offer = offer_by(&thiefs, &review, 21, &keys, now, 2);
    stores(&s, DESKTOP, &offer, now);
    let plan = move_plan(conn, identity, &relays(), "review", None, None, now);
    let stay = stay_plan(conn, identity, "review", None).unwrap().unwrap();
    let held = crate::person::held(conn).unwrap().unwrap();
    let own = s.key(DESKTOP);
    let wrote = sharing::who_wrote(conn, &held, &own, &review.id, "review", None).unwrap();
    for said in [plan.unwrap().asks, stay.asks, wrote.join("\n")] {
        for given in ["\"alice\"", "\"old\""] {
            assert!(!said.contains(given), "{said}");
        }
        let thiefs = six_words(&thiefs.public_key());
        assert!(
            said.contains(&format!("({thiefs}) with no name from you")),
            "{said}"
        );
    }
}

/// The tablet names as many keys as the person can have names for, an hour
/// before its removal: with Alice, whom the laptop named, 48. None of them
/// writes anywhere. A name takes a place only in a channel where its key
/// wrote. So the channel that the removal makes shows the person's own
/// devices, and has room for Carol, whom nobody named, and whom the person
/// shares it with as the end of the removal says. Her reset is read there.
#[test]
fn a_name_takes_a_place_only_where_its_key_wrote() {
    let mut s = bob(3);
    let (channel, alice, now) = three_hold_review(&mut s);
    let carol = member(3);
    written_by(&s, DESKTOP, &channel, &[&carol], now);
    for n in 0..SHARED_MAX_KEYS as u32 - 1 {
        let one = member(100 + n);
        the_tablet_names(&mut s, &one, "x", now + 1 + i64::from(n));
    }
    // One that wrote in a channel comes first there, as ever, and the others
    // take nobody's place.
    let shown = crate::shared::shown_keys(&s[DESKTOP].conn, &channel.id).unwrap();
    assert!(shown.contains(&alice.public_key()) && shown.contains(&carol.public_key()));
    assert_eq!(shown.len(), 5);
    written_by(&s, DESKTOP, &channel, &[&member(100)], now + 60);
    let shown = crate::shared::shown_keys(&s[DESKTOP].conn, &channel.id).unwrap();
    assert_eq!(
        shown[..2],
        [&alice, &member(100)].map(|one| one.public_key())
    );

    s.now = now + 3600;
    the_desktop_removes_the_tablet(&mut s);
    let now = s.now + 1;
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &relays(), now).unwrap();
    out(&s, DESKTOP, now);
    let new = filed_as(&s, DESKTOP, "review");
    let id = encode_public_key(&carol.public_key()).unwrap();
    let said = the_end_on_the_desktop(&s);
    let share = format!("cordelia share review {id}");
    assert!(said.iter().any(|line| line.ends_with(&share)), "{said:?}");
    let plan = sharing::share_plan(conn, identity, &relays(), "review", &id, None, now);
    assert_eq!(plan.unwrap().what.key, carol.public_key());

    stores(
        &s,
        DESKTOP,
        &message(&s[LAPTOP].identity, &new, 1, "here", now),
        now,
    );
    assert_eq!(shown_signers(&s, DESKTOP, &new, now), [s.key(LAPTOP)]);
    written_by(&s, DESKTOP, &new, &[&carol], now);
    let keys = [carol.public_key(), s.key(DESKTOP), s.key(LAPTOP)];
    stores(&s, DESKTOP, &offer_by(&carol, &new, 33, &keys, now, 2), now);
    assert!(
        pause_of(conn, identity, &row(&s, DESKTOP, &new))
            .unwrap()
            .is_some()
    );
}

/// Alice resets "review" without her own tablet, which was stolen, and Bob's
/// tablet runs `shared move`. A year later Bob replaces his tablet. Nothing
/// says that it moved his devices out of the channel, names Alice's stolen
/// tablet, or says to share anything with it: the move is said as what it
/// was. Where Bob never named the device that made the reset, his devices say
/// that they do not know who did: it can be a key of the removed device's.
#[test]
fn a_move_to_a_members_reset_is_not_said_as_the_removed_devices_own() {
    for named in [true, false] {
        let mut s = bob(3);
        let (channel, alice, now) = three_hold_review(&mut s);
        let (stolen, dave) = (member(2), member(4));
        for n in [LAPTOP, DESKTOP, TABLET] {
            written_by(&s, n, &channel, &[&stolen, &dave], now);
        }
        let maker = if named { &alice } else { &dave };
        let keys = [maker.public_key(), s.key(0), s.key(1), s.key(2)];
        let offer = offer_by(maker, &channel, 21, &keys, now, 2);
        for n in [LAPTOP, DESKTOP, TABLET] {
            stores(&s, n, &offer, now);
        }
        let (conn, identity) = (&s[TABLET].conn, &s[TABLET].identity);
        let plan = move_plan(conn, identity, &relays(), "review", None, None, now).unwrap();
        make_move(conn, identity, &plan.what, now).unwrap();
        out(&s, TABLET, now);
        for n in [LAPTOP, DESKTOP] {
            follows(&mut s, TABLET, n, now);
        }
        s.now = now + 300 * 24 * 3600;
        the_desktop_removes_the_tablet(&mut s);
        let now = s.now + 1;
        let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
        anew_at_removal(conn, identity, &relays(), now).unwrap();
        out(&s, DESKTOP, now);
        let told = notices_on(&s, DESKTOP).join("\n");
        assert!(!told.contains("moved your devices out of"), "{told}");
        let id = encode_public_key(&stolen.public_key()).unwrap();
        assert_eq!(told.contains(&id), !named, "{told}");
        assert_eq!(
            told.contains("does not know who reset it"),
            !named,
            "{told}"
        );
        if named {
            let new = channel_words(&filed_as(&s, DESKTOP, "review").id);
            let old = channel_words(&channel.id);
            let act = format!("\"review\" moved from channel {old} to channel {new}");
            assert!(told.contains(&act), "{told}");
            assert!(!told.contains("shared move"), "{told}");
        }
    }
}

/// Two replacements, one after the other, with every device in Bob's hands:
/// the tablet removes the laptop, and a year later the desktop removes the
/// tablet. The channel that the tablet reset at its removal is said, with
/// Dave, who is still there; and never the laptop, which wrote there too, and
/// which Bob removed himself.
#[test]
fn a_notice_names_no_device_that_the_person_removed() {
    let mut s = bob(3);
    let (first, _, now) = three_hold_review(&mut s);
    let dave = member(4);
    for n in [LAPTOP, DESKTOP, TABLET] {
        for by in [LAPTOP, DESKTOP, TABLET] {
            stores(&s, n, &anew(&s[by].identity, &first, 1), now);
        }
        written_by(&s, n, &first, &[&dave], now);
    }
    s.now = now + 100;
    s.change(TABLET, &[DESKTOP, TABLET], &[LAPTOP]);
    let now = s.now + 1;
    let (conn, identity) = (&s[TABLET].conn, &s[TABLET].identity);
    anew_at_removal(conn, identity, &relays(), now).unwrap();
    out(&s, TABLET, now);
    let offer = offer_written(&s, TABLET, &first);
    stores(&s, DESKTOP, &offer, now);
    follows(&mut s, TABLET, DESKTOP, now + 1);
    let second = filed_as(&s, DESKTOP, "review");
    assert_ne!(second.id, first.id);
    let alice = member(1);
    written_by(&s, DESKTOP, &second, &[&alice], now + 2);
    s.now = now + 300 * 24 * 3600;
    s.change(DESKTOP, &[DESKTOP], &[TABLET]);
    let now = s.now + 1;
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &relays(), now).unwrap();
    out(&s, DESKTOP, now);
    let told = notices_on(&s, DESKTOP).join("\n");
    let there = with_its_id(&dave, "with no name from you");
    let line = taken_out_line(&s, "moved your devices out of", &first, &there, "Share");
    assert!(told.contains(&line), "{line}: {told}");
    let laptops = encode_public_key(&s.key(LAPTOP)).unwrap();
    assert!(!told.contains(&laptops), "{told}");
}
