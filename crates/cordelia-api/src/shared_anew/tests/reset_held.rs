//! A channel whose last act was a removed device's is reset at the removal
//! as any other, and the removal names who a reset leaves out, and who is
//! still in a channel that the removed device took the person's devices out
//! of (decision 2026-10-24 (removal), rule 23, amended 23 December).

use super::*;

pub(super) const LAPTOP: usize = 0;
pub(super) const DESKTOP: usize = 1;
pub(super) const TABLET: usize = 2;
const AGENT: &str = "github.com/owner/repo";

/// Bob's laptop, desktop and tablet hold "review", which the laptop filed,
/// and to which an agent subscribes. Alice is in it, and the laptop named
/// her. The channel, Alice, and the time after.
pub(super) fn three_hold_review(s: &mut Several) -> (Shared, NodeIdentity, i64) {
    let now = s.now + 10;
    let channel = holds(s, LAPTOP, 7, "review", now);
    let subscription = Subscription {
        channel: channel.id,
        agent: AGENT.into(),
        subscribed: true,
    };
    acts(s, LAPTOP, Do::Subscribe(subscription), now);
    let alice = member(1);
    labels(s, LAPTOP, &alice.public_key(), Some("alice"), now);
    everyone_follows(s, now);
    for n in [LAPTOP, DESKTOP, TABLET] {
        written_by(s, n, &channel, &[&alice], now);
    }
    (channel, alice, now + 5)
}

/// Each of the three is given what the others hold, and follows the lists.
pub(super) fn everyone_follows(s: &mut Several, now: i64) {
    s.meet(&[LAPTOP, DESKTOP, TABLET]);
    for n in [LAPTOP, DESKTOP, TABLET] {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(s, n, now);
    }
}

/// The filing of `channel` on device `n`, as it is in force there.
fn filing_on(s: &Several, n: usize, channel: &Shared) -> Filing {
    let filed = sharing::filed(&s[n].conn).unwrap();
    filed
        .into_iter()
        .find(|filing| filing.channel == channel.id)
        .unwrap()
}

/// The tablet does `what` at `now`, and the other two take it then.
pub(super) fn the_tablet_does(s: &mut Several, what: Do, now: i64) {
    s.now = s.now.max(now);
    acts(s, TABLET, what, now);
    for n in [LAPTOP, DESKTOP] {
        follows(s, TABLET, n, now);
    }
}

/// The desktop removes the tablet: the change alone, which resets nothing.
pub(super) fn the_desktop_removes_the_tablet(s: &mut Several) -> CheckedEntry {
    let change = s.change(DESKTOP, &[LAPTOP, DESKTOP], &[TABLET]);
    assert_eq!(s[DESKTOP].number(), 2);
    change
}

/// What the notices of `cordelia devices` say on device `n`.
pub(super) fn notices_on(s: &Several, n: usize) -> Vec<String> {
    let told = notices(&s[n].conn).unwrap();
    told.into_iter().map(|(_, _, says)| says).collect()
}

/// The removal resets a channel that the tablet filed last, with nothing
/// changed or under another name, whenever it did so (rule 23, amended 23
/// December). The desktop's offer in it seals to Alice, whom the laptop
/// named, and to the person's own devices, and to no tablet. The
/// subscription moves too. The laptop applies the removal before it reads
/// the desktop's list: it still holds the channel, not clean, and writes
/// nothing there. It then follows the reset, and holds the new channel
/// clean.
#[test]
fn a_removal_resets_a_channel_that_the_removed_device_filed_last() {
    for (name, last) in [("review", 3590), ("design", 3590), ("design", 2000)] {
        let mut s = bob(3);
        let (channel, alice, now) = three_hold_review(&mut s);
        for (at, named) in [(now, "one"), (now + 1800, "two"), (now + last, name)] {
            let filed = Filing {
                name: named.into(),
                ..filing_on(&s, TABLET, &channel)
            };
            the_tablet_does(&mut s, Do::File(filed), at);
        }
        s.now = now + 3600;
        let change = the_desktop_removes_the_tablet(&mut s);
        let now = s.now + 1;
        let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
        let said = anew_at_removal(conn, identity, &relays(), now).unwrap();
        assert!(
            said[0].starts_with(&format!("\"{name}\" is reset. It is channel ")),
            "{said:?}"
        );
        out(&s, DESKTOP, now);
        let new = filed_as(&s, DESKTOP, name);
        assert_ne!(new.id, channel.id);
        assert_eq!(row(&s, DESKTOP, &channel).state, State::Moved);
        assert!(!is_not_clean(&s[DESKTOP].conn, &new.id).unwrap());
        let start = crate::shared_messages::start_of(&s[DESKTOP].conn, &new.id, AGENT);
        assert!(start.unwrap().is_some(), "the agent moves with it");
        assert!(a_seal_opens_for(&s, DESKTOP, &channel, &alice).is_some());
        assert!(a_seal_opens_for(&s, DESKTOP, &channel, &s[LAPTOP].identity).is_some());
        assert!(a_seal_opens_for(&s, DESKTOP, &channel, &s[TABLET].identity).is_none());

        crate::take::take(&s[LAPTOP].conn, &s[LAPTOP].identity, &change, now).unwrap();
        out(&s, LAPTOP, now);
        let held = row(&s, LAPTOP, &channel);
        assert_eq!(held.state, State::Held, "until the list comes");
        assert!(is_not_clean(&s[LAPTOP].conn, &channel.id).unwrap());
        assert!(!writes_there(&s[LAPTOP].conn, &s[LAPTOP].identity, &held).unwrap());
        follows(&mut s, DESKTOP, LAPTOP, now + 1);
        assert_eq!(row(&s, LAPTOP, &channel).state, State::Moved);
        assert_eq!(filed_as(&s, LAPTOP, name).id, new.id);
        assert!(!is_not_clean(&s[LAPTOP].conn, &new.id).unwrap());
        assert_eq!(notices_on(&s, LAPTOP), Vec::<String>::new());
    }
}

/// Every channel is reset, and not the first alone, where the tablet filed
/// each of three again, and subscribed the agent again to each: no act of
/// the first reset takes another channel, or its subscription, away.
#[test]
fn a_removal_resets_every_channel_that_the_removed_device_filed_last() {
    let mut s = bob(3);
    let (review, _, now) = three_hold_review(&mut s);
    let names = ["review", "notes", "ops"];
    let mut channels = vec![review];
    for (seed, name) in [(8, "notes"), (9, "ops")] {
        channels.push(holds(&s, LAPTOP, seed, name, now));
    }
    everyone_follows(&mut s, now);
    for channel in &channels {
        let again = filing_on(&s, TABLET, channel);
        the_tablet_does(&mut s, Do::File(again), now + 10);
        let subscription = Subscription {
            channel: channel.id,
            agent: AGENT.into(),
            subscribed: true,
        };
        the_tablet_does(&mut s, Do::Subscribe(subscription), now + 10);
    }
    let now = now + 20;
    the_desktop_removes_the_tablet(&mut s);
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &relays(), now).unwrap();
    out(&s, DESKTOP, now);
    for (name, old) in names.iter().zip(&channels) {
        let new = filed_as(&s, DESKTOP, name);
        assert_ne!(new.id, old.id, "{name}");
        let start = crate::shared_messages::start_of(&s[DESKTOP].conn, &new.id, AGENT);
        assert!(start.unwrap().is_some(), "{name}");
    }
}

/// The end of a removal names each subscription that the tablet made or
/// ended and that the resets took along, once, of the channel that the
/// person has now, with what undoes it there. It names none that a device of
/// the person's own made, though the tablet's reset took it along too, under
/// the tablet's name.
#[test]
fn a_removal_names_what_the_removed_device_subscribed_through_the_resets() {
    let subscribes = |channel: &Shared, agent: &str, subscribed: bool| {
        Do::Subscribe(Subscription {
            channel: channel.id,
            agent: agent.into(),
            subscribed,
        })
    };
    let mut s = bob(3);
    let (channel, _, now) = three_hold_review(&mut s);
    acts(&s, LAPTOP, subscribes(&channel, "own", true), now);
    acts(&s, LAPTOP, subscribes(&channel, "ended", true), now);
    everyone_follows(&mut s, now);
    the_tablet_does(&mut s, subscribes(&channel, "thiefs", true), now + 1);
    the_tablet_does(&mut s, subscribes(&channel, "ended", false), now + 1);
    // The tablet's reset takes along what is in force, as its own acts.
    let mut to = filing(11, "review");
    to.came = Came::Moved(channel.id);
    let moves = Do::MoveWith {
        from: channel.id,
        to,
        agents: vec![AGENT.into(), "own".into(), "thiefs".into()],
    };
    the_tablet_does(&mut s, moves, now + 2);
    // Past the margin of the removal, within which no act of the tablet
    // counts (decision 2026-10-24, rule 2).
    s.now += cordelia_core::protocol::REMOVAL_TAKEN_MARGIN_SECS as i64 + 1;
    the_desktop_removes_the_tablet(&mut s);
    let now = s.now + 1;
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &relays(), now).unwrap();
    out(&s, DESKTOP, now);
    let named: Vec<String> = acts_of_removed(&s[DESKTOP].conn)
        .unwrap()
        .iter()
        .filter(|one| one.act != "drop")
        .map(Named::line)
        .collect();
    assert_eq!(
        named,
        [
            "ended unsubscribed from \"review\". If it was not you, undo it with cordelia \
             subscribe review, in a folder of that agent",
            "thiefs subscribed to \"review\". If it was not you, undo it with cordelia \
             unsubscribe review --agent thiefs",
        ]
    );
    // Undone, it is named no more.
    let new = filed_as(&s, DESKTOP, "review");
    acts(&s, DESKTOP, subscribes(&new, "thiefs", false), now + 1);
    let left = acts_of_removed(&s[DESKTOP].conn).unwrap();
    assert!(!left.iter().any(|one| one.item.starts_with("thiefs")));
}

/// A channel that the tablet took from a share last, before it was removed, is
/// the person's as one it took earlier is: the removal resets it.
#[test]
fn a_removal_resets_a_channel_that_the_removed_device_took_last() {
    let mut s = bob(3);
    let (_, _, now) = three_hold_review(&mut s);
    let mut taken = filing(9, "taken");
    taken.came = Came::Taken(member(2).public_key());
    let old = taken.channel;
    the_tablet_does(&mut s, Do::File(taken), now);
    the_desktop_removes_the_tablet(&mut s);
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &relays(), now + 20).unwrap();
    out(&s, DESKTOP, now + 20);
    assert_ne!(filed_as(&s, DESKTOP, "taken").id, old);
}

/// The line of `cordelia devices` on what the tablet, removed, did to
/// "review", the channel `channel`: `did`, who is `there`, and `ends`.
pub(super) fn taken_out_line(
    s: &Several,
    did: &str,
    channel: &Shared,
    there: &str,
    ends: &str,
) -> String {
    let words = cordelia_crypto::fingerprint::shown(&s.key(TABLET));
    let tablet = crate::look::named_device("device 2", &words);
    let channel = channel_words(&channel.id);
    format!(
        "{tablet}, which you removed, {did} \"review\" (channel {channel}). It can still read \
         what these devices of other people write there: {there}. {ends}"
    )
}

/// `who`, as a line names another person's device with its device ID.
pub(super) fn with_its_id(who: &NodeIdentity, name: &str) -> String {
    let key = who.public_key();
    format!(
        "({}) {name}, {}",
        six_words(&key),
        encode_public_key(&key).unwrap()
    )
}

/// What `made_at_the_last_removal` says on the desktop after its removal.
pub(super) fn the_end_on_the_desktop(s: &Several) -> Vec<String> {
    made_at_the_last_removal(&s[DESKTOP].conn, &s.key(DESKTOP), Some(0), &[]).unwrap()
}

/// Where the tablet reset the channel, the removal resets the one it moved
/// the person to, and the one before is moved from still, by the desktop's
/// word, in the lists of the new change. Alice moved, and Carol did not: the
/// tablet's reset left her out, on purpose or not. `cordelia devices` names
/// her alone on each device, says what ends it, and never says to share with
/// everybody there. The laptop read the tablet's offer, and says that it made
/// the reset. The desktop followed the tablet's list before it read one, and
/// says that it does not know who did. Before the yes the act is named as a
/// move. Once Carol writes in the new channel, nothing is said.
#[test]
fn a_removal_says_who_stayed_where_the_removed_device_moved_the_person() {
    let mut s = bob(3);
    let (channel, alice, now) = three_hold_review(&mut s);
    let carol = member(2);
    for n in [LAPTOP, DESKTOP, TABLET] {
        written_by(&s, n, &channel, &[&carol], now);
    }
    let thiefs = made_anew_on(&s, TABLET, "review", now);
    for n in [LAPTOP, DESKTOP] {
        follows(&mut s, TABLET, n, now);
        assert_eq!(row(&s, n, &channel).state, State::Moved);
        written_by(&s, n, &thiefs, &[&alice], now + 1);
    }
    // As where the list came first: the channel was left then, and nothing
    // more of it is read.
    rows::forget_offers_in(&s[DESKTOP].conn, &channel.id).unwrap();
    let named = acts_named(&s[DESKTOP].conn, |key, _| *key == s.key(TABLET)).unwrap();
    let named: Vec<String> = named.iter().map(Named::line).collect();
    let line = format!(
        "\"review\" moved from channel {} to channel {}. If it was not you, undo it with \
         cordelia share review <device ID>, for each device that belongs in it and did not move",
        channel_words(&channel.id),
        channel_words(&thiefs.id)
    );
    assert!(named.contains(&line), "{named:?}");

    let now = now + 10;
    the_desktop_removes_the_tablet(&mut s);
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &relays(), now).unwrap();
    out(&s, DESKTOP, now);
    let new = filed_as(&s, DESKTOP, "review");
    assert_ne!(new.id, thiefs.id);
    assert!(a_seal_opens_for(&s, DESKTOP, &thiefs, &alice).is_some());
    assert!(a_seal_opens_for(&s, DESKTOP, &thiefs, &s[TABLET].identity).is_none());
    for from in [&channel, &thiefs] {
        assert_eq!(row(&s, DESKTOP, from).state, State::Moved);
        let gone = dropped_or_moved(&s[DESKTOP].conn, &from.id).unwrap();
        assert_eq!(gone, Some(Gone::Moved));
    }
    follows(&mut s, DESKTOP, LAPTOP, now + 1);
    assert_eq!(filed_as(&s, LAPTOP, "review").id, new.id);
    let share_it = "Share the new channel with each that belongs in it. Run cordelia share review <device \
         ID>. They then run cordelia accept, as that command says. They must not run cordelia \
         shared move: it leads to the channel that the removed device made. If you left one of \
         them out on purpose, do not share it with them";
    let not_known = format!(
        "This device does not know who reset it. If a member did, do nothing: each device that \
         stays moves by that reset. If the removed device did, do this. {share_it}"
    );
    for (n, did, ends) in [
        (DESKTOP, "moved your devices on from", &not_known[..]),
        (LAPTOP, "moved your devices out of", share_it),
    ] {
        let carols = with_its_id(&carol, "with no name from you");
        let line = taken_out_line(&s, did, &channel, &carols, ends);
        assert_eq!(notices_on(&s, n), std::slice::from_ref(&line), "device {n}");
        written_by(&s, n, &new, &[&carol], now + 2);
        assert_eq!(notices_on(&s, n), Vec::<String>::new(), "device {n}");
    }
}

/// A drop is not mended by a removal: no device of the person's keeps the
/// seed. Each says so in `cordelia devices`, with who is still there,
/// whenever the tablet dropped it; and before the yes the drop is named with
/// the channel's name. Clearing it ends the naming. So does a device of the
/// person's that was off, and brings the channel back: it waits for a reset
/// then, and its name is said to be in the way of a channel shared in its
/// place.
#[test]
fn a_removal_says_which_channels_the_removed_device_dropped() {
    for before in [10, 3600] {
        let mut s = bob(3);
        let (channel, alice, now) = three_hold_review(&mut s);
        the_tablet_does(&mut s, Do::Drop(channel.id), now);
        let words = channel_words(&channel.id);
        let named = acts_named(&s[DESKTOP].conn, |key, _| *key == s.key(TABLET)).unwrap();
        let named: Vec<String> = named.iter().map(Named::line).collect();
        assert_eq!(
            named,
            [format!(
                "\"review\" (channel {words}) dropped. If it was not you, undo it with a share \
                 of a new channel, after a member resets it"
            )]
        );
        s.now = now + before;
        the_desktop_removes_the_tablet(&mut s);
        let now = s.now + 1;
        let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
        assert_eq!(
            anew_at_removal(conn, identity, &relays(), now).unwrap(),
            Vec::<String>::new()
        );
        follows(&mut s, DESKTOP, LAPTOP, now);
        let line = taken_out_line(
            &s,
            "dropped",
            &channel,
            &with_its_id(&alice, "\"alice\""),
            "Ask one of them to reset it without that device, and to share the new channel with \
             you",
        );
        for n in [DESKTOP, LAPTOP] {
            crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
            let said = notices_on(&s, n);
            assert_eq!(said, std::slice::from_ref(&line), "device {n}, {before} s");
        }
        let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
        let seen = crate::look::look(conn, identity, &Default::default(), now).unwrap();
        let notice = seen.notices.iter().find(|one| one.says == line).unwrap();
        let id: [u8; 32] = hex::decode(&notice.id).unwrap().try_into().unwrap();
        crate::look::clear(conn, identity, &id, now)
            .unwrap()
            .unwrap();
        let seen = crate::look::look(conn, identity, &Default::default(), now).unwrap();
        assert!(!seen.notices.iter().any(|one| one.says == line));

        // The desktop holds it again.
        out(&s, DESKTOP, now);
        holds(&s, DESKTOP, 7, "review", now + 1);
        assert_eq!(row(&s, DESKTOP, &channel).state, State::Held);
        let said = notices_on(&s, DESKTOP);
        assert!(!said.contains(&line), "{said:?}");
        assert!(said[0].contains("cordelia shared reset review"), "{said:?}");
        let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
        made_new(&s, DESKTOP, "notes", now + 1);
        let refused = sharing::rename(conn, identity, "notes", "review", None, now + 2);
        let Err(Failed::Refused(refusal)) = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(refusal.word, "name_taken");
        assert!(refusal.line.contains("Run cordelia shared drop review."));
    }
}

/// A name that the tablet gave keeps nobody, though it is the name that the
/// laptop gave (rule 24): what a removal is told before its yes names the
/// tablet as who named Alice last, for the command to say that she is left
/// out. The end of the removal names her, with the command that shares the
/// new channel with her, and says that nobody of the others stays. Where the
/// person names her again on the desktop first, with the same name, she
/// stays, and is not named.
#[test]
fn a_name_from_the_removed_device_keeps_nobody_and_the_removal_says_so() {
    for named_again in [false, true] {
        let mut s = bob(3);
        let (channel, alice, now) = three_hold_review(&mut s);
        let key = alice.public_key();
        let label = Label {
            key,
            label: Some("alice".into()),
        };
        the_tablet_does(&mut s, Do::Label(label), now);
        if named_again {
            labels(&s, DESKTOP, &key, Some("alice"), now + 1);
        }
        let own = s.key(DESKTOP);
        let (.., kept_in) = at_a_removal(&s[DESKTOP].conn, &own, &relays()).unwrap();
        let by: Vec<_> = kept_in[0].by_labels.iter().map(|one| one.by).collect();
        let last = if named_again { DESKTOP } else { TABLET };
        assert_eq!(by, [Some(s.key(last))]);
        the_desktop_removes_the_tablet(&mut s);
        let now = s.now + 1;
        let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
        anew_at_removal(conn, identity, &relays(), now).unwrap();
        let stays = a_seal_opens_for(&s, DESKTOP, &channel, &alice).is_some();
        assert_eq!(stays, named_again);
        let said = the_end_on_the_desktop(&s);
        let id = encode_public_key(&key).unwrap();
        if named_again {
            assert_eq!(said.len(), 1, "{said:?}");
            assert!(
                said[0].ends_with(
                    "The people who stay move when they say yes, on a device of theirs."
                ),
                "{said:?}"
            );
        } else {
            assert!(
                said[0].ends_with("No device of another person stays in it."),
                "{said:?}"
            );
            assert_eq!(
                said[1],
                "These devices of other people are left out of \"review\". Each that is updated \
                 stops in the old channel, and waits for the new one. One that is not updated \
                 goes on there, where the removed device reads. To share it with one, run its \
                 command:"
            );
            assert!(said[2].starts_with("  ("), "{said:?}");
            assert!(said[2].ends_with(&format!(": cordelia share review {id}")));
            assert_eq!(said[3..], [BEFORE_YOU_SHARE, SHOWN_ONLY_HERE]);
        }
    }
}

/// A device of the person's own that the change lists nowhere is not said
/// to be another person's at the end of a removal: they add it again, and it
/// has the channel by their lists. One that they named as another person's
/// is that person's, and is said, though a device of theirs had added it.
#[test]
fn a_device_of_the_persons_own_is_not_named_as_left_out() {
    let mut s = bob(3);
    let (channel, _, now) = three_hold_review(&mut s);
    let (own, carol) = (member(7), member(8));
    for n in [LAPTOP, DESKTOP, TABLET] {
        written_by(&s, n, &channel, &[&own, &carol], now);
    }
    the_desktop_removes_the_tablet(&mut s);
    let now = s.now + 1;
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &relays(), now).unwrap();
    let named = |who: &NodeIdentity| {
        let share = format!(
            "cordelia share review {}",
            encode_public_key(&who.public_key()).unwrap()
        );
        let said = the_end_on_the_desktop(&s);
        said.iter().any(|line| line.ends_with(&share))
    };
    assert!(named(&own) && named(&carol));
    for (who, label) in [(&own, "phone"), (&carol, "carols")] {
        cordelia_storage::acts::note_left_out(conn, &who.public_key(), label, 2, now).unwrap();
    }
    labels(&s, DESKTOP, &carol.public_key(), Some("carol"), now + 1);
    assert!(!named(&own) && named(&carol));
}

/// A name that the removed device gave is not shown where the person is
/// asked whom to let in: an hour before its removal the tablet wrote in
/// "review" under a key of its own and named that key "alice", and named the
/// real Alice "old". The end of the removal, and the question of `cordelia
/// share`, say of both that they have no name from the person, and the end
/// says to compare the device ID. So does the notice of a channel that the
/// tablet dropped.
#[test]
fn a_name_from_the_removed_device_is_shown_nowhere_the_person_lets_someone_in() {
    let mut s = bob(3);
    let (_, alice, now) = three_hold_review(&mut s);
    let ops = holds(&s, LAPTOP, 8, "ops", now);
    everyone_follows(&mut s, now);
    let review = filed_as(&s, DESKTOP, "review");
    let thiefs = member(66);
    for n in [LAPTOP, DESKTOP, TABLET] {
        written_by(&s, n, &review, &[&thiefs], now);
        written_by(&s, n, &ops, &[&thiefs, &alice], now);
    }
    for (who, name) in [(&thiefs, "alice"), (&alice, "old")] {
        let label = Label {
            key: who.public_key(),
            label: Some(name.into()),
        };
        the_tablet_does(&mut s, Do::Label(label), now + 1);
    }
    the_tablet_does(&mut s, Do::Drop(ops.id), now + 1);
    s.now = now + 3600;
    the_desktop_removes_the_tablet(&mut s);
    let now = s.now + 1;
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &relays(), now).unwrap();
    out(&s, DESKTOP, now);
    let given = sharing::label_given(conn, &thiefs.public_key()).unwrap();
    assert_eq!(
        given.as_deref(),
        Some("alice"),
        "its name is in force still"
    );
    let said = the_end_on_the_desktop(&s);
    for who in [&alice, &thiefs] {
        let key = who.public_key();
        let id = encode_public_key(&key).unwrap();
        let six = six_words(&key);
        let line = format!("  ({six}) with no name from you: cordelia share review {id}");
        assert!(said.contains(&line), "{said:?}");
        let plan = sharing::share_plan(conn, identity, &relays(), "review", &id, None, now);
        let asks = plan.unwrap().asks;
        assert!(
            asks.contains(&format!("the device ({six}) with no name from you.")),
            "{asks}"
        );
    }
    assert!(said.contains(&BEFORE_YOU_SHARE.to_string()), "{said:?}");
    let told = notices_on(&s, DESKTOP);
    let of_ops = told
        .iter()
        .find(|says| says.contains("dropped \"ops\""))
        .unwrap();
    for who in [&alice, &thiefs] {
        let named = with_its_id(who, "with no name from you");
        assert!(of_ops.contains(&named), "{of_ops}");
    }
}

/// The end of a removal names each device that a reset left out, one that
/// the person never named too, and 16 at most for a channel: the first to
/// write there come first, which no key that the removed device makes later
/// can change. One that has written in the new channel is named no more.
#[test]
fn the_end_of_a_removal_names_who_it_left_out_and_bounds_them() {
    let mut s = bob(3);
    let (channel, _, now) = three_hold_review(&mut s);
    let carol = member(2);
    written_by(&s, DESKTOP, &channel, &[&carol], now);
    let made_up: Vec<NodeIdentity> = (100..120).map(member).collect();
    written_by(
        &s,
        DESKTOP,
        &channel,
        &made_up.iter().collect::<Vec<_>>(),
        now + 1,
    );
    the_desktop_removes_the_tablet(&mut s);
    let now = s.now + 1;
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &relays(), now).unwrap();
    out(&s, DESKTOP, now);
    let said = the_end_on_the_desktop(&s);
    let commands = |said: &[String]| {
        said.iter()
            .filter(|line| line.contains(": cordelia share review "))
            .count()
    };
    let id = encode_public_key(&carol.public_key()).unwrap();
    assert!(said[2].ends_with(&id), "Carol first: {said:?}");
    assert_eq!(commands(&said), 16);
    let after = said.iter().position(|line| line == "  and 5 more").unwrap() + 1;
    let last = [SOME_MADE_UP, BEFORE_YOU_SHARE, SHOWN_ONLY_HERE];
    assert_eq!(said[after..], last);
    let new = filed_as(&s, DESKTOP, "review");
    written_by(&s, DESKTOP, &new, &[&carol], now);
    let said = the_end_on_the_desktop(&s);
    assert!(!said.iter().any(|line| line.ends_with(&id)), "{said:?}");
    assert!(said.contains(&"  and 4 more".to_string()), "{said:?}");
}

/// Where the device that makes the removal resets nothing, as one that reaches
/// none of the channel's relays, each other device still holds the channel,
/// names it, and can reset it by hand, under its name; or drop it.
#[test]
fn a_channel_that_no_list_files_is_reset_or_dropped_by_hand() {
    for resets in [true, false] {
        let mut s = bob(3);
        let (channel, alice, now) = three_hold_review(&mut s);
        let again = filing_on(&s, TABLET, &channel);
        the_tablet_does(&mut s, Do::File(again), now);
        the_desktop_removes_the_tablet(&mut s);
        let now = now + 20;
        let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
        anew_at_removal(conn, identity, &[], now).unwrap();
        follows(&mut s, DESKTOP, LAPTOP, now);
        for n in [LAPTOP, DESKTOP] {
            crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
            out(&s, n, now);
            assert_eq!(row(&s, n, &channel).state, State::Held, "device {n}");
            assert!(sharing::filed(&s[n].conn).unwrap().is_empty());
            assert_eq!(
                removed_device_holds(&s, n, now),
                serde_json::json!([["review"]]),
                "device {n}"
            );
        }
        let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
        if resets {
            let new = made_anew_on(&s, LAPTOP, "review", now + 1);
            assert!(a_seal_opens_for(&s, LAPTOP, &channel, &s[DESKTOP].identity).is_some());
            assert!(
                a_seal_opens_for(&s, LAPTOP, &channel, &alice).is_none(),
                "kept nobody"
            );
            follows(&mut s, LAPTOP, DESKTOP, now + 2);
            assert_eq!(filed_as(&s, DESKTOP, "review").id, new.id);
            assert!(!is_not_clean(&s[DESKTOP].conn, &new.id).unwrap());
        } else {
            let plan = sharing::drop_plan(conn, identity, "review", None, now + 1).unwrap();
            assert_eq!(plan.what, channel.id);
            sharing::make_drop(conn, identity, &plan.what, "review", now + 1).unwrap();
            out(&s, LAPTOP, now + 1);
            follows(&mut s, LAPTOP, DESKTOP, now + 2);
        }
        for n in [LAPTOP, DESKTOP] {
            assert_ne!(row(&s, n, &channel).state, State::Held, "device {n}");
            assert_eq!(removed_device_holds(&s, n, now + 2), serde_json::json!([]));
        }
    }
}

/// The list of a repository still decides who stays (rule 24): the desktop
/// follows one that names the channel, Alice and Dave, whom nobody named by
/// a label. The tablet files the channel last before it is removed,
/// and the desktop's reset keeps both.
#[test]
fn a_repositorys_list_decides_who_stays_in_a_channel_that_no_list_of_yours_files() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds_at_line_at(&s, LAPTOP, 7, "review", now);
    everyone_follows(&mut s, now);
    let (alice, dave) = (member(1).public_key(), member(2).public_key());
    let own = [s.key(LAPTOP), s.key(DESKTOP), s.key(TABLET)];
    let listed = [&own[..], &[alice, dave]].concat();
    let repository = "example.org/team/project";
    follows_a_list(&s, DESKTOP, repository, &channel.id, &[], &listed, now);
    let again = filing_on(&s, TABLET, &channel);
    the_tablet_does(&mut s, Do::File(again), now + 1);
    the_desktop_removes_the_tablet(&mut s);
    let now = s.now + 1;
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &line_relays(), now).unwrap();
    let mut stay = sealed_to(&s, DESKTOP, &channel);
    let mut want = vec![own[0], own[1], alice, dave];
    stay.sort();
    want.sort();
    assert_eq!(stay, want);
}

/// A channel filed again is what this device held and no more: a filing that
/// the tablet made last before its removal, saying that "review" was moved to
/// from "notes", which the person still holds, takes "notes" from nobody.
#[test]
fn a_filing_of_the_removed_devices_drops_no_other_channel() {
    let mut s = bob(3);
    let (review, _, now) = three_hold_review(&mut s);
    let notes = holds(&s, LAPTOP, 8, "notes", now);
    everyone_follows(&mut s, now);
    let again = filing_on(&s, TABLET, &notes);
    the_tablet_does(&mut s, Do::File(again), now + 1);
    let crafted = Filing {
        came: Came::Moved(notes.id),
        ..filing_on(&s, TABLET, &review)
    };
    the_tablet_does(&mut s, Do::File(crafted), now + 1);
    the_desktop_removes_the_tablet(&mut s);
    let (conn, identity) = (&s[DESKTOP].conn, &s[DESKTOP].identity);
    anew_at_removal(conn, identity, &relays(), now + 20).unwrap();
    out(&s, DESKTOP, now + 20);
    for (name, old) in [("review", &review), ("notes", &notes)] {
        assert_ne!(filed_as(&s, DESKTOP, name).id, old.id, "{name}");
    }
}

/// A device added after a removal joins the person, and holds the new
/// channel: it comes to know of the removal from its hand-over, before it
/// follows a phrase or holds a list, and notes nothing of what the removed
/// device did.
#[test]
fn a_device_added_after_a_removal_notes_nothing_of_what_was_done_before() {
    let mut s = bob(3);
    let (channel, _, now) = three_hold_review(&mut s);
    the_tablet_does(&mut s, Do::Drop(channel.id), now);
    the_desktop_removes_the_tablet(&mut s);
    s.machines.push(crate::several::Machine::new(3));
    let phone = s.machines.len() - 1;
    assert!(matches!(
        s.add(DESKTOP, phone),
        crate::adding::Accepted::Joined(_)
    ));
    assert_eq!(notices_on(&s, DESKTOP).len(), 1);
    assert_eq!(notices_on(&s, phone), Vec::<String>::new());
}
