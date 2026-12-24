//! What a device does by itself in a channel that a reset pauses, or that a
//! reset led to: it keeps no device that a reset it read left out (decision
//! 2026-10-24 (removal), rule 26, amended 23 December).

use super::*;
use crate::shared::tests::{given, message};

const LAPTOP: usize = 0;
const DESKTOP: usize = 1;

/// Bob's laptop and desktop hold a channel at the relay of these tests whose
/// new channel line is printed, as `name`, where Alice, her tablet and Carol
/// wrote.
struct Reset {
    s: Several,
    channel: Shared,
    alice: NodeIdentity,
    tablet: NodeIdentity,
    carol: NodeIdentity,
}

impl Reset {
    fn new(name: &str) -> Self {
        let mut s = bob(2);
        let now = s.now + 10;
        let channel = holds_at_line_at(&s, LAPTOP, 7, name, now);
        s.meet(&[LAPTOP, DESKTOP]);
        for n in [LAPTOP, DESKTOP] {
            crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
            out(&s, n, now);
        }
        let (alice, tablet, carol) = (member(1), member(2), member(3));
        written_by(&s, LAPTOP, &channel, &[&alice, &tablet, &carol], now);
        s.now = now;
        Self {
            s,
            channel,
            alice,
            tablet,
            carol,
        }
    }

    /// Bob names each of the three.
    fn named(self) -> Self {
        for (key, label) in [
            (&self.alice, "alice"),
            (&self.tablet, "alice-tablet"),
            (&self.carol, "carol"),
        ] {
            labels(&self.s, LAPTOP, &key.public_key(), Some(label), self.s.now);
        }
        self
    }

    /// The laptop follows a list that names the three and Bob's devices, and
    /// whose line names the channel.
    fn listed(self) -> Self {
        let devices = [
            self.s.key(LAPTOP),
            self.s.key(DESKTOP),
            self.alice.public_key(),
            self.tablet.public_key(),
            self.carol.public_key(),
        ];
        let (s, at) = (&self.s, self.s.now);
        follows_a_list(s, LAPTOP, REPOSITORY, &self.channel.id, &[], &devices, at);
        self
    }

    /// The laptop reads Alice's reset, which leaves her tablet out, and keeps
    /// `also` beside her and Carol. Its new channel is made from the seed 21.
    fn read(self, also: &[[u8; 32]]) -> Self {
        let mut keys = vec![self.alice.public_key(), self.carol.public_key()];
        keys.extend(also);
        let offer = offer_to(&self.alice, &self.channel, 21, &keys, self.s.now, 2);
        stores(&self.s, LAPTOP, &offer, self.s.now + 1);
        self
    }

    fn own(&self) -> [[u8; 32]; 2] {
        [self.s.key(LAPTOP), self.s.key(DESKTOP)]
    }

    /// Bob removes his desktop on the laptop, whose node then resets each
    /// channel. Returns what the end of the removal says.
    fn bob_removes_his_desktop(&mut self) -> Vec<String> {
        self.s.change(LAPTOP, &[LAPTOP], &[DESKTOP]);
        let now = self.s.now + 20;
        let (conn, identity) = (&self.s[LAPTOP].conn, &self.s[LAPTOP].identity);
        anew_at_removal(conn, identity, &line_relays(), now).unwrap();
        out(&self.s, LAPTOP, now);
        made_at_the_last_removal(conn, &self.s.key(LAPTOP), Some(0), &[]).unwrap()
    }

    /// Whom the laptop's own reset of `old` keeps, of the three, by whether the
    /// seal of each opens; and that the tablet's is not there to open.
    fn kept_of(&self, old: &Shared) -> Vec<&'static str> {
        let entry = offer_written(&self.s, LAPTOP, old);
        let inside = entry.open(&old.secret).unwrap();
        let Anew::Offer(offer) = Anew::from_value(&inside.value).unwrap() else {
            panic!("no reset of the laptop's own");
        };
        let each = [
            ("alice", &self.alice),
            ("tablet", &self.tablet),
            ("carol", &self.carol),
        ];
        each.into_iter()
            .filter(|(_, key)| offer.open(key, &old.id).is_ok())
            .map(|(name, _)| name)
            .collect()
    }
}

const REPOSITORY: &str = "example.org/team/project";

/// The reset of `old` by `maker` into the card made from `seed`, at
/// [`line_at`], that keeps `keys`, at the revision `rev`.
fn offer_to(
    maker: &NodeIdentity,
    old: &Shared,
    seed: u8,
    keys: &[[u8; 32]],
    made: i64,
    rev: u64,
) -> CheckedEntry {
    let kem = crate::several::kem_for(keys);
    let offer = Offer::make(made as u64, &old.id, &card_at_line_at(seed), keys, &kem).unwrap();
    anew_of(maker, old, rev, Anew::Offer(offer).to_value().unwrap())
}

/// Alice resets the channel without the tablet that she removed. Bob's laptop
/// reads that and is paused, and then Bob removes a device of his own, which
/// resets the channel with no question. The new one goes to Alice and Carol,
/// whom he named, and never to the tablet, which he named too. So it is where
/// Alice's reset kept no device of Bob's. The end of the removal says that a
/// reset left the tablet out, and gives no command that shares the channel with
/// it. The new channel line names the tablet after `without`, as a list that
/// this device does not follow may name it.
#[test]
fn a_reset_with_no_question_keeps_no_device_that_a_reset_left_out() {
    for for_bob in [true, false] {
        let reset = Reset::new("review").named();
        let also = match for_bob {
            true => reset.own().to_vec(),
            false => Vec::new(),
        };
        let mut reset = reset.read(&also);
        let said = reset.bob_removes_his_desktop();
        assert_eq!(reset.kept_of(&reset.channel), ["alice", "carol"]);
        let tablet = encode_public_key(&reset.tablet.public_key()).unwrap();
        let of_it: Vec<&String> = said.iter().filter(|line| line.contains(&tablet)).collect();
        let [line] = &of_it[..] else {
            panic!("the line alone has its device ID: {said:?}");
        };
        let line = crate::members::read(format!("{line}\n").as_bytes()).unwrap();
        assert!(line.channel.unwrap().leaves_out(&reset.tablet.public_key()));
        let form = anothers_form(&reset.s[LAPTOP].conn, &reset.tablet.public_key()).unwrap();
        let says = format!(
            "A reset that you read left these out too: {form}. Ask who reset it before you share \
             the new channel with one."
        );
        assert!(said.contains(&says), "{said:?}");
    }
}

/// So it is where the channel is a repository's, whose list still has the
/// tablet's line: the list does not let it in again. The new channel line that
/// the removal prints names it after `without`. Once that line is in the list,
/// a member's device hands the new channel to Carol, and not to the tablet. And
/// so it is where Bob moved to Alice's channel first: nobody's list says yet
/// that her reset left the tablet out, and his device read that it did.
#[test]
fn a_list_lets_no_device_in_that_a_reset_left_out() {
    for moves in [false, true] {
        let mut reset = Reset::new("team/project").listed();
        reset = {
            let own = reset.own();
            reset.read(&own)
        };
        let mut old = Shared {
            secret: reset.channel.secret,
            id: reset.channel.id,
        };
        if moves {
            let now = reset.s.now + 2;
            let (conn, identity) = (&reset.s[LAPTOP].conn, &reset.s[LAPTOP].identity);
            let plan = move_plan(
                conn,
                identity,
                &line_relays(),
                "team/project",
                None,
                None,
                now,
            );
            make_move(conn, identity, &plan.unwrap().what, now).unwrap();
            out(&reset.s, LAPTOP, now);
            old = at_line_at(21);
        }
        let said = reset.bob_removes_his_desktop();
        assert_eq!(reset.kept_of(&old), ["alice", "carol"], "moves: {moves}");

        let line = said.iter().find(|line| line.starts_with("channel "));
        let line = line.unwrap_or_else(|| panic!("{said:?}"));
        let mut list = format!("{line}\n");
        for (key, label) in [(&reset.tablet, "alice-tablet"), (&reset.carol, "carol")] {
            let key = encode_public_key(&key.public_key()).unwrap();
            list.push_str(&format!("{key}   {label}\n"));
        }
        let list = crate::members::read(list.as_bytes()).unwrap();
        let conn = &reset.s[DESKTOP].conn;
        let held = crate::person::held(conn).unwrap().unwrap();
        let gets =
            crate::members_read::others_listed(conn, &reset.s[DESKTOP].identity, &held, &list);
        assert_eq!(gets.unwrap(), [reset.carol.public_key()], "moves: {moves}");
    }
}

/// So it is of a device that has written nothing in the channel, and that only
/// the reset which made the channel tells of: Bob moved to it by Carol's, which
/// kept the tablet too, and Alice's reset of it leaves the tablet out.
#[test]
fn a_device_that_never_wrote_there_is_left_out_too() {
    let mut reset = Reset::new("review").named();
    let own = reset.own();
    let now = reset.s.now;
    let (alices, tablets, carols) = (
        reset.alice.public_key(),
        reset.tablet.public_key(),
        reset.carol.public_key(),
    );
    let keys = [&[alices, tablets, carols][..], &own].concat();
    let first = offer_to(&reset.carol, &reset.channel, 21, &keys, now, 2);
    stores(&reset.s, LAPTOP, &first, now + 1);
    let (conn, identity) = (&reset.s[LAPTOP].conn, &reset.s[LAPTOP].identity);
    let plan = move_plan(
        conn,
        identity,
        &line_relays(),
        "review",
        None,
        None,
        now + 2,
    );
    make_move(conn, identity, &plan.unwrap().what, now + 2).unwrap();
    out(&reset.s, LAPTOP, now + 2);
    let channel = at_line_at(21);
    written_by(&reset.s, LAPTOP, &channel, &[&reset.carol], now + 3);
    let keys = [&[alices, carols][..], &own].concat();
    let second = offer_to(&reset.alice, &channel, 22, &keys, now + 3, 1);
    stores(&reset.s, LAPTOP, &second, now + 3);

    let listed = anew_plan(
        conn,
        identity,
        &line_relays(),
        "review",
        None,
        &[],
        None,
        now + 4,
    );
    let (listing, _) = listed.unwrap();
    assert_eq!(listing.not_moved, [tablets]);
    assert_eq!(listing.left_out_before, [tablets]);
    let said = reset.bob_removes_his_desktop();
    assert_eq!(reset.kept_of(&channel), ["alice", "carol"]);
    let id = encode_public_key(&tablets).unwrap();
    let shares = |line: &&String| line.contains("cordelia share") && line.contains(&id);
    assert_eq!(said.iter().find(shares), None);
}

/// A channel that a removal resets though it is past the person's 16: no pause
/// is said of it, and the reset read there counts all the same.
#[test]
fn a_reset_read_in_a_channel_past_the_16_counts_too() {
    let reset = Reset::new("review").named();
    let own = reset.own();
    let reset = reset.read(&own);
    let conn = &reset.s[LAPTOP].conn;
    let held = crate::person::held(conn).unwrap().unwrap();
    let mut row = row(&reset.s, LAPTOP, &reset.channel);
    row.state = State::NotInForce;
    let own = reset.s.key(LAPTOP);
    let (stay, ..) = staying_with_no_question(conn, &held, &own, &row, false).unwrap();
    assert_eq!(
        sorted(&stay),
        sorted(&[reset.alice.public_key(), reset.carol.public_key()])
    );
}

/// The reset after the switch waits for the person where a reset pauses the
/// channel: the person moves, drops it, resets it or stays, and only then is
/// it made.
#[test]
fn the_reset_after_the_switch_leaves_a_paused_channel_to_its_person() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = made_new(&s, LAPTOP, "review", now);
    let (alice, tablet) = (member(1), member(2));
    written_by(&s, LAPTOP, &channel, &[&alice, &tablet], now);
    labels(&s, LAPTOP, &alice.public_key(), Some("alice"), now);
    owes_the_switch(&s, LAPTOP, &channel);
    let keys = [alice.public_key(), s.key(LAPTOP)];
    let offer = offer_by(&alice, &channel, 21, &keys, now, 2);
    stores(&s, LAPTOP, &offer, now + 1);
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let resets = |at: i64| reset_after_the_switch(conn, identity, at, &|_: &Channel| true).unwrap();
    assert_eq!(after_the_switch_on(&s, LAPTOP), []);
    assert_eq!(resets(now + 2), 0);
    assert_eq!(filed_as(&s, LAPTOP, "review").id, channel.id);
    make_stay(conn, &channel.id, "review").unwrap();
    assert_eq!(resets(now + 4), 1);
    assert_ne!(filed_as(&s, LAPTOP, "review").id, channel.id);
}

/// A reset by hand asks about the tablet as about any other: the person can
/// have a reason. The list says of it, and of nobody else, that a reset left it
/// out.
#[test]
fn a_reset_by_hand_says_whom_a_reset_left_out() {
    let reset = Reset::new("review").named();
    let own = reset.own();
    let reset = reset.read(&own);
    let (conn, identity) = (&reset.s[LAPTOP].conn, &reset.s[LAPTOP].identity);
    let now = reset.s.now + 2;
    let listed = anew_plan(
        conn,
        identity,
        &line_relays(),
        "review",
        None,
        &[],
        None,
        now,
    );
    let (listing, _) = listed.unwrap();
    let tablet = reset.tablet.public_key();
    assert!(listing.asked.contains(&tablet));
    assert_eq!(listing.left_out_before, [tablet]);
    let held = crate::person::held(conn).unwrap().unwrap();
    let form = form_to_decide(conn, &held, &reset.s.key(LAPTOP), &tablet).unwrap();
    let says = format!("  {form}: a reset that you read left it out. First on this device on ");
    let of_it = |line: &&String| line.contains(" left it out");
    let said: Vec<&String> = listing.lines.iter().filter(of_it).collect();
    let [line] = &said[..] else {
        panic!("{:?}", listing.lines);
    };
    assert!(line.starts_with(&says), "{line}");
}

/// A stay covers what the person was shown. 48 made-up keys pause the channel
/// first, and Alice's reset, which this device has no name for, is let go as it
/// is read. A stay has the channel read again from its start at the next pass,
/// also where it was read so within the day: her reset pauses it then.
#[test]
fn a_stay_has_the_channel_read_again() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let own = s.key(LAPTOP);
    for n in 0..SHARED_MAX_KEYS as u32 {
        let maker = member(500 + n);
        let keys = [maker.public_key(), own];
        let offer = offer_by(&maker, &channel, 30, &keys, now, 2);
        stores(&s, LAPTOP, &offer, now + 1);
    }
    let alice = member(1);
    let honest = offer_by(&alice, &channel, 21, &[alice.public_key(), own], now + 2, 2);
    stores(&s, LAPTOP, &honest, now + 3);
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let paused = || {
        let row = row(&s, LAPTOP, &channel);
        pause_of(conn, identity, &row).unwrap().is_some()
    };
    crate::shared::read_again_begun(conn, &channel.id, now + 4).unwrap();
    assert!(
        crate::shared::read_again_due(conn, now + 5)
            .unwrap()
            .is_empty()
    );
    let said = make_stay(conn, &channel.id, "review").unwrap();
    assert_eq!(
        said,
        "This device writes in \"review\" again. Any device that the reset left out can read it. \
         Your other devices wait until you stay on each of them."
    );
    assert!(!paused());
    let due = crate::shared::read_again_due(conn, now + 6).unwrap();
    assert_eq!(due, [channel.id]);
    given(&s, LAPTOP, &honest, now + 7);
    assert!(paused());
}

/// The bound on the resets kept is shared between their makers: a device that
/// the person named, and that writes 48 of them, takes no other's place. The
/// person can move by the one of Alice's, and each maker is said once.
#[test]
fn one_device_takes_no_place_of_another_among_the_resets_kept() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let (alice, tablet) = (member(1), member(2));
    written_by(&s, LAPTOP, &channel, &[&alice, &tablet], now);
    labels(&s, LAPTOP, &tablet.public_key(), Some("alice-tablet"), now);
    labels(&s, LAPTOP, &alice.public_key(), Some("alice"), now);
    let to = [tablet.public_key(), s.key(LAPTOP)];
    for n in 0..SHARED_MAX_KEYS as u8 {
        let offer = offer_by(&tablet, &channel, 100 + n, &to, now, 2 + u64::from(n));
        stores(&s, LAPTOP, &offer, now + 1 + i64::from(n));
    }
    let to = [alice.public_key(), s.key(LAPTOP)];
    let offer = offer_by(&alice, &channel, 21, &to, now + 60, 2);
    stores(&s, LAPTOP, &offer, now + 61);
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let kept = rows::offers_in(conn, &channel.id).unwrap();
    assert_eq!(kept.len(), SHARED_MAX_KEYS);
    let to = channel_words(&new_card(21).channel_id().unwrap());
    let plan = move_plan(
        conn,
        identity,
        &relays(),
        "review",
        None,
        Some(&to),
        now + 62,
    );
    assert!(plan.is_ok(), "{plan:?}");
    let pause = pause_of(conn, identity, &row(&s, LAPTOP, &channel));
    let by: Vec<[u8; 32]> = pause
        .unwrap()
        .unwrap()
        .by
        .iter()
        .map(|(key, _)| *key)
        .collect();
    assert_eq!(by, [tablet.public_key(), alice.public_key()]);
}

/// The amber line gives the move alone where one device reset the channel, and
/// the person named it: one in someone else's hands can write a reset too, also
/// beside the one that left it out. For any other it says to see by whom.
#[test]
fn the_short_line_gives_no_move_by_a_device_that_the_person_did_not_name() {
    for (named, two) in [(true, false), (false, false), (true, true)] {
        let reset = Reset::new("review");
        let own = reset.own();
        let reset = match named {
            true => reset.named(),
            false => reset,
        };
        let reset = reset.read(&own);
        if two {
            let keys = [&[reset.tablet.public_key()][..], &own].concat();
            let its = offer_to(&reset.tablet, &reset.channel, 22, &keys, reset.s.now, 2);
            stores(&reset.s, LAPTOP, &its, reset.s.now + 1);
        }
        let status = shared_status(&reset.s, LAPTOP, reset.s.now + 2);
        let one = &status["paused"][0];
        let (short, command) = match named && !two {
            true => (
                "\"review\" was reset. To move, run cordelia shared move review.",
                Some("cordelia shared move review"),
            ),
            false => (
                "\"review\" was reset. Run cordelia status to see by whom.",
                None,
            ),
        };
        assert_eq!(one["short"], short);
        assert_eq!(one["command"].as_str(), command);
        assert_eq!(one["channel"], "review");
    }
}

/// A reset whose seal for this device does not open: `shared move` can take
/// nobody there, and says how they leave the old channel.
#[test]
fn a_move_by_a_seal_that_does_not_open_says_the_other_ways_on() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let maker = member(1);
    stores(&s, LAPTOP, &message(&maker, &channel, 1, "hello", now), now);
    let keys = [maker.public_key(), s.key(LAPTOP)];
    let kem = crate::several::kem_for(&keys);
    let mut offer = Offer::make(now as u64, &channel.id, &new_card(21), &keys, &kem).unwrap();
    for seal in &mut offer.seals {
        seal.sealed[40] ^= 1;
    }
    let entry = anew_of(&maker, &channel, 2, Anew::Offer(offer).to_value().unwrap());
    given(&s, LAPTOP, &entry, now);
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    let plan = move_plan(conn, identity, &relays(), "review", None, None, now + 1);
    let Err(Failed::Refused(refusal)) = plan else {
        panic!("{plan:?}");
    };
    assert_eq!(refusal.word, "no_offer");
    let says = "To leave the old one, run cordelia shared drop review. Or reset it yourself with \
                cordelia shared reset review.";
    assert!(refusal.line.ends_with(says), "{}", refusal.line);
}

/// A reset that would take the person to a device which another reset left out
/// says so last before its yes, whom to ask, and not to move if they are not
/// sure. Alice's reset leaves out her tablet, and Bob, whose device hers had no
/// name for. The tablet writes one for Bob, and his is the one that `shared
/// move` finds: that its maker was left out comes first, once, though it stays
/// there too. Carol did not know that the tablet was removed, and her reset
/// keeps it: that is said of a device that stays. So it is after a stay too,
/// which ends the pause and not what the resets say. Where only Alice's was
/// read, nothing is said.
#[test]
fn a_move_says_where_another_reset_left_out_who_made_it_or_stays() {
    let ends = "Ask the people you know in the channel, by another way, which one is theirs. If \
                you are not sure, do not move.";
    for (by_the_tablet, stays_first) in [(true, false), (true, true), (false, false)] {
        let reset = Reset::new("review").named().read(&[]);
        let own = reset.own();
        let (s, now) = (&reset.s, reset.s.now + 2);
        let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
        if stays_first {
            make_stay(conn, &reset.channel.id, "review").unwrap();
        }
        let maker = match by_the_tablet {
            true => &reset.tablet,
            false => &reset.carol,
        };
        let others = [reset.carol.public_key(), reset.tablet.public_key()];
        let keys = [&others[..], &own].concat();
        let offer = offer_to(maker, &reset.channel, 22, &keys, now, 2);
        stores(s, LAPTOP, &offer, now);
        let plan = move_plan(
            conn,
            identity,
            &line_relays(),
            "review",
            None,
            None,
            now + 1,
        );
        let asks = plan.unwrap().asks;
        let held = crate::person::held(conn).unwrap().unwrap();
        let form = |key: &NodeIdentity| {
            form_to_decide(conn, &held, &s.key(LAPTOP), &key.public_key()).unwrap()
        };
        let what = match by_the_tablet {
            true => "the device that made this one",
            false => "a device that stays here",
        };
        let last = format!(
            "Another reset that you read, by {}, left out {what}: {}. {ends}",
            form(&reset.alice),
            form(&reset.tablet)
        );
        assert_eq!(asks.lines().last(), Some(&last[..]), "{asks}");
    }

    let reset = Reset::new("review").named();
    let own = reset.own();
    let reset = reset.read(&own);
    let (conn, identity) = (&reset.s[LAPTOP].conn, &reset.s[LAPTOP].identity);
    let now = reset.s.now + 3;
    let plan = move_plan(conn, identity, &line_relays(), "review", None, None, now);
    let asks = plan.unwrap().asks;
    assert!(!asks.contains("Another reset"), "{asks}");
}

/// A share by hand with a device that a reset left out says so last before its
/// yes, and is not refused: the person can have a reason. So it is in the
/// channel that the reset was read in, once the person stayed there; in the one
/// that their removal made out of it; and in the one that the reset led to,
/// which they accepted, as it had left them out too. An accept from that device
/// says the same: it can offer a channel of its own to a person who was told to
/// ask for the new one. It is said of no other device: not of one that the
/// reset kept, nor of one that was never there.
#[test]
fn a_share_and_an_accept_say_where_a_reset_left_the_device_out() {
    for how in ["removes", "stays", "accepts"] {
        let reset = Reset::new("review").named();
        let own = match how {
            "accepts" => Vec::new(),
            _ => reset.own().to_vec(),
        };
        let mut reset = reset.read(&own);
        let mut name = "review";
        match how {
            "removes" => {
                reset.bob_removes_his_desktop();
            }
            "stays" => {
                let conn = &reset.s[LAPTOP].conn;
                make_stay(conn, &reset.channel.id, "review").unwrap();
            }
            _ => {
                name = "review-2";
                let new = Filing {
                    channel: at_line_at(21).id,
                    card: card_at_line_at(21),
                    name: name.into(),
                    came: Came::Taken(reset.alice.public_key()),
                };
                acts(&reset.s, LAPTOP, Do::File(new), reset.s.now + 5);
            }
        }
        let now = reset.s.now + 30;
        let (conn, identity) = (&reset.s[LAPTOP].conn, &reset.s[LAPTOP].identity);
        let own = line_relays();
        let says = "A reset that you read left out this device. Ask who made that reset before \
                    you type yes.";
        for (key, left_out) in [
            (&reset.tablet, true),
            (&reset.carol, false),
            (&member(9), false),
        ] {
            let typed = encode_public_key(&key.public_key()).unwrap();
            let share = sharing::share_plan(conn, identity, &own, name, &typed, None, now);
            let accept = sharing::accept_plan(conn, identity, &own, &typed, "another", now);
            for asks in [share.unwrap().asks, accept.unwrap().asks] {
                let last = asks.lines().last() == Some(says);
                assert_eq!(last, left_out, "{how}: {asks}");
                assert_eq!(asks.contains(says), left_out, "{how}: {asks}");
            }
        }
    }
}

/// The tablet writes a reset that names the channel that Alice's led to, or the
/// one that Bob made, and that keeps itself alone. It leaves nobody else out of
/// the next reset that Bob's device makes by itself: of those that say they led
/// to a channel, those count whose makers wrote there. Before this device has
/// read anything of a maker's there, each counts, and it keeps nobody: whoever
/// is left out is told of, and nobody is let in.
#[test]
fn a_reset_that_names_the_channel_of_another_leaves_nobody_out() {
    for (bobs_own, wrote) in [(false, true), (true, true), (false, false)] {
        let mut reset = Reset::new("team/project").listed();
        let own = reset.own();
        let now = reset.s.now + 2;
        let (alices, tablets, carols) = (
            reset.alice.public_key(),
            reset.tablet.public_key(),
            reset.carol.public_key(),
        );
        let new = match bobs_own {
            true => {
                anew_keeping(&reset.s, LAPTOP, "team/project", &[alices, carols], now);
                filed_as(&reset.s, LAPTOP, "team/project")
            }
            false => {
                reset = reset.read(&own);
                at_line_at(21)
            }
        };
        let (s, kem) = (&reset.s, crate::several::kem_for(&[tablets]));
        let old = &reset.channel;
        let card = card_at_line_at(33);
        let mut its = Offer::make(now as u64, &old.id, &card, &[tablets], &kem).unwrap();
        its.new_channel = new.id;
        let value = Anew::Offer(its).to_value().unwrap();
        given(s, LAPTOP, &anew_of(&reset.tablet, old, 2, value), now + 1);
        if !bobs_own {
            let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
            let relays = line_relays();
            let plan = move_plan(conn, identity, &relays, "team/project", None, None, now + 2);
            make_move(conn, identity, &plan.unwrap().what, now + 2).unwrap();
            out(s, LAPTOP, now + 2);
        }
        if wrote {
            written_by(s, LAPTOP, &new, &[&reset.alice, &reset.carol], now + 3);
        }
        reset.bob_removes_his_desktop();
        let keeps: &[&str] = match wrote {
            true => &["alice", "carol"],
            false => &[],
        };
        assert_eq!(
            reset.kept_of(&new),
            keeps,
            "his own: {bobs_own}, wrote: {wrote}"
        );
    }
}

/// Dave's line came into the list after Alice's reset, or before it: this
/// device cannot tell, and its own reset leaves him out, after a removal and by
/// hand. It says so, by the list's name for him, and what to do where he joined
/// after. By hand it asked about the tablet, which wrote there, and after a
/// removal it says of the tablet on its own: neither is among them.
#[test]
fn a_device_that_joined_after_a_reset_is_said_to_be_left_out() {
    for by_hand in [false, true] {
        let mut reset = Reset::new("team/project");
        let own = reset.own();
        reset = reset.listed().read(&own);
        let dave = member(4).public_key();
        let mut devices = own.to_vec();
        devices.extend([&reset.alice, &reset.tablet, &reset.carol].map(NodeIdentity::public_key));
        devices.push(dave);
        let now = reset.s.now + 2;
        let (s, channel) = (&reset.s, &reset.channel.id);
        follows_a_list(s, LAPTOP, REPOSITORY, channel, &[], &devices, now);
        let said = match by_hand {
            true => {
                let keep = [reset.alice.public_key(), reset.carol.public_key()];
                anew_keeping(s, LAPTOP, "team/project", &keep, now + 1).0
            }
            false => reset.bob_removes_his_desktop(),
        };
        let line = said.iter().find(|line| line.starts_with("channel "));
        let list = crate::members::read(format!("{}\n", line.unwrap()).as_bytes()).unwrap();
        assert!(
            list.channel.unwrap().leaves_out(&dave),
            "by hand: {by_hand}"
        );
        let says = "The list names these devices, and a reset that you read did not keep them: \
                    d5. The new channel line leaves them out. If one joined after that reset, take \
                    its device ID out of that line.";
        let of_it = said
            .iter()
            .filter(|one| one.contains("did not keep"))
            .collect::<Vec<_>>();
        assert_eq!(of_it, [says], "by hand: {by_hand}: {said:?}");
    }
}

/// And where this device could not read the reset, the same is said of whom it
/// can have left out (decision 2026-12-24 (no clean break), rule 6). The list
/// names Bob's own devices too: they stay whatever a reset says, and are not
/// among them.
#[test]
fn a_device_that_an_unread_reset_can_have_left_out_is_said_to_be_left_out() {
    let reset = Reset::new("team/project");
    let (s, channel) = (&reset.s, &reset.channel);
    let dave = member(4).public_key();
    let mut devices = reset.own().to_vec();
    devices.extend([&reset.alice, &reset.tablet, &reset.carol].map(NodeIdentity::public_key));
    devices.push(dave);
    let now = reset.s.now + 2;
    follows_a_list(s, LAPTOP, REPOSITORY, &channel.id, &[], &devices, now);
    let mut value = {
        let kem = crate::several::kem_for(&[s.key(LAPTOP)]);
        let card = card_at_line_at(21);
        let offer = Offer::make(now as u64, &channel.id, &card, &[s.key(LAPTOP)], &kem).unwrap();
        Anew::Offer(offer).to_value().unwrap()
    };
    value[0] = 7;
    stores(s, LAPTOP, &anew_of(&reset.alice, channel, 2, value), now);
    let keep = [reset.alice.public_key(), reset.carol.public_key()];
    let said = anew_keeping(s, LAPTOP, "team/project", &keep, now + 1).0;
    let of_it: Vec<&String> = said
        .iter()
        .filter(|one| one.contains("The list names"))
        .collect();
    let says = "The list names these devices, and a reset that this device could not read can have \
                left them out: d5. The new channel line leaves them out. If one joined after that \
                reset, take its device ID out of that line.";
    assert_eq!(of_it, [says], "{said:?}");
}

/// With more resets at the relay than this device keeps, a stay lasts until the
/// channel is read again: one that was let go then pauses it. So it is each
/// time, with nothing new written. It fails safe.
#[test]
fn a_stay_does_not_last_where_more_resets_wait_than_are_kept() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds(&s, LAPTOP, 7, "review", now);
    let own = s.key(LAPTOP);
    let at_the_relay: Vec<CheckedEntry> = (0..60)
        .map(|n| {
            let maker = member(500 + n);
            offer_by(&maker, &channel, 30, &[maker.public_key(), own], now, 2)
        })
        .collect();
    let (conn, identity) = (&s[LAPTOP].conn, &s[LAPTOP].identity);
    for round in 0..4 {
        for entry in &at_the_relay {
            given(&s, LAPTOP, entry, now + round);
        }
        let paused = pause_of(conn, identity, &row(&s, LAPTOP, &channel));
        assert!(paused.unwrap().is_some(), "{round}");
        make_stay(conn, &channel.id, "review").unwrap();
        let due = crate::shared::read_again_due(conn, now + round).unwrap();
        assert_eq!(due, [channel.id], "{round}");
    }
}
