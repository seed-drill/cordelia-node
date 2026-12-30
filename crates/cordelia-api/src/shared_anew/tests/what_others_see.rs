//! What a reset, and the commands beside it, show to anyone but the person
//! who runs them (decision 2026-10-10 §2.4 and §10, amended 23 December):
//! no order that says whose keys are whose, and no question that names a
//! key to a relay which has no part in its channel. And what the channel
//! line of a reset does show, since a removed device that it does not name
//! can be handed the new channel (decision 2026-11-06 (joining), rule 5).

use super::*;
use actix_web::web;
use cordelia_core::protocol::{MEMBERS_FILE_MAX_BYTES, MEMBERS_LABEL_MAX_CHARS};
use cordelia_storage::kem_keys;

/// The keys that the offer device `n` wrote in `channel` seals to, in the
/// order it has them on the wire.
fn on_the_wire(s: &Several, n: usize, channel: &Shared) -> Vec<[u8; 32]> {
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
    offer.seals.iter().map(|seal| seal.key).collect()
}

/// A reset says nothing of which keys are its maker's own (decision
/// 2026-10-10 §2.4 and §7): Bob has three devices and resets "review",
/// where Alice, Carol and Dave wrote, by hand, and then at the removal of
/// his tablet. On the wire each offer has its keys in the order of their
/// bytes, and Bob's own devices do not come first.
#[test]
fn a_reset_does_not_say_which_keys_are_its_makers() {
    let mut s = bob(3);
    let now = s.now + 10;
    let first = holds_at_line_at(&s, 0, 7, "review", now);
    let others = [member(1), member(2), member(3)];
    let keys: Vec<[u8; 32]> = others.iter().map(NodeIdentity::public_key).collect();
    written_by(&s, 0, &first, &[&others[0], &others[1], &others[2]], now);
    for (key, label) in keys.iter().zip(["alice", "carol", "dave"]) {
        labels(&s, 0, key, Some(label), now);
    }
    let own = |s: &Several, of: &[usize]| of.iter().map(|n| s.key(*n)).collect::<Vec<_>>();
    let everyone = |own: Vec<[u8; 32]>| [own, keys.clone()].concat();
    let bobs = own(&s, &[0, 1, 2]);
    assert_ne!(
        sorted(&everyone(bobs.clone()))[..3],
        sorted(&bobs),
        "the keys of this test would show nothing"
    );

    anew_keeping(&s, 0, "review", &keys, now);
    let second = filed_as(&s, 0, "review");
    let sealed = on_the_wire(&s, 0, &first);
    assert_eq!(sealed, sorted(&everyone(bobs)));

    written_by(&s, 0, &second, &[&others[0], &others[1], &others[2]], now);
    s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    anew_at_removal(&s[0].conn, &s[0].identity, &line_relays(), now).unwrap();
    let sealed = on_the_wire(&s, 0, &second);
    assert_eq!(sealed, sorted(&everyone(own(&s, &[0, 1]))));
}

/// What `shared move` prints says nothing of the order its maker wrote:
/// Alice's offer seals to her two devices, Bob and Carol, and Bob's device
/// prints the same lines whatever order it reads them in.
#[test]
fn a_move_prints_no_order_of_the_makers() {
    let asked = |turn: usize| {
        let s = bob(1);
        let now = s.now + 10;
        let channel = holds(&s, 0, 7, "review", now);
        let (alice, phone, carol) = (member(1), member(2), member(3));
        written_by(&s, 0, &channel, &[&alice, &phone, &carol], now);
        let mut keys = vec![
            alice.public_key(),
            phone.public_key(),
            s.key(0),
            carol.public_key(),
        ];
        let mut offer = Offer::make(
            now as u64,
            &channel.id,
            &new_card(21),
            &keys,
            &crate::several::kem_for(&keys),
        )
        .unwrap();
        keys.rotate_left(turn);
        offer
            .seals
            .sort_by_key(|seal| keys.iter().position(|key| *key == seal.key));
        let value = Anew::Offer(offer).to_value().unwrap();
        stores(&s, 0, &anew_of(&alice, &channel, 2, value), now);
        let plan = move_plan(
            &s[0].conn,
            &s[0].identity,
            &relays(),
            "review",
            None,
            None,
            now,
        );
        plan.unwrap().asks
    };
    let first = asked(0);
    assert!(first.contains("These devices stay if they can open their part."));
    for turn in 1..4 {
        assert_eq!(asked(turn), first, "{turn}");
    }
}

/// The keys that a member's node hands the channel of `card` to, once
/// `line` is merged in a list that names each of `listed`.
fn a_member_hands_to(card: &Card, line: &str, listed: &[[u8; 32]], now: i64) -> Vec<[u8; 32]> {
    use crate::members_read::tests as reader;
    let member = bob(1);
    let filing = Filing {
        channel: card.channel_id().unwrap(),
        card: card.clone(),
        name: "notes".into(),
        came: Came::Made,
    };
    acts(&member, 0, Do::File(filing), now);
    let mut list = format!("{line}\n");
    for (k, key) in listed.iter().enumerate() {
        list.push_str(&format!("{} d{k}\n", encode_public_key(key).unwrap()));
    }
    reader::follows_at(&member, &list, &reader::commit('a'), now);
    reader::reads(&member, &list, &reader::commit('a'), now + reader::READ);
    reader::node_keys(&member)
}

/// Device `n`, which follows no list, reset "notes" at `now` and said
/// `said`: its line names `removed`, a device that the person removed, so
/// no member's node hands it the new channel, though the list still names
/// it. Its control: with nobody after `without`, a member's node does.
fn no_member_lets_it_back_in(s: &Several, n: usize, said: &[String], removed: [u8; 32], now: i64) {
    let (line, read) = line_in(said);
    assert!(read.without.contains(&removed), "{line}");
    let filings = sharing::filed(&s[n].conn).unwrap();
    let new = filings.iter().find(|filing| filing.name == "notes");
    let card = &new.unwrap().card;
    assert_eq!(read.channel, card.channel_id().unwrap());
    let handed = |line: &str| a_member_hands_to(card, line, &[removed], now);
    assert!(handed(&line).is_empty(), "{line}");
    let (bare, _) = line.split_once(" without ").unwrap();
    assert_eq!(handed(&format!("{bare} without 0")), [removed]);
}

/// A device that was off at a removal first holds a channel after it, and
/// is asked to reset it (decision 2026-10-24, rule 25): the line of that
/// reset names the removed device, which held the channel and never wrote
/// there (decision 2026-11-06 (joining), rule 5).
#[test]
fn a_device_that_was_off_at_a_removal_names_the_removed_device() {
    let mut s = bob(4);
    let now = s.now + 10;
    let channel = holds_at_line_at(&s, 0, 9, "notes", now);
    follows(&mut s, 0, 2, now);
    let tablet = s.key(2);
    assert_eq!(row(&s, 2, &channel).state, State::Held);
    s.now = now;
    s.change(1, &[0, 1, 3], &[2]);
    let now = s.now + 20;
    follows(&mut s, 1, 0, now);
    follows(&mut s, 0, 3, now);
    assert!(is_not_clean(&s[3].conn, &channel.id).unwrap());
    let (said, _) = anew_keeping(&s, 3, "notes", &[], now);
    no_member_lets_it_back_in(&s, 3, &said, tablet, now);
}

/// A later reset names the removed device again, on a device that never
/// held the channel it was removed from (rule 5): the laptop removes the
/// tablet, and its line names it; the phone, off until then, holds the new
/// channel alone, and later leaves Carol out of it.
#[test]
fn a_later_reset_names_the_removed_device_where_the_old_channel_was_never_held() {
    let mut s = bob(4);
    let now = s.now + 10;
    holds_at_line_at(&s, 0, 9, "notes", now);
    follows(&mut s, 0, 2, now);
    let tablet = s.key(2);
    s.now = now;
    s.change(0, &[0, 1, 3], &[2]);
    let now = s.now + 20;
    let said = anew_at_removal(&s[0].conn, &s[0].identity, &line_relays(), now).unwrap();
    assert_eq!(line_in(&said).1.without, [tablet]);
    out(&s, 0, now);
    follows(&mut s, 0, 3, now + 5);
    let second = filed_as(&s, 3, "notes");
    let carol = member(2);
    written_by(&s, 3, &second, &[&carol], now + 6);
    let (said, left) = anew_keeping(&s, 3, "notes", &[], now + 10);
    assert_eq!(left, [carol.public_key()]);
    let both = sorted(&[tablet, carol.public_key()]);
    assert_eq!(line_in(&said).1.without, both);
    no_member_lets_it_back_in(&s, 3, &said, tablet, now + 20);
}

/// A device removed before the person took the channel is named too (rule
/// 5), since the list may have let it in by then: a reset keeps it out.
/// The reset says who can read the line.
#[test]
fn a_device_removed_before_the_channel_was_taken_is_named() {
    let mut s = bob(3);
    let tablet = s.key(2);
    s.change(0, &[0, 1], &[2]);
    let now = s.now + 10;
    let card = card_at_line_at(9);
    let old = ChannelLine {
        channel: card.channel_id().unwrap(),
        relays: vec![line_at()],
        without: Vec::new(),
    };
    let let_in = a_member_hands_to(&card, &old.to_line().unwrap(), &[tablet], now);
    assert_eq!(let_in, [tablet]);
    let filing = Filing {
        channel: old.channel,
        card,
        name: "notes".into(),
        came: Came::Taken(member(1).public_key()),
    };
    acts(&s, 0, Do::File(filing), now);
    let (said, _) = anew_keeping(&s, 0, "notes", &[], now + 5);
    let (line, _) = line_in(&said);
    let at = said.iter().position(|said| *said == line).unwrap();
    assert_eq!(said[at + 1], LINE_IS_READ);
    no_member_lets_it_back_in(&s, 0, &said, tablet, now + 20);
}

/// A removed device is named however many keys a reset leaves out by hand
/// (rule 5): Bob removed his tablet, and then a list let it in "notes",
/// where 120 other keys wrote, more than a line has room for. His laptop,
/// which follows no list, leaves them all out. The line names the tablet,
/// and no member's node hands it the new channel.
#[test]
fn a_removed_device_is_named_however_many_are_left_out_now() {
    let mut s = bob(3);
    let tablet = s.key(2);
    s.change(0, &[0, 1], &[2]);
    let now = s.now + 10;
    let card = card_at_line_at(9);
    let filing = Filing {
        channel: card.channel_id().unwrap(),
        card,
        name: "notes".into(),
        came: Came::Taken(member(1).public_key()),
    };
    acts(&s, 0, Do::File(filing), now);
    let others: Vec<NodeIdentity> = (0..120).map(|k| member(5_000 + k)).collect();
    let refs: Vec<&NodeIdentity> = others.iter().collect();
    written_by(&s, 0, &filed_as(&s, 0, "notes"), &refs, now);
    let (said, left) = anew_keeping(&s, 0, "notes", &[], now + 5);
    assert_eq!(left.len(), 120);
    assert!(
        said.iter().any(|line| line.starts_with("The line is cut.")),
        "{said:?}"
    );
    no_member_lets_it_back_in(&s, 0, &said, tablet, now + 20);
}

/// Where the line has no room for every key left out, it names the removed
/// devices, the newest first, before anyone left out by hand, and the reset
/// says how many it does not name, and what to do in the list (rule 5): Bob
/// removed 150 devices, one a day, and then leaves Carol out. The line does
/// not name her, which is the cost, and the reset counts her.
#[test]
fn a_line_with_no_room_for_all_names_the_newest_first_and_says_so() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds_at_line_at(&s, 0, 7, "review", now);
    let carol = member(2);
    written_by(&s, 0, &channel, &[&carol], now);
    // Of the last removed first.
    let removed: Vec<[u8; 32]> = (0..150).map(|k| member(1_000 + k).public_key()).collect();
    for (days, key) in removed.iter().enumerate() {
        let at = now - 86_400 * days as i64;
        cordelia_storage::person::keep_removed(&s[0].conn, &[*key], at).unwrap();
    }
    let (said, left) = anew_keeping(&s, 0, "review", &[], now);
    assert_eq!(left, [carol.public_key()]);
    let (line, read) = line_in(&said);
    let named = read.without.len();
    assert!((100..150).contains(&named), "{named}");
    assert_eq!(read.without, sorted(&removed[..named]), "{line}");
    let at = said.iter().position(|said| *said == line).unwrap();
    let not_named = 151 - named;
    assert_eq!(
        said[at + 2],
        format!(
            "The line is cut. It does not name {not_named} devices that the reset leaves out. If \
             the list names one of them, delete its line."
        )
    );
}

/// A line that names no device says nothing of who reads it.
#[test]
fn a_line_that_names_no_device_says_so_alone() {
    let s = bob(1);
    let now = s.now + 10;
    holds_at_line_at(&s, 0, 7, "review", now);
    let (said, left) = anew_keeping(&s, 0, "review", &[], now);
    assert!(left.is_empty());
    let (line, read) = line_in(&said);
    assert!(read.without.is_empty(), "{line}");
    assert!(!said.iter().any(|said| said == LINE_IS_READ), "{said:?}");
}

/// The longest line that a reset prints leaves room in the list for the
/// lines of as many devices as a list may name, each with the longest label
/// (rule 5, `MEMBERS_LINE_MAX_BYTES`): with 250 keys left out, the list that
/// the line is put in is read.
#[test]
fn the_longest_line_leaves_room_for_every_device_of_a_list() {
    let s = bob(1);
    let now = s.now + 10;
    let channel = holds_at_line_at(&s, 0, 7, "review", now);
    let members: Vec<NodeIdentity> = (0..250).map(|k| member(1_000 + k)).collect();
    let refs: Vec<&NodeIdentity> = members.iter().collect();
    written_by(&s, 0, &channel, &refs, now);
    let (said, _) = anew_keeping(&s, 0, "review", &[], now);
    let (line, read) = line_in(&said);
    assert!(read.without.len() > 100, "{}", read.without.len());
    let mut list = format!("{line}\n");
    for k in 0..SHARED_MAX_KEYS {
        let key = encode_public_key(&member(2_000 + k as u32).public_key()).unwrap();
        list.push_str(&format!("{key} {k:0>MEMBERS_LABEL_MAX_CHARS$}\n"));
    }
    assert!(list.len() <= MEMBERS_FILE_MAX_BYTES, "{}", list.len());
    let read = crate::members::read(list.as_bytes()).unwrap();
    assert_eq!(read.devices.len(), SHARED_MAX_KEYS);
}

/// What a route answers, as a command reads it.
async fn answered(
    done: Result<actix_web::HttpResponse, crate::error::ApiError>,
) -> (u16, serde_json::Value) {
    let done = done.unwrap();
    let status = done.status().as_u16();
    let body = actix_web::body::to_bytes(done.into_body()).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

fn asks() -> actix_web::HttpRequest {
    actix_web::test::TestRequest::post().to_http_request()
}

/// `share` asks for the taker's ML-KEM key at the relays of the channel it
/// hands over and at no other (decision 2026-12-16 (post-quantum seals),
/// rules 7 and 9). Where it finds none it names those relays, and says what
/// the other device needs; but where this device is connected to none of
/// them it says that, and nothing of the other device. `accept --channel`
/// seals nothing, so it asks for no key, and goes on to its yes.
#[actix_web::test]
async fn share_asks_at_the_channels_relays_and_accept_asks_for_no_key() {
    use crate::kem::AskAt;
    use crate::sharing_routes::{AcceptRequest, ShareRequest, accept, share};

    crate::several::only_what_was_read();
    let mut s = bob(1);
    let machine = s.machines.remove(0);
    let state = web::Data::new(crate::several::state_of(machine));
    let relay = |name: &str, key: [u8; 32]| crate::at_relays::known::RelayId {
        name: name.into(),
        key: Some(key),
    };
    let other = NodeIdentity::from_seed([0x53; 32]).unwrap().public_key();
    state.own_channels.set_up_as(vec![
        relay("relay.example.org:9474", line_at()),
        relay("other.example.org:9474", other),
    ]);
    let now = state.sync_control.now();
    let new = sharing::New {
        name: "review".into(),
        relays: line_relays(),
    };
    sharing::make_new(&state.db.lock().unwrap(), &state.identity, &new, now).unwrap();
    let (alice, carol) = (member(1).public_key(), member(2).public_key());

    let look = AcceptRequest {
        key: encode_public_key(&carol).unwrap(),
        name: "design".into(),
        look: true,
        said_yes_to: None,
    };
    let (status, body) = answered(accept(asks(), state.clone(), web::Json(look)).await).await;
    assert_eq!(status, 200, "{body}");
    assert!(body["asks"].as_str().is_some(), "{body}");
    let wanted = || kem_keys::wanted(&state.db.lock().unwrap(), now, 8).unwrap();
    assert!(wanted().is_empty());
    assert!(state.own_channels.kem_asked_at(now).is_empty());

    let shares = || async {
        let look = ShareRequest {
            name: "review".into(),
            key: encode_public_key(&alice).unwrap(),
            words: None,
            look: true,
            said_yes_to: None,
        };
        answered(share(asks(), state.clone(), web::Json(look)).await).await
    };
    // The other relay alone is connected.
    let snapshot = |name: &str, key: &[u8; 32], state: &str| crate::state::RelaySnapshot {
        host: name.into(),
        key: Some(encode_public_key(key).unwrap()),
        state: state.into(),
        unreachable_secs: None,
        last_tried_secs: None,
        error: None,
        another_version: false,
        tried: Default::default(),
        connection: None,
    };
    let stands = |of_the_channel: &str| {
        *state.relays.write().unwrap() = vec![
            snapshot("relay.example.org:9474", &line_at(), of_the_channel),
            snapshot("other.example.org:9474", &other, "connected"),
        ];
    };
    let lives_at = relay_shown(&line_relays(), &line_at());
    stands("unreachable");
    let (status, body) = shares().await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "not_connected");
    assert_eq!(
        body["error"]["message"],
        format!(
            "\"review\" lives only at {lives_at}. This device is not connected there now, so it \
             cannot look for the device ({}). Nothing was done. Try again later.",
            six_words(&alice)
        )
    );
    stands("connected");
    let (status, body) = shares().await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], sharing::NO_NEW_KEY);
    assert_eq!(
        body["error"]["message"],
        format!(
            "This device did not find the device ({}) at {}. \"review\" lives only there. \
             Nothing was done. Update that device. Make sure that its configuration has that \
             relay, and start it. Then try again.",
            six_words(&alice),
            lives_at
        )
    );
    assert_eq!(wanted(), [alice]);
    let asked = state.own_channels.kem_asked_at(now);
    assert_eq!(asked[&alice], AskAt::These(vec![line_at()]));
    let at = |relay: Option<&[u8; 32]>| {
        let conn = state.db.lock().unwrap();
        crate::kem::wanted_at(&conn, &state.identity, &asked, relay, now).unwrap()
    };
    assert_eq!(at(Some(&line_at())), [alice]);
    assert!(at(Some(&other)).is_empty());
    assert!(at(None).is_empty(), "a relay known by its address alone");
}
