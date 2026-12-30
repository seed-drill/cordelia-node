//! Tests of the status's `shared` object (decision 2026-10-10 §9),
//! in-process.

use super::*;
use crate::lists::Do;
use crate::shared::tests::{acts, anew, bob, holds, labels, member, out, stores};
use crate::state::SharedSaid;
use cordelia_crypto::acts::Subscription;

/// The relay of the channels of `crate::lists::tests::filing`, known by its
/// key.
const AT: [u8; 32] = [3; 32];

fn relays() -> Vec<OwnRelay> {
    vec![OwnRelay {
        name: "relay.example.org:9474".into(),
        key: AT,
    }]
}

/// The object on device `n` of `s` at `now`, with its repositories, the relay
/// connected and `said` as what the shared pass said.
fn object(s: &crate::several::Several, n: usize, said: &SharedSaid, now: i64) -> Option<Value> {
    let own = relays();
    let beside = Beside {
        own_relays: &own,
        connected: &[AT],
        said,
    };
    let (conn, identity) = (&s[n].conn, &s[n].identity);
    let mut shared = status_of(conn, identity, &beside, now).unwrap()?;
    assert!(add_repositories(
        conn,
        identity,
        &own,
        None,
        &mut shared,
        now
    ));
    Some(shared)
}

/// The object says each channel held, with its keys, labels, subscriptions,
/// relays by the configuration's address and what the shared pass said;
/// a key's six words and its whole key, never another person's text.
#[test]
fn the_shared_object_says_each_channel_held() {
    let s = bob(2);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let carol = member(1);
    let dave = member(2);
    let erin = member(3);
    for member in [&carol, &dave, &erin] {
        stores(&s, 0, &anew(member, &channel, 1), now);
    }
    labels(&s, 0, &carol.public_key(), Some("carol"), now);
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
    let mut said = SharedSaid::default();
    said.not_stored.insert(channel.id, 3);
    said.refused_at.insert((channel.id, AT), 2);
    let shared = object(&s, 0, &said, now + 1).unwrap();
    let one = &shared["channels"][0];
    assert_eq!(one["id"], hex::encode(channel.id), "{shared}");
    assert_eq!(one["name"], "review");
    assert_eq!(one["words"], channel_words(&channel.id));
    assert_eq!(
        (one["keys"].as_u64(), one["labelled"].as_u64()),
        (Some(3), Some(1))
    );
    assert_eq!(one["subscribed"], json!(["github.com/owner/repo"]));
    assert_eq!(one["not_stored"], 3);
    assert_eq!(one["refused_at_a_relay"], 2);
    assert_eq!(one["reached"], true);
    assert_eq!(
        one["relays"],
        json!([{
            "relay": "relay.example.org:9474",
            "words": fingerprint::shown(&AT),
            "connected": true,
            "not_reached": null,
        }])
    );
    assert_eq!(one["also_a_name"], false);
    assert_eq!(shared["removed_device_holds"], json!([]));
    assert_eq!(shared["acts_of_removed_devices"], json!([]));
    // A relay with no room for the channel's proof says so; one the
    // configuration does not know by its key is not the device's own.
    said.no_proof_room.insert((channel.id, AT));
    let shared = object(&s, 0, &said, now + 1).unwrap();
    assert_eq!(
        shared["channels"][0]["relays"][0]["not_reached"],
        "no_proof_room"
    );
    let none: Vec<OwnRelay> = Vec::new();
    let beside = Beside {
        own_relays: &none,
        connected: &[],
        said: &said,
    };
    let unreached = status_of(&s[0].conn, &s[0].identity, &beside, now + 1)
        .unwrap()
        .unwrap();
    let one = &unreached["channels"][0];
    assert_eq!(one["reached"], false);
    assert_eq!(one["relays"][0]["relay"], Value::Null);
    assert_eq!(one["relays"][0]["not_reached"], "not_own");
    assert_eq!(one["relays"][0]["connected"], false);
}

/// The object is absent on a device that does not stand applied (§9).
#[test]
fn the_shared_object_is_absent_where_the_device_does_not_stand_applied() {
    let mut s = bob(2);
    let now = s.now + 10;
    holds(&s, 0, 7, "review", now);
    assert!(object(&s, 1, &SharedSaid::default(), now).is_some());
    // The desktop removes the laptop: the laptop stops.
    s.meet(&[0, 1]);
    s.change(1, &[1], &[0]);
    s.pass(1, 0);
    assert!(object(&s, 0, &SharedSaid::default(), s.now).is_none());
}

/// A removed device that held a shared channel, which the person has not
/// made anew (decision 2026-10-10 §3.5, §9; decision 2026-10-24, rule 25):
/// the device that applies the removal and does not make it says the
/// channel under `removed_device_holds`, since when it applied it, and
/// the removed device by its label; a drop ends it. This is the fact the
/// level reads (`indicator::shared`).
#[test]
fn a_channel_not_yet_clean_is_said_as_held_by_a_removed_device() {
    let mut s = bob(3);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    s.change(0, &[0, 1], &[2]);
    s.pass(0, 1);
    let now = s.now + 20;
    let shared = object(&s, 1, &SharedSaid::default(), now).unwrap();
    let holds_it = shared["removed_device_holds"].as_array().unwrap();
    assert_eq!(holds_it.len(), 1, "{shared}");
    assert_eq!(holds_it[0]["channels"], json!(["review"]));
    let device = holds_it[0]["device"].as_str().unwrap();
    assert!(device.contains(&fingerprint::shown(&s.key(2))), "{device}");
    let since = chrono::DateTime::parse_from_rfc3339(holds_it[0]["since"].as_str().unwrap())
        .unwrap()
        .timestamp();
    assert!(since <= now, "{since} {now}");
    // Dropped, the removed device holds nothing the person holds: at once,
    // while its take-out has not ended and its mark is still kept, and
    // after.
    crate::lists::act(&s[1].conn, &s[1].identity, Do::Drop(channel.id), now).unwrap();
    assert!(
        cordelia_storage::shared_anew::not_clean_of(&s[1].conn, &channel.id)
            .unwrap()
            .is_some()
    );
    let shared = object(&s, 1, &SharedSaid::default(), now).unwrap();
    assert_eq!(shared["removed_device_holds"], json!([]), "{shared}");
    out(&s, 1, now);
    let shared = object(&s, 1, &SharedSaid::default(), now).unwrap();
    assert_eq!(shared["removed_device_holds"], json!([]), "{shared}");
    assert_eq!(shared["channels"], json!([]));
}

/// All that a status line asks of device `n` at `now`, of its database: its
/// messages, its shared channels, and the look at the person's devices.
fn asked(s: &crate::several::Several, n: usize, now: i64) -> [Value; 3] {
    let (conn, identity) = (&s[n].conn, &s[n].identity);
    let own = crate::state::OwnChannels::default();
    let messages = crate::several::status_of_messages(&s[n], &own, now);
    let look = crate::look::look(conn, identity, &Default::default(), now).unwrap();
    [
        messages.map(|messages| messages.answered()).into(),
        object(s, n, &SharedSaid::default(), now).into(),
        serde_json::to_value(look).unwrap(),
    ]
}

/// What this thread has worked out on the curve so far: the signatures
/// checked, the keys checked, and the key pairs made from a seed.
fn work() -> [u64; 3] {
    use cordelia_crypto::identity::{key_checks, key_pairs, signature_checks};
    [signature_checks(), key_checks(), key_pairs()]
}

/// A person's three devices, with four shared channels in which two other
/// people wrote, a label and a subscription, each device holding the lists
/// of the others, and their ML-KEM keys as it reads them at its relays: and
/// what the time is then.
fn with_four_channels() -> (crate::several::Several, i64) {
    let mut s = bob(3);
    let now = s.now + 10;
    for (n, other) in [(0, 1), (0, 2), (1, 0), (1, 2), (2, 0), (2, 1)] {
        crate::several::knows_kem_of(&s[n].conn, &s[other].identity);
    }
    for (seed, name) in [
        (7, "design"),
        (8, "review"),
        (9, "release"),
        (10, "support"),
    ] {
        let channel = holds(&s, 0, seed, name, now);
        for other in [member(1), member(2)] {
            stores(&s, 0, &anew(&other, &channel, 1), now);
        }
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
    }
    labels(&s, 0, &member(1).public_key(), Some("carol"), now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    (s, now)
}

/// A status that is asked again, with nothing changed, says the same and
/// works nothing out on the curve: no signature is checked again, no key,
/// and no channel's ID (`docs/specs/parameter-rationale.md` §16). It counts
/// the work, and takes no time: a clock says nothing on a busy machine.
#[test]
fn a_status_asked_again_checks_no_signature_and_no_key_again() {
    let (s, now) = with_four_channels();
    let first = asked(&s, 1, now);
    assert_eq!(first[1]["channels"].as_array().unwrap().len(), 4);
    // Under `cargo test` other tests of this process fill the same memory,
    // and it can be dropped between two answers: not in three in a row.
    let least = (0..3)
        .map(|_| {
            let before = work();
            assert_eq!(asked(&s, 1, now), first);
            let after = work();
            std::array::from_fn(|i| after[i] - before[i])
        })
        .min();
    assert_eq!(least, Some([0; 3]));
}

thread_local! {
    /// The statements that ran while [`traced`] was the connection's.
    static RAN: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn traced(sql: &str) {
    RAN.with(|ran| ran.borrow_mut().push(sql.into()));
}

/// What an agent has unread is worked out once for one answer, and not again
/// for each channel that it subscribes to: each of the four channels is read
/// once for the agent and once for the person. Read for each channel anew, it
/// was four times four, and four.
#[test]
fn an_answer_reads_the_messages_of_each_channel_twice_whatever_their_number() {
    let (mut s, now) = with_four_channels();
    object(&s, 0, &SharedSaid::default(), now).unwrap();
    s.machines[0].conn.trace(Some(traced));
    let shared = object(&s, 0, &SharedSaid::default(), now).unwrap();
    s.machines[0].conn.trace(None);
    let subscribed = shared["channels"].as_array().unwrap().iter();
    let subscribed = subscribed.map(|channel| channel["subscribed"].as_array().unwrap().len());
    assert_eq!(subscribed.collect::<Vec<_>>(), [1; 4]);
    let reads = RAN.with(|ran| {
        let shows = |sql: &&String| sql.contains("AS shown_at") && sql.contains("shared_index");
        ran.borrow().iter().filter(shows).count()
    });
    assert_eq!(reads, 8);
}

/// What is remembered hides no removal: a removal applied between two
/// answers shows in the second, in the look and in the shared channels,
/// though every signature of the first was remembered.
#[test]
fn a_removal_applied_between_two_answers_shows_in_the_second() {
    let (mut s, now) = with_four_channels();
    let [_, shared, look] = asked(&s, 1, now);
    assert_eq!(shared["removed_device_holds"], json!([]), "{shared}");
    assert_eq!(look["removed_a_key"], false, "{look}");
    let count = |look: &Value, list: &str| look[list].as_array().unwrap().len();
    // The device that made the phrase is listed, and two were added since.
    assert_eq!((count(&look, "devices"), count(&look, "added")), (1, 2));
    s.change(0, &[0, 1], &[2]);
    s.pass(0, 1);
    let [_, shared, look] = asked(&s, 1, s.now + 20);
    let removed = &shared["removed_device_holds"];
    assert_eq!(removed[0]["devices"], alone(&s, 2), "{shared}");
    assert_eq!(removed[0]["channels"].as_array().unwrap().len(), 4);
    assert_eq!(look["removed_a_key"], true, "{look}");
    assert_eq!((count(&look, "devices"), count(&look, "added")), (2, 0));
}

/// The one device of a group's `devices`: device `n`, by its key, the
/// label it was added under alone, and its four words.
fn alone(s: &crate::several::Several, n: usize) -> Value {
    json!([{
        "key": encode_public_key(&s.key(n)).unwrap(),
        "label": format!("device {n}"),
        "words": fingerprint::shown(&s.key(n)),
    }])
}

/// The `since` of a group, by the node's clock.
fn since_of(group: &Value) -> i64 {
    chrono::DateTime::parse_from_rfc3339(group["since"].as_str().unwrap())
        .unwrap()
        .timestamp()
}

/// Two removals (decision 2026-10-10 §9): the phone is removed, and later
/// the tablet, while the channel stays not clean on the desktop. The entry
/// names the device that each removal removed, and not every key removed
/// so far, in `device` and alone in `devices`, with an empty label where
/// the device kept none (decision 2026-11-11 (plain words), slice 0); and
/// its seven days count from the later removal.
#[test]
fn a_later_removal_names_its_own_device_and_counts_from_itself() {
    let mut s = bob(4);
    let now = s.now + 10;
    holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2, 3]);
    for n in 0..4 {
        crate::lists::follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    // The laptop removes the phone.
    s.change(0, &[0, 1, 2], &[3]);
    s.pass(0, 1);
    let now = s.now + 20;
    let shared = object(&s, 1, &SharedSaid::default(), now).unwrap();
    let first = shared["removed_device_holds"].as_array().unwrap().clone();
    assert_eq!(first.len(), 1, "{shared}");
    let device = first[0]["device"].as_str().unwrap();
    assert_eq!(
        device,
        format!("\"device 3\" ({})", fingerprint::shown(&s.key(3)))
    );
    assert_eq!(first[0]["devices"], alone(&s, 3), "{shared}");
    let first_since = since_of(&first[0]);
    // Later, the laptop removes the tablet.
    s.now += 9 * 86_400;
    s.change(0, &[0, 1], &[2]);
    s.pass(0, 1);
    let now = s.now + 20;
    let shared = object(&s, 1, &SharedSaid::default(), now).unwrap();
    let second = shared["removed_device_holds"].as_array().unwrap();
    assert_eq!(second.len(), 1, "{shared}");
    assert_eq!(second[0]["channels"], json!(["review"]));
    let device = second[0]["device"].as_str().unwrap();
    assert_eq!(
        device,
        format!("\"device 2\" ({})", fingerprint::shown(&s.key(2)))
    );
    assert_eq!(second[0]["devices"], alone(&s, 2), "{shared}");
    // Where the device kept no label of it, the label is empty.
    cordelia_storage::meta::remove(&s[1].conn, cordelia_storage::meta::PERSON_REMOVED_LABELS)
        .unwrap();
    let shared = object(&s, 1, &SharedSaid::default(), now).unwrap();
    let mut bare = alone(&s, 2);
    bare[0]["label"] = json!("");
    assert_eq!(
        shared["removed_device_holds"][0]["devices"], bare,
        "{shared}"
    );
    assert!(
        since_of(&second[0]) > first_since + 8 * 86_400,
        "{shared}, first since {first_since}"
    );
}
