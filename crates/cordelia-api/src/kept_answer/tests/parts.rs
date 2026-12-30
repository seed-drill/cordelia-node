//! Tests of the three parts of a status that stand (decision 2026-12-26 (what
//! was found stands), rule 4), by the route that gives them.

use super::*;
use crate::at_relays::known::RelayId;
use crate::bounds::{Allow, allow};
use crate::members_read::tests::{REPOSITORY, joins, own_relays, row as follow_row};
use crate::messages::SendRequest;
use crate::several::{Several, entry_by};
use crate::shared::tests::{HOUR, labels, member, message, stores};
use cordelia_crypto::entry::Value as Inside;
use cordelia_crypto::message::{Message, To, message_name, message_rev};
use cordelia_storage::messages::Pair;
use cordelia_storage::{follows, shared_anew as anew_rows};

/// What a status says now, where no whole answer is kept from a moment before.
/// How long the node has run is the clock's, and is taken out.
async fn status(state: &Data<AppState>) -> Value {
    let whole = &state.own_channels.kept_answers().status;
    *whole.0.lock().unwrap() = None;
    let get = TestRequest::get().to_http_request();
    let mut says = said(crate::handlers::status_with(state.clone(), get, false).await).await;
    says["uptime_secs"] = Value::Null;
    says
}

/// When the parts that stand were worked out, where any do.
fn worked_out(state: &AppState) -> Option<Instant> {
    let kept = state.own_channels.kept_answers().parts.0.lock().unwrap();
    kept.as_ref().map(|kept| kept.begun)
}

/// [`status`], and whether its parts were worked out before it was asked.
async fn asked(state: &Data<AppState>) -> (Value, bool) {
    let before = worked_out(state);
    let says = status(state).await;
    (says, before.is_some() && worked_out(state) == before)
}

/// [`status`], with every part worked out for it.
async fn anew(state: &Data<AppState>) -> Value {
    *state.own_channels.kept_answers().parts.0.lock().unwrap() = None;
    status(state).await
}

/// Ask until the parts stand: a status can give places as it is worked out,
/// which is a row written.
async fn comes_to_rest(state: &Data<AppState>) -> Value {
    for _ in 0..3 {
        let (says, stood) = asked(state).await;
        if stood {
            return says;
        }
    }
    panic!("the parts do not stand");
}

fn at(state: &AppState, now: i64) {
    state.sync_control.set_now(Some(now));
}

/// The paths of what `a` and `b` say apart.
fn apart(a: &Value, b: &Value) -> Vec<String> {
    fn go(a: &Value, b: &Value, at: &str, found: &mut Vec<String>) {
        match (a, b) {
            (Value::Object(x), Value::Object(y)) => {
                let keys: std::collections::BTreeSet<_> = x.keys().chain(y.keys()).collect();
                for key in keys {
                    go(
                        &a[key.as_str()],
                        &b[key.as_str()],
                        &format!("{at}.{key}"),
                        found,
                    );
                }
            }
            _ if a != b => found.push(at.trim_start_matches('.').to_string()),
            _ => {}
        }
    }
    let mut found = Vec::new();
    // One shared channel in these tests: it is compared by its fields.
    let (mut a, mut b) = (a.clone(), b.clone());
    for of in [&mut a, &mut b] {
        if of["shared"]["channels"]
            .as_array()
            .is_some_and(|channels| channels.len() == 1)
        {
            of["shared"]["channels"] = of["shared"]["channels"][0].take();
        }
    }
    go(&a, &b, "", &mut found);
    found
}

// ── Two devices with messages of their own agents ────────────────────

/// Two devices of one person, with sync on, that sync these names. The second
/// maps a folder to each.
const NAMES: [&str; 9] = ["work", "notes", "plans", "n1", "n2", "n3", "n4", "n5", "n6"];

fn devices() -> Several {
    let mut s = Several::of_one_person(2);
    for machine in &s.machines {
        meta::set(&machine.conn, meta::SYNC_CLAUDE_DIR, "/home/sam/.claude").unwrap();
        for name in NAMES {
            crate::names::say(&machine.conn, &machine.identity, name, s.now).unwrap();
        }
    }
    s.meet(&[0, 1]);
    let mappings: Vec<Value> = NAMES
        .iter()
        .map(|name| json!({ "folder": folder(name), "name": name }))
        .collect();
    let mappings = json!(mappings).to_string();
    meta::set(&s[1].conn, meta::SYNC_CLAUDE_MAPPINGS, &mappings).unwrap();
    s
}

fn folder(name: &str) -> String {
    format!("/home/sam/{name}")
}

/// Message `number` of the first device's, from the agent of work to the one
/// of `to`, sent at `sent`, as its entry.
fn message_to(s: &Several, number: u64, to: &str, sent: i64) -> CheckedEntry {
    let secret = cordelia_crypto::derive::messages_secret(&s[0].secret()).unwrap();
    let message = Message {
        asks: false,
        sent: u64::try_from(sent).unwrap(),
        nonce: [u8::try_from(number).unwrap(); 16],
        thread: [0; 16],
        answers: [0; 16],
        from: "work".into(),
        to: To::Name(to.into()),
        link: None,
        body: format!("{number}"),
    };
    entry_by(
        &s[0].identity,
        &secret,
        message_rev(number).unwrap(),
        &message_name(&s.key(0), number).unwrap(),
        Inside::Other(message.to_value(crate::names::is_a_name).unwrap()),
        &[],
    )
}

/// The node is handed `entry` at `now`, as a pass hands it.
fn is_handed(state: &AppState, entry: &CheckedEntry, now: i64) {
    let db = state.db.lock().unwrap();
    let taken = crate::take::take(&db, &state.identity, entry, now).unwrap();
    assert!(matches!(taken, crate::take::Taken::Own { .. }), "{taken:?}");
}

/// The node of the second device, which holds `count` messages from work to
/// notes, each sent at the time that is returned, which its clock says.
fn holds_messages(count: u64) -> (Data<AppState>, Several, i64) {
    let mut s = devices();
    let t = s.now + 60;
    let entries: Vec<_> = (1..=count).map(|n| message_to(&s, n, "notes", t)).collect();
    let state = node_of(s.machines.remove(1), t);
    state.own_channels.set_up_with(0);
    for entry in &entries {
        is_handed(&state, entry, t);
    }
    (state, s, t)
}

/// The agent of notes sends to the one of work, by the route: `None` where it
/// goes, and the word that it is refused by.
async fn sends(state: &Data<AppState>) -> Option<String> {
    let asked = SendRequest {
        folder: folder("notes"),
        to: Some("work".into()),
        all: false,
        reply: None,
        asks: false,
        link: None,
        body: "x".into(),
    };
    let post = TestRequest::post().to_http_request();
    let answer = crate::messages::send(post, state.clone(), Json(asked)).await;
    let answer = answer.unwrap();
    let body = actix_web::body::to_bytes(answer.into_body()).await.unwrap();
    let says: Value = serde_json::from_slice(&body).unwrap();
    says["error"]["code"].as_str().map(str::to_string)
}

// ── What is in the next answer ───────────────────────────────────────

/// Each row, and each thing in memory, that a part is made of shows in the
/// next status, as in one that is worked out for it. Nothing else has the
/// parts worked out again.
#[actix_web::test]
async fn each_row_and_each_memory_that_a_kept_part_reads_is_in_the_next_answer() {
    const AT: [u8; 32] = [3; 32];
    let (state, removal) = node();
    let review = crate::shared::tests::Shared::of(7);
    let now = state.sync_control.now();
    // An agent's own message, so that the messages channel holds an entry.
    {
        let db = state.db.lock().unwrap();
        crate::names::say(&db, &state.identity, "work", now).unwrap();
        crate::names::say(&db, &state.identity, "notes", now).unwrap();
        let mappings = json!([{ "folder": folder("notes"), "name": "notes" }]);
        meta::set(&db, meta::SYNC_CLAUDE_MAPPINGS, &mappings.to_string()).unwrap();
    }
    state.own_channels.set_up_with(0);
    assert_eq!(sends(&state).await, None);
    let key = cordelia_crypto::bech32::encode_public_key(&AT).unwrap();
    let peer = PeerSnapshot {
        key: key.clone(),
        role: "relay".into(),
        state: "hot".into(),
        address: "relay.example.org:9474".into(),
        connected_secs: 1,
        idle_secs: 0,
    };
    let relay = RelaySnapshot {
        host: "relay.example.org:9474".into(),
        key: Some(key),
        state: "connected".into(),
        unreachable_secs: None,
        last_tried_secs: None,
        error: None,
        another_version: false,
        tried: Tried::Dialled,
        connection: None,
    };
    let messages = {
        let db = state.db.lock().unwrap();
        crate::at_relays::messages_channel(&db).unwrap().unwrap()
    };
    let entry = message(&member(1), &review, 1, "hello", now);
    type Change = Box<dyn Fn(&AppState)>;
    let changes: Vec<(&str, &str, Change)> = vec![
        (
            "a relay that is reached",
            "/outbox_waiting",
            Box::new(move |state| state.peers.write().unwrap().push(peer.clone())),
        ),
        (
            "a relay of the device's own",
            "/shared/channels/0/reached",
            Box::new(|state| {
                state.own_channels.set_up_as(vec![RelayId {
                    name: "relay.example.org:9474".into(),
                    key: Some(AT),
                }])
            }),
        ),
        (
            "a relay that is connected",
            "/shared/channels/0/relays/0/connected",
            Box::new(move |state| state.relays.write().unwrap().push(relay.clone())),
        ),
        (
            "what the shared pass said",
            "/shared/channels/0/not_stored",
            Box::new(move |state| state.own_channels.say_not_stored(&review.id, 1)),
        ),
        (
            "no place for the messages",
            "/messages/no_place",
            Box::new(|state| state.own_channels.say_no_place(true)),
        ),
        (
            "no room for the messages",
            "/messages/filled_by",
            Box::new(move |state| state.own_channels.say_no_room_for_messages(&messages)),
        ),
        (
            "a message that came",
            "/shared/channels/0/unread_by_a_person",
            Box::new(move |state| {
                let db = state.db.lock().unwrap();
                crate::take::take(&db, &state.identity, &entry, now).unwrap();
            }),
        ),
        (
            "a display that a person turned on",
            "/messages/display/on",
            Box::new(|state| {
                let db = state.db.lock().unwrap();
                let (display, changed) = crate::display::switched(&db, Some(true)).unwrap();
                assert!(display.on && changed);
            }),
        ),
        (
            "a removal",
            "/shared/removed_device_holds",
            Box::new(move |state| {
                let db = state.db.lock().unwrap();
                crate::take::take(&db, &state.identity, &removal, now).unwrap();
            }),
        ),
        (
            "a node that is held up",
            "/messages",
            Box::new(|state| state.held.hold(Held::StepFailed("no room".into()))),
        ),
    ];
    for (what, shows, change) in changes {
        let before = comes_to_rest(&state).await;
        change(&state);
        let (after, stood) = asked(&state).await;
        assert!(!stood, "{what}");
        assert_ne!(after.pointer(shows), before.pointer(shows), "{what}");
        assert_eq!(anew(&state).await, after, "{what}");
    }
    // What no part is made of leaves them as they are.
    comes_to_rest(&state).await;
    state.own_channels.members_read_next(Instant::now());
    state.sync_errors.store(1, Ordering::Relaxed);
    assert!(asked(&state).await.1);
}

/// The desktop of [`node`], over a database in the file that is returned.
fn node_on_disk(dir: &tempfile::TempDir) -> (Data<AppState>, std::path::PathBuf) {
    let (mut desktop, _, now) = desktop();
    let path = dir.path().join("cordelia.db");
    let to = path.to_str().unwrap();
    desktop.conn.execute("VACUUM INTO ?1", [to]).unwrap();
    desktop.conn = cordelia_storage::db::open(&path).unwrap();
    (node_of(desktop, now), path)
}

/// One more row of the channel's table of keys was let go.
fn lets_one_go(conn: &Connection) {
    let sql = "UPDATE shared_channels SET let_go = let_go + 1";
    assert_eq!(conn.execute(sql, []).unwrap(), 1);
}

/// What is written while the parts are worked out, after they read it, is in
/// the next answer: whether by the node's own connection or by another, as a
/// second process has.
#[actix_web::test]
async fn what_is_written_during_the_work_is_in_the_next_answer() {
    let dir = tempfile::tempdir().unwrap();
    let (state, path) = node_on_disk(&dir);
    let another = Connection::open(path).unwrap();
    let kept = || &state.own_channels.kept_answers().parts;
    for (let_go, by_another) in [(1, false), (2, true)] {
        *kept().0.lock().unwrap() = None;
        let parts = kept().standing_or(&state, |conn, identity, memory, placed, now| {
            let parts = Parts::worked_out(conn, identity, memory, placed, now);
            lets_one_go(if by_another { &another } else { conn });
            parts
        });
        let shared = parts.shared.unwrap();
        assert_eq!(shared["channels"][0]["rows_let_go"], let_go - 1);
        let (after, stood) = asked(&state).await;
        assert!(!stood, "by another: {by_another}");
        assert_eq!(after["shared"]["channels"][0]["rows_let_go"], let_go);
    }
}

/// A part that could not be read is asked again by the next status, though
/// nothing changed, and is there once it can be read. Each table is one that a
/// single part reads. The views of the repositories are no part.
#[actix_web::test]
async fn a_part_that_could_not_be_read_is_not_kept() {
    let (state, _) = node();
    state.peers.write().unwrap().push(PeerSnapshot {
        key: cordelia_crypto::bech32::encode_public_key(&[8; 32]).unwrap(),
        role: "relay".into(),
        state: "hot".into(),
        address: "relay.example.org:9474".into(),
        connected_secs: 1,
        idle_secs: 0,
    });
    let whole = comes_to_rest(&state).await;
    for (part, table, is_a_part) in [
        ("what waits", "person_carried", true),
        ("the messages", "message_index", true),
        ("the shared channels", "shared_channels", true),
        ("the repositories", "shared_follows", false),
    ] {
        rename(&state, table, "elsewhere");
        for _ in 0..3 {
            let lacks = status(&state).await;
            assert_eq!(worked_out(&state).is_none(), is_a_part, "{part}");
            assert_eq!(lacks != whole, is_a_part, "{part}");
        }
        rename(&state, "elsewhere", table);
        assert_eq!(comes_to_rest(&state).await, whole, "{part}");
    }
}

/// Where the places of messages could not be given, no part stands: a pair that
/// the hour lets be held would not be said. A status says nothing of messages
/// then, and all of them once the places can be given.
#[actix_web::test]
async fn no_part_stands_where_the_places_could_not_be_given() {
    let (state, ..) = holds_messages(1);
    let whole = comes_to_rest(&state).await;
    assert!(whole["messages"].is_object());
    // SQLite counts no row for this, so nothing else ends the parts.
    let rename = |from: &str, to: &str| {
        let db = state.db.lock().unwrap();
        let rows = rows_now(&db);
        db.execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
        assert_eq!(rows_now(&db), rows);
    };
    rename("message_places", "elsewhere");
    for _ in 0..2 {
        let lacks = status(&state).await;
        assert!(lacks.get("messages").is_none(), "{lacks}");
        assert_eq!(lacks["shared"], whole["shared"]);
        assert_eq!(worked_out(&state), None);
    }
    rename("elsewhere", "message_places");
    assert_eq!(comes_to_rest(&state).await, whole);
}

// ── What the clock changes ───────────────────────────────────────────

/// The parts stand for STATUS_PARTS_STAND_SECS at the most, by the time of day
/// and by the node's own clock.
#[actix_web::test]
async fn a_part_stands_for_a_minute_at_most() {
    let (state, _) = node();
    let now = state.sync_control.now();
    comes_to_rest(&state).await;
    let most = STATUS_PARTS_STAND_SECS as i64;
    for (then, stands) in [
        (now + most, true),
        (now + most + 1, false),
        (now + 8 * HOUR, false),
        // The clock was set back.
        (now, false),
    ] {
        at(&state, then);
        assert_eq!(asked(&state).await.1, stands, "{}", then - now);
        if !stands {
            assert!(asked(&state).await.1, "{}", then - now);
        }
    }
    // The time of day stands still, and the node's own clock does not.
    let begun = Instant::now();
    let most = Duration::from_secs(STATUS_PARTS_STAND_SECS);
    let within = |then| is_within(STATUS_PARTS_STAND_SECS, (begun, now), then, now);
    assert!(within(begun + most - Duration::from_millis(1)));
    assert!(!within(begun + most));
}

/// A status gives places to the person's own messages at each asking, also
/// while its parts stand: a pair that comes to be held as the hour is up is in
/// the first status after it, and a send is refused from then.
#[actix_web::test]
async fn a_status_gives_places_at_each_asking() {
    let mut s = devices();
    let t = s.now + 60;
    // 64 in the hour, at most eight to one name, and 16 more to one name, which
    // have no place until the hour is up.
    let to = |n: u64| NAMES[1 + usize::try_from(n % 8).unwrap()];
    let first: Vec<_> = (1..=64).map(|n| message_to(&s, n, to(n), t)).collect();
    let more: Vec<_> = (65..=80)
        .map(|n| message_to(&s, n, "notes", t + 60))
        .collect();
    let state = node_of(s.machines.remove(1), t);
    state.own_channels.set_up_with(0);
    for entry in &first {
        is_handed(&state, entry, t);
    }
    comes_to_rest(&state).await;
    for entry in &more {
        is_handed(&state, entry, t + 60);
    }
    let of = |says: &Value| {
        let messages = &says["messages"];
        [&messages["held_pairs"], &messages["held_back"]].map(|n| n.as_u64().unwrap())
    };
    at(&state, t + HOUR - 20);
    assert_eq!(of(&comes_to_rest(&state).await), [0, 16]);
    at(&state, t + HOUR - 1);
    assert_eq!(of(&asked(&state).await.0), [0, 16]);
    at(&state, t + HOUR);
    let (says, stood) = asked(&state).await;
    assert!(!stood);
    assert_eq!(of(&says), [1, 0]);
    assert_eq!(sends(&state).await.as_deref(), Some("pair_held"));
}

/// The parts end with the first bound that ends: the pair that it kept from
/// being held is held in the first status after it.
#[actix_web::test]
async fn a_part_ends_with_the_next_bound() {
    let (state, _, t) = holds_messages(crate::bounds::usual());
    let held = |says: Value| says["messages"]["held_pairs"].clone();
    assert_eq!(held(comes_to_rest(&state).await), 1);
    for (pair, secs) in [(("notes", "work"), 600), (("plans", "work"), 900)] {
        let asked = Allow {
            pair: Pair::of(pair.0, Some(pair.1)),
            bound: Some(20),
            for_secs: secs,
        };
        let db = state.db.lock().unwrap();
        allow(&db, &state.identity, &asked, t, true, true).unwrap();
    }
    at(&state, t + 580);
    assert_eq!(held(comes_to_rest(&state).await), 0);
    at(&state, t + 599);
    let (says, stood) = asked(&state).await;
    assert!(stood);
    assert_eq!(held(says), 0);
    at(&state, t + 600);
    let (says, stood) = asked(&state).await;
    assert!(!stood);
    assert_eq!(held(says), 1);
}

/// The three ages in words that a status gives of a repository are those of
/// the time when it is asked, while its parts stand.
#[actix_web::test]
async fn no_age_of_a_repository_is_later_than_today() {
    let mut s = bob(1);
    let now = s.now + 10;
    // This device waits for a share: the list says so, and when it was read.
    let (_, list) = joins(&s, 7, now);
    let read = follow_row(&s).unwrap().last.unwrap();
    let fetched = Some(now - 90);
    follows::read_done(&s[0].conn, REPOSITORY, &read, list.as_bytes(), fetched).unwrap();
    let state = node_of(s.machines.remove(0), now + 50);
    let relays = own_relays().into_iter().map(|relay| RelayId {
        name: relay.name,
        key: Some(relay.key),
    });
    state.own_channels.set_up_as(relays.collect());
    let ages = |says: &Value| {
        let view = &says["shared"]["repositories"][0];
        let line = view["read"]["says"].as_str().unwrap();
        let waits = view["lines"][0]["says"].as_str().unwrap();
        let between = |text: &str, from: &str, to: &str| {
            let after = text.split_once(from).unwrap().1;
            after.split_once(to).unwrap().0.to_string()
        };
        [
            between(line, "fetched ", ". Read"),
            between(line, "Read ", ", at commit"),
            between(waits, "list was read ", ". A member"),
        ]
    };
    let says = comes_to_rest(&state).await;
    assert_eq!(ages(&says), ["2 minutes ago", "just now", "just now"]);
    for (then, expected) in [
        (60, ["2 minutes ago", "1 minute ago", "1 minute ago"]),
        (90, ["3 minutes ago", "1 minute ago", "1 minute ago"]),
    ] {
        at(&state, now + then);
        let (says, stood) = asked(&state).await;
        assert!(stood, "{then}");
        assert_eq!(ages(&says), expected, "{then}");
    }
}

/// What the clock changes in what is kept is what the record names, and
/// nothing else. It is late by STATUS_PARTS_STAND_SECS at the most, and an
/// amber can only go late.
///
/// **It tries the three cases that the record names, and no other.** A part that
/// comes to go by the time in one more way is not found by this: whoever adds
/// one adds it here and in the record.
#[actix_web::test]
async fn what_is_kept_is_late_only_as_the_record_says() {
    const DAY: i64 = 24 * HOUR;
    let most = STATUS_PARTS_STAND_SECS as i64;
    // A message whose 30 days are up.
    let (expires, _, t) = holds_messages(crate::bounds::usual());
    // One in a shared channel that gets its place in the next hour: 64 of one
    // signer's have theirs, and one more waits.
    let (hour, h) = {
        let mut s = bob(1);
        let now = s.now + 10;
        let review = holds(&s, 0, 7, "review", now);
        let alice = member(1);
        labels(&s, 0, &alice.public_key(), Some("alice"), now);
        for number in 1..=64 {
            let one = message(&alice, &review, number, &format!("{number}"), now);
            stores(&s, 0, &one, now);
        }
        assert_eq!(crate::shared::tests::bodies(&s, 0, &review, now).len(), 64);
        let one_more = message(&alice, &review, 65, "65", now + 60);
        stores(&s, 0, &one_more, now + 60);
        (node_of(s.machines.remove(0), now + 60), now)
    };
    // The note of a reset past the bound on channels.
    let (note, n) = {
        let mut s = bob(1);
        let now = s.now + 10;
        let review = holds(&s, 0, 7, "review", now);
        let made = anew_rows::MadeRow {
            channel: review.id,
            new_channel: [9; 32],
            rev: 2,
            made_at: now,
            at_removal: true,
            delivering: false,
            past_64: 0,
            let_go: 0,
            past_bound: true,
        };
        anew_rows::made(&s[0].conn, &made).unwrap();
        (node_of(s.machines.remove(0), now), now)
    };
    let days = i64::from(cordelia_core::protocol::AGENT_MESSAGE_KEPT_DAYS) * DAY;
    let shown = i64::from(cordelia_core::protocol::REMOVAL_NOT_APPLIED_SHOWN_DAYS) * DAY;
    for (what, state, moment, late) in [
        (
            "a message that expires",
            expires,
            t + days,
            vec![
                "messages.held_pairs",
                "messages.unread_by_a_person",
                "messages.unread_by_an_agent",
            ],
        ),
        (
            "a place in the next hour",
            hour,
            h + HOUR,
            vec![
                "shared.channels.held_back",
                "shared.channels.unread_by_a_person",
            ],
        ),
        (
            "a note that goes",
            note,
            n + shown + 1,
            vec!["shared.made_anew_past_a_bound"],
        ),
    ] {
        at(&state, moment - 20);
        let before = comes_to_rest(&state).await;
        at(&state, moment);
        let (kept, stood) = asked(&state).await;
        assert!(stood, "{what}");
        assert_eq!(kept, before, "{what}");
        at(&state, moment - 20 + most + 1);
        let (after, stood) = asked(&state).await;
        assert!(!stood, "{what}");
        assert_eq!(apart(&kept, &after), late, "{what}");
        let held = |says: &Value| says["messages"]["held_pairs"].as_u64().unwrap();
        assert!(held(&after) <= held(&kept), "{what}");
    }
}

/// A send goes by the rows, and never by what a status keeps: it is refused
/// while the last status says that no pair is held, and it goes while the last
/// one still says that one is.
#[actix_web::test]
async fn a_send_is_refused_while_a_status_is_late() {
    let usual = crate::bounds::usual();
    let (state, s, t) = holds_messages(usual - 1);
    let held = |says: Value| says["messages"]["held_pairs"].clone();
    assert_eq!(held(comes_to_rest(&state).await), 0);
    let says_none = worked_out(&state);
    {
        // The last that the hold takes, with its place, as a summary gives it.
        is_handed(&state, &message_to(&s, usual, "notes", t), t);
        let db = state.db.lock().unwrap();
        crate::messages::gives_places(&db, &state.identity, t).unwrap();
    }
    assert_eq!(worked_out(&state), says_none);
    assert_eq!(sends(&state).await.as_deref(), Some("pair_held"));

    let days = i64::from(cordelia_core::protocol::AGENT_MESSAGE_KEPT_DAYS) * 24 * HOUR;
    at(&state, t + days - 20);
    assert_eq!(held(comes_to_rest(&state).await), 1);
    at(&state, t + days);
    let (says, stood) = asked(&state).await;
    assert!(stood);
    assert_eq!(held(says), 1);
    assert_eq!(sends(&state).await, None);
}
