//! Tests of what a device forgets (decision 2026-12-23 (forgetting)),
//! in-process: a secret it left, by age; what opens a shared channel it
//! dropped or moved from; and what it shared, typed and followed under a
//! phrase it leaves.

use rusqlite::Connection;

use cordelia_core::protocol::{LEFT_SECRET_KEPT_DAYS, SHARED_OFFER_DELIVERED_SECS};
use cordelia_crypto::bech32::encode_public_key;
use cordelia_crypto::phrase::Phrase;
use cordelia_crypto::shared::{Anew, Offer};
use cordelia_storage::shared::{self as kept, State};
use cordelia_storage::shared_anew as rows;
use cordelia_storage::{acts, follows, meta, person as held_rows, shared_sharing};

use crate::adding::{Accepted, accept};
use crate::lists::Do;
use crate::lists::tests::filing;
use crate::person::first_statement;
use crate::several::{Machine, OTHER_WORDS, Several};
use crate::shared::tests::{Shared, acts as does, anew, anew_of, holds, member, out, row, stores};
use crate::shared_anew::{self, OfferIs};
use crate::sharing::OwnRelay;

const DAY: i64 = 24 * 60 * 60;

/// The relay of these tests' channels, known by its key.
const AT: [u8; 32] = [3; 32];

fn relays() -> Vec<OwnRelay> {
    vec![OwnRelay {
        name: "relay.example.org:9474".into(),
        key: AT,
    }]
}

/// Each table of the database that holds a row, with how many.
fn tables_with_rows(conn: &Connection) -> Vec<(String, i64)> {
    let names: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    names
        .into_iter()
        .map(|name| {
            let count = conn
                .query_row(&format!("SELECT COUNT(*) FROM \"{name}\""), [], |row| {
                    row.get(0)
                })
                .unwrap();
            (name, count)
        })
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// `on`, a device that follows a phrase, holds a shared channel with a
/// member's entry and offer in it, not clean; has shared it, typed a key
/// for another channel, and follows a repository; and holds what a person
/// typed and is told of the phrase it follows. Returns the channel.
fn shares_types_and_follows(on: &Machine, now: i64) -> Shared {
    let conn = &on.conn;
    meta::set(conn, meta::SYNC_CLAUDE_DIR, "/home/bob/.claude").unwrap();
    let file = Do::File(filing(1, "review"));
    crate::lists::act(conn, &on.identity, file, now).unwrap();
    let channel = Shared::of(1);
    let alice = member(1);
    let offer = Offer::make(
        now as u64,
        &channel.id,
        &filing(2, "x").card,
        &[on.key()],
        &crate::several::kem_for(&[on.key()]),
    )
    .unwrap();
    let offer = Anew::Offer(offer).to_value().unwrap();
    for entry in [
        crate::shared::tests::message(&alice, &channel, 1, "hello", now),
        anew_of(&alice, &channel, 2, offer),
    ] {
        crate::take::take(conn, &on.identity, &entry, now).unwrap();
    }
    assert_eq!(rows::offers_in(conn, &channel.id).unwrap().len(), 1);
    rows::not_clean(conn, &channel.id, now, false).unwrap();
    shared_sharing::type_key(conn, &[0x21; 32], "design", now).unwrap();
    shared_sharing::note_share(
        conn,
        &shared_sharing::ShareRow {
            key: [0x22; 32],
            channel: channel.id,
            pair: [0x23; 32],
            relays: filing(1, "x").card.relays().to_bytes(),
            rev: 1,
            made: now,
            gone: false,
            by_node: true,
        },
    )
    .unwrap();
    follows::follow(conn, "example.org/a/b", "origin", "/home/bob/b", now).unwrap();
    acts::type_key(conn, &[0x24; 32], "alone", now).unwrap();
    acts::note_left_out(conn, &[0x25; 32], "tablet", 1, now).unwrap();
    acts::clear_notice(conn, &[0x26; 32], now).unwrap();
    channel
}

/// The tables of what a device shared, typed or followed that hold a row.
fn of_what_it_shared(conn: &Connection) -> Vec<(String, i64)> {
    let of_a_person = ["person_left_out", "person_cleared", "person_left"];
    tables_with_rows(conn)
        .into_iter()
        .filter(|(name, _)| name.starts_with("shared_") || of_a_person.contains(&name.as_str()))
        .collect()
}

/// A device that leaves a phrase keeps nothing it shared, typed or
/// followed under it, whichever way it leaves (decision 2026-12-23
/// (forgetting), rule 4): `cordelia accept` that moves it to another
/// person's devices, and a new phrase or a new key. After the move, the
/// devices it joins hold none of its shared channels, and the one key
/// typed that it keeps is the key it moved by.
#[test]
fn a_device_that_leaves_a_phrase_keeps_nothing_it_shared_typed_or_followed() {
    let mut s = Several::new(3);
    s.make_phrase(0);
    let other = Phrase::parse(OTHER_WORDS).unwrap();
    let mut channels = Vec::new();
    for n in [1, 2] {
        let on = &s[n];
        first_statement(&on.conn, &on.identity, &other, &on.label, s.now).unwrap();
        channels.push(shares_types_and_follows(on, s.now));
        let held = of_what_it_shared(&on.conn);
        assert!(held.len() >= 12, "{n}: {held:?}");
    }

    // The way of a new phrase, or of a new key.
    let (now, by_forgetting) = (s.tick(), &s[2]);
    assert!(
        crate::leaving::forget(&by_forgetting.conn, &by_forgetting.identity, false, now).unwrap()
    );
    assert_eq!(of_what_it_shared(&by_forgetting.conn), []);
    assert!(by_forgetting.stored_in(&channels[1].secret).is_empty());
    assert!(acts::typed_keys(&by_forgetting.conn).unwrap().is_empty());

    // The way of `cordelia accept`, with the key of the device it joins.
    let added = s.hand(0, 1);
    let (now, adder, on) = (s.now, s.key(0), &s[1]);
    acts::type_key(&on.conn, &adder, "alone", now).unwrap();
    let accepted = accept(
        &on.conn,
        &on.identity,
        &adder,
        now,
        false,
        &added.handed(),
        now,
    );
    assert!(matches!(accepted, Ok(Accepted::Moved(_))), "{accepted:?}");
    assert_eq!(of_what_it_shared(&on.conn), []);
    assert!(on.stored_in(&channels[0].secret).is_empty());
    let typed = acts::typed_keys(&on.conn).unwrap();
    assert_eq!(
        typed.iter().map(|typed| typed.key).collect::<Vec<_>>(),
        [adder]
    );

    // And what it then writes as one of the person's devices hands them
    // no channel, and no seed.
    let on = &s[1];
    let label = cordelia_crypto::acts::Label {
        key: [6; 32],
        label: Some("carol".into()),
    };
    crate::lists::act(&on.conn, &on.identity, Do::Label(label), now).unwrap();
    s.meet(&[0, 1]);
    for n in [0, 1] {
        let on = &s[n];
        crate::lists::fetched_whole(&on.conn, &on.identity, s.now).unwrap();
        let holds = crate::lists::holds(&on.conn).unwrap();
        assert_eq!(holds.labels.len(), 1, "device {n} reads the other's list");
        assert!(holds.filings.is_empty() && holds.drops.is_empty(), "{n}");
        assert!(kept::channels(&on.conn).unwrap().is_empty(), "{n}");
    }
}

/// A person of `count` devices whose device 0 keeps its database in the
/// file `at`, as a personal node opens it.
fn with_a_file(count: u16, at: &std::path::Path) -> Several {
    let mut s = Several::new(count);
    s.machines[0].conn = cordelia_storage::db::open_as(at, true).unwrap();
    s.make_phrase(0);
    for new in 1..usize::from(count) {
        assert!(matches!(s.add(0, new), Accepted::Joined(_)));
    }
    s.meet(&(0..usize::from(count)).collect::<Vec<_>>());
    for machine in &s.machines {
        meta::set(&machine.conn, meta::SYNC_CLAUDE_DIR, "/home/bob/.claude").unwrap();
    }
    s
}

/// Whether the bytes `what` stand anywhere in the database file `at` or in
/// its write-ahead log.
fn on_the_disk(at: &std::path::Path, what: &[u8]) -> bool {
    let log = at.with_extension("db-wal");
    [at, &log].iter().any(|file| {
        std::fs::read(file).is_ok_and(|bytes| bytes.windows(what.len()).any(|at| at == what))
    })
}

/// Alice's offer that makes `old` anew as the channel of `seed`, sealed to
/// her key, to Carol's and to each device of `s`, is read by device `n`.
fn alice_offers(s: &Several, n: usize, old: &Shared, seed: u8, now: i64) {
    let alice = member(1);
    let mut keys = vec![alice.public_key(), member(2).public_key()];
    keys.extend(s.machines.iter().map(Machine::key));
    let offer = Offer::make(
        now as u64,
        &old.id,
        &filing(seed, "x").card,
        &keys,
        &crate::several::kem_for(&keys),
    )
    .unwrap();
    stores(s, n, &anew(&alice, old, 1), now);
    let offer = anew_of(&alice, old, 2, Anew::Offer(offer).to_value().unwrap());
    stores(s, n, &offer, now);
}

/// Device `n` runs `cordelia shared move` for the channel named `name`.
fn moves(s: &Several, n: usize, name: &str, now: i64) {
    let on = &s[n];
    let own = relays();
    let plan = shared_anew::move_plan(&on.conn, &on.identity, &own, name, None, None, now);
    shared_anew::make_move(&on.conn, &on.identity, &plan.unwrap().what, now).unwrap();
    out(s, n, now);
}

/// The seal for the device's own key in the one offer it read in `channel`.
fn own_seal(conn: &Connection, channel: &Shared) -> Option<Vec<u8>> {
    let offers = rows::offers_in(conn, &channel.id).unwrap();
    assert_eq!(offers.len(), 1);
    offers[0].own_seal.clone()
}

fn hourly(on: &Machine, now: i64) {
    let task = crate::reader::hourly(&on.conn, &on.identity, now, false).unwrap();
    assert!(task.checkpointed);
}

/// What opens a shared channel goes with the channel (decision 2026-12-23
/// (forgetting), rule 3): after a move, the old channel's seed and every
/// seal of a seed that was read there stand nowhere in the file, and after
/// a drop of the new channel nothing on the disk opens that one either.
/// What the device still says needs neither: it shows what it held of the
/// old channel, and names who has not moved yet. A device of the person's
/// that was off meanwhile moves by the lists, with what its own row and
/// the filing hold.
#[test]
fn nothing_on_the_disk_opens_a_channel_dropped_or_moved_from() {
    let dir = tempfile::tempdir().unwrap();
    let at = dir.path().join("cordelia.db");
    let mut s = with_a_file(2, &at);
    let now = s.now + 10;
    let old = holds(&s, 0, 0x71, "review", now);
    s.meet(&[0, 1]);
    crate::lists::fetched_whole(&s[1].conn, &s[1].identity, now).unwrap();
    assert_eq!(row(&s, 1, &old).state, State::Held);
    alice_offers(&s, 0, &old, 0x72, now);
    let said = crate::shared::tests::message(&member(1), &old, 1, "hello", now);
    stores(&s, 0, &said, now);
    let shows = |s: &Several, now: i64| {
        let shown = crate::shared::shown(&s[0].conn, &s[0].identity, &old.id, now);
        shown.unwrap().len()
    };
    assert_eq!(shows(&s, now), 1);
    let seal = own_seal(&s[0].conn, &old).unwrap();
    let is = shared_anew::judged(&s[0].conn, &s[0].identity, &row(&s, 0, &old), Some(now));
    assert!(matches!(is.unwrap()[0].is, OfferIs::ForThisDevice(_)));
    hourly(&s[0], now);
    assert!(on_the_disk(&at, &[0x71; 32]) && on_the_disk(&at, &seal));

    // Moved: the old seed and the seal go, and the new seed is held.
    moves(&s, 0, "review", now + 1);
    hourly(&s[0], now + 2);
    let new = Shared::of(0x72);
    assert_eq!(row(&s, 0, &old).state, State::Moved);
    assert_eq!(row(&s, 0, &new).state, State::Held);
    assert_eq!(&row(&s, 0, &old).card[..32], &[0; 32]);
    assert_eq!(own_seal(&s[0].conn, &old), None);
    assert!(
        !on_the_disk(&at, &[0x71; 32]),
        "the old seed is in the file"
    );
    assert!(!on_the_disk(&at, &seal), "the seal is in the file");
    assert!(on_the_disk(&at, &[0x72; 32]));
    // Once Alice writes in the new channel, it names who has not moved yet,
    // from the keys her offer sealed to; and it shows what it held.
    stores(&s, 0, &anew(&member(1), &new, 1), now + 2);
    let not_moved = shared_anew::not_moved_yet(&s[0].conn, &s.key(0), &new.id).unwrap();
    assert!(not_moved.contains(&member(2).public_key()));
    assert!(!not_moved.contains(&member(1).public_key()));
    assert_eq!(shows(&s, now + 2), 1);

    // The other device, off until now, moves by the lists.
    s.pass(0, 1);
    crate::lists::fetched_whole(&s[1].conn, &s[1].identity, now + 3).unwrap();
    out(&s, 1, now + 3);
    assert_eq!(row(&s, 1, &new).state, State::Held);
    assert_eq!(&row(&s, 1, &new).card[..32], &[0x72; 32]);
    assert_eq!(row(&s, 1, &old).state, State::Moved);
    assert_eq!(&row(&s, 1, &old).card[..32], &[0; 32]);

    // Dropped: nothing on the disk opens the new one.
    does(&s, 0, Do::Drop(new.id), now + 4);
    hourly(&s[0], now + 5);
    assert_eq!(row(&s, 0, &new).state, State::Dropped);
    assert!(
        !on_the_disk(&at, &[0x72; 32]),
        "the new seed is in the file"
    );
    assert!(!on_the_disk(&at, &seal));
    // Filed again, it is held again: the filing carries the card.
    does(&s, 0, Do::File(filing(0x72, "again")), now + 6);
    assert_eq!(row(&s, 0, &new).state, State::Held);
    assert_eq!(&row(&s, 0, &new).card[..32], &[0x72; 32]);
}

/// Device 0 resets the channel named `name`, every key it lists staying,
/// and its take-outs are ended.
fn resets(s: &Several, name: &str, now: i64) {
    let on = &s[0];
    let own = relays();
    let ask = |answers: Option<(&[String], &[String])>| {
        shared_anew::anew_plan(&on.conn, &on.identity, &own, name, None, &[], answers, now).unwrap()
    };
    let (listing, _) = ask(None);
    let listed: Vec<String> = listing
        .asked
        .iter()
        .map(|key| encode_public_key(key).unwrap())
        .collect();
    let (_, plan) = ask(Some((&listed, &listed)));
    shared_anew::make_anew(&on.conn, &on.identity, &own, &plan.unwrap().what, now).unwrap();
    out(s, 0, now);
}

/// The device that reset a channel keeps the old seed while its offer goes
/// to each relay, 30 days at most, since the push opens with it; and it
/// goes with the channel's entries then (decision 2026-12-23 (forgetting),
/// rule 3). An hour's task meanwhile takes nothing of it.
#[test]
fn a_reset_keeps_the_old_seed_until_its_offer_is_delivered() {
    let mut s = crate::shared::tests::bob(1);
    let now = s.tick();
    let mut olds = Vec::new();
    for (seed, name) in [(0x71, "review"), (0x73, "design")] {
        let old = holds(&s, 0, seed, name, now);
        stores(&s, 0, &anew(&member(1), &old, 1), now);
        resets(&s, name, now);
        olds.push(old);
    }
    let (delivered, never) = (&olds[0], &olds[1]);
    hourly(&s[0], now + 1);
    out(&s, 0, now + 1);
    let (conn, identity) = (&s[0].conn, &s[0].identity);
    for (old, seed) in [(delivered, 0x71), (never, 0x73)] {
        assert_eq!(row(&s, 0, old).state, State::Moved);
        assert_eq!(&row(&s, 0, old).card[..32], &[seed; 32]);
        assert_eq!(s[0].stored_in(&old.secret).len(), 2);
    }

    // The relay takes one offer: that channel's seed goes at once.
    let usable = crate::shared_pass::usable(conn, &delivered.id, &AT);
    let usable = usable.unwrap().unwrap();
    let most = crate::at_relays::Most {
        entries: 100,
        bytes: 1 << 20,
    };
    let batch = crate::shared_pass::to_send(conn, identity, &usable, &AT, most).unwrap();
    let holds = vec![crate::at_relays::Pushed::Holds; batch.len()];
    crate::shared_pass::pushed(conn, identity, &usable, &AT, &batch, &holds, now + 2).unwrap();
    out(&s, 0, now + 2);
    assert_eq!(&row(&s, 0, delivered).card[..32], &[0; 32]);
    assert_eq!(&row(&s, 0, never).card[..32], &[0x73; 32]);

    // The other waits 30 days, and no longer. Only the hourly work counts
    // them: a list that is kept, or a relay's answer, on a clock that is
    // years ahead ends no wait (rule 1).
    let ends = now + SHARED_OFFER_DELIVERED_SECS as i64;
    let years_on = ends + 9_000 * DAY;
    crate::shared::keep(conn, &s.key(0), years_on).unwrap();
    let usable = crate::shared_pass::usable(conn, &never.id, &AT);
    let usable = usable.unwrap().unwrap();
    let batch = crate::shared_pass::to_send(conn, identity, &usable, &AT, most).unwrap();
    let another = vec![crate::at_relays::Pushed::HoldsAnother; batch.len()];
    crate::shared_pass::pushed(conn, identity, &usable, &AT, &batch, &another, years_on).unwrap();
    out(&s, 0, now + 3);
    assert_eq!(&row(&s, 0, never).card[..32], &[0x73; 32]);
    assert!(!s[0].stored_in(&never.secret).is_empty());
    hourly(&s[0], ends - 1);
    out(&s, 0, ends - 1);
    assert_eq!(&row(&s, 0, never).card[..32], &[0x73; 32]);
    hourly(&s[0], ends);
    out(&s, 0, ends);
    assert_eq!(&row(&s, 0, never).card[..32], &[0; 32]);
    assert!(s[0].stored_in(&never.secret).is_empty());
}

/// A database that an earlier version kept a seed and a seal in, of a
/// channel moved from, is cleaned by its first hourly task (decision
/// 2026-12-23 (forgetting), rule 3); and nothing of a channel it holds.
#[test]
fn the_first_hourly_task_clears_what_an_earlier_version_kept() {
    let dir = tempfile::tempdir().unwrap();
    let at = dir.path().join("cordelia.db");
    let s = with_a_file(1, &at);
    let now = s.now + 10;
    let old = holds(&s, 0, 0x71, "review", now);
    alice_offers(&s, 0, &old, 0x72, now);
    let seal = own_seal(&s[0].conn, &old).unwrap();
    let card = row(&s, 0, &old).card;
    moves(&s, 0, "review", now + 1);
    // With the seed in the row, and the seal in the offer.
    s[0].conn
        .execute(
            "UPDATE shared_channels SET card = ?2 WHERE channel = ?1",
            rusqlite::params![&old.id[..], card],
        )
        .unwrap();
    s[0].conn
        .execute(
            "UPDATE shared_anew_offers SET own_seal = ?2 WHERE channel = ?1",
            rusqlite::params![&old.id[..], seal],
        )
        .unwrap();
    cordelia_storage::db::checkpoint_truncating(&s[0].conn).unwrap();
    assert!(on_the_disk(&at, &[0x71; 32]) && on_the_disk(&at, &seal));

    hourly(&s[0], now + 2);
    assert!(!on_the_disk(&at, &[0x71; 32]) && !on_the_disk(&at, &seal));
    let new = row(&s, 0, &Shared::of(0x72));
    assert_eq!((new.state, &new.card[..32]), (State::Held, &[0x72; 32][..]));
}

/// The secret of a change that a device left goes 90 days after it left
/// it, in the hourly task, with the notes of the names that only that
/// secret could bring in (decision 2026-10-04 §3; decision 2026-12-23
/// (forgetting), rule 2). A second before, a carry still has it. The
/// secret applied is never forgotten; and a device that was off for two
/// changes keeps the one it left for 90 days from when it left it, however
/// long ago the others did.
#[test]
fn the_hourly_task_forgets_a_secret_90_days_after_the_device_left_it() {
    let kept_for = i64::from(LEFT_SECRET_KEPT_DAYS) * DAY;
    let dir = tempfile::tempdir().unwrap();
    let at = dir.path().join("cordelia.db");
    let mut s = with_a_file(3, &at);
    s.hold(&[2], "lab");
    let now = s.tick();
    crate::names::say(&s[2].conn, &s[2].identity, "lab", now).unwrap();
    s.meet(&[0, 1, 2]);
    let first = s[0].secret();
    s.change(0, &[0, 1, 2], &[]);
    let left_at = s.now;
    s.change(0, &[0, 1, 2], &[]);
    let applied = s[0].secret();
    let left = |n: usize| -> Vec<[u8; 32]> {
        let left = crate::carrying::left_secrets(&s[n].conn).unwrap();
        left.iter().map(|(_, secret)| **secret).collect()
    };
    assert_eq!(left(0).len(), 2);
    assert_eq!(held_rows::names_before(&s[0].conn).unwrap().len(), 1);

    // Device 1 was off, and comes to the last change 80 days on.
    let back = left_at + 80 * DAY;
    let latest = s[0].latest();
    let shown = crate::person::shown(&s[1].conn, &s[1].identity, &latest, back).unwrap();
    assert!(matches!(shown, crate::person::Shown::Applied(_)));
    assert_eq!(left(1), [first]);

    hourly(&s[0], left_at + kept_for - 1);
    assert_eq!(left(0).len(), 2);
    assert!(on_the_disk(&at, &first));
    hourly(&s[0], left_at + kept_for);
    assert_eq!(left(0).len(), 1);
    assert!(!left(0).contains(&first));
    assert!(!on_the_disk(&at, &first), "the secret is in the file");
    hourly(&s[0], left_at + kept_for + DAY);
    assert_eq!(left(0), <[[u8; 32]; 0]>::default());
    assert_eq!(held_rows::names_before(&s[0].conn).unwrap().len(), 0);
    assert_eq!(s[0].secret(), applied);

    hourly(&s[1], left_at + kept_for + DAY);
    assert_eq!(left(1), [first], "it left it 80 days later");
    hourly(&s[1], back + kept_for);
    assert!(left(1).is_empty());
    assert_eq!(s[1].secret(), applied);
}

/// What a sweep of old deletes kept of a change's channels goes with that
/// change's secret, in the hourly task (decision 2026-10-04 §2.3, "What a
/// sweep keeps"; decision 2026-12-23 (forgetting), rule 2): both are there
/// a second before the 90 days are up, and neither after. They go in one
/// act: where the one cannot go, the other stays. What was swept since the
/// change stays.
#[test]
fn the_hourly_task_forgets_what_a_sweep_kept_with_the_secret_it_left() {
    let kept_for = i64::from(LEFT_SECRET_KEPT_DAYS) * DAY;
    let dir = tempfile::tempdir().unwrap();
    let mut s = with_a_file(2, &dir.path().join("cordelia.db"));
    s.hold(&[0, 1], "lab");
    let writes_deletes_and_sweeps = |s: &mut Several, file: &str| {
        s.write(0, "lab", file, "a text");
        let now = s.tick();
        let on = &s[0];
        let delete = crate::publish::Write {
            name: "lab",
            file,
            value: cordelia_crypto::entry::Value::Delete,
            planned: crate::publish::PlannedAgainst::what_is_in(&on.slot("lab", file)),
            merge: None,
        };
        crate::publish::publish(&on.conn, &on.identity, &delete, now).unwrap();
        let swept = on.sweeps(now + 90 * DAY);
        assert_eq!(swept.slots, 1);
    };
    writes_deletes_and_sweeps(&mut s, "before.md");
    s.change(0, &[0, 1], &[]);
    let left_at = s.now;
    writes_deletes_and_sweeps(&mut s, "since.md");
    let kept = || -> (usize, i64) {
        let conn = &s[0].conn;
        let rows = "SELECT COUNT(*) FROM swept_revisions";
        (
            crate::carrying::left_secrets(conn).unwrap().len(),
            conn.query_row(rows, [], |row| row.get(0)).unwrap(),
        )
    };
    assert_eq!(kept(), (1, 2));
    hourly(&s[0], left_at + kept_for - 1);
    assert_eq!(kept(), (1, 2));

    s[0].conn
        .execute_batch(
            "CREATE TEMP TRIGGER no_secret_goes BEFORE DELETE ON person_secrets
             BEGIN SELECT RAISE(ABORT, 'no'); END",
        )
        .unwrap();
    hourly(&s[0], left_at + kept_for);
    assert_eq!(kept(), (1, 2), "the rows went and the secret did not");
    s[0].conn
        .execute_batch("DROP TRIGGER no_secret_goes")
        .unwrap();
    hourly(&s[0], left_at + kept_for);
    assert_eq!(kept(), (0, 1));
}

// ── The copy from before an upgrade ──────────────────────────────────

/// Each route that takes something away from this device, on a person's word
/// or by a change of their devices, and what the taking comes through: each
/// of those calls [`cordelia_storage::before_step::taken_away`].
const TAKES_AWAY: &[(&str, &str)] = &[
    (
        "commands::accept",
        "person::forget_secrets, person::apply_secret",
    ),
    (
        "commands::phrase_make",
        "person::forget_secrets, person::apply_secret",
    ),
    ("commands::forget", "person::forget_secrets"),
    ("commands::change_make", "person::apply_secret"),
    ("recover::make", "person::apply_secret"),
    ("sharing_routes::drop", "shared::set_state"),
    ("sharing_routes::anew", "shared::set_state"),
    ("sharing_routes::move_to", "shared::set_state"),
    ("sync::claude", "person::drop_name, where home memory goes"),
    ("sync::unmap", "person::drop_name"),
    ("history::drop_handler", "history::drop_with"),
    ("secrets::remove", "secrets::remove itself"),
    (
        "native_lock::values::set",
        "values::set itself, where a value takes the place of another",
    ),
];

/// Each other route: it reads, adds, sets something, or sends. What a person
/// takes back by one of these (a label, a subscription, a repository
/// followed) is no text, no secret and no channel of theirs. A key that is
/// deleted is written over in its slot, and local history keeps its text
/// until `history drop`, which is above. A file that `secrets::clear` lets go
/// syncs again: nothing of it is taken.
const TAKES_NOTHING_AWAY: &[&str] = &[
    "carrying::carry",
    "carrying::from_look",
    "carrying::from_take",
    "carrying::handed_take",
    "carrying::phrase_look",
    "carrying::read_part",
    "carrying::read_proved",
    "carrying::sessions_now",
    "commands::add",
    "commands::add_look",
    "commands::change_prepare",
    "commands::change_secrets",
    "commands::clear",
    "commands::leave",
    "commands::leave_back",
    "commands::leave_sent",
    "commands::list",
    "display::log",
    "display::mark",
    "display::switch",
    "handlers::health",
    "handlers::identity",
    "handlers::metrics",
    "handlers::metrics_load",
    "handlers::peers",
    "handlers::status",
    "history::list_handler",
    "history::restore_handler",
    "history::show_handler",
    "local::delete_key",
    "local::entries",
    "local::identity",
    "local::metrics",
    "local::publish",
    "local::status",
    "messages::allow",
    "messages::announced",
    "messages::log",
    "messages::read",
    "messages::send",
    "messages::summary",
    "native_lock::values::held",
    "recover::look",
    "recover::progress",
    "secrets::accept",
    "secrets::add",
    "secrets::clear",
    "secrets::is_done",
    "secrets::know",
    "secrets::list",
    "secrets::names",
    "secrets::ran",
    "secrets::references",
    "secrets::stopped",
    "secrets::to_do",
    "setup::held",
    "setup::keep_all",
    "setup::read",
    "shared_routes::follow",
    "shared_routes::log",
    "shared_routes::read",
    "shared_routes::send",
    "shared_routes::subscribe",
    "shared_routes::summary",
    "shared_routes::unfollow",
    "shared_routes::unsubscribe",
    "sharing_routes::accept",
    "sharing_routes::label",
    "sharing_routes::list",
    "sharing_routes::new",
    "sharing_routes::rename",
    "sharing_routes::seen",
    "sharing_routes::share",
    "sharing_routes::stay",
    "sync::map",
    "sync::never",
    "sync::sync_status",
];

/// **A new route says whether it takes something away** (decision 2026-12-24
/// (a copy before a step), rule 3). One that does deletes the copy of the
/// database from before an upgrade, or going back would bring back what was
/// taken: it calls `before_step::taken_away`, itself or by what is named
/// above, and has its act in the test below.
#[test]
fn what_takes_something_away_is_listed() {
    let routes = include_str!("../lib.rs").split(".to(").skip(1);
    let mut served: Vec<&str> = routes
        .map(|rest| rest.split(')').next().unwrap())
        .map(|handler| handler.trim_start_matches("crate::"))
        .collect();
    served.sort_unstable();
    served.dedup();
    let mut listed: Vec<&str> = TAKES_AWAY.iter().map(|(route, _)| *route).collect();
    listed.extend(TAKES_NOTHING_AWAY);
    listed.sort_unstable();
    assert_eq!(served, listed);
}

/// Rule 3, each act on the device that makes it and on another device of the
/// person's that applies it: the copy is there before, and gone after. A
/// write, a file deleted, a new device and an hourly task leave it.
#[test]
fn each_act_that_takes_something_away_deletes_the_copy_on_each_device() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Several::new(3);
    for (n, machine) in s.machines.iter_mut().enumerate() {
        let at = dir.path().join(format!("{n}")).join("cordelia.db");
        machine.conn = cordelia_storage::db::open_as(&at, true).unwrap();
    }
    let copy_of = |n: usize| dir.path().join(format!("{n}/cordelia.db.before-9.9.9"));
    let plant = || {
        for n in 0..3 {
            std::fs::write(copy_of(n), "what it had").unwrap();
        }
    };
    // Which devices have a copy, after which it has one again.
    let have = || {
        let have = [0, 1, 2].map(|n| copy_of(n).exists());
        plant();
        have
    };
    plant();

    s.make_phrase(0);
    assert_eq!(have(), [false, true, true], "a phrase made");
    s.add(0, 1);
    assert_eq!(have(), [true, false, true], "joined by a new device");
    s.meet(&[0, 1]);
    s.hold(&[0, 1], "lab");
    s.write(0, "lab", "a.md", "a text");
    s.meet(&[0, 1]);
    let now = s.tick();
    for on in &s.machines[..2] {
        meta::set(&on.conn, meta::SYNC_CLAUDE_DIR, "/home/bob/.claude").unwrap();
        hourly(on, now);
    }
    let channel = holds(&s, 0, 0x71, "review", now);
    let other = holds(&s, 0, 0x73, "design", now);
    s.meet(&[0, 1]);
    let reads = |s: &Several, n: usize, now: i64| {
        crate::lists::fetched_whole(&s[n].conn, &s[n].identity, now).unwrap();
    };
    reads(&s, 1, now);
    alice_offers(&s, 0, &channel, 0x72, now);
    assert_eq!(have(), [true; 3], "nothing was taken away");

    // A shared channel moved from, and one dropped.
    moves(&s, 0, "review", now + 1);
    assert_eq!(have(), [false, true, true], "moved");
    s.pass(0, 1);
    reads(&s, 1, now + 2);
    assert_eq!(have(), [true, false, true], "moved, by the lists");
    does(&s, 0, Do::Drop(other.id), now + 3);
    assert_eq!(have(), [false, true, true], "dropped");
    s.pass(0, 1);
    reads(&s, 1, now + 4);
    assert_eq!(have(), [true, false, true], "dropped, by the lists");

    // A name let go.
    let now = s.tick();
    crate::names::stop(&s[1].conn, &s[1].identity, "lab", now).unwrap();
    assert_eq!(have(), [true, false, true], "a name let go");

    // A change of the devices: a renewal, and a removal.
    s.change(0, &[0, 1], &[]);
    assert_eq!(have(), [false, true, true], "renewed");
    s.pass(0, 1);
    assert_eq!(have(), [true, false, true], "renewed, by the change");
    s.change(0, &[0], &[1]);
    assert_eq!(have(), [false, true, true], "a device removed");

    // A phrase left, for another and for a new key.
    let other = Phrase::parse(OTHER_WORDS).unwrap();
    let (now, on) = (s.tick(), &s[2]);
    first_statement(&on.conn, &on.identity, &other, &on.label, now).unwrap();
    plant();
    let accepted = s.add(0, 2);
    assert!(matches!(accepted, Accepted::Moved(_)), "{accepted:?}");
    assert_eq!(have(), [true, true, false], "moved to another phrase");
    let (now, on) = (s.tick(), &s[2]);
    assert!(crate::leaving::forget(&on.conn, &on.identity, false, now).unwrap());
    assert_eq!(have(), [true, true, false], "forgotten, for a new key");
}
