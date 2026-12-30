//! Tests of the answers that are kept for a moment, by the routes that give
//! them, over a node's state with no network.

use super::*;
use crate::lists::follow;
use crate::several::state_of;
use crate::shared::tests::{bob, holds, out};
use crate::state::{AtRelays, CannotGoOn, Tried};
use actix_web::test::TestRequest;
use actix_web::web::{Data, Json};
use cordelia_crypto::entry::CheckedEntry;
use cordelia_storage::meta;
use serde_json::{Value, json};

mod parts;

/// The node of Bob's desktop, who has two more devices, with a shared
/// channel that each holds; and the removal of his tablet, which the desktop
/// has not taken.
fn node() -> (Data<AppState>, CheckedEntry) {
    let (desktop, removal, now) = desktop();
    (node_of(desktop, now), removal)
}

/// A node over the database and the key of `machine`, whose clock says `now`.
fn node_of(machine: crate::several::Machine, now: i64) -> Data<AppState> {
    let state = state_of(machine);
    state.sync_control.set_now(Some(now));
    Data::new(state)
}

/// The desktop of [`node`], the removal, and what the time is then.
fn desktop() -> (crate::several::Machine, CheckedEntry, i64) {
    let mut s = bob(3);
    let now = s.now + 10;
    holds(&s, 0, 7, "review", now);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        follow(&s[n].conn, &s[n].identity, now).unwrap();
        out(&s, n, now);
    }
    let removal = s.change(0, &[0, 1], &[2]);
    let now = s.now + 20;
    (s.machines.remove(1), removal, now)
}

async fn said(answer: Result<HttpResponse, ApiError>) -> Value {
    let answer = answer.unwrap();
    assert_eq!(answer.status().as_u16(), 200);
    let kind = answer.headers().get("content-type").unwrap();
    assert_eq!(kind, "application/json");
    let body = actix_web::body::to_bytes(answer.into_body()).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

/// What a status line asks, in its order: the status, the sync status and
/// the look at the person's devices.
async fn asks(state: &Data<AppState>) -> [Value; 3] {
    let post = || TestRequest::post().to_http_request();
    let get = TestRequest::get().to_http_request();
    [
        said(crate::handlers::status_with(state.clone(), get, false).await).await,
        said(crate::sync::sync_status(post(), state.clone()).await).await,
        said(crate::commands::list(post(), state.clone(), None).await).await,
    ]
}

/// Ask for the status alone, and say whether it was given a kept answer.
async fn is_kept(state: &Data<AppState>) -> bool {
    let before = state.load.status.kept();
    let get = TestRequest::get().to_http_request();
    said(crate::handlers::status_with(state.clone(), get, false).await).await;
    state.load.status.kept() > before
}

/// The node stores the report of a cycle that ended `secs` from now, with
/// `errors`, as the sync loop does.
fn stores(state: &AppState, errors: &[&str], secs: i64) {
    let db = state.db.lock().unwrap();
    let now = chrono::Utc::now() + chrono::TimeDelta::seconds(secs);
    let report = json!({ "errors": errors, "generation": state.sync_control.generation() });
    crate::sync::store_report(state, &db, report, now).unwrap();
}

/// A removal that is applied between two asks, 10 ms apart, shows in the
/// second, in each answer that says it: the first answers were kept, and
/// were given again until then.
#[actix_web::test]
async fn a_removal_applied_between_two_asks_shows_in_the_second() {
    let (state, removal) = node();
    asks(&state).await;
    let before = asks(&state).await;
    assert!(is_kept(&state).await);
    assert_eq!(asks(&state).await, before);
    assert_eq!(before[0]["shared"]["removed_device_holds"], json!([]));
    assert_eq!(before[2]["removed_a_key"], false);

    std::thread::sleep(Duration::from_millis(10));
    {
        let db = state.db.lock().unwrap();
        let now = state.sync_control.now();
        crate::take::take(&db, &state.identity, &removal, now).unwrap();
    }
    let after = asks(&state).await;
    let removed = &after[0]["shared"]["removed_device_holds"];
    assert_eq!(removed[0]["channels"], json!(["review"]), "{removed}");
    assert_eq!(after[2]["removed_a_key"], true);
    assert_eq!(after[2]["change"], 2);
}

/// Each thing that the node holds in memory and an answer says is in the
/// next answer at once; and so is a row that was written, whatever it is.
/// How long a peer was connected is the clock's, and changes nothing.
///
/// **Each change is of one part of [`MadeOf`] alone,** so that a part which
/// is not compared makes this fail by its name.
#[actix_web::test]
async fn what_changes_in_memory_or_in_the_database_is_in_the_next_answer() {
    let (state, _) = node();
    let relay = RelaySnapshot {
        host: "relay.example.org:9474".into(),
        key: None,
        state: "connecting".into(),
        unreachable_secs: None,
        last_tried_secs: None,
        error: None,
        another_version: false,
        tried: Tried::Dialled,
        connection: None,
    };
    let peer = PeerSnapshot {
        key: "a key".into(),
        role: "node".into(),
        state: "hot".into(),
        address: "127.0.0.1:9474".into(),
        connected_secs: 1,
        idle_secs: 0,
    };
    type Change = Box<dyn Fn(&AppState)>;
    let change = |what: &'static str, change: Change| (what, change);
    let of_own = |what, says: fn(&crate::state::OwnChannels)| {
        change(what, Box::new(move |state| says(&state.own_channels)))
    };
    let of_peer = |what, now: fn(&mut PeerSnapshot)| {
        change(
            what,
            Box::new(move |state| now(&mut state.peers.write().unwrap()[0])),
        )
    };
    let of_relay = |what, now: fn(&mut RelaySnapshot)| {
        change(
            what,
            Box::new(move |state| now(&mut state.relays.write().unwrap()[0])),
        )
    };
    let changes: Vec<(&str, Change)> = vec![
        change(
            "a row",
            Box::new(|state| {
                let db = state.db.lock().unwrap();
                meta::set(&db, meta::SYNC_CLAUDE_LAST_CHANGE, "now").unwrap();
            }),
        ),
        change(
            "a node that is held up",
            Box::new(|state| state.held.hold(Held::StepFailed("no room".into()))),
        ),
        change(
            "a node that is held up no longer",
            Box::new(|state| state.held.release()),
        ),
        of_own("where it stands at its relays", |own| {
            own.say(AtRelays {
                cannot_go_on: Some(CannotGoOn::NoPhrase),
                ..AtRelays::default()
            })
        }),
        of_own("what the shared pass said", |own| {
            own.say_not_stored(&[1; 32], 1)
        }),
        of_own("no place for the messages", |own| own.say_no_place(true)),
        of_own("no room for the messages", |own| {
            own.say_no_room_for_messages(&[2; 32])
        }),
        of_own("when the lists are read next", |own| {
            own.members_read_next(Instant::now())
        }),
        of_own("no relay that is connected", |own| {
            own.relays_connected(&[], Instant::now())
        }),
        of_own("a relay that is connected", |own| {
            own.relays_connected(&["relay"], Instant::now())
        }),
        of_own("one more relay that is connected", |own| {
            own.relays_connected(&["relay", "another"], Instant::now())
        }),
        of_own("the relays set up", |own| {
            own.set_up_as(vec![crate::at_relays::known::RelayId {
                name: "relay".into(),
                key: None,
            }])
        }),
        change(
            "the settings",
            Box::new(|state| state.sync_control.changed(&state.db.lock().unwrap())),
        ),
        // As where the database takes no write, so that no row is written.
        change(
            "a cycle's report",
            Box::new(|state| state.sync_control.keep_report("{}".into(), [3; 32])),
        ),
        change(
            "a cycle's report that is written",
            Box::new(|state| stores(state, &["names: no room"], 0)),
        ),
        change(
            "the peers that are hot",
            Box::new(|state| state.peers_hot.store(1, Ordering::Relaxed)),
        ),
        change(
            "the peers that are warm",
            Box::new(|state| state.peers_warm.store(1, Ordering::Relaxed)),
        ),
        change(
            "the errors of the sync",
            Box::new(|state| state.sync_errors.store(1, Ordering::Relaxed)),
        ),
        change(
            "a peer",
            Box::new(move |state| state.peers.write().unwrap().push(peer.clone())),
        ),
        of_peer("a peer's key", |peer| peer.key = "another key".into()),
        of_peer("a peer's role", |peer| peer.role = "relay".into()),
        of_peer("a peer's address", |peer| {
            peer.address = "127.0.0.2:9474".into()
        }),
        change(
            "a relay",
            Box::new(move |state| state.relays.write().unwrap().push(relay.clone())),
        ),
        of_relay("a relay's name", |relay| {
            relay.host = "other.example.org:9474".into()
        }),
        of_relay("a relay's key", |relay| relay.key = Some("a key".into())),
        of_relay("a relay's state", |relay| relay.state = "connected".into()),
        of_relay("a relay of another version", |relay| {
            relay.another_version = true
        }),
        of_relay("how a relay is tried", |relay| {
            relay.tried = Tried::NotDialled
        }),
        of_relay("the connection to a relay", |relay| {
            relay.connection = Some([3; 32])
        }),
        change(
            "secrets that are on",
            Box::new(|state| state.secrets.set(true)),
        ),
        change(
            "a file whose check for secrets takes long",
            Box::new(|state| {
                let file = cordelia_storage::leaks::File::of("a folder", "notes.md");
                state.secrets.leaks.checks_for_long(&file)
            }),
        ),
    ];
    is_kept(&state).await;
    for (what, change) in changes {
        assert!(is_kept(&state).await, "before {what}");
        change(&state);
        assert!(!is_kept(&state).await, "{what}");
        // What it is made of may have moved as it was worked out.
        is_kept(&state).await;
    }
    // Another cycle that says the same, a moment later.
    stores(&state, &["names: no room"], 1);
    state.sync_control.report_stored(Instant::now());
    state.peers.write().unwrap()[0].connected_secs = 2;
    state.relays.write().unwrap()[0].last_tried_secs = Some(2);
    assert!(is_kept(&state).await);
}

/// So is what another connection wrote in the database, which the count of
/// the node's own connection does not show.
#[actix_web::test]
async fn what_another_connection_wrote_is_in_the_next_answer() {
    let dir = tempfile::tempdir().unwrap();
    let open = || cordelia_storage::db::open(&dir.path().join("cordelia.db")).unwrap();
    let mut machine = crate::several::Machine::new(9);
    machine.conn = open();
    let state = Data::new(state_of(machine));
    let there = open();
    for change in ["one", "two"] {
        is_kept(&state).await;
        assert!(is_kept(&state).await, "{change}");
        meta::set(&there, meta::SYNC_CLAUDE_LAST_CHANGE, change).unwrap();
        assert!(!is_kept(&state).await, "{change}");
        assert_eq!(asks(&state).await[1]["last_change_at"], change);
    }
}

/// An answer is kept for STATUS_ANSWER_KEPT_SECS at the most, by the node's
/// own clock, and by the time of day where the machine slept or its clock was
/// set back.
#[actix_web::test]
async fn an_answer_is_kept_for_a_moment_by_two_clocks() {
    let (state, _) = node();
    let now = state.sync_control.now();
    is_kept(&state).await;
    assert!(is_kept(&state).await);
    for (then, kept) in [
        (now + STATUS_ANSWER_KEPT_SECS as i64, true),
        (now + STATUS_ANSWER_KEPT_SECS as i64 + 1, false),
        (now + 8 * 3_600, false),
        (now, false),
    ] {
        state.sync_control.set_now(Some(then));
        assert_eq!(is_kept(&state).await, kept, "{}", then - now);
        if !kept {
            assert!(is_kept(&state).await, "{}", then - now);
        }
    }
    // The time of day stands still, and the node's own clock does not.
    let kept = state.own_channels.kept_answers().status.0.lock().unwrap();
    let kept = kept.as_ref().unwrap();
    let most = Duration::from_secs(STATUS_ANSWER_KEPT_SECS);
    let just_before = kept.begun + most - Duration::from_millis(1);
    assert!(kept.is_fresh(just_before, kept.begun_at));
    assert!(!kept.is_fresh(kept.begun + most, kept.begun_at));
}

/// SQLite counts no row for a table that is renamed: one is written with it,
/// so that no answer from before stands.
fn rename(state: &AppState, from: &str, to: &str) {
    let db = state.db.lock().unwrap();
    db.execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
        .unwrap();
    meta::set(&db, meta::SYNC_CLAUDE_LAST_CHANGE, to).unwrap();
}

/// An error is not kept, and nor is an answer that lacks a part which could
/// not be read: it is worked out again for the next asker, though nothing
/// that it is made of has changed. Each table is one that a single part of
/// the status reads.
#[actix_web::test]
async fn an_error_and_an_answer_that_lacks_a_part_are_not_kept() {
    let (state, _) = node();
    // A relay that is reached, so that what waits there is counted.
    state.peers.write().unwrap().push(PeerSnapshot {
        key: cordelia_crypto::bech32::encode_public_key(&[8; 32]).unwrap(),
        role: "relay".into(),
        state: "hot".into(),
        address: "relay.example.org:9474".into(),
        connected_secs: 1,
        idle_secs: 0,
    });
    let whole = asks(&state).await;
    assert!(whole[0]["shared"].is_object());
    assert!(whole[0]["messages"].is_object());
    for (part, table) in [
        ("what waits", "person_carried"),
        ("the messages", "message_index"),
        ("the shared channels", "shared_channels"),
        ("the repositories", "shared_follows"),
    ] {
        rename(&state, table, "elsewhere");
        for _ in 0..3 {
            assert!(!is_kept(&state).await, "{part}");
        }
        rename(&state, "elsewhere", table);
        assert!(!is_kept(&state).await, "{part}");
        assert!(is_kept(&state).await, "{part}");
    }
    assert_eq!(asks(&state).await[0]["shared"], whole[0]["shared"]);

    // The look is refused, and then answered.
    let look = || crate::commands::list(TestRequest::post().to_http_request(), state.clone(), None);
    rename(&state, "person_names", "elsewhere");
    for _ in 0..2 {
        assert!(look().await.is_err());
    }
    let kept = || state.own_channels.kept_answers().devices.0.lock().unwrap();
    assert!(kept().is_none());
    rename(&state, "elsewhere", "person_names");
    assert_eq!(said(look().await).await["change"], whole[2]["change"]);

    // On a device that follows no phrase, the names alone are read.
    let state = Data::new(state_of(crate::several::Machine::new(9)));
    is_kept(&state).await;
    assert!(is_kept(&state).await);
    rename(&state, "person_names", "elsewhere");
    for _ in 0..2 {
        assert!(!is_kept(&state).await);
    }
}

/// **Whoever waits for the database holds neither the relays nor the
/// peers.** A removal has the database, and then asks which relays are its
/// own; the node's loop writes where the relays stand in between. Where a
/// status held them as it waited, none of the three would ever end
/// ([`MadeOf::now`]). Here this test has the database, as a removal does.
///
/// The two waits in `kept_answer.rs` are tried: as a status asks whether the
/// whole answer stands, and as it asks whether its parts do.
#[test]
fn a_status_that_waits_for_the_database_holds_up_no_one_who_has_it() {
    holds_up_no_one(
        |state| {
            let runtime = tokio::runtime::Builder::new_current_thread().build();
            runtime.unwrap().block_on(is_kept(state));
        },
        |state| {
            state
                .own_channels
                .kept_answers()
                .status
                .0
                .try_lock()
                .is_err()
        },
    );
    holds_up_no_one(
        |state| {
            state.own_channels.kept_answers().parts.now(state);
        },
        |state| {
            state
                .own_channels
                .kept_answers()
                .parts
                .0
                .try_lock()
                .is_err()
        },
    );
}

/// `asks`, on a thread of its own, waits for the database that this has, once
/// `has_its_turn`: and the node's loop writes meanwhile.
fn holds_up_no_one(
    asks: impl FnOnce(&Data<AppState>) + Send + 'static,
    has_its_turn: impl Fn(&AppState) -> bool,
) {
    let (state, _) = node();
    let (tx, ended) = std::sync::mpsc::channel();
    let database = state.db.lock().unwrap();
    let asks = {
        let (state, tx) = (state.clone(), tx.clone());
        std::thread::spawn(move || {
            asks(&state);
            tx.send("the status").unwrap();
        })
    };
    // It has its turn, and a moment to come to where it waits.
    while !has_its_turn(&state) {
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(Duration::from_millis(200));
    let writes = {
        let state = state.clone();
        std::thread::spawn(move || {
            state.peers.write().unwrap().clear();
            state.relays.write().unwrap().clear();
            tx.send("the node's loop").unwrap();
        })
    };
    // Both wait for this test alone: the loop for nothing, and the status
    // for the database.
    let soon = Duration::from_secs(10);
    assert_eq!(ended.recv_timeout(soon), Ok("the node's loop"));
    crate::sharing::own_relays(&state);
    drop(database);
    assert_eq!(ended.recv_timeout(soon), Ok("the status"));
    writes.join().unwrap();
    asks.join().unwrap();
}

/// What an answer is made of is read before it is worked out: what changes
/// meanwhile is in the next one.
#[test]
fn what_changes_as_an_answer_is_worked_out_is_in_the_next() {
    let (state, _) = node();
    let of = KeptAnswer::default();
    let ask = |writes: bool| {
        let says = || {
            if writes {
                let db = state.db.lock().unwrap();
                meta::set(&db, meta::SYNC_CLAUDE_LAST_CHANGE, "now").unwrap();
            }
            Ok(Worked {
                says: 1,
                whole: true,
            })
        };
        of.answer(&state, says).unwrap().1
    };
    assert!(!ask(true));
    assert!(!ask(false));
    assert!(ask(false));
}

/// Askers that come at once are given one answer: the first works it out,
/// and the others wait for it.
#[test]
fn askers_at_once_are_given_one_answer() {
    const ASKERS: usize = 8;
    let (state, _) = node();
    let ask = |state: &Data<AppState>| {
        let runtime = tokio::runtime::Builder::new_current_thread().build();
        runtime.unwrap().block_on(is_kept(state))
    };
    // The places that a first answer gives are given.
    for _ in 0..2 {
        ask(&state);
    }
    {
        let db = state.db.lock().unwrap();
        meta::set(&db, meta::SYNC_CLAUDE_LAST_CHANGE, "now").unwrap();
    }
    let (answers, kept) = (
        state.load.status.read().0 as usize,
        state.load.status.kept() as usize,
    );
    let together = std::sync::Barrier::new(ASKERS);
    std::thread::scope(|threads| {
        for _ in 0..ASKERS {
            threads.spawn(|| {
                together.wait();
                // The state is not `Send` in a `Data` that is moved: each
                // thread asks by its own.
                ask(&state.clone());
            });
        }
    });
    assert_eq!(state.load.status.read().0 as usize - answers, ASKERS);
    assert_eq!(state.load.status.kept() as usize - kept, ASKERS - 1);
}

/// What a command asks beside the look is worked out each time, and is in no
/// answer that is kept.
#[actix_web::test]
async fn what_a_command_asks_beside_the_look_is_not_kept() {
    let (state, _) = node();
    let ask = |more: bool| {
        let body = Json(serde_json::from_value(json!({ "sent_to_no_relay": more })).unwrap());
        let post = TestRequest::post().to_http_request();
        crate::commands::list(post, state.clone(), Some(body))
    };
    for _ in 0..2 {
        assert!(said(ask(true).await).await["sent_to_no_relay"].is_object());
        assert!(said(ask(false).await).await["sent_to_no_relay"].is_null());
    }
}
