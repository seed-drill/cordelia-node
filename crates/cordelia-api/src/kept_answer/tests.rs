//! Tests of the answers that are kept for a moment, by the routes that give
//! them, over a node's state with no network.

use super::*;
use crate::lists::follow;
use crate::several::state_of;
use crate::shared::tests::{bob, holds, out};
use crate::state::{AtRelays, CannotGoOn, PeerSnapshot, RelaySnapshot};
use actix_web::test::TestRequest;
use actix_web::web::{Data, Json};
use cordelia_crypto::entry::CheckedEntry;
use cordelia_storage::meta;
use serde_json::{Value, json};

/// The node of Bob's desktop, who has two more devices, with a shared
/// channel that each holds; and the removal of his tablet, which the desktop
/// has not taken.
fn node() -> (Data<AppState>, CheckedEntry) {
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
    let state = state_of(s.machines.remove(1));
    state.sync_control.set_now(Some(now));
    (Data::new(state), removal)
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
        tried: Tried::Dialled,
        connection: None,
    };
    let peer = PeerSnapshot {
        key: "a key".into(),
        role: "relay".into(),
        state: "hot".into(),
        address: "127.0.0.1:9474".into(),
        connected_secs: 1,
        idle_secs: 0,
    };
    type Change = Box<dyn Fn(&AppState)>;
    let changes: Vec<(&str, Change)> = vec![
        (
            "a row",
            Box::new(|state| {
                let db = state.db.lock().unwrap();
                meta::set(&db, meta::SYNC_CLAUDE_LAST_CHANGE, "now").unwrap();
            }),
        ),
        (
            "a node that is held up",
            Box::new(|state| state.held.hold(Held::StepFailed("no room".into()))),
        ),
        (
            "a node that is held up no longer",
            Box::new(|state| state.held.release()),
        ),
        (
            "where it stands at its relays",
            Box::new(|state| {
                state.own_channels.say(AtRelays {
                    cannot_go_on: Some(CannotGoOn::NoPhrase),
                    ..AtRelays::default()
                })
            }),
        ),
        (
            "what the shared pass said",
            Box::new(|state| state.own_channels.say_not_stored(&[1; 32], 1)),
        ),
        (
            "no place for the messages",
            Box::new(|state| state.own_channels.say_no_place(true)),
        ),
        (
            "no room for the messages",
            Box::new(|state| state.own_channels.say_no_room_for_messages(&[2; 32])),
        ),
        (
            "when the lists are read next",
            Box::new(|state| state.own_channels.members_read_next(Instant::now())),
        ),
        (
            "the relays that are connected",
            Box::new(|state| {
                state
                    .own_channels
                    .relays_connected(&["relay"], Instant::now())
            }),
        ),
        (
            "no relay that is connected",
            Box::new(|state| state.own_channels.relays_connected(&[], Instant::now())),
        ),
        (
            "the relays set up",
            Box::new(|state| {
                state
                    .own_channels
                    .set_up_as(vec![crate::at_relays::known::RelayId {
                        name: "relay".into(),
                        key: None,
                    }])
            }),
        ),
        (
            "the settings",
            Box::new(|state| state.sync_control.changed(&state.db.lock().unwrap())),
        ),
        (
            "a cycle's report",
            Box::new(|state| stores(state, &["names: no room"], 0)),
        ),
        (
            "the peers that are hot",
            Box::new(|state| state.peers_hot.store(1, Ordering::Relaxed)),
        ),
        (
            "the peers that are warm",
            Box::new(|state| state.peers_warm.store(1, Ordering::Relaxed)),
        ),
        (
            "a peer",
            Box::new(move |state| state.peers.write().unwrap().push(peer.clone())),
        ),
        (
            "a relay",
            Box::new(move |state| state.relays.write().unwrap().push(relay.clone())),
        ),
        (
            "a relay's state",
            Box::new(|state| state.relays.write().unwrap()[0].state = "connected".into()),
        ),
        (
            "how a relay is tried",
            Box::new(|state| state.relays.write().unwrap()[0].tried = Tried::NotDialled),
        ),
        (
            "the connection to a relay",
            Box::new(|state| state.relays.write().unwrap()[0].connection = Some([3; 32])),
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

/// An error is not kept, and nor is an answer that lacks a part which could
/// not be read: it is worked out again for the next asker, though nothing
/// that it is made of has changed.
#[actix_web::test]
async fn an_error_and_an_answer_that_lacks_a_part_are_not_kept() {
    let (state, _) = node();
    let rename = |from: &str, to: &str| {
        let db = state.db.lock().unwrap();
        db.execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
        // SQLite counts no row for that: one is written, so that no answer
        // from before stands.
        meta::set(&db, meta::SYNC_CLAUDE_LAST_CHANGE, to).unwrap();
    };
    let whole = asks(&state).await;
    assert!(whole[0]["shared"].is_object());

    // The status is answered without its shared channels, each time anew.
    rename("shared_channels", "elsewhere");
    for _ in 0..3 {
        assert!(!is_kept(&state).await);
    }
    rename("elsewhere", "shared_channels");
    assert_eq!(asks(&state).await[0]["shared"], whole[0]["shared"]);

    // The look is refused, and then answered.
    let look = || crate::commands::list(TestRequest::post().to_http_request(), state.clone(), None);
    rename("person_names", "elsewhere");
    for _ in 0..2 {
        assert!(look().await.is_err());
    }
    let kept = || state.own_channels.kept_answers().devices.0.lock().unwrap();
    assert!(kept().is_none());
    rename("elsewhere", "person_names");
    assert_eq!(said(look().await).await["change"], whole[2]["change"]);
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
