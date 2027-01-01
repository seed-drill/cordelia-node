//! What a change of devices takes of the values, as its person is told of it before the yes (rule
//! 4), and which of them are the first wherever only the first 128 count.

use super::*;

use crate::change::{prepare_change, prepare_settlement};
use crate::native_lock::values::{arrivals_of, names};
use crate::native_lock::{TakenBack, Takes, Then};
use crate::person::{set_aside_heads, would_take};
use crate::several::kem_keys_of;

fn name(text: &str) -> SecretName {
    SecretName::of(text).unwrap()
}

/// Every row of every table.
fn all_of(conn: &Connection) -> Vec<String> {
    let asked = "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name";
    let mut tables = conn.prepare(asked).unwrap();
    let tables = tables.query_map([], |row| row.get::<_, String>(0)).unwrap();
    let mut all = Vec::new();
    for table in tables.map(Result::unwrap) {
        let mut rows = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
        let columns = rows.column_count();
        let row = |row: &rusqlite::Row| {
            let of = |n| Ok(format!("{:?}", row.get_ref(n)?));
            (0..columns).map(of).collect::<rusqlite::Result<Vec<_>>>()
        };
        for row in rows.query_map([], row).unwrap() {
            all.push(format!("{table}: {}", row.unwrap().join(" ")));
        }
    }
    all
}

/// The change that device `n` is to make, as its command prepares it: nobody has signed it.
fn prepared(s: &Several, n: usize, stay: &[usize], removed: &[usize]) -> Statement {
    let removed: Vec<[u8; 32]> = removed.iter().map(|n| s.key(*n)).collect();
    let (on, stay) = (s[n].held().statement, s.listed(stay));
    let kem = kem_keys_of(stay.iter().map(|device| device.key));
    let made = prepare_change(&on, &s.key(n), stay, &removed, &kem).unwrap();
    Statement::from_bytes(made.bytes()).unwrap()
}

/// What device `n` says that the change of `statement` takes, made `later` seconds from now. It
/// leaves the device as it was, to the last row.
fn told(s: &Several, n: usize, statement: &Statement, later: i64) -> Takes {
    let on = &s[n];
    let before = all_of(&on.conn);
    let takes = would_take(&on.conn, &on.identity, statement, s.now + later).unwrap();
    assert_eq!(all_of(&on.conn), before);
    takes
}

fn sorted(mut takes: Takes) -> Takes {
    takes.back.sort_by_key(|one| one.name.clone());
    takes
}

/// **What a person is told before the yes is what the change then does** (rule 4). A tablet has had
/// the old laptop's values for long. In the last ten minutes the laptop set a new one, set one
/// again, took one away, and set one that the tablet had removed. All of that goes back, and each
/// is said. What the tablet set over the laptop's stays. Ten minutes later nothing goes, and a
/// change that removes nobody takes nothing.
#[test]
fn what_a_person_is_told_of_a_change_is_what_it_takes() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    let mut rev = 0;
    let mut sets = |s: &mut Several, by: usize, of: &str, said: Option<&str>| {
        rev += 1;
        let (date, entry) = (s.tick() as u64, format!("value/{of}"));
        let record = match said {
            Some(said) => openers.value(by, &entry, date, said),
            None => openers.removed(by, &entry, date),
        };
        let came = planted(s, 0, by, rev, &entry, Value::Other(record));
        assert!(matches!(given(s, 0, &came), Taken::Own { .. }), "{of}");
    };
    for of in ["long-ago", "set-again", "taken-away"] {
        sets(&mut s, 2, of, Some("long ago"));
    }
    sets(&mut s, 1, "removed-before", None);
    s.now += DAY;
    for of in ["new", "set-again", "removed-before", "mended"] {
        sets(&mut s, 2, of, Some("late"));
    }
    sets(&mut s, 2, "taken-away", None);
    sets(&mut s, 1, "mended", Some("by the tablet"));

    let back = |of: &str, then: Then| TakenBack {
        name: name(of),
        by: s.key(2),
        then,
        stays_later: true,
    };
    let all = Takes {
        back: vec![
            back("new", Then::Nothing),
            back("removed-before", Then::ThatItWasRemoved),
            back("set-again", Then::AnOlderValue),
            back("taken-away", Then::TheValueAgain),
        ],
        past: Vec::new(),
        openers: Vec::new(),
        removed_there: vec![name("taken-away")],
    };
    let removes = prepared(&s, 0, &[0, 1], &[2]);
    assert_eq!(sorted(told(&s, 0, &removes, 0)), all);
    let nothing = Takes {
        removed_there: all.removed_there.clone(),
        ..Takes::default()
    };
    assert_eq!(told(&s, 0, &removes, 660), nothing);
    let renews = prepared(&s, 0, &[0, 1, 2], &[]);
    assert_eq!(told(&s, 0, &renews, 0), Takes::default());

    let (_, made) = s.changes(0, &[0, 1], &[2]);
    assert_eq!(sorted(made.secrets.unwrap()), all);
    let counts = |of: &str| {
        let said = openers.counts(&s[0], &format!("value/{of}"));
        said.map(|(_, said)| said)
    };
    assert_eq!(counts("new"), None);
    assert_eq!(counts("removed-before").as_deref(), Some(""), "a removal");
    assert_eq!(counts("set-again").as_deref(), Some("long ago"));
    assert_eq!(counts("taken-away").as_deref(), Some("long ago"));
    assert_eq!(counts("long-ago").as_deref(), Some("long ago"));
    assert_eq!(counts("mended").as_deref(), Some("by the tablet"));
}

/// **Where no wait helps, none is asked for:** two changes were made apart, and the other one
/// removed the laptop. What it set here since goes at the settlement, however long ago that was.
#[test]
fn what_goes_at_a_settlement_goes_whenever_it_came() {
    let mut s = Several::of_one_person(4);
    let openers = Openers::of(&s, 1);
    let removal = s.change(1, &[0, 1, 3], &[2]);
    s.change(0, &[0, 1, 2], &[3]);
    let record = Value::Other(openers.value(2, TOKEN, s.now as u64, "apart"));
    let came = given(&s, 0, &planted(&s, 0, 2, 1, TOKEN, record));
    assert!(matches!(came, Taken::Own { .. }), "{came:?}");
    s.now += 30 * DAY;
    given(&s, 0, &removal);

    let held = s[0].held();
    let heads = set_aside_heads(&s[0].conn, &s[0].identity, &held.following).unwrap();
    assert_eq!(heads.len(), 1);
    let (stay, removed) = (s.listed(&[0, 1]), [s.key(2), s.key(3)]);
    let kem = kem_keys_of([s.key(0), s.key(1)]);
    let joined = [heads[0].statement.clone()];
    let settles = prepare_settlement(&held.statement, &joined, &s.key(0), stay, &removed, &kem);
    let settles = Statement::from_bytes(settles.unwrap().bytes()).unwrap();
    let back = TakenBack {
        name: token(),
        by: s.key(2),
        then: Then::Nothing,
        stays_later: false,
    };
    assert_eq!(told(&s, 0, &settles, 0).back, [back]);
}

/// Device `n` sets a value under `of`, as `cordelia secret set` does.
fn sets(s: &mut Several, n: usize, of: &str) {
    let (name, now) = (name(of), s.tick());
    let record = signed(
        &as_opener(s, n),
        &chip(n as u8),
        &name,
        now as u64,
        Some("it"),
    );
    let on = &s[n];
    let shown = under(&on.conn, &name).unwrap().map(|it| it.hash);
    let set = (Change::Sets, record);
    let came_to = changes(&on.conn, &on.identity, &name, shown, set, agreed(now)).unwrap();
    assert_eq!(came_to, Changed::Yes, "{of}");
}

/// **What a device set itself is first, wherever only the first 128 count** (rule 4): in the list,
/// for a `setup`, at a change of devices, and in the line of a session. A laptop and a desktop have
/// ten secrets each. A thief with a third device of the person's plants 140, each dated a day
/// ahead. Then the two set half of theirs again, which then stand behind his. Each has its own
/// first, and a change names his that stay behind. After it the two meet, and have all 20.
#[actix_web::test]
async fn what_a_device_set_itself_is_first_everywhere() {
    let mut s = Several::of_one_person(3);
    s.now = chrono::Utc::now().timestamp() - 2 * DAY;
    for n in [0, 1, 2, 0, 1, 2] {
        sets_up(&mut s, n, &chip(n as u8), 0);
        s.meet(&[0, 1, 2]);
    }
    let own = |n: usize| (0..10).map(move |of| format!("{}{of}", ["laptop", "desktop"][n]));
    for of in 0..2 {
        for name in own(of) {
            sets(&mut s, of, &name);
        }
    }
    s.meet(&[0, 1]);
    let (thief, ahead) = (as_opener(&s, 2), s.now as u64 + DAY as u64 - 600);
    for n in 0..140 {
        let name = name(&format!("a{n:03}"));
        let record = Value::Other(signed(&thief, &chip(2), &name, ahead, Some("his")));
        for to in [0, 1] {
            let entry = planted(&s, 0, 2, 1, &entry_of(&name), record.clone());
            assert!(matches!(given(&s, to, &entry), Taken::Own { .. }), "{n}");
        }
    }
    for of in 0..2 {
        for name in own(of).take(5) {
            sets(&mut s, of, &name);
        }
    }
    let of_it = |names: &[String], n: usize| {
        let all: BTreeSet<String> = names.iter().cloned().collect();
        own(n).all(|name| all.contains(&name))
    };
    for n in [0, 1] {
        let (conn, key) = (&s[n].conn, s.key(n));
        let listed = seen(conn, &key).unwrap().unwrap().list().0;
        let listed: Vec<String> = listed.iter().map(|one| one.name.to_string()).collect();
        assert!(of_it(&listed[..10], n), "{listed:?}");
        let of_a_setup = crate::native_lock::setup::holds(conn, &key, agreed(s.now)).unwrap();
        let first = of_a_setup.values.first.iter();
        let first: Vec<String> = first
            .map(|(name, _)| name["value/".len()..].into())
            .collect();
        assert!(of_it(&first[..10], n), "{first:?}");
    }

    let renews = prepared(&s, 0, &[0, 1, 2], &[]);
    let takes = told(&s, 0, &renews, 0);
    assert_eq!((takes.back.len(), takes.past.len()), (0, 32));
    let his = |one: &(SecretName, [u8; 32])| one.1 == s.key(2) && one.0.as_str().starts_with('a');
    assert!(takes.past.iter().all(his));
    let (change, made) = s.changes(0, &[0, 1, 2], &[]);
    assert_eq!(made.secrets, Some(takes));
    given(&s, 1, &change);
    s.meet(&[0, 1]);
    for n in [0, 1] {
        let held = names(&s[n].conn, &s.key(n)).unwrap();
        let held: Vec<String> = held.iter().map(SecretName::to_string).collect();
        assert!(of_it(&held, 0) && of_it(&held, 1), "{n}: {held:?}");
    }

    let laptop = Laptop::of(s);
    let said = laptop.asks("names", json!({})).await.1;
    let line: Vec<String> = serde_json::from_value(said["names"].clone()).unwrap();
    assert!(line.len() == 20 && of_it(&line[..10], 0), "{line:?}");
}

/// **A name is said once** (rule 6). The desktop put its value in the place of the tablet's, and is
/// removed. The tablet's would come back, and finds no place beside 128 of this device's own. So
/// it stays behind, and is not said to come back.
#[test]
fn what_comes_back_and_finds_no_place_is_said_once() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    let gives = |s: &mut Several, by: usize, of: &str| {
        let (date, entry) = (s.tick() as u64, format!("value/{of}"));
        let record = Value::Other(openers.value(by, &entry, date, "it"));
        let signer = by.max(1);
        let came = given(s, 0, &planted(s, 0, signer, date, &entry, record));
        assert!(matches!(came, Taken::Own { .. }), "{of}: {came:?}");
    };
    gives(&mut s, 1, "over");
    for n in 0..SECRETS_MAX {
        gives(&mut s, 0, &format!("own{n:03}"));
    }
    s.now += DAY;
    gives(&mut s, 2, "over");
    let removes = prepared(&s, 0, &[0, 1], &[2]);
    let takes = told(&s, 0, &removes, 0);
    assert_eq!(
        (takes.back, takes.past),
        (vec![], vec![(name("over"), s.key(1))])
    );
    s.change(0, &[0, 1], &[2]);
    let held = names(&s[0].conn, &s.key(0)).unwrap();
    assert!(held.len() == SECRETS_MAX && !held.contains(&name("over")));
}

/// What came of a device's values is counted for the person who removes it, each time that one
/// came, and a removal of one too. What this device set itself is none.
#[test]
fn what_arrived_of_a_device_counts_its_values() {
    let mut s = two_laptops();
    assert_eq!(says(&mut s, 1, None, Some("one")), Changed::Yes);
    s.meet(&[0, 1]);
    s.now += DAY;
    let there = shown(&s, 1);
    assert_eq!(says(&mut s, 1, there, None), Changed::Yes);
    sets(&mut s, 0, "its-own");
    s.meet(&[0, 1]);
    let keys = [s.key(0), s.key(1)];
    let came = arrivals_of(&s[0].conn, &keys).unwrap();
    let by: Vec<[u8; 32]> = came.iter().map(|(key, _)| *key).collect();
    assert_eq!(by, [s.key(1), s.key(1)]);
    assert!(came[1].1 - came[0].1 >= DAY);
    let its = arrivals_of(&s[1].conn, &keys).unwrap();
    assert!(its.len() == 1 && its[0].0 == s.key(0));
}

/// **A fault in the secrets holds up no removal** (decision 2026-12-22 (secrets), rule 8). A row that
/// a removal goes by is damaged. A command that makes a change is answered all the same, and is
/// told that what the change takes is not known. The removal is made, and says that no secret came
/// along.
#[actix_web::test]
async fn a_damaged_row_of_the_secrets_holds_up_no_removal() {
    let mut s = two_laptops();
    assert_eq!(says(&mut s, 1, None, Some("it")), Changed::Yes);
    s.meet(&[0, 1]);
    let damages = "PRAGMA ignore_check_constraints = ON;
         UPDATE file_arrivals_stored SET stored_at = X'00';";
    s[0].conn.execute_batch(damages).unwrap();
    let removes = prepared(&s, 0, &[0], &[1]);
    let keys = [s.key(0), s.key(1)];
    assert!(arrivals_of(&s[0].conn, &keys).is_err());
    let folder = tempfile::tempdir().unwrap();
    let before = folder.path().join("cordelia.db");
    let copies = "VACUUM INTO ?1";
    s[0].conn
        .execute(copies, [before.to_str().unwrap()])
        .unwrap();
    let (_, made) = s.changes(0, &[0], &[1]);
    assert_eq!((s[0].number(), made.secrets), (2, None), "none came along");
    assert!(!s[0].counts(&s.key(1)));

    // As it was before the change, asked as the command asks.
    s.machines[0].conn = cordelia_storage::db::open(&before).unwrap();
    let state = web::Data::new(crate::several::state_of(s.machines.swap_remove(0)));
    let history = folder.path().join("history");
    let store = cordelia_storage::history::Store::new(&history, 30, 1 << 20).unwrap();
    store.prepare().unwrap();
    state.history.open(Some(store));
    let app = App::new()
        .app_data(state.clone())
        .configure(crate::configure_device_routes);
    let app = asking::init_service(app).await;
    for (path, body, is) in [
        ("prepare", json!({}), 200),
        (
            "secrets",
            json!({ "statement": hex::encode(removes.to_bytes().unwrap()) }),
            500,
        ),
    ] {
        let asked = asking::TestRequest::post()
            .uri(&format!("/api/v1/change/{path}"))
            .set_json(body)
            .to_request();
        let answer = asking::call_service(&app, asked).await;
        assert_eq!(answer.status().as_u16(), is, "{path}");
    }
}
