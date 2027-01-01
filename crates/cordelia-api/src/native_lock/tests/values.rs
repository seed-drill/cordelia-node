//! How a device stands, and a value that a person sets or removes (rules 3 and 5): only what
//! they were shown gives way, by a date that a node agreed to, and the record and the leak
//! check's row are kept both or not at all.

use super::setup::{chip, opens, sets_up};
use super::*;

use std::sync::atomic::{AtomicU64, Ordering as Order};

use actix_web::test as asking;
use actix_web::{App, web};
use cordelia_core::secrets::{Reference, SecretName};
use cordelia_crypto::leak::{CheckKey, Row};
use cordelia_crypto::native_lock::setup::Named;
use cordelia_storage::leaks as rows_kept;
use cordelia_storage::meta;
use serde_json::{Value as Json, json};

use crate::leaks::Known;
use crate::native_lock::setup::its_block;
use crate::native_lock::values::{
    AsOpener, Change, Changed, Here, NO_CHECKED_CLOCK, changes, entry_of, here, seen, under,
};
use crate::secrets::{NEEDS_A_NEWER_VERSION, NO_ROOM, NOT_AS_SHOWN};

mod taken;
mod to_change;
mod uses;

/// Long enough for a row on the disk.
const VALUE: &str = "ghx_1b9Zk3vQe7RtYw2MnP5sLd8Hf0JcAuXg4TiO";
const ANOTHER: &str = "ghx_9kPq2WmZx7LtVb4NcR8sYd1Jh6GfEuA3Ti5O";

const NAME: &str = "github-token";

fn token() -> SecretName {
    SecretName::of(NAME).unwrap()
}

fn stands(s: &Several, n: usize) -> Here {
    here(&s[n].conn, &s.key(n)).unwrap()
}

fn as_opener(s: &Several, n: usize) -> AsOpener {
    match stands(s, n) {
        Here::Opens(opener) => opener,
        not => panic!("{not:?}"),
    }
}

/// What the short process makes of it, as `signer`: the record of `value` under `name` at `date`,
/// or that it is removed.
fn signed(
    it: &AsOpener,
    signer: &NodeIdentity,
    name: &SecretName,
    date: u64,
    value: Option<&str>,
) -> Vec<u8> {
    let read = |((name, record), _): &(Named, [u8; 32])| Opener::read(&it.follows, name, record);
    let openers: Vec<Opener> = it.openers.iter().map(|one| read(one).unwrap()).collect();
    let mut words = openers.iter().map(Opener::word);
    let own = words.find(|word| *word.opener() == signer.public_key());
    let (word, entry) = (own.unwrap(), entry_of(name));
    match value {
        Some(value) => Native::set(signer, word, &entry, date, value.as_bytes(), &openers),
        None => Native::removed(signer, word, &entry, date),
    }
    .unwrap()
}

/// The hash of the value on device `n` under [`TOKEN`], as a person is shown it.
fn shown(s: &Several, n: usize) -> Option<[u8; 32]> {
    let there = under(&s[n].conn, &token()).unwrap();
    there.filter(|it| !it.is_removed).map(|it| it.hash)
}

/// The person on device `n`, who was `shown` that, sets `value` or removes the name now.
fn says(s: &mut Several, n: usize, shown: Option<[u8; 32]>, value: Option<&str>) -> Changed {
    let now = s.tick();
    let record = signed(
        &as_opener(s, n),
        &chip(n as u8),
        &token(),
        now as u64,
        value,
    );
    let change = match value {
        Some(_) => Change::Sets,
        None => Change::Removes,
    };
    let (conn, own) = (&s[n].conn, &s[n].identity);
    changes(conn, own, &token(), shown, (change, record), agreed(now)).unwrap()
}

/// Devices 0 and 1, both set up, each with the other's opener.
fn two_laptops() -> Several {
    let mut s = Several::of_one_person(2);
    for n in [0, 1, 0] {
        sets_up(&mut s, n, &chip(n as u8), 0);
        s.meet(&[0, 1]);
    }
    s
}

fn read_on(s: &Several, n: usize) -> String {
    String::from_utf8(opens(s, n, TOKEN, &chip(n as u8)).unwrap()).unwrap()
}

// ── How a device stands (rule 3) ─────────────────────────────────────

/// **One function says whether a device opens the secrets,** and every way in which it has no
/// opener of its own under the phrase is "set up": none at all, a block that is of another
/// opener than the record, as an older database has it, and one of an earlier phrase.
#[test]
fn a_device_opens_or_is_to_be_set_up() {
    let fresh = Machine::new(9);
    let of_nobody = |conn: &Connection| here(conn, &fresh.key()).unwrap();
    assert_eq!(of_nobody(&fresh.conn), Here::IsNotSetUp);

    let mut s = Several::of_one_person(2);
    assert_eq!(stands(&s, 0), Here::IsNotSetUp);
    sets_up(&mut s, 0, &chip(0), 0);
    let it = as_opener(&s, 0);
    assert_eq!(it.block, its_block(&s[0].conn).unwrap().unwrap().block);
    assert_eq!(it.follows, s.phrase.public_key().unwrap());
    let whose: Vec<[u8; 32]> = it.openers.iter().map(|(_, whose)| *whose).collect();
    assert_eq!(whose, [it.follows, s.key(0)]);
    for ((name, record), _) in &it.openers {
        assert!(Opener::read(&it.follows, name, record).is_some(), "{name}");
    }
    s.meet(&[0, 1]);
    assert_eq!(stands(&s, 1), Here::IsNotSetUp, "the other has no block");

    // The block from before a second `setup`, beside the record of the new opener.
    let older = meta::get(&s[0].conn, meta::SECRET_OPENER).unwrap().unwrap();
    sets_up(&mut s, 0, &chip(5), 0);
    assert!(matches!(stands(&s, 0), Here::Opens(_)));
    let newer = meta::get(&s[0].conn, meta::SECRET_OPENER).unwrap().unwrap();
    meta::set(&s[0].conn, meta::SECRET_OPENER, &older).unwrap();
    assert_eq!(stands(&s, 0), Here::IsNotSetUp);

    // The block of an earlier phrase: it goes with that, and where it did not, it opens
    // nothing of the new one.
    let mut left = Several::of_one_person(1);
    meta::set(&left[0].conn, meta::SECRET_OPENER, &newer).unwrap();
    assert_eq!(stands(&left, 0), Here::IsNotSetUp);
    let now = left.tick();
    assert!(crate::leaving::forget(&left[0].conn, &left[0].identity, false, now).unwrap());
    meta::set(&left[0].conn, meta::SECRET_OPENER, &newer).unwrap();
    assert_eq!(of_nobody(&left[0].conn), Here::IsNotSetUp, "no phrase");
}

/// **The ninth opener has no place** (rule 3): seven others were before it, and nothing is
/// sealed to it, though it could sign. Where one of them goes, it has the place.
#[test]
fn a_device_with_seven_others_before_it_has_no_place() {
    let mut s = Several::of_one_person(1);
    sets_up(&mut s, 0, &chip(0), 0);
    let openers = Openers::of(&s, 1);
    for n in 1..=6 {
        let (name, record) = openers.of_the_persons_own((n, 1), 2, 1);
        assert_eq!(keeps(&mut s, 0, &name, record), Kept::Yes);
    }
    assert_eq!(as_opener(&s, 0).openers.len(), 8);
    // As where two devices were set up apart.
    let (name, record) = openers.of_the_persons_own((7, 1), 2, 1);
    let seventh = planted(&s, 0, 0, 1, &name, Value::Other(record));
    assert!(matches!(given(&s, 0, &seventh), Taken::Own { .. }));
    assert_eq!(stands(&s, 0), Here::HasNoPlace);
    let (name, gone) = openers.of_the_persons_own((7, 1), 0, 2);
    assert_eq!(keeps(&mut s, 0, &name, gone), Kept::Yes);
    assert_eq!(as_opener(&s, 0).openers.len(), 8);
}

// ── What gives way (rule 5) ──────────────────────────────────────────

/// **Nothing gives way that the person was not shown.** They are shown the value of the
/// morning. While they type, the desktop's new one comes in. Theirs is a second later, so by
/// the dates alone it would count, and the desktop's would be gone from every device. It is
/// refused, for a value and for a removal. Shown the new one, both go through.
#[test]
fn a_value_that_came_while_the_person_typed_is_not_written_over() {
    let mut s = two_laptops();
    assert_eq!(says(&mut s, 0, None, Some("of the morning")), Changed::Yes);
    s.meet(&[0, 1]);
    for value in [Some("typed"), None] {
        let before = shown(&s, 0);
        let on_the_desktop = shown(&s, 1);
        assert_eq!(before, on_the_desktop);
        let (new, at) = ("made on the desktop", s.now);
        assert_eq!(says(&mut s, 1, on_the_desktop, Some(new)), Changed::Yes);
        s.meet(&[0, 1]);
        assert_eq!(says(&mut s, 0, before, value), Changed::NotAsShown);
        for n in [0, 1] {
            assert_eq!(read_on(&s, n), new, "{n} {value:?}");
        }
        assert!(under(&s[0].conn, &token()).unwrap().unwrap().date > at as u64);
        let is_shown = shown(&s, 0);
        assert_eq!(says(&mut s, 0, is_shown, value), Changed::Yes);
        s.meet(&[0, 1]);
        match value {
            Some(value) => assert_eq!(read_on(&s, 1), value),
            None => assert_eq!(shown(&s, 1), None),
        }
    }
    // It went meanwhile: a yes to writing over it is none to a new one.
    let of_one = Some([7; 32]);
    assert_eq!(says(&mut s, 0, of_one, Some("it")), Changed::NotAsShown);
    assert_eq!(says(&mut s, 0, None, Some("it")), Changed::Yes);
}

/// **Two scripts that set one new name do not both end well.** The second is told, and the
/// value of the first stays.
#[test]
fn of_two_that_set_one_new_name_one_is_refused() {
    let mut s = two_laptops();
    assert_eq!(says(&mut s, 0, None, Some("of the first")), Changed::Yes);
    assert_eq!(
        says(&mut s, 0, None, Some("of the second")),
        Changed::NotAsShown
    );
    assert_eq!(read_on(&s, 0), "of the first");
}

/// What the command hands is what it says: a removal comes by no `set`, and a value by no `rm`.
/// What a newer version set, or removed, neither of them takes away.
#[test]
fn a_record_is_what_the_command_says_that_it_is() {
    let mut s = two_laptops();
    assert_eq!(says(&mut s, 0, None, Some("it")), Changed::Yes);
    let not_one = Changed::Not(Kept::Not(Judged::DoesNotStand));
    let other = SecretName::of("another").unwrap();
    for (change, value) in [(Change::Sets, None), (Change::Removes, Some("it"))] {
        let (now, is_shown) = (s.tick(), shown(&s, 0));
        let it = as_opener(&s, 0);
        let (conn, own) = (&s[0].conn, &s[0].identity);
        let hands = |name: &SecretName, record: Vec<u8>| {
            changes(conn, own, name, is_shown, (change, record), agreed(now)).unwrap()
        };
        let record = signed(&it, &chip(0), &token(), now as u64, value);
        assert_eq!(hands(&token(), record), not_one);
        // And it is for the name that it was made for.
        let value = match change {
            Change::Sets => Some("it"),
            Change::Removes => None,
        };
        let record = signed(&it, &chip(0), &other, now as u64, value);
        assert_eq!(hands(&token(), record), not_one);
    }
    assert_eq!(read_on(&s, 0), "it");

    let openers = Openers::of(&s, 1);
    for is_removed in [false, true] {
        let after = u64::from(is_removed);
        let later = openers.asks((1, 4), TOKEN, 95 + after, is_removed);
        let entry = planted(&s, 0, 1, 99 + after, TOKEN, Value::Other(later));
        given(&s, 0, &entry);
        let there = under(&s[0].conn, &token()).unwrap().unwrap();
        assert!(there.is_of_a_later_version && there.is_removed == is_removed);
        let is_shown = shown(&s, 0);
        for value in [Some("it"), None] {
            let came_to = says(&mut s, 0, is_shown, value);
            assert_eq!(came_to, Changed::Not(Kept::OfALaterVersion));
        }
    }
}

// ── Over the local API ───────────────────────────────────────────────

fn key() -> CheckKey {
    CheckKey::of([7; 32])
}

/// A laptop with secrets on, set up, whose clock a node agreed to, with a file for its database.
struct Laptop {
    state: web::Data<AppState>,
    folder: tempfile::TempDir,
    /// How far the clock has gone on, so that no two dates are one.
    ahead: AtomicU64,
}

impl Laptop {
    fn new() -> Self {
        Self::of(Several::of_one_person(1))
    }

    fn of(mut s: Several) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let at = folder.path().join("cordelia.db");
        s[0].conn
            .execute("VACUUM INTO ?1", [at.to_str().unwrap()])
            .unwrap();
        s.machines[0].conn = cordelia_storage::db::open(&at).unwrap();
        s.now = chrono::Utc::now().timestamp() - 60;
        sets_up(&mut s, 0, &chip(0), 0);
        let state = web::Data::new(crate::several::state_of(s.machines.swap_remove(0)));
        state.secrets.set(true);
        state.sync_control.agreed();
        {
            let db = state.db.lock().unwrap();
            state.secrets.leaks.open(&db, Some(key())).unwrap();
        }
        Self {
            state,
            folder,
            ahead: AtomicU64::new(0),
        }
    }

    async fn asks(&self, path: &str, body: Json) -> (u16, Json) {
        let app = App::new()
            .app_data(self.state.clone())
            .configure(crate::configure_device_routes);
        let app = asking::init_service(app).await;
        let asked = asking::TestRequest::post()
            .uri(&format!("/api/v1/secrets/{path}"))
            .set_json(body)
            .to_request();
        let answer = asking::call_service(&app, asked).await;
        let status = answer.status().as_u16();
        let body = asking::read_body(answer).await;
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn held(&self) -> Json {
        let (status, held) = self.asks("value/held", json!({ "name": NAME })).await;
        assert_eq!(status, 200, "{held}");
        held
    }

    /// The record of `value`, or of a removal, in the place of what is `shown`.
    fn in_its_place(&self, shown: &Json, value: Option<&str>) -> Json {
        let db = self.state.db.lock().unwrap();
        let Here::Opens(it) = here(&db, &self.state.identity.public_key()).unwrap() else {
            panic!("it is not set up");
        };
        let after = under(&db, &token()).unwrap().map_or(0, |it| it.date + 1);
        let now = chrono::Utc::now().timestamp() as u64 + self.ahead.fetch_add(1, Order::SeqCst);
        let record = signed(&it, &chip(0), &token(), now.max(after), value);
        json!({ "shown": shown, "record": super::setup::in_base64(&record) })
    }

    fn sets(&self, shown: &Json, value: &str) -> Json {
        json!({
            "name": NAME, "value": self.in_its_place(shown, Some(value)), "short": false,
            "rows": rows(key(), value),
        })
    }

    async fn keeps(&self, value: &str) {
        let shown = self.held().await["value"]["hash"].clone();
        let (status, says) = self.asks("value/set", self.sets(&shown, value)).await;
        assert_eq!(status, 200, "{says}");
    }

    /// The leak check knows `value` by the name, which ran here as a vault's.
    fn knows_of_a_vault(&self, value: &str) {
        let known = Known {
            whose: crate::leaks::Whose::Secret(token()),
            row: Row::of(&key(), value.as_bytes()).unwrap(),
            ran_at: chrono::Utc::now().timestamp(),
            in_memory_alone: false,
        };
        {
            let db = self.state.db.lock().unwrap();
            let given = self.state.secrets.leaks.given(&db, &key().id(), &[known]);
            assert_eq!(given.unwrap(), crate::leaks::Given::Taken);
        }
        assert_eq!(self.looks_for(value), (true, 1));
    }

    /// The name points to a vault too, as another device set it.
    fn points_to_a_vault(&self) {
        let to = Reference::of("work", "secret", "github", "token").unwrap();
        let (db, now) = (
            self.state.db.lock().unwrap(),
            chrono::Utc::now().timestamp(),
        );
        let own = &self.state.identity;
        crate::secret_names::add(&db, own, &token(), &to, None, false, now).unwrap();
    }

    fn reads(&self) -> Option<String> {
        let db = self.state.db.lock().unwrap();
        let held = record(&db, TOKEN).unwrap()?;
        let key = self.state.identity.public_key();
        let Here::Opens(it) = here(&db, &key).unwrap() else {
            panic!("it is not set up");
        };
        let value = Native::read(&it.follows, TOKEN, &held).unwrap();
        let value = value.open(&chip(0)).ok()?;
        Some(String::from_utf8(value.to_vec()).unwrap())
    }

    /// Whether the leak check finds `value`, and how many hashes of any value are on the disk.
    fn looks_for(&self, value: &str) -> (bool, usize) {
        let found = self.state.secrets.leaks.texts(&[value.as_bytes()]);
        let db = self.state.db.lock().unwrap();
        (found.is_some(), rows_kept::rows(&db).unwrap().len())
    }

    /// The copy of the database from before an upgrade.
    fn copy(&self) -> std::path::PathBuf {
        self.folder.path().join("cordelia.db.before-9.9.9")
    }
}

fn rows(key: CheckKey, value: &str) -> Json {
    let row = Row::of(&key, value.as_bytes()).unwrap();
    let whose = crate::leaks::Whose::Secret(token());
    json!({
        "key": hex::encode(key.id()),
        "rows": [crate::secrets::RowOf::of(&whose, &row)],
    })
}

fn message(says: &Json) -> &str {
    let says = says["error"]["message"].as_str().unwrap_or_default();
    says.strip_prefix("conflict: ").unwrap_or(says)
}

/// **`set` keeps the record and the leak check's row, or nothing** (rule 5), and the row is in
/// memory alone (rule 5). What was known of the name as a vault's leaves the disk. Over a value
/// the copy of the database from before an upgrade goes, which has the one from before.
#[actix_web::test]
async fn a_value_is_set_with_its_row_or_not_at_all() {
    let laptop = Laptop::new();
    laptop.knows_of_a_vault(VALUE);

    let none = Json::Null;
    let good = laptop.sets(&none, VALUE);
    let with = |part: &str, other: Json| {
        let mut body = good.clone();
        body[part] = other;
        body
    };
    let no_row = json!({ "key": hex::encode(key().id()), "rows": [] });
    for (body, status) in [
        (with("rows", rows(CheckKey::of([8; 32]), VALUE)), 409),
        (with("rows", no_row), 400),
        (
            with("value", json!({ "shown": "no hash", "record": "" })),
            400,
        ),
        (
            with("value", json!({ "shown": null, "record": "no base64" })),
            400,
        ),
        (
            with("value", laptop.in_its_place(&none, None)),
            409, // a removal
        ),
        (with("name", "Not-a-name".into()), 400),
    ] {
        let (came, says) = laptop.asks("value/set", body).await;
        assert_eq!(came, status, "{says}");
        assert_eq!(laptop.reads(), None);
        assert_eq!(laptop.looks_for(VALUE), (true, 1), "as it was");
    }
    laptop.state.secrets.set(false);
    assert_eq!(laptop.asks("value/set", good.clone()).await.0, 409);
    laptop.state.secrets.set(true);

    let (status, says) = laptop.asks("value/set", good.clone()).await;
    assert_eq!(status, 200, "{says}");
    assert_eq!(laptop.reads().as_deref(), Some(VALUE));
    assert_eq!(laptop.looks_for(VALUE), (true, 0));
    let listed = laptop.asks("list", json!({})).await.1;
    assert_eq!(listed["still_looked_for"], json!([]), "the name is there");

    // By whichever route the row comes: the node sees that it keeps the value.
    let ends = chrono::Utc::now().timestamp() + 3600;
    let login = json!({ "vault": "work", "accessor": "A1", "ends": ends });
    let known = json!({ "login": login, "rows": rows(key(), VALUE) });
    let (status, says) = laptop.asks("known", known).await;
    assert_eq!(status, 200, "{says}");
    assert_eq!(laptop.looks_for(VALUE), (true, 0));

    // Once more, as a second script: it was shown none.
    std::fs::write(laptop.copy(), "what it had").unwrap();
    let (status, says) = laptop
        .asks("value/set", laptop.sets(&none, "of-a-second-script"))
        .await;
    assert_eq!((status, message(&says)), (409, NOT_AS_SHOWN));
    assert!(laptop.copy().exists());
    laptop.keeps("another-value-in-its-place").await;
    assert!(!laptop.copy().exists());
    assert_eq!(
        laptop.reads().as_deref(),
        Some("another-value-in-its-place")
    );

    // A value that is too short to have a row takes the old rows of the name off the disk too.
    let short = Laptop::new();
    short.knows_of_a_vault(VALUE);
    let body = json!({
        "name": NAME, "value": short.in_its_place(&none, Some("short")), "short": true,
        "rows": { "key": hex::encode(key().id()), "rows": [] },
    });
    assert_eq!(short.asks("value/set", body).await.0, 200);
    assert_eq!(short.looks_for(VALUE), (true, 0));

    // A name that came to point to a vault meanwhile is not as it was shown.
    laptop.points_to_a_vault();
    let shown = laptop.held().await["value"]["hash"].clone();
    let (status, says) = laptop.asks("value/set", laptop.sets(&shown, VALUE)).await;
    assert_eq!((status, message(&says)), (409, NOT_AS_SHOWN));
}

/// **The node gives the date** (rule 5): its clock, or a second after what is there, a removal
/// too. It gives none where no node agreed to that clock since it started, or the two are more
/// than five minutes apart: the clock was set back after the last handshake, or the machine
/// slept.
#[actix_web::test]
async fn a_value_is_dated_by_a_clock_that_a_node_checked() {
    let laptop = Laptop::new();
    let control = &laptop.state.sync_control;
    let now = chrono::Utc::now().timestamp();
    control.set_now(Some(now));
    control.agreed();
    assert_eq!(laptop.held().await["date"], now);
    laptop.ahead.store(3600, Order::SeqCst);
    laptop.keeps(VALUE).await;
    let set_at = laptop.held().await["value"]["date"].as_i64().unwrap();
    assert!(set_at >= now + 3600);
    assert_eq!(laptop.held().await["date"], set_at + 1);

    let shown = laptop.held().await["value"]["hash"].clone();
    let gone = json!({ "name": NAME, "value": laptop.in_its_place(&shown, None) });
    assert_eq!(laptop.asks("remove", gone).await.0, 200);
    let held = laptop.held().await;
    assert_eq!(held["value"], Json::Null);
    assert!(held["date"].as_i64().unwrap() > set_at + 1, "after that");

    // Set back by ten minutes, and asleep for eight hours.
    for clock in [now - 600, now + 8 * 3600] {
        control.set_now(Some(clock));
        assert_eq!(laptop.held().await["date"], Json::Null);
    }
    control.agreed();
    assert!(
        laptop.held().await["date"].is_number(),
        "it woke, and met a relay"
    );
    laptop.state.sync_control.set_now(None);

    // Since the node started: no time, and so nothing is kept.
    let fresh = Laptop::new();
    let sets = fresh.sets(&Json::Null, VALUE);
    let fresh = Laptop {
        state: web::Data::new(AppState {
            sync_control: Default::default(),
            ..std::sync::Arc::into_inner(fresh.state.into_inner()).unwrap()
        }),
        ..fresh
    };
    assert_eq!(fresh.held().await["date"], Json::Null);
    let (status, says) = fresh.asks("value/set", sets).await;
    assert_eq!((status, message(&says)), (409, NO_CHECKED_CLOCK));
    assert_eq!(fresh.looks_for(VALUE), (false, 0));
}

/// **Nothing is forgotten before it is done** (rule 5). The commit of an `rm` fails, as on a full
/// disk: the value is there as before, and the leak check looks for it as before. So it is where
/// a `set` over the value fails. The copy of the database from before an upgrade goes before the
/// commit, as at every act that takes something away. Once there is room, an `rm` goes through.
#[actix_web::test]
async fn where_the_commit_fails_nothing_is_forgotten() {
    let laptop = Laptop::new();
    laptop.keeps(VALUE).await;
    let hash = laptop.held().await["value"]["hash"].clone();
    let runs = |says: &str| laptop.state.db.lock().unwrap().execute_batch(says).unwrap();
    // A reference that is checked as the commit is made, and that nothing can meet.
    runs(
        "CREATE TABLE there (id INTEGER PRIMARY KEY);
         CREATE TABLE lacks (id INTEGER REFERENCES there (id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER fails AFTER UPDATE ON entries BEGIN INSERT INTO lacks VALUES (1); END;",
    );
    let rm = || json!({ "name": NAME, "value": laptop.in_its_place(&hash, None) });
    for (path, asked) in [("remove", rm()), ("value/set", laptop.sets(&hash, ANOTHER))] {
        std::fs::write(laptop.copy(), "what it had").unwrap();
        let (status, says) = laptop.asks(path, asked).await;
        assert_eq!(status, 500, "{path}: {says}");
        assert_eq!(laptop.reads().as_deref(), Some(VALUE), "{path}");
        assert!(laptop.looks_for(VALUE).0, "{path}");
        assert!(!laptop.copy().exists(), "{path}");
    }
    runs("DROP TRIGGER fails");
    let (status, says) = laptop.asks("remove", rm()).await;
    assert_eq!(status, 200, "{says}");
    assert!(!laptop.looks_for(VALUE).0);
}

/// **`rm` takes what the person was shown, all of it or nothing** (rule 5). A name that is both
/// a value and a reference loses both: else the reference behind the value would come up, which
/// a thief can have put there. It works with secrets off. The leak check forgets the name.
#[actix_web::test]
async fn a_name_that_is_both_loses_both_or_neither() {
    let laptop = Laptop::new();
    laptop.keeps(VALUE).await;
    laptop.points_to_a_vault();
    let held = laptop.held().await;
    assert_eq!(held["reference"]["at"]["path"], "github");
    assert_eq!(
        (&held["stands"], &held["looked_for"]),
        (&json!("opens"), &json!(true))
    );
    let (hash, another) = (held["value"]["hash"].clone(), json!("07".repeat(32)));

    let gone = |shown: &Json| json!({ "name": NAME, "value": laptop.in_its_place(shown, None) });
    let sets = json!({ "name": NAME, "value": laptop.in_its_place(&hash, Some(ANOTHER)) });
    std::fs::write(laptop.copy(), "what it had").unwrap();
    for (asked, why) in [
        // As `rm` was before there were such values, and by one who was shown no value.
        (json!({ "name": NAME }), NOT_AS_SHOWN),
        (gone(&Json::Null), NOT_AS_SHOWN),
        (gone(&another), NOT_AS_SHOWN),
        (sets, "The node did not take"),
    ] {
        let (status, says) = laptop.asks("remove", asked).await;
        assert!(
            status == 409 && message(&says).starts_with(why),
            "{status} {says}"
        );
        assert_eq!(laptop.reads().as_deref(), Some(VALUE));
        assert_eq!(laptop.held().await["reference"], held["reference"]);
        assert!(laptop.looks_for(VALUE).0 && laptop.copy().exists());
    }

    laptop.state.secrets.set(false);
    let (status, says) = laptop.asks("remove", gone(&hash)).await;
    assert_eq!(status, 200, "{says}");
    assert_eq!(says["at"]["path"], "github");
    assert_eq!(laptop.reads(), None);
    let held = laptop.held().await;
    assert_eq!(
        (&held["value"], &held["reference"]),
        (&Json::Null, &Json::Null)
    );
    assert_eq!(laptop.looks_for(VALUE), (false, 0));
    assert!(!laptop.copy().exists());
    assert_eq!(laptop.asks("remove", json!({ "name": NAME })).await.0, 404);
}

/// What `set` refuses before it asks for a value, the node says of the name: that there are 128
/// others, and that a newer version set what is there. Both hold for the call that keeps it too.
#[actix_web::test]
async fn a_name_past_the_128th_and_one_of_a_newer_version_are_said() {
    let mut s = Several::of_one_person(1);
    s.now = chrono::Utc::now().timestamp() - 600;
    sets_up(&mut s, 0, &chip(0), 0);
    let it = as_opener(&s, 0);
    let (date, mut names) = (s.now as u64, Vec::new());
    for n in 0..SECRETS_MAX {
        let name = SecretName::of(&format!("v{n}")).unwrap();
        let record = signed(&it, &chip(0), &name, date, Some("it"));
        let kept = keep(
            &s[0].conn,
            &s[0].identity,
            &entry_of(&name),
            record,
            agreed(s.now),
        );
        assert_eq!(kept.unwrap(), Kept::Yes);
        names.push(name);
    }
    let all = seen(&s[0].conn, &s.key(0)).unwrap().unwrap();
    let full = |name: &SecretName| all.is_full(name);
    assert!(full(&token()), "there are 128 others");
    assert!(!full(&names[0]), "it is one of them");
    let laptop = Laptop::of(s);
    assert_eq!(laptop.held().await["is_full"], true);
    let (status, says) = laptop
        .asks("value/set", laptop.sets(&Json::Null, VALUE))
        .await;
    assert_eq!((status, message(&says)), (409, NO_ROOM));
    assert_eq!(laptop.looks_for(VALUE), (false, 0));

    let s = Several::of_one_person(1);
    let openers = Openers::of(&s, 1);
    let later = openers.asks((0, 4), TOKEN, 95, false);
    given(&s, 0, &planted(&s, 0, 0, 1, TOKEN, Value::Other(later)));
    let laptop = Laptop::of(s);
    let held = laptop.held().await;
    assert_eq!(held["value"]["newer"], true);
    let shown = held["value"]["hash"].clone();
    for (path, asked) in [
        ("value/set", laptop.sets(&shown, VALUE)),
        (
            "remove",
            json!({ "name": NAME, "value": laptop.in_its_place(&shown, None) }),
        ),
    ] {
        let (status, says) = laptop.asks(path, asked).await;
        assert_eq!((status, message(&says)), (409, NEEDS_A_NEWER_VERSION));
    }
}

/// What `set` and `rm` go by is given to a device that is not set up too: with no opener, and
/// no word of a value. Of one that follows no phrase there is no value.
#[actix_web::test]
async fn a_device_that_is_not_set_up_is_told_how_it_stands() {
    let fresh = web::Data::new(crate::several::state_of(Machine::new(9)));
    let laptop = Laptop {
        state: fresh,
        ..Laptop::new()
    };
    let held = laptop.held().await;
    assert_eq!(held["stands"], "is_not_set_up");
    for part in ["opener", "value", "reference", "date"] {
        assert_eq!(held[part], Json::Null, "{part}");
    }
    assert_eq!(
        (&held["sync"], &held["is_full"]),
        (&json!(false), &json!(false))
    );
}
