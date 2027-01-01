//! What the node says of a kept value and keeps of it where it is used (rules 1, 6, 8 and 9 of
//! the third slice): a run, the list, the yes to one that was a vault's, and a session's line.

use super::*;

use cordelia_core::secrets::DeviceWord;

use crate::native_lock::values::{Setter, accept, seen, waits};
use crate::secret_names::Done;

fn name(text: &str) -> SecretName {
    SecretName::of(text).unwrap()
}

/// The record of `value` under `name`, as device `n` makes it at `date` with its chip.
fn made(s: &Several, n: usize, name: &SecretName, date: u64, value: &str) -> Vec<u8> {
    signed(&as_opener(s, n), &chip(n as u8), name, date, Some(value))
}

/// The row of `value` under `name`, as a run gives it.
fn row_of(name: &str, value: &str) -> Json {
    let row = Row::of(&key(), value.as_bytes()).unwrap();
    let whose = crate::leaks::Whose::Secret(super::uses::name(name));
    json!(crate::secrets::RowOf::of(&whose, &row))
}

/// A run of `kept`, each with its value, and of nothing in a vault.
fn runs(kept: &[(&str, &str)]) -> Json {
    let named = kept
        .iter()
        .map(|(name, _)| json!({ "name": name, "short": false }));
    let rows = kept.iter().map(|(name, value)| row_of(name, value));
    json!({
        "names": [], "kept": named.collect::<Vec<_>>(),
        "rows": { "key": hex::encode(key().id()), "rows": rows.collect::<Vec<_>>() },
    })
}

/// How many rows `secrets_here` has, and whether any of them ran.
fn here_has(laptop: &Laptop) -> (i64, i64) {
    let db = laptop.state.db.lock().unwrap();
    let asked = "SELECT COUNT(*), COUNT(ran_at) FROM secrets_here";
    db.query_row(asked, [], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
}

/// **A kept value gives the leak check its row, and nothing else is written** (rule 5): no row of
/// what this device last ran, and nothing in its own word of what it used at a vault, which a
/// person goes by once the device is lost. Where the value went meanwhile, or the check knows
/// another key, nothing runs.
#[actix_web::test]
async fn a_run_of_a_kept_value_writes_nothing_but_its_row() {
    let laptop = Laptop::new();
    laptop.points_to_a_vault();
    let gone = json!({ "name": NAME });
    assert_eq!(laptop.asks("remove", gone).await.0, 200);
    let before = here_has(&laptop);
    laptop.keeps(VALUE).await;
    let (_, asked) = laptop
        .asks("references", json!({ "names": [NAME, "none"] }))
        .await;
    assert_eq!(
        (&asked["secrets"], &asked["stands"]),
        (&json!([null, null]), &json!("opens"))
    );
    assert!(asked["kept"][0]["record"].is_string() && asked["kept"][1].is_null());
    assert_eq!(asked["kept"][0]["waits"], Json::Null);

    // The node starts again: it does not know the value until it runs.
    {
        let db = laptop.state.db.lock().unwrap();
        laptop
            .state
            .secrets
            .leaks
            .open(&db, Some(super::key()))
            .unwrap();
    }
    assert_eq!(laptop.looks_for(VALUE), (false, 0));
    let (status, says) = laptop.asks("ran", runs(&[(NAME, VALUE)])).await;
    assert_eq!(status, 200, "{says}");
    assert_eq!(laptop.looks_for(VALUE), (true, 0));
    // What a person's `set` left, and no run.
    assert_eq!(here_has(&laptop), before);
    assert_eq!(here_has(&laptop).1, 0);
    {
        let db = laptop.state.db.lock().unwrap();
        let own = laptop.state.identity.public_key();
        let own = cordelia_crypto::bech32::encode_public_key(&own).unwrap();
        let channel = crate::secret_names::Channel::of(&db).unwrap().unwrap();
        let word = channel.under(&db, &format!("device/{own}")).unwrap();
        let word = word.and_then(|held| DeviceWord::read(held.version.value.bytes()));
        assert!(word.is_none_or(|word| word.vaults.is_empty()));
    }

    let mut no_row = runs(&[(NAME, VALUE)]);
    no_row["rows"]["rows"] = json!([]);
    assert_eq!(laptop.asks("ran", no_row).await.0, 400);
    let shown = laptop.held().await["value"]["hash"].clone();
    let gone = json!({ "name": NAME, "value": laptop.in_its_place(&shown, None) });
    assert_eq!(laptop.asks("remove", gone).await.0, 200);
    let (status, says) = laptop.asks("ran", runs(&[(NAME, VALUE)])).await;
    assert_eq!((status, message(&says)), (409, NOT_AS_SHOWN));
    assert_eq!(laptop.looks_for(VALUE), (false, 0));
}

/// **A name that was a vault's here waits for a yes once Cordelia has a value of it** (rule 4;
/// rule 8 of the other record): a thief with a stolen opener would else have each program of the
/// person's get his value. Until then no run and no session gets it. The yes is to the value that
/// was shown. A `set` on this device is one. On a device that never used the name there is
/// nothing to wait for. And it is the same the other way: where the value goes, and the name
/// comes to point to a vault, that waits.
#[actix_web::test]
async fn a_name_that_was_a_vaults_here_waits_for_a_yes() {
    let mut s = two_laptops();
    let to = Reference::of("work", "secret", "github", "token").unwrap();
    let now = s.tick();
    crate::secret_names::add(&s[0].conn, &s[0].identity, &token(), &to, None, false, now).unwrap();
    s.meet(&[0, 1]);
    assert_eq!(says(&mut s, 1, None, Some(VALUE)), Changed::Yes);
    s.meet(&[0, 1]);
    let is_waiting = |s: &Several, n: usize| waits(&s[n].conn, &token()).unwrap();
    assert!(is_waiting(&s, 0) && !is_waiting(&s, 1));
    let is_shown = shown(&s, 0).unwrap();
    for hash in [[7; 32], is_shown] {
        let came_to = accept(&s[0].conn, &token(), &hash).unwrap();
        assert_eq!(came_to == Done::Yes, hash == is_shown);
        assert_eq!(is_waiting(&s, 0), hash != is_shown);
    }
    // There is nothing more to say yes to.
    assert_eq!(
        accept(&s[0].conn, &token(), &is_shown).unwrap(),
        Done::NotAsShown
    );
    assert_eq!(says(&mut s, 1, Some(is_shown), None), Changed::Yes);
    s.meet(&[0, 1]);
    let points = crate::secret_names::of(&s[0].conn, &token())
        .unwrap()
        .unwrap();
    assert!(
        points.waits(),
        "the place behind the value does not come up by itself"
    );

    let laptop = Laptop::new();
    laptop.points_to_a_vault();
    {
        // As another device sets it.
        let db = laptop.state.db.lock().unwrap();
        let own = laptop.state.identity.public_key();
        let Here::Opens(it) = here(&db, &own).unwrap() else {
            panic!("it is not set up");
        };
        let now = chrono::Utc::now().timestamp();
        let record = signed(&it, &chip(0), &token(), now as u64, Some(VALUE));
        let when = agreed(now);
        let kept = keep(&db, &laptop.state.identity, TOKEN, record, when);
        assert_eq!(kept.unwrap(), Kept::Yes);
    }
    let (_, asked) = laptop.asks("references", json!({ "names": [NAME] })).await;
    assert_eq!(asked["kept"][0]["waits"]["at"]["path"], "github");
    let (status, _) = laptop.asks("ran", runs(&[(NAME, VALUE)])).await;
    assert_eq!(status, 409);
    let named = || async { laptop.asks("names", json!({})).await.1["names"].clone() };
    assert_eq!(named().await, json!([]));
    let to = json!({ "vault": "work", "mount": "secret", "path": "github", "field": "token" });
    let hash = asked["kept"][0]["hash"].clone();
    for (yes, status) in [
        (json!({ "name": NAME, "to": to }), 409),
        (json!({ "name": NAME }), 400),
        (json!({ "name": NAME, "value": "no hash" }), 400),
        (json!({ "name": NAME, "value": hash }), 200),
    ] {
        let (came, says) = laptop.asks("accept", yes).await;
        assert_eq!(came, status, "{says}");
    }
    assert_eq!(named().await, json!([NAME]));
    assert_eq!(laptop.asks("ran", runs(&[(NAME, VALUE)])).await.0, 200);
    // No `add` puts a place under a name that has a value. The check knows what it read.
    let to = json!({ "vault": "work", "mount": "secret", "path": "other", "field": "token" });
    let rows = json!({ "key": hex::encode(key().id()), "rows": [row_of(NAME, ANOTHER)] });
    let adds = json!({ "name": NAME, "to": to, "short": false, "rows": rows });
    let (status, says) = laptop.asks("add", adds).await;
    assert_eq!((status, message(&says)), (409, NOT_AS_SHOWN));
    assert_eq!(laptop.looks_for(ANOTHER), (true, 0));

    // A `set` here is a yes too.
    let laptop = Laptop::new();
    laptop.points_to_a_vault();
    let gone = json!({ "name": NAME });
    assert_eq!(laptop.asks("remove", gone).await.0, 200);
    laptop.keeps(VALUE).await;
    assert_eq!(laptop.held().await["value"]["waits"], Json::Null);
}

/// **A list shows the first 128 that are held, and of the others how many each device set** (rule
/// 5): a thief can plant hundreds after the person's own, and nobody reads past them. Each says
/// whether it has a copy for this device. A device that was removed is said as that: what it
/// set since is a thief's.
#[test]
fn a_list_shows_the_first_values_and_counts_the_others() {
    let mut s = two_laptops();
    let openers = Openers::of(&s, 1);
    let mut date = s.tick() as u64;
    for n in 0..3 {
        date += 1;
        let of = name(&format!("own{n}"));
        let record = made(&s, 0, &of, date, "it");
        let entry = planted(&s, 0, 0, 1, &entry_of(&of), Value::Other(record));
        given(&s, 0, &entry);
    }
    for n in 0..140 {
        // Sealed to the phrase alone.
        let of = entry_of(&name(&format!("planted{n:03}")));
        let record = Value::Other(openers.value(1, &of, 50, "his"));
        given(&s, 0, &planted(&s, 0, 1, 1, &of, record));
    }
    let listed = |s: &Several| seen(&s[0].conn, &s.key(0)).unwrap().unwrap().list();
    let (first, more) = listed(&s);
    assert_eq!(first.len(), SECRETS_MAX);
    let named: Vec<(&str, bool)> = first
        .iter()
        .map(|it| (it.name.as_str(), it.has_a_copy))
        .collect();
    assert_eq!(
        &named[..3],
        [("own0", true), ("own1", true), ("own2", true)]
    );
    assert!(
        named[3..]
            .iter()
            .all(|(name, has)| name.starts_with("planted") && !has)
    );
    let thief = s.key(1);
    assert_eq!(more, [(Setter::Another(thief), 15)]);

    // He is removed a day later. What he set goes along, 128 at most with the person's own, and
    // those go first.
    s.now += DAY;
    s.change(0, &[0], &[1]);
    let (first, more) = listed(&s);
    assert_eq!((first.len(), more.len()), (SECRETS_MAX, 0));
    let all = seen(&s[0].conn, &s.key(0)).unwrap().unwrap();
    assert_eq!(all.setter(&thief), Setter::Removed(thief));
    assert_eq!(all.setter(&s.key(0)), Setter::ThisDevice);
    assert_eq!(
        all.setter(&s.phrase.public_key().unwrap()),
        Setter::ThePhrase
    );
    for own in ["own0", "own1", "own2"] {
        assert!(first.iter().any(|it| it.name.as_str() == own), "{own}");
    }
}

/// **A session's line has the kept names after those that ran** (rule 6 of the other record), in
/// the order of the list, and none that a run here would refuse: one with no copy for this device, one of
/// a newer version, one that waits. A name that is both is there once. What no relay was sent is
/// counted for both kinds.
#[actix_web::test]
async fn a_session_starts_with_the_kept_names_that_this_device_opens() {
    let mut s = Several::of_one_person(1);
    s.now = chrono::Utc::now().timestamp() - 600;
    sets_up(&mut s, 0, &chip(0), 0);
    let (conn, own) = (&s[0].conn, &s[0].identity);
    let to = Reference::of("work", "secret", "github", "token").unwrap();
    for (at, of) in ["ran", "added", "both"].into_iter().enumerate() {
        let now = s.now - 100 + at as i64;
        crate::secret_names::add(conn, own, &name(of), &to, None, false, now).unwrap();
    }
    let ran = crate::secret_names::ran(conn, &name("ran"), &to, false, s.now).unwrap();
    assert_eq!(ran, Done::Yes);
    let openers = Openers::of(&s, 1);
    let keeps = |of: &str, record: Vec<u8>| {
        let entry = entry_of(&name(of));
        let kept = keep(conn, own, &entry, record, agreed(s.now)).unwrap();
        assert_eq!(kept, Kept::Yes, "{of}");
    };
    let now = s.now as u64;
    for (at, of) in ["old", "new", "both"].into_iter().enumerate() {
        keeps(of, made(&s, 0, &name(of), now - 50 + at as u64, "it"));
    }
    let later = openers.asks((0, 4), "value/newer", now, false);
    given(
        &s,
        0,
        &planted(&s, 0, 0, 1, "value/newer", Value::Other(later)),
    );
    let nowhere = crate::secret_names::sent_nowhere(conn, own).unwrap();
    assert_eq!(nowhere, 3 + 4, "the names, and the values");
    let laptop = Laptop::of(s);
    {
        // Set by a device that had not heard of this one's opener.
        let db = laptop.state.db.lock().unwrap();
        let record = openers.value(0, "value/none", now + 1, "no copy");
        let when = agreed(chrono::Utc::now().timestamp());
        let kept = keep(&db, &laptop.state.identity, "value/none", record, when);
        assert_eq!(kept.unwrap(), Kept::Yes);
    }
    let said = laptop.asks("names", json!({})).await.1;
    assert_eq!(
        said,
        json!({ "names": ["ran", "old", "new", "added"], "more": 0 })
    );

    let listed = laptop.asks("list", json!({})).await.1;
    let kept = listed["kept"].as_array().unwrap();
    let of = |name: &str| kept.iter().find(|it| it["name"] == name).unwrap();
    assert_eq!(kept.len(), 5);
    for (name, has_a_copy) in [
        ("old", true),
        ("new", true),
        ("none", false),
        ("newer", false),
    ] {
        assert_eq!(of(name)["has_a_copy"], has_a_copy, "{name}");
    }
    assert!(of("both")["waits"].is_object() && of("newer")["newer"] == true);
    assert_eq!(
        (&listed["stands"], &listed["more_kept"]),
        (&json!("opens"), &json!([]))
    );
}

/// **A command that has the device begin again is told which kept values go** (rule 6), since they
/// go with the phrase: the first 128 by name, and how many more. The names of a vault stay. No
/// other look says it.
#[actix_web::test]
async fn a_new_phrase_takes_the_kept_values_and_is_told_which() {
    let mut s = Several::of_one_person(1);
    s.now = chrono::Utc::now().timestamp() - 600;
    sets_up(&mut s, 0, &chip(0), 0);
    let openers = Openers::of(&s, 1);
    for n in 0..SECRETS_MAX + 2 {
        let of = entry_of(&name(&format!("v{n:03}")));
        let record = Value::Other(openers.value(0, &of, 50, "it"));
        given(&s, 0, &planted(&s, 0, 0, 1, &of, record));
    }
    let laptop = Laptop::of(s);
    laptop.points_to_a_vault();
    let looks = |body: Json| {
        let app = App::new()
            .app_data(laptop.state.clone())
            .configure(crate::configure_device_routes);
        async move {
            let app = asking::init_service(app).await;
            let asked = asking::TestRequest::post()
                .uri("/api/v1/devices/list")
                .set_json(body)
                .to_request();
            let answer: Json = asking::call_and_read_body_json(&app, asked).await;
            answer
        }
    };
    let seen = looks(json!({ "sent_to_no_relay": true })).await;
    let names = seen["secrets_go"]["names"].as_array().unwrap();
    assert_eq!(names.len(), SECRETS_MAX);
    assert_eq!(seen["secrets_go"]["more"], 2);
    assert!(looks(json!({})).await.get("secrets_go").is_none());

    let db = laptop.state.db.lock().unwrap();
    let now = chrono::Utc::now().timestamp();
    assert!(crate::leaving::forget(&db, &laptop.state.identity, false, now).unwrap());
    let apart = cordelia_storage::secrets::apart(&db).unwrap();
    let apart: Vec<&str> = apart.iter().map(|one| one.name.as_str()).collect();
    assert_eq!(apart, [NAME], "what points to a vault stays");
    let own = laptop.state.identity.public_key();
    assert!(seen_names(&db, &own).is_empty());
}

/// **The row of a vault's value leaves the disk at the yes** (rule 5), where the person moved that
/// very value to Cordelia on another device: from then on a copy of this disk says nothing of it.
/// The check goes on looking for it. What is refused changes nothing.
#[actix_web::test]
async fn a_vaults_row_leaves_the_disk_at_the_yes() {
    let laptop = Laptop::new();
    laptop.points_to_a_vault();
    laptop.knows_of_a_vault(VALUE);
    std::fs::write(laptop.copy(), "what it had").unwrap();
    {
        let db = laptop.state.db.lock().unwrap();
        let own = laptop.state.identity.public_key();
        let Here::Opens(it) = here(&db, &own).unwrap() else {
            panic!("it is set up");
        };
        let now = chrono::Utc::now().timestamp();
        let record = signed(&it, &chip(0), &token(), now as u64, Some(VALUE));
        let kept = keep(&db, &laptop.state.identity, TOKEN, record, agreed(now));
        assert_eq!(kept.unwrap(), Kept::Yes);
    }
    let hash = laptop.held().await["value"]["hash"].clone();
    let yes = |hash: Json| json!({ "name": NAME, "value": hash });
    let (status, _) = laptop.asks("accept", yes(json!("07".repeat(32)))).await;
    assert_eq!(status, 409);
    assert_eq!(laptop.looks_for(VALUE), (true, 1));
    assert!(laptop.copy().exists());
    assert_eq!(laptop.asks("accept", yes(hash)).await.0, 200);
    assert_eq!(laptop.looks_for(VALUE), (true, 0));
    assert!(!laptop.copy().exists(), "it has the row too");
}

fn seen_names(db: &Connection, own: &[u8; 32]) -> Vec<SecretName> {
    crate::native_lock::values::names(db, own).unwrap()
}

/// What each question of the commands costs on a device that a thief filled: 1,792 names, of which
/// all but the openers are values of the most bytes, the first 128 with a copy for each of the 8
/// openers. The node's lock is held for nearly all of it. `parameter-rationale.md` has the numbers.
#[actix_web::test]
#[ignore = "a measure, run by hand in release"]
async fn how_long_the_node_takes_where_a_thief_filled_the_device() {
    use cordelia_core::protocol::{SECRET_NATIVE_VALUE_MAX_BYTES, SECRETS_HELD_MAX};
    let mut s = Several::of_one_person(8);
    s.now = chrono::Utc::now().timestamp() - 600;
    let openers = Openers::of(&s, 1);
    for n in 0..7 {
        let (name, record) = openers.record(n);
        assert_eq!(super::super::keeps(&mut s, 0, &name, record), Kept::Yes);
    }
    let to = super::super::openers(&s[0].conn).unwrap();
    let (writer, word) = &openers.of_a_device[1];
    let most = SECRETS_HELD_MAX + SECRETS_LOCKED_MAX;
    let name = |n: usize| format!("v{n:0>63}");
    for n in 0..most - 8 {
        let to = if n < SECRETS_MAX { &to[..] } else { &to[..1] };
        let entry = format!("value/{}", name(n));
        let value = [7; SECRET_NATIVE_VALUE_MAX_BYTES];
        let record = Native::set(writer, word, &entry, 90, &value, to).unwrap();
        let entry = planted(&s, 0, 1, 1, &entry, Value::Other(record));
        assert!(matches!(given(&s, 0, &entry), Taken::Own { .. }), "{n}");
    }
    let laptop = Laptop::of(s);
    let (one, kept) = (name(most - 9), name(0));
    for (route, body) in [
        ("value/held", json!({ "name": kept })),
        ("list", json!({})),
        ("references", json!({ "names": [kept] })),
        ("references", json!({ "names": ["none"] })),
        ("names", json!({})),
        ("value/held", json!({ "name": one })),
    ] {
        let mut took: Vec<std::time::Duration> = Vec::new();
        for _ in 0..5 {
            let began = std::time::Instant::now();
            let (status, says) = laptop.asks(route, body.clone()).await;
            assert_eq!(status, 200, "{says}");
            took.push(began.elapsed());
        }
        took.sort();
        eprintln!(
            "{route} {}: {:?} to {:?}",
            body.to_string().len(),
            took[0],
            took[4]
        );
    }
}
