//! What `cordelia secret setup` makes, as a node gives it what it holds and keeps what
//! comes back: all of it or nothing, and at its bounds.

use super::*;

use std::sync::Arc;

use actix_web::test as asking;
use actix_web::{App, web};
use cordelia_core::protocol::{
    SECRET_CHIP_BLOCK_MAX_BYTES, SECRET_NATIVE_VALUE_MAX_BYTES, SECRET_SETUP_BODY_MAX_BYTES,
    SECRET_SETUP_WAIT_SECS,
};
use cordelia_crypto::native_lock::NotOpened;
use cordelia_crypto::native_lock::setup::{Left, Named, NewOpener, SetUp, set_up};
use cordelia_crypto::phrase::Phrase;
use serde_json::json;

use crate::carry::Rule;
use crate::native_lock::setup::{
    AllKept, ItsBlock, NO_AGREED_TIME, holds, its_block, keep, not_kept_says, said_of,
};

const BLOCK: &[u8] = b"what a chip made of a seed";

/// The opener that a chip has just made, numbered `n`.
pub(super) fn chip(n: u8) -> NodeIdentity {
    NodeIdentity::from_seed([60 + n; 32]).unwrap()
}

/// What the command makes on device `n` of what the node holds there, with the opener `chip`.
fn made(s: &Several, n: usize, chip: &NodeIdentity, when: When) -> SetUp {
    let holds = holds(&s[n].conn, &s.key(n), when).unwrap();
    let new = NewOpener {
        device: s.key(n),
        keeper: SECRET_KEEPER_TPM,
        key: chip.public_key(),
        kem: chip.signed_kem_key().unwrap(),
    };
    let openers: Vec<Named> = holds.openers.into_iter().map(|(named, _)| named).collect();
    set_up(&s.phrase, &new, holds.date.unwrap(), &openers, holds.values).unwrap()
}

fn kept(s: &Several, n: usize, records: Vec<Named>, block: &[u8], when: When) -> AllKept {
    keep(&s[n].conn, &s[n].identity, records, block, when).unwrap()
}

fn all_kept() -> AllKept {
    AllKept::Yes { left: Vec::new() }
}

/// `cordelia secret setup` on device `n`, whose clock is `behind` seconds behind.
pub(super) fn sets_up(s: &mut Several, n: usize, chip: &NodeIdentity, behind: i64) {
    let when = agreed(s.tick() - behind);
    let records = made(s, n, chip, when).records;
    assert_eq!(kept(s, n, records, BLOCK, when), all_kept());
}

/// A value that device `n` sets by the opener `chip`, to all that are named there now.
fn set_by(s: &mut Several, n: usize, chip: &NodeIdentity, name: &str, said: &[u8]) -> Kept {
    let date = s.tick() as u64;
    let to = openers(&s[n].conn).unwrap();
    let its = to
        .iter()
        .find(|one| *one.word().opener() == chip.public_key());
    let record = Native::set(chip, its.unwrap().word(), name, date, said, &to).unwrap();
    keep_one(s, n, name, record)
}

fn keep_one(s: &Several, n: usize, name: &str, record: Vec<u8>) -> Kept {
    super::keep(&s[n].conn, &s[n].identity, name, record, agreed(s.now)).unwrap()
}

/// What `opener` reads under `name` on device `n`.
pub(super) fn opens(
    s: &Several,
    n: usize,
    name: &str,
    opener: &NodeIdentity,
) -> Result<Vec<u8>, NotOpened> {
    let held = record(&s[n].conn, name).unwrap().unwrap();
    let key = s.phrase.public_key().unwrap();
    let value = Native::read(&key, name, &held).unwrap();
    value.open(opener).map(|value| value.to_vec())
}

/// **Two laptops are set up one after the other, and each opens every value** (rule 3), though
/// the clock of the second is four minutes behind. Its words are dated a second after the
/// latest that it sees, or what it seals again would give way to the first one's seal, and
/// it would have no copy. The value keeps its date and who set it. The block is kept with the
/// key that the record has. And `setup` once more makes a new opener in the place of the old.
#[test]
fn a_second_laptop_whose_clock_is_behind_opens_every_value() {
    let mut s = Several::of_one_person(2);
    let chips = [chip(0), chip(1), chip(2)];
    assert_eq!(its_block(&s[0].conn).unwrap(), None);
    sets_up(&mut s, 0, &chips[0], 0);
    let names = ["value/z", "value/a"];
    for name in names {
        assert_eq!(
            set_by(&mut s, 0, &chips[0], name, name.as_bytes()),
            Kept::Yes
        );
    }
    let first = record(&s[0].conn, names[0]).unwrap().unwrap();
    s.meet(&[0, 1]);
    assert_eq!(opens(&s, 1, names[0], &chips[1]), Err(NotOpened::NoCopy));

    let latest = holds(&s[0].conn, &s.key(0), agreed(0))
        .unwrap()
        .date
        .unwrap();
    sets_up(&mut s, 1, &chips[1], 240);
    let after = holds(&s[1].conn, &s.key(1), agreed(0))
        .unwrap()
        .date
        .unwrap();
    assert_eq!(
        after,
        latest + 1,
        "one second after the latest word, and no more"
    );
    let kept = its_block(&s[1].conn).unwrap();
    let (key, block) = (chips[1].public_key(), BLOCK.to_vec());
    assert_eq!(kept, Some(ItsBlock { key, block }));
    s.meet(&[0, 1]);
    for n in [0, 1] {
        for name in names {
            for chip in &chips[..2] {
                assert_eq!(
                    opens(&s, n, name, chip).unwrap(),
                    name.as_bytes(),
                    "{n} {name}"
                );
            }
        }
    }
    let key = s.phrase.public_key().unwrap();
    let again = record(&s[0].conn, names[0]).unwrap().unwrap();
    let read = |record: &[u8]| {
        let value = Native::read(&key, names[0], record).unwrap();
        (value.date(), *value.set_by())
    };
    assert_eq!(read(&again), read(&first));

    sets_up(&mut s, 0, &chips[2], 0);
    assert_eq!(opens(&s, 0, names[0], &chips[0]), Err(NotOpened::NoCopy));
    assert_eq!(
        opens(&s, 0, names[0], &chips[2]).unwrap(),
        names[0].as_bytes()
    );
    assert_eq!(
        its_block(&s[0].conn).unwrap().unwrap().key,
        chips[2].public_key()
    );
}

/// **What the node gives a `setup`:** each opener that counts, whatever it asks, and none that
/// is gone or whose device was removed, also where a thief brought that one back: else each
/// value would be sealed to it again. The values in the order in which they are held, and
/// not in that of their names. The date is that which another node agreed to, or one second
/// after the latest word, and none without the first.
#[test]
fn what_a_setup_is_given_is_what_counts() {
    let mut s = Several::of_one_person(3);
    let openers = Openers::of(&s, 1);
    for n in 0..3 {
        let (name, record) = openers.record(n);
        assert_eq!(keeps(&mut s, 0, &name, record), Kept::Yes);
    }
    let asks = openers.asking_record(1, 100, 5);
    let own = openers.of_the_persons_own((1, 1), 2, 6);
    let gone = openers.of_the_persons_own((2, 1), 0, 9);
    for (name, record) in [&asks, &own, &gone] {
        assert_eq!(keeps(&mut s, 0, name, record.clone()), Kept::Yes);
    }
    for (name, date) in [("value/z", 90), ("value/a", 80)] {
        let value = openers.value(0, name, date, "it");
        assert_eq!(keeps(&mut s, 0, name, value), Kept::Yes);
    }
    let removed = openers.removed(0, "value/b", 85);
    assert_eq!(keeps(&mut s, 0, "value/b", removed), Kept::Yes);
    s.change(0, &[0, 1], &[2]);
    // A device that counts brings the opener of the removed one back: the phrase signed for it.
    let (name, record) = openers.record(2);
    let back = planted(&s, 0, 1, 9, &name, Value::Other(record));
    assert!(matches!(given(&s, 0, &back), Taken::Own { .. }));

    let holds = |agreed| holds(&s[0].conn, &s.key(0), When { now: 1, agreed }).unwrap();
    let it = holds(Some(50));
    let names: BTreeSet<&str> = it.openers.iter().map(|((name, _), _)| &name[..]).collect();
    let of = |n: usize| openers.record(n).0;
    let expected = ["opener/phrase".into(), of(0), of(1), asks.0, own.0];
    assert_eq!(names, expected.iter().map(String::as_str).collect());
    let whose: BTreeSet<[u8; 32]> = it.openers.iter().map(|(_, whose)| *whose).collect();
    assert!(whose.contains(&s.key(1)) && whose.contains(&it.follows));
    assert_eq!(it.follows, s.phrase.public_key().unwrap());
    let values: Vec<&str> = it.values.first.iter().map(|(name, _)| &name[..]).collect();
    assert_eq!(values, ["value/z", "value/a"]);
    // The word that is dated last is that of the opener that is gone.
    assert_eq!(it.date, Some(50));
    assert_eq!(holds(Some(9)).date, Some(10));
    assert_eq!(holds(Some(3)).date, Some(10));
    assert_eq!(holds(None).date, None);
}

/// What is refused for the time is said as what it is: a node that was started again since it
/// gave what it holds has no time yet, and its clock is not blamed.
#[test]
fn no_agreed_time_is_not_said_as_a_clock_that_is_behind() {
    let (date, by) = (1, [1; 32]);
    let not_yet = Kept::Not(Judged::NotYet { date, by });
    assert!(not_kept_says(not_yet, true).contains("more than a day behind"));
    assert_eq!(not_kept_says(not_yet, false), NO_AGREED_TIME);
    assert!(not_kept_says(Kept::ForAnother, false).contains("was removed"));
}

/// Everything of the lock on device `n`.
fn state(s: &Several, n: usize) -> (Vec<String>, Option<ItsBlock>) {
    (s[n].everything(), its_block(&s[n].conn).unwrap())
}

/// **A `setup` that was refused leaves the opener that worked** (the most important one):
/// whichever record was not kept and why, no record and no block is changed, though the
/// phrase's opener was written before.
#[test]
fn a_setup_that_is_refused_changes_nothing() {
    let old = chip(0);
    let start = || {
        let mut s = Several::of_one_person(3);
        sets_up(&mut s, 0, &old, 0);
        assert_eq!(set_by(&mut s, 0, &old, TOKEN, b"it"), Kept::Yes);
        s
    };
    let refused = |s: &Several, records: Vec<Named>, block: &[u8], when: When, as_: AllKept| {
        let before = state(s, 0);
        assert_eq!(kept(s, 0, records, block, when), as_);
        assert_eq!(state(s, 0), before, "{as_:?}");
        assert_eq!(before.1.unwrap().key, old.public_key());
        assert_eq!(opens(s, 0, TOKEN, &old).unwrap(), b"it");
    };
    let not = |name: &str, why| AllKept::Not {
        name: name.into(),
        why,
    };

    // The clock was set back since the phrase's last word.
    let mut s = start();
    let back = agreed(s.now - 2 * DAY);
    let records = made(&s, 0, &chip(1), back).records;
    let date = holds(&s[0].conn, &s.key(0), back).unwrap().date.unwrap();
    let by = s.phrase.public_key().unwrap();
    let why = Kept::Not(Judged::NotYet { date, by });
    refused(&s, records, BLOCK, back, not("opener/phrase", why));

    // Another `setup` ended first.
    let when = agreed(s.tick());
    let records = made(&s, 0, &chip(1), when).records;
    sets_up(&mut s, 1, &chip(2), 0);
    s.meet(&[0, 1]);
    let why = Kept::Not(Judged::NotLater);
    refused(&s, records, BLOCK, agreed(s.now), not("opener/phrase", why));

    // A device was removed, for which each value has a copy. The openers were kept by then.
    let when = agreed(s.tick());
    let records = made(&s, 0, &chip(1), when).records;
    s.change(0, &[0, 2], &[1]);
    refused(
        &s,
        records,
        BLOCK,
        agreed(s.now),
        not(TOKEN, Kept::ForAnother),
    );

    // Who has a copy of this device's key signed the phrase's record at the top of the band.
    let s = start();
    let when = agreed(s.now + 1);
    let records = made(&s, 0, &chip(1), when).records;
    let own = record(&s[0].conn, "opener/phrase").unwrap().unwrap();
    given(
        &s,
        0,
        &planted(&s, 0, 0, top_on(&s[0]), "opener/phrase", Value::Other(own)),
    );
    refused(
        &s,
        records,
        BLOCK,
        when,
        not("opener/phrase", Kept::OutOfReach),
    );

    // A seventh device came first. This one has no opener yet, and no place.
    let mut s = Several::of_one_person(1);
    let openers = Openers::of(&s, 1);
    let of_another = |s: &mut Several, n: u8| {
        let (name, record) = openers.of_the_persons_own((n, 1), 2, 5);
        assert_eq!(keeps(s, 0, &name, record), Kept::Yes);
    };
    for n in 1..=6 {
        of_another(&mut s, n);
    }
    let when = agreed(s.tick());
    let records = made(&s, 0, &chip(1), when).records;
    of_another(&mut s, 7);
    let (name, before) = (records[1].0.clone(), state(&s, 0));
    let no_room = not(&name, Kept::NoRoom);
    assert_eq!(kept(&s, 0, records, BLOCK, agreed(s.now)), no_room);
    assert_eq!(state(&s, 0), before);

    // And what no `setup` makes here: no block or one that is too long, another order, an
    // opener of another device or one that asks for a touch, anything beside the values, and
    // more of them than there can be.
    let s = start();
    let when = agreed(s.now + 1);
    let records = made(&s, 0, &chip(1), when).records;
    let long = vec![7; SECRET_CHIP_BLOCK_MAX_BYTES + 1];
    for block in [&b""[..], &long] {
        refused(&s, records.clone(), block, when, AllKept::NotOne);
    }
    let (its, openers) = (&records, Openers::of(&s, 1));
    let [phrase, opener, value] = [&its[0], &its[1], &its[2]].map(Clone::clone);
    let too_many = std::iter::repeat_n(value.clone(), SECRETS_MAX + 1);
    let too_many = [phrase.clone(), opener.clone()].into_iter().chain(too_many);
    for records in [
        vec![],
        vec![phrase.clone()],
        vec![opener.clone(), phrase.clone()],
        vec![phrase.clone(), value.clone(), opener.clone()],
        vec![phrase.clone(), openers.record(1)],
        vec![phrase.clone(), openers.asking_record(0, 100, 5)],
        vec![phrase.clone(), opener.clone(), openers.record(1)],
        too_many.collect(),
    ] {
        refused(&s, records, BLOCK, when, AllKept::NotOne);
    }
    // What nobody signed for is no opener, and no value.
    let junk = vec![phrase.clone(), opener, (TOKEN.into(), b"junk".to_vec())];
    let why = Kept::Not(Judged::DoesNotStand);
    refused(&s, junk, BLOCK, when, not(TOKEN, why));
}

/// **A thief who sets one name again and again stops no `setup`.** What came later than the
/// command read stays as it is, and is named with why, and all else is kept: a later value, one
/// of a later version, and one over which this device can write nothing. So does the removal
/// of a name.
#[test]
fn a_value_that_changed_meanwhile_is_left_and_all_else_is_kept() {
    let mut s = Several::of_one_person(2);
    let (old, new) = (chip(0), chip(1));
    sets_up(&mut s, 0, &old, 0);
    let names = ["value/a", "value/b", "value/c", "value/d", "value/e"];
    for name in names {
        assert_eq!(set_by(&mut s, 0, &old, name, name.as_bytes()), Kept::Yes);
    }
    let when = agreed(s.tick());
    let records = made(&s, 0, &new, when).records;
    assert_eq!(records.len(), 2 + names.len());

    // The thief has the opener of the device, and signs with the key of another.
    let openers = Openers::of(&s, 1);
    let (later, date) = (openers.value(1, "value/a", when.now as u64 + 9, "his"), 95);
    let of_a_later = openers.asks((1, 100), "value/b", date, false);
    let own = record(&s[0].conn, "value/c").unwrap().unwrap();
    let gone = openers.removed(1, "value/d", when.now as u64 + 9);
    for (name, by, rev, record) in [
        ("value/a", 1, 9, later.clone()),
        ("value/b", 1, 9, of_a_later.clone()),
        ("value/c", 0, top_on(&s[0]), own.clone()),
        ("value/d", 1, 9, gone.clone()),
    ] {
        given(&s, 0, &planted(&s, 0, by, rev, name, Value::Other(record)));
    }
    let not_later = Kept::Not(Judged::NotLater);
    let left = [
        ("value/a", not_later),
        ("value/b", Kept::OfALaterVersion),
        ("value/c", Kept::OutOfReach),
        ("value/d", not_later),
    ];
    let left = left.map(|(name, why)| (name.to_string(), why)).to_vec();
    assert_eq!(kept(&s, 0, records, BLOCK, when), AllKept::Yes { left });
    assert_eq!(opens(&s, 0, "value/e", &new).unwrap(), b"value/e");
    let its_key = its_block(&s[0].conn).unwrap().unwrap().key;
    assert_eq!(its_key, new.public_key());
    for (name, held) in [
        ("value/a", later),
        ("value/b", of_a_later),
        ("value/c", own),
        ("value/d", gone),
    ] {
        assert_eq!(record(&s[0].conn, name).unwrap(), Some(held), "{name}");
    }
}

/// **A thief who dates a value a whole day ahead, which the door takes, undoes no `setup`**
/// where this machine's clock is then set back by a second: that value stays as it is, and is
/// named. A clock that is a day behind is still refused, by the phrase's own record, which comes
/// first ([`a_setup_that_is_refused_changes_nothing`]).
#[test]
fn a_value_at_the_edge_of_its_day_and_a_clock_set_back_undo_no_setup() {
    let mut s = Several::of_one_person(2);
    sets_up(&mut s, 0, &chip(0), 0);
    assert_eq!(set_by(&mut s, 0, &chip(0), "value/own", b"it"), Kept::Yes);
    let (openers, now) = (Openers::of(&s, 1), s.tick());
    let date = (now + DAY) as u64;
    let his = openers.value(1, TOKEN, date, "his");
    let his = planted(&s, 0, 1, 1, TOKEN, Value::Other(his));
    assert!(matches!(given(&s, 0, &his), Taken::Own { .. }));
    for (n, back) in [(1, 1), (2, 60)] {
        let (when, new) = (agreed(now - back), chip(n));
        let records = made(&s, 0, &new, when).records;
        let by = s.key(1);
        let why = Kept::Not(Judged::NotYet { date, by });
        let left = vec![(TOKEN.to_string(), why)];
        assert_eq!(kept(&s, 0, records, BLOCK, when), AllKept::Yes { left });
        assert_eq!(opens(&s, 0, "value/own", &new).unwrap(), b"it");
    }
}

/// **A device whose places a thief filled still learns of a new opener** (rule 4): he has a
/// stolen opener and a device that counts, and plants names until the door takes no more. A new
/// opener, and the word that one is gone, ask for no place, since only the phrase makes them:
/// at the door, and in a carry by command. Else what this device sets would have no copy for
/// the laptop that was just set up, and nobody would be told.
#[test]
fn a_device_that_a_thief_filled_learns_of_a_new_opener() {
    let mut s = Several::of_one_person(3);
    sets_up(&mut s, 0, &chip(0), 0);
    s.pass(0, 1);
    let openers = Openers::of(&s, 1);
    let plants = |s: &Several, n: usize| {
        let name = format!("value/p{n:04}");
        let record = Value::Other(openers.removed(2, &name, 90));
        given(s, 0, &planted(s, 0, 2, 1, &name, record))
    };
    let mut count = 0;
    while matches!(plants(&s, count), Taken::Own { .. }) {
        count += 1;
    }
    // Beside the two openers.
    assert_eq!(count, SECRETS_HELD_MAX + SECRETS_LOCKED_MAX - 2);
    let full = Taken::Refused(NotTaken::SecretsFull);
    assert_eq!(plants(&s, count), full);

    sets_up(&mut s, 1, &chip(1), 0);
    s.pass(1, 0);
    let named = |s: &Several| -> BTreeSet<[u8; 32]> {
        let all = super::openers(&s[0].conn).unwrap();
        all.iter().map(|one| *one.word().opener()).collect()
    };
    assert!(named(&s).contains(&chip(1).public_key()));
    let (name, gone) = openers.of_the_persons_own((1, 1), 0, 9);
    let gone = planted(&s, 0, 1, 1, &name, Value::Other(gone));
    assert!(matches!(given(&s, 0, &gone), Taken::Own { .. }));
    assert_eq!(plants(&s, count), full, "a value asks for one as ever");

    let brings = |s: &Several, (name, record): (String, Vec<u8>)| {
        let version = Version {
            rev: 1,
            name,
            value: Value::Other(record),
            entries: vec![VersionEntry {
                id: [0; 32],
                author: s.key(1),
                chain: Some(Vec::new()),
            }],
        };
        let asked = (SECRETS_CHANNEL_NAME, &version, Rule::Counts(None));
        let identity = Some(&s[0].identity);
        let brought = brought(&s[0].conn, identity, asked, &[], agreed(s.now));
        brought.unwrap() == Some(Brought::Carried)
    };
    let (own, value) = (Openers::own_key(3), openers.value(1, "value/new", 95, "it"));
    assert!(brings(&s, openers.of_the_persons_own((3, 1), 2, 9)));
    assert!(named(&s).contains(&own.public_key()));
    assert!(!brings(&s, ("value/new".into(), value)));
}

/// Whom a value is sealed to is asked again once an opener has come: what was worked out for a
/// value before it does not name it. `setup` keeps its openers first, so nothing needs it
/// today. Whoever keeps records in another order must not be told that one is for another.
#[test]
fn an_opener_that_comes_after_a_value_was_asked_about_is_seen() {
    let mut s = Several::of_one_person(2);
    sets_up(&mut s, 0, &chip(0), 0);
    let when = agreed(s.tick());
    let openers = Openers::of(&s, 1);
    let (name, own) = openers.of_the_persons_own((1, 1), 2, 5);
    let key = openers.phrase.public_key();
    let to = [
        Opener::read(&key, "opener/phrase", &openers.of_the_phrase()).unwrap(),
        Opener::read(&key, &name, &own).unwrap(),
    ];
    let (writer, word) = &openers.of_a_device[1];
    let value = Native::set(writer, word, TOKEN, 91, b"it", &to).unwrap();

    let standing = Standing::to_write(&s[0].conn).unwrap();
    let secret = standing.name_secret(&s[0].conn, SECRETS_CHANNEL_NAME);
    let secret = secret.unwrap();
    let lock = Lock::of(&standing, &secret);
    let mut keeping = Keeping::over(&lock, &s[0].conn).unwrap();
    let mut keeps = |name: &str, record: &[u8]| {
        let (conn, identity) = (&s[0].conn, &s[0].identity);
        let kept = keeping.keeps(conn, identity, name, record.to_vec(), when);
        kept.unwrap()
    };
    assert_eq!(keeps(TOKEN, &value), Kept::ForAnother);
    assert_eq!(keeps(&name, &own), Kept::Yes);
    assert_eq!(keeps(TOKEN, &value), Kept::Yes);
}

/// The block goes when the device leaves its phrase, as all else that is the person's.
#[test]
fn the_block_goes_with_the_phrase() {
    let mut s = Several::of_one_person(1);
    sets_up(&mut s, 0, &chip(0), 0);
    assert!(its_block(&s[0].conn).unwrap().is_some());
    crate::adding::leave(&s[0].conn, &s[0].held(), None).unwrap();
    assert_eq!(its_block(&s[0].conn).unwrap(), None);
}

/// Ask `path` of `node`: its status, and its answer, with the bytes of each.
async fn asks(node: &web::Data<AppState>, path: &str, body: serde_json::Value) -> Answered {
    let app = App::new()
        .app_data(node.clone())
        .configure(crate::configure_device_routes);
    let app = asking::init_service(app).await;
    let body = body.to_string();
    let sent = body.len();
    let asked = asking::TestRequest::post()
        .uri(&format!("/api/v1/secrets/setup/{path}"))
        .insert_header(("content-type", "application/json"))
        .set_payload(body)
        .to_request();
    let answer = asking::call_service(&app, asked).await;
    let status = answer.status().as_u16();
    let body = asking::read_body(answer).await;
    Answered {
        status,
        says: serde_json::from_slice(&body).unwrap_or_default(),
        sent,
        came: body.len(),
    }
}

struct Answered {
    status: u16,
    says: serde_json::Value,
    sent: usize,
    came: usize,
}

pub(super) fn in_base64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn as_asked(records: &[Named], block: &[u8]) -> serde_json::Value {
    let one = |(name, record): &Named| json!({ "name": name, "record": in_base64(record) });
    let records: Vec<_> = records.iter().map(one).collect();
    json!({ "records": records, "block": in_base64(block) })
}

/// **The most that a `setup` can be fits in its one call, and is done in time** (rule 3): 128
/// values of the most bytes with 8 copies, on a device whose places of the lock and of all other
/// names a thief filled: 1,792 names. The command waits
/// `SECRET_SETUP_WAIT_SECS` for what is held, and as long for the call that keeps it. This
/// prints what each took, with `--nocapture`: `parameter-rationale.md` has the numbers.
#[actix_web::test]
async fn the_most_that_a_setup_can_be_fits_and_is_kept_in_time() {
    let mut s = Several::of_one_person(8);
    s.now = chrono::Utc::now().timestamp();
    let openers = Openers::of(&s, 1);
    for n in 0..7 {
        let (name, record) = openers.record(n);
        assert_eq!(keeps(&mut s, 0, &name, record), Kept::Yes);
    }
    let to = super::openers(&s[0].conn).unwrap();
    assert_eq!(to.len(), 8);
    let (writer, word) = &openers.of_a_device[1];
    let largest = [7; SECRET_NATIVE_VALUE_MAX_BYTES];
    let most = SECRETS_HELD_MAX + SECRETS_LOCKED_MAX;
    // Names of the most bytes, too.
    let name = |n: usize| format!("value/v{n:0>63}");
    for n in 0..most - 8 {
        let to = if n < SECRETS_MAX { &to[..] } else { &to[..1] };
        let record = Native::set(writer, word, &name(n), 90, &largest, to).unwrap();
        let entry = planted(&s, 0, 1, 1, &name(n), Value::Other(record));
        assert!(matches!(given(&s, 0, &entry), Taken::Own { .. }), "{n}");
    }
    // Device 0 is set up again, so that there are 8 copies.
    let chip = chip(0);
    let (key, phrase) = (s.key(0), Phrase::parse(crate::several::WORDS).unwrap());
    let node = web::Data::new(crate::several::state_of(s.machines.swap_remove(0)));
    node.secrets.set(true);
    node.sync_control.agreed();

    let began = std::time::Instant::now();
    let held = asks(&node, "held", json!({ "values": true })).await;
    let gave = began.elapsed();
    assert_eq!(held.status, 200, "{}", held.says);
    let named = |of: &serde_json::Value| -> Named {
        use base64::Engine;
        let record = of["record"].as_str().unwrap();
        let record = base64::engine::general_purpose::STANDARD.decode(record);
        (of["name"].as_str().unwrap().into(), record.unwrap())
    };
    let all = |part: &str| -> Vec<Named> {
        let part = held.says[part].as_array().unwrap();
        part.iter().map(named).collect()
    };
    let others: Vec<String> = serde_json::from_value(held.says["others"].clone()).unwrap();
    assert_eq!(others.len(), most - 8 - SECRETS_MAX);
    assert_eq!(held.says["count"], most - 8);
    let values = cordelia_crypto::native_lock::setup::Values {
        first: all("values"),
        others,
    };
    assert_eq!(values.first.len(), SECRETS_MAX);
    let new = NewOpener {
        device: key,
        keeper: SECRET_KEEPER_TPM,
        key: chip.public_key(),
        kem: chip.signed_kem_key().unwrap(),
    };
    let date = held.says["date"].as_u64().unwrap();
    let began = std::time::Instant::now();
    let its = set_up(&phrase, &new, date, &all("openers"), values).unwrap();
    let sealed = began.elapsed();
    assert_eq!(its.left.len(), most - 8 - SECRETS_MAX);
    assert!(its.left.iter().all(|(_, why)| *why == Left::PastTheMost));

    let block = vec![7; SECRET_CHIP_BLOCK_MAX_BYTES];
    let body = as_asked(&its.records, &block);
    let began = std::time::Instant::now();
    let done = asks(&node, "keep", body).await;
    let took = began.elapsed();
    assert_eq!((done.status, &done.says), (200, &json!({ "left": [] })));
    eprintln!(
        "held: {} bytes in {gave:?}. made in {sealed:?}. kept: {} bytes in {took:?}",
        held.came, done.sent
    );
    assert!(done.sent <= SECRET_SETUP_BODY_MAX_BYTES, "{}", done.sent);
    assert!(done.sent > SECRET_SETUP_BODY_MAX_BYTES / 100 * 99);
    let most = std::time::Duration::from_secs(SECRET_SETUP_WAIT_SECS);
    assert!(gave < most && took < most, "{gave:?} {took:?}");
    let db = node.db.lock().unwrap();
    let last = record(&db, &name(SECRETS_MAX - 1)).unwrap().unwrap();
    let last = Native::read(&phrase.public_key().unwrap(), &name(SECRETS_MAX - 1), &last);
    assert_eq!(last.unwrap().open(&chip).unwrap()[..], largest);
}

/// The one call has a bound of its own, over that of every other: a byte above it, and the
/// node reads no such body, and keeps nothing.
#[actix_web::test]
async fn a_longer_call_than_a_setup_can_be_is_refused() {
    let s = Several::of_one_person(1);
    let node = web::Data::new(crate::several::state_of(
        s.machines.into_iter().next().unwrap(),
    ));
    node.secrets.set(true);
    let long = |bytes: usize| {
        let around = json!({ "records": [], "block": "" }).to_string().len();
        json!({ "records": [], "block": "A".repeat(bytes - around) })
    };
    let at_most = asks(&node, "keep", long(SECRET_SETUP_BODY_MAX_BYTES)).await;
    assert_eq!(
        (at_most.status, at_most.sent),
        (400, SECRET_SETUP_BODY_MAX_BYTES)
    );
    let above = asks(&node, "keep", long(SECRET_SETUP_BODY_MAX_BYTES + 1)).await;
    assert_eq!(above.status, 413);
    let other = asks(&node, "held", long(SECRET_SETUP_BODY_MAX_BYTES)).await;
    assert_eq!(other.status, 413);
}

/// **The relays are read to their end first** (rule 3), and each is said by its name with
/// whether it was: one that gives no leave was not, and nor is one that is not connected. With
/// secrets off, with no phrase, and before a node agreed to the time, the node says so. Then
/// it gives what it holds, with the name of each other device.
#[actix_web::test]
async fn the_node_reads_its_relays_and_gives_what_it_then_holds() {
    let fresh = web::Data::new(crate::several::state_of(Machine::new(9)));
    for route in ["read", "held"] {
        let body = match route {
            "held" => json!({ "values": false }),
            _ => json!({}),
        };
        let off = asks(&fresh, route, body).await;
        assert_eq!(off.status, 409, "{}", off.says);
    }
    fresh.secrets.set(true);
    let none = asks(&fresh, "held", json!({ "values": false })).await;
    let says = none.says["error"]["message"].as_str().unwrap();
    assert!(none.status == 400 && says.contains("not under a recovery phrase"));
    let no_relay = asks(&fresh, "read", json!({})).await;
    assert_eq!(no_relay.says, json!({ "relays": [] }));

    let mut s = Several::of_one_person(2);
    s.now = chrono::Utc::now().timestamp();
    sets_up(&mut s, 1, &chip(1), 0);
    for name in ["value/a", "value/b"] {
        assert_eq!(set_by(&mut s, 1, &chip(1), name, b"it"), Kept::Yes);
    }
    s.meet(&[0, 1]);
    let desktop = s.key(1);
    let node = Node::of(s.machines.swap_remove(0));
    let state = web::Data::from(Arc::clone(&node.state));
    state.secrets.set(true);

    let of_one = |relay: &str, connected: bool, read: bool| json!({ "relay": relay, "connected": connected, "read": read });
    let said = |read: bool| json!({ "relays": [of_one("relay", true, read)] });
    assert_eq!(asks(&state, "read", json!({})).await.says, said(true));
    // A pass that ended early at each relay is made again.
    let short = std::sync::atomic::Ordering::SeqCst;
    node.short_passes.store(1, short);
    assert_eq!(asks(&state, "read", json!({})).await.says, said(true));
    // The second relay gives no leave, and holds nothing up for long.
    *node.slow.lock().unwrap() = Some(crate::several::Slow::NeverAnswers);
    let both = asks(&state, "read", json!({})).await.says;
    let of_both = [of_one("relay", true, true), of_one("slow", true, false)];
    assert_eq!(both["relays"], json!(of_both));
    // One that was not connected as the pass began was not read, whatever it is by now.
    let relays = ["relay", "slow", "away"].map(String::from).into_iter();
    let fetched = [("slow".to_string(), false), ("relay".to_string(), true)];
    let of_three = [&of_both[..], &[of_one("away", false, false)]].concat();
    assert_eq!(said_of(relays, &fetched), of_three);

    let no_time = asks(&state, "held", json!({ "values": true })).await;
    assert_eq!(no_time.status, 409, "{}", no_time.says);
    let held = asks(&state, "held", json!({ "values": false })).await.says;
    assert_eq!(
        (&held["count"], &held["sent_nowhere"]),
        (&json!(2), &json!(0))
    );
    assert_eq!(held["values"], serde_json::Value::Null);
    let its = held["openers"].as_array().unwrap();
    assert_eq!(its.len(), 2);
    let of_the_desktop = its.iter().find(|one| one["name"] != "opener/phrase");
    let words = cordelia_crypto::fingerprint::shown(&desktop);
    let device = of_the_desktop.unwrap()["device"].as_str().unwrap();
    assert!(device.contains(&words), "{device}");
    assert_eq!(held["device"], hex::encode(state.identity.public_key()));

    state.sync_control.agreed();
    let given = asks(&state, "held", json!({ "values": true })).await;
    assert_eq!(given.status, 200, "{}", given.says);
    assert_eq!(given.says["values"].as_array().unwrap().len(), 2);
}
