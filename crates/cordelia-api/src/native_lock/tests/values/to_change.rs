//! What is to be changed after a device that could open the secrets is removed (rule 6).

use super::*;

use crate::native_lock::to_change::{ToChange, devices, done, list, removed, taken};
use crate::native_lock::{GoneOpener, Takes};
use crate::person::would_take;

fn name(text: &str) -> SecretName {
    SecretName::of(text).unwrap()
}

fn said(s: &Several, n: usize) -> Option<ToChange> {
    list(&s[n].conn, &s.key(n)).unwrap()
}

/// The names of `all`, those with no value here with a `-` before them, and then those that a
/// removed device removed.
fn names_of(all: &ToChange) -> (Vec<String>, Vec<String>) {
    let names = all.names.iter().map(|(name, is_here)| match is_here {
        true => name.to_string(),
        false => format!("-{name}"),
    });
    let removed = all.removed_there.iter().map(|name| name.to_string());
    (names.collect(), removed.collect())
}

/// A desktop (0), a tablet (1), a laptop (2) and a phone (3), each with its opener's record on the
/// desktop, but for those of `but`.
fn four(but: &[usize]) -> (Several, Openers) {
    let mut s = Several::of_one_person(4);
    let openers = Openers::of(&s, 1);
    for n in (0..4).filter(|n| !but.contains(n)) {
        let (name, record) = openers.record(n);
        assert_eq!(keeps(&mut s, 0, &name, record), Kept::Yes);
    }
    (s, openers)
}

/// `by` sets `of` at `date`, or removes it, and the desktop has it.
fn sets(s: &Several, openers: &Openers, (by, rev): (usize, u64), of: &str, date: u64, is: bool) {
    let entry = format!("value/{of}");
    let record = match is {
        true => openers.value(by, &entry, date, "it"),
        false => openers.removed(by, &entry, date),
    };
    let came = given(s, 0, &planted(s, 0, by, rev, &entry, Value::Other(record)));
    assert!(matches!(came, Taken::Own { .. }), "{of}: {came:?}");
}

/// **Whoever has the laptop can have read each value,** so each is on the list, whoever set it:
/// also one that the cut took, and apart from them each name that the laptop removed. What another
/// device removed is not there. A value leaves the list once a device that is left sets it, and no
/// other way: not by the laptop's own word, dated ahead. The list stands until the person says yes
/// to what they were shown.
#[test]
fn what_a_removed_device_could_open_is_to_be_changed() {
    let (mut s, openers) = four(&[]);
    let at = s.now as u64;
    sets(&s, &openers, (0, 1), "by-the-desktop", at, true);
    sets(&s, &openers, (1, 1), "by-the-tablet", at, true);
    sets(&s, &openers, (2, 1), "by-the-laptop", at, true);
    sets(&s, &openers, (1, 2), "gone-by-the-tablet", at, false);
    sets(&s, &openers, (2, 2), "gone-by-the-laptop", at, false);
    sets(&s, &openers, (2, 3), "ahead", at + 80_000, true);
    sets(&s, &openers, (1, 3), "over", at, true);
    sets(&s, &openers, (2, 4), "over", at + 80_000, true);
    s.now += 3_600;
    sets(&s, &openers, (2, 5), "late", at + 3_600, true);
    assert_eq!(said(&s, 0), None);
    s.change(0, &[0, 1, 3], &[2]);

    let first = said(&s, 0).unwrap();
    assert_eq!(first.devices, [(s.key(2), first.since)]);
    assert_eq!(devices(&s[0].conn).unwrap(), first.devices);
    let every = [
        "-late",
        "ahead",
        "by-the-desktop",
        "by-the-laptop",
        "by-the-tablet",
        "over",
    ];
    let is = |names: &[&str]| {
        let names: Vec<String> = names.iter().map(ToString::to_string).collect();
        (names, vec!["gone-by-the-laptop".to_string()])
    };
    let sorted = |all: &ToChange| {
        let (mut names, removed) = names_of(all);
        names.sort();
        (names, removed)
    };
    assert_eq!(sorted(&first), is(&every));

    // The tablet and the desktop set some again, and the desktop removes one.
    let after = first.since as u64 + 1;
    for (by, of) in [(0, "by-the-desktop"), (1, "by-the-laptop"), (1, "late")] {
        let entry = format!("value/{of}");
        let record = openers.value(by, &entry, after, "new");
        assert_eq!(keeps(&mut s, 0, &entry, record), Kept::Yes, "{of}");
    }
    let entry = "value/by-the-tablet";
    let record = openers.removed(0, entry, after);
    assert_eq!(keeps(&mut s, 0, entry, record), Kept::Yes);
    let then = said(&s, 0).unwrap();
    assert_eq!(sorted(&then), is(&["ahead", "over"]));

    assert!(!done(&s[0].conn, first.since - 1).unwrap());
    assert_eq!(said(&s, 0), Some(then));
    assert!(done(&s[0].conn, first.since).unwrap());
    assert_eq!(said(&s, 0), None);
    assert!(devices(&s[0].conn).unwrap().is_empty());
}

/// **A tablet that had not heard of the removal seals a new value to the laptop too.** So that one
/// is to be changed, though it was set after the removal.
#[test]
fn a_value_that_was_sealed_to_the_removed_device_since_is_to_be_changed() {
    let (mut s, openers) = four(&[]);
    s.change(0, &[0, 1, 3], &[2]);
    let since = said(&s, 0).unwrap().since as u64;
    let key = openers.phrase.public_key();
    let (of_the_laptop, record) = openers.record(2);
    let laptop = Opener::read(&key, &of_the_laptop, &record).unwrap();
    let phrase = Opener::read(&key, "opener/phrase", &openers.of_the_phrase()).unwrap();
    let (tablet, word) = &openers.of_a_device[1];
    for (of, to) in [
        ("both", vec![phrase.clone(), laptop]),
        ("one", vec![phrase]),
    ] {
        let entry = format!("value/{of}");
        let record = Native::set(tablet, word, &entry, since + 5, b"it", &to).unwrap();
        let came = given(&s, 0, &planted(&s, 0, 1, 9, &entry, Value::Other(record)));
        assert!(matches!(came, Taken::Own { .. }), "{of}: {came:?}");
    }
    assert_eq!(names_of(&said(&s, 0).unwrap()).0, ["both"]);
}

/// **No other change reminds:** the removal of a device that could open nothing, a renewal, and a
/// removal that another device made. A later removal of an opener counts from its own time, and
/// names both devices. Where the device leaves its phrase, nothing is left of it.
#[test]
fn only_the_removal_of_an_opener_reminds_and_only_where_it_was_made() {
    let (s, openers) = four(&[2]);
    sets(&s, &openers, (0, 1), "github-token", s.now as u64, true);
    let mut s = s;
    s.change(0, &[0, 1, 2, 3], &[]);
    s.change(0, &[0, 1, 3], &[2]);
    assert_eq!(said(&s, 0), None);

    let (mut s, openers) = four(&[]);
    sets(&s, &openers, (0, 1), "github-token", s.now as u64, true);
    let change = s.change(0, &[0, 1, 3], &[2]);
    given(&s, 1, &change);
    assert_eq!(said(&s, 1), None);
    let first = said(&s, 0).unwrap().since;
    let record = openers.value(0, TOKEN, first as u64 + 1, "new");
    assert_eq!(keeps(&mut s, 0, TOKEN, record), Kept::Yes);
    // Also by a clock that was set back: the yes is to the list of one removal.
    s.now = first - 100;
    s.change(0, &[0, 3], &[1]);
    let both = said(&s, 0).unwrap();
    assert!(both.since > first, "{both:?}");
    let mut devices: Vec<[u8; 32]> = both.devices.iter().map(|(key, _)| *key).collect();
    let mut is = vec![s.key(1), s.key(2)];
    devices.sort();
    is.sort();
    assert_eq!(devices, is);
    // The tablet could open what was set between the two.
    assert!(both.names.contains_key(&name("github-token")), "{both:?}");

    let held = s[0].held();
    crate::adding::leave(&s[0].conn, &held, None).unwrap();
    assert_eq!(
        cordelia_storage::meta::get(&s[0].conn, "secrets.to_change").unwrap(),
        None
    );
}

/// **No number of names that a thief removes hides one of yours.** At a change only the last 128
/// removed names go along. He removes one of yours, and then 140 that he invented.
#[test]
fn a_thief_hides_no_name_behind_others_that_he_removes() {
    let (mut s, openers) = four(&[]);
    let at = s.now as u64;
    sets(&s, &openers, (0, 1), "mine", at, true);
    sets(&s, &openers, (2, 1), "mine", at + 1, false);
    for n in 0..140 {
        let of = format!("invented-{n}");
        sets(&s, &openers, (2, 1), &of, at + 2 + n, false);
    }
    s.now += 3_600;
    s.change(0, &[0, 1, 3], &[2]);
    let (names, removed) = names_of(&said(&s, 0).unwrap());
    assert!(names.is_empty(), "{names:?}");
    assert_eq!(removed.len(), 141);
    assert!(removed.contains(&"mine".to_string()));
}

/// **A device that was removed long ago is not said again,** though another one that still counts
/// sends its opener's record once more. Nor is a name that the old one had removed said to be
/// removed on the one that goes now.
#[test]
fn a_device_that_was_removed_long_ago_is_not_said_again() {
    let (mut s, openers) = four(&[]);
    sets(&s, &openers, (2, 1), "old", s.now as u64, false);
    s.now += 3_600;
    s.change(0, &[0, 1, 3], &[2]);
    let first = said(&s, 0).unwrap();
    assert_eq!(names_of(&first).1, ["old"]);
    assert!(done(&s[0].conn, first.since).unwrap());

    let (name, record) = openers.record(2);
    given(&s, 0, &planted(&s, 0, 1, 90, &name, Value::Other(record)));
    s.now += 3_600;
    s.change(0, &[0, 3], &[1]);
    let then = said(&s, 0).unwrap();
    assert_eq!(then.devices, [(s.key(1), then.since)]);
    assert_eq!(names_of(&then), (Vec::new(), Vec::new()));
}

/// **What is done stays done, whoever goes later.** The tablet set the value again, and then the
/// phone removes the tablet.
#[test]
fn what_is_done_stays_done_whoever_goes_later() {
    let (mut s, openers) = four(&[]);
    sets(&s, &openers, (0, 1), "github-token", s.now as u64, true);
    let change = s.change(0, &[0, 1, 3], &[2]);
    given(&s, 3, &change);
    let since = said(&s, 0).unwrap().since;
    assert_eq!(names_of(&said(&s, 0).unwrap()).0, ["github-token"]);
    sets(
        &s,
        &openers,
        (1, 90),
        "github-token",
        since as u64 + 1,
        true,
    );
    assert!(said(&s, 0).unwrap().names.is_empty());
    s.now += 3_600;
    let change = s.change(3, &[0, 3], &[1]);
    given(&s, 0, &change);
    assert!(said(&s, 0).unwrap().names.is_empty());
    assert_eq!(said(&s, 0).unwrap().devices.len(), 1);
}

/// An opener goes where the change does not list its device, also where it does not say that it is
/// removed.
#[test]
fn an_opener_whose_device_is_in_neither_list_goes() {
    let (s, _) = four(&[]);
    let stay = s.listed(&[0, 1, 3]);
    let kem = crate::several::kem_keys_of(stay.iter().map(|device| device.key));
    let on = s[0].held().statement;
    let made = crate::change::prepare_change(&on, &s.key(0), stay, &[s.key(2)], &kem).unwrap();
    let mut statement = cordelia_crypto::statement::Statement::from_bytes(made.bytes()).unwrap();
    statement.removed.clear();
    let takes = would_take(&s[0].conn, &s[0].identity, &statement, s.now).unwrap();
    let gone: Vec<[u8; 32]> = takes.openers.iter().map(|one| one.device).collect();
    assert_eq!(gone, [s.key(2)]);
}

/// What a later change takes, of any device's, is added to a list that is open, and to none that
/// is not.
#[test]
fn what_a_later_change_takes_is_added_to_an_open_list() {
    let (s, _) = four(&[]);
    let conn = &s[0].conn;
    let takes = Takes {
        past: vec![(name("no-place"), s.key(0))],
        ..Takes::default()
    };
    taken(conn, &takes, false).unwrap();
    assert_eq!(said(&s, 0), None);
    let opener = GoneOpener {
        device: s.key(2),
        key: None,
    };
    removed(conn, &[opener], 1_000).unwrap();
    taken(conn, &takes, false).unwrap();
    assert_eq!(names_of(&said(&s, 0).unwrap()).0, ["-no-place"]);
}

/// **Where the secrets could not come along, the person is reminded all the same.** The removal
/// is applied, and what the laptop could open is read from the channel that is left.
#[test]
fn a_fault_in_the_carry_reminds_all_the_same() {
    let (mut s, openers) = four(&[]);
    sets(&s, &openers, (0, 1), "github-token", s.now as u64, true);
    let left = cordelia_crypto::derive::channel_id(&s[0].own(SECRETS_CHANNEL_NAME)).unwrap();
    let refuses = format!(
        "CREATE TEMP TRIGGER refused BEFORE DELETE ON entries WHEN OLD.channel_id = X'{}'
         BEGIN SELECT RAISE(ABORT, 'a fault in the channel of secrets'); END",
        hex::encode(left),
    );
    s[0].conn.execute_batch(&refuses).unwrap();
    let (_, made) = s.changes(0, &[0, 1, 3], &[2]);
    assert_eq!(made.secrets, None);
    let all = said(&s, 0).unwrap();
    assert_eq!(all.devices, [(s.key(2), all.since)]);
}
