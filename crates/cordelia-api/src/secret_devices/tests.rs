//! What a removal asks at a vault, on several devices (decision 2026-12-22
//! (secrets), rule 9).

use super::*;

use cordelia_core::protocol::SECRETS_CHANNEL_NAME;
use cordelia_crypto::derive;

use crate::several::{Machine, Several, entry_by};

const DAY: i64 = 24 * 60 * 60;

fn vault(text: &str) -> VaultName {
    VaultName::of(text).unwrap()
}

fn name(text: &str) -> SecretName {
    SecretName::of(text).unwrap()
}

fn at(vault: &str, path: &str) -> Reference {
    Reference::of(vault, "secret", path, "token").unwrap()
}

/// Device `n` logs in at `to`, for a year.
fn logs_in(s: &mut Several, n: usize, to: &str, accessor: &str) {
    let now = s.tick();
    let on = &s[n];
    logged_in(&on.conn, &vault(to), accessor, now + 365 * DAY, now).unwrap();
    says_its_word(&on.conn, &on.identity, now).unwrap();
}

/// Set `text` on device `n` to `path` in `to`, over what is there.
fn sets(s: &mut Several, n: usize, text: &str, to: &str, path: &str) {
    let now = s.tick();
    let on = &s[n];
    let over = secret_names::references(&on.conn)
        .unwrap()
        .remove(&name(text));
    let (to, over) = (at(to, path), over.as_ref());
    let done = secret_names::add(&on.conn, &on.identity, &name(text), &to, over, false, now);
    assert_eq!(done.unwrap(), Done::Yes, "{text}");
}

/// `text` runs on device `n`.
fn runs(s: &mut Several, n: usize, text: &str) {
    let now = s.tick();
    let on = &s[n];
    let to = secret_names::references(&on.conn).unwrap()[&name(text)].clone();
    let ran = secret_names::ran(&on.conn, &name(text), &to, false, now).unwrap();
    assert_eq!(ran, Done::Yes, "{text}");
    says_its_word(&on.conn, &on.identity, now).unwrap();
}

/// What `on` has to do, as text: each vault with its removed devices, the
/// logins to end, and the names of each part.
fn asked(s: &Several, n: usize) -> Vec<String> {
    let of = |names: Vec<&SecretName>| {
        let names: Vec<&str> = names.into_iter().map(SecretName::as_str).collect();
        names.join(" ")
    };
    let every = everything_to_do(&s[n].conn, s.now).unwrap();
    every
        .iter()
        .map(|one| {
            let number = |key: &[u8; 32]| (0..s.machines.len()).find(|n| s.key(*n) == *key);
            let devices: Vec<usize> = one.devices.iter().filter_map(number).collect();
            let logins: Vec<&str> = one.logins.iter().map(|one| one.accessor.as_str()).collect();
            format!(
                "{} of {devices:?}: end {}, ran {}, others {}, check {}, not copied {}",
                one.vault,
                logins.join(" "),
                of(one.ran.iter().map(|(name, _)| name).collect()),
                of(one.others.iter().map(|(name, _)| name).collect()),
                of(one.check.iter().map(|(name, _)| name).collect()),
                of(one.not_copied.iter().map(|(name, _)| name).collect()),
            )
        })
        .collect()
}

/// Whether anything is to be done on `on`: what each status asks.
fn is_asked(on: &Machine) -> bool {
    !to_do(&on.conn).unwrap().is_empty()
}

fn marks(s: &mut Several, n: usize, to: &str, of: &[usize]) -> Done {
    let now = s.tick();
    let of: Vec<[u8; 32]> = of.iter().map(|n| s.key(*n)).collect();
    let on = &s[n];
    done(&on.conn, &on.identity, &vault(to), &of, now).unwrap()
}

/// Device `by` writes `value` in the channel, under `called`, as a program of
/// its own would, and every other of `to` takes it.
fn writes_by_hand(s: &mut Several, by: usize, to: &[usize], rev: u64, called: &str, value: Value) {
    let channel = s[by].own(SECRETS_CHANNEL_NAME);
    let entry = entry_by(&s[by].identity, &channel, rev, called, value, &[]);
    for n in to {
        let now = s.tick();
        crate::take::take(&s[*n].conn, &s[*n].identity, &entry, now).unwrap();
    }
}

/// **A person who never used secrets sees nothing, and nor does one who removes
/// a device that had none.** No device writes a word before it has something to
/// say, and nothing is kept of it.
#[test]
fn a_device_that_used_nothing_says_nothing_and_leaves_nothing_to_do() {
    let mut s = Several::of_one_person(3);
    s.now += DAY;
    let words = |on: &Machine| {
        let of = derive::channel_id(&on.own(SECRETS_CHANNEL_NAME)).unwrap();
        entries::channel_entries_after(&on.conn, &of, 0, 100)
            .unwrap()
            .len()
    };
    s.change(0, &[0, 1, 2], &[]);
    s.meet(&[0, 1, 2]);
    for n in 0..3 {
        assert_eq!(words(&s[n]), 0);
        assert!(kept::all(&s[n].conn).unwrap().is_empty());
    }
    // One of them uses a vault. Another one is removed.
    logs_in(&mut s, 0, "work", "A1");
    sets(&mut s, 0, "github", "work", "a");
    s.meet(&[0, 1, 2]);
    s.now += DAY;
    s.change(0, &[0, 1], &[2]);
    s.meet(&[0, 1]);
    assert!(!is_asked(&s[0]) && !is_asked(&s[1]));
}

/// **A removal asks for everything that the device used, on every device that
/// is left** (S4): each login that any of them saw, each name that ran on it,
/// each other name in that vault, and each name that it set last. Of a vault
/// that it did not use it asks nothing. It asks for as long as nobody says that
/// it is done, also after another change of devices.
#[test]
fn a_removal_asks_for_what_the_device_used_on_every_device_that_is_left() {
    let mut s = Several::of_one_person(4);
    logs_in(&mut s, 0, "work", "Desktop1");
    for (one, to) in [("github", "work"), ("db", "work"), ("blog", "home")] {
        sets(&mut s, 0, one, to, "a");
    }
    logs_in(&mut s, 2, "work", "Laptop1");
    s.meet(&[0, 1, 2, 3]);
    logs_in(&mut s, 2, "work", "Laptop2");
    runs(&mut s, 2, "github");
    // It sets one anew, long before it is removed.
    sets(&mut s, 2, "api", "work", "b");
    s.meet(&[0, 1, 2, 3]);
    assert!(!is_asked(&s[0]), "nothing is removed yet");
    s.now += DAY;
    // And two just before: the cut takes both back.
    sets(&mut s, 2, "planted", "work", "c");
    sets(&mut s, 2, "db", "work", "elsewhere");
    s.meet(&[0, 1, 2, 3]);

    let entry = s.change(0, &[0, 1, 3], &[2]);
    let is = "work of [2]: end Laptop1 Laptop2, ran github, others api db, check api, not copied ";
    assert_eq!(asked(&s, 0), [is]);
    // The others hear of the change by itself, before they meet the maker.
    for n in [1, 3] {
        let now = s.tick();
        crate::person::shown(&s[n].conn, &s[n].identity, &entry, now).unwrap();
        assert_eq!(asked(&s, n), [is], "{n}");
    }
    s.meet(&[0, 1, 3]);
    s.now += 100 * DAY;
    s.change(1, &[0, 1, 3], &[]);
    s.meet(&[0, 1, 3]);
    for n in [0, 1, 3] {
        assert_eq!(asked(&s, n), [is], "{n}");
    }

    // A name that somebody set again needs no look any more, and one that is
    // gone has no place: its value was on that device all the same.
    sets(&mut s, 0, "api", "work", "d");
    let now = s.tick();
    secret_names::remove(&s[0].conn, &s[0].identity, &name("github"), now).unwrap();
    s.meet(&[0, 1, 3]);
    let every = everything_to_do(&s[3].conn, s.now).unwrap();
    assert_eq!(every[0].ran, [(name("github"), None)]);
    assert!(every[0].check.is_empty());
    // A login that has ended by itself is not to be ended.
    let later = everything_to_do(&s[3].conn, s.now + 400 * DAY).unwrap();
    assert!(later[0].logins.is_empty() && !later[0].others.is_empty());

    // One yes ends it on all of them.
    assert_eq!(marks(&mut s, 3, "work", &[2]), Done::Yes);
    assert!(!is_asked(&s[3]) && is_asked(&s[0]));
    s.meet(&[0, 1, 3]);
    assert!(!is_asked(&s[0]) && !is_asked(&s[1]));
    s.change(0, &[0, 1, 3], &[]);
    s.meet(&[0, 1, 3]);
    assert!([0, 1, 3].iter().all(|n| !is_asked(&s[*n])));
}

/// **A thief hides nothing that another device saw, and puts nothing into
/// another's list** (S4). It writes its word again with less, deletes it, or
/// writes what is none. It writes one under the key of another device, which is
/// not its word. And what it writes of itself is in the sets of rule 1, or is
/// refused whole.
#[test]
fn a_thief_hides_nothing_that_another_device_saw() {
    let mut s = Several::of_one_person(3);
    logs_in(&mut s, 0, "work", "Desktop1");
    sets(&mut s, 0, "github", "work", "a");
    logs_in(&mut s, 2, "work", "Laptop1");
    s.meet(&[0, 1, 2]);
    runs(&mut s, 2, "github");
    s.meet(&[0, 1, 2]);
    let is = asked_of(&s[1], &s.key(2));
    assert_eq!(is.len(), 2);

    let (thief, other) = (word_name(&s.key(2)).unwrap(), word_name(&s.key(0)).unwrap());
    let word = |text: &str| Value::Other([b"\x01", text.as_bytes()].concat());
    let evil = "vault work\nlogin a;curl 9\n";
    let tries = [
        (thief.as_str(), word("")),
        (&thief, Value::Delete),
        (&thief, word(evil)),
        (&thief, Value::Text("vault work\n".into())),
        // Of a device that it is not.
        (&other, word("vault work\nlogin Mine 99999999999\n")),
        (&other, word("vault evil\nran planted\n")),
    ];
    for (n, (called, value)) in tries.into_iter().enumerate() {
        writes_by_hand(&mut s, 2, &[0, 1], 100 + n as u64, called, value);
    }
    assert_eq!(asked_of(&s[1], &s.key(2)), is);
    assert_eq!(asked_of(&s[1], &s.key(0)).len(), 1, "its own word alone");
    // The device whose name it wrote under says its own word all the same.
    logs_in(&mut s, 0, "work", "Desktop2");
    s.meet(&[0, 1]);
    assert_eq!(asked_of(&s[1], &s.key(0)).len(), 2);
    // More of its own it can add: that is a login or a name of its own.
    writes_by_hand(
        &mut s,
        2,
        &[0, 1],
        200,
        &thief,
        word("vault else\nlogin More 99999999999\n"),
    );
    assert_eq!(asked_of(&s[1], &s.key(2)).len(), 3);

    s.now += DAY;
    s.change(0, &[0, 1], &[2]);
    s.meet(&[0, 1]);
    assert_eq!(
        asked(&s, 1),
        [
            "else of [2]: end More, ran , others , check , not copied ",
            "work of [2]: end Laptop1, ran github, others , check , not copied ",
        ]
    );
}

/// What `on` keeps of the device whose key is `key`.
fn asked_of(on: &Machine, key: &[u8; 32]) -> Vec<kept::Kept> {
    let all = kept::all(&on.conn).unwrap().into_iter();
    all.filter(|one| one.device == Some(*key)).collect()
}

/// A login that two devices have is said to be the other's too, by either: the
/// person who ends it has to log in again there.
#[test]
fn a_login_that_another_device_has_too_is_said_so() {
    let mut s = Several::of_one_person(4);
    logs_in(&mut s, 0, "work", "Shared");
    logs_in(&mut s, 1, "work", "Shared");
    logs_in(&mut s, 2, "work", "Shared");
    logs_in(&mut s, 2, "work", "Alone");
    logs_in(&mut s, 3, "work", "Shared");
    s.meet(&[0, 1, 2, 3]);
    s.now += DAY;
    s.change(0, &[0, 1], &[2, 3]);
    let to_end = |s: &Several, n: usize| {
        let every = everything_to_do(&s[n].conn, s.now).unwrap();
        assert_eq!(every.len(), 1);
        assert_eq!(every[0].devices.len(), 2);
        every[0].logins.clone()
    };
    let login = |accessor: &str, also: &[Option<[u8; 32]>]| ToEnd {
        accessor: accessor.into(),
        also: also.to_vec(),
    };
    let one = s.key(1);
    assert_eq!(
        to_end(&s, 0),
        [login("Alone", &[]), login("Shared", &[None, Some(one)])]
    );
}

/// **A mark counts from the removal on, and from a device that counts** (S4).
/// The device that is removed cannot mark its own removal as done before it, nor
/// after. Two devices can mark at once. What a device that is removed later
/// marked in its last minutes is cut, and the list is back.
#[test]
fn no_device_marks_its_own_removal_as_done() {
    let mut s = Several::of_one_person(4);
    logs_in(&mut s, 2, "work", "Laptop1");
    logs_in(&mut s, 3, "work", "Phone1");
    s.meet(&[0, 1, 2, 3]);
    let own = mark_name(&s.key(2), &vault("work")).unwrap();
    let a_mark = || Value::Other(vec![SECRET_FORM_DEVICE]);
    writes_by_hand(&mut s, 2, &[0, 1, 3], 50, &own, a_mark());
    // Long before: the cut leaves it alone. And a renewal between, at which each
    // device signs what goes along: that does not.
    s.now += DAY;
    s.change(0, &[0, 1, 2, 3], &[]);
    s.meet(&[0, 1, 2, 3]);
    s.now += DAY;
    let before = s[2].own(SECRETS_CHANNEL_NAME);
    s.change(0, &[0, 1, 3], &[2]);
    s.meet(&[0, 1, 3]);
    let is = "work of [2]: end Laptop1, ran , others , check , not copied ";
    for n in [0, 1, 3] {
        assert_eq!(asked(&s, n), [is], "{n}");
    }
    // Nor after it, in the generation that it knows.
    let entry = entry_by(&s[2].identity, &before, 900, &own, a_mark(), &[]);
    let now = s.tick();
    let _ = crate::take::take(&s[0].conn, &s[0].identity, &entry, now);
    assert_eq!(asked(&s, 0), [is]);

    // The phone marks it as done, and is removed a minute later.
    s.now += DAY;
    assert_eq!(marks(&mut s, 3, "work", &[2]), Done::Yes);
    s.meet(&[0, 1, 3]);
    assert!(!is_asked(&s[0]) && !is_asked(&s[1]));
    s.change(0, &[0, 1], &[3]);
    s.meet(&[0, 1]);
    let both = "work of [2, 3]: end Laptop1 Phone1, ran , others , check , not copied ";
    let sorted = |s: &Several, n: usize| asked(s, n)[0].replace("[3, 2]", "[2, 3]");
    assert_eq!((sorted(&s, 0), sorted(&s, 1)), (both.into(), both.into()));

    // Two at once, and one of them for one device alone.
    assert_eq!(marks(&mut s, 0, "work", &[2, 3]), Done::Yes);
    assert_eq!(marks(&mut s, 1, "work", &[2]), Done::Yes);
    assert_eq!(asked(&s, 1).len(), 1);
    s.meet(&[0, 1]);
    assert!(!is_asked(&s[0]) && !is_asked(&s[1]));
    // A second yes changes nothing, and what is not to do is not marked.
    assert_eq!(marks(&mut s, 1, "work", &[2, 3]), Done::Yes);
    assert_eq!(marks(&mut s, 1, "home", &[0]), Done::Yes);
    let channel = Channel::of(&s[1].conn).unwrap().unwrap();
    let none = mark_name(&s.key(0), &vault("home")).unwrap();
    assert!(channel.under(&s[1].conn, &none).unwrap().is_none());

    // What is done is forgotten, once no removal can cut the mark.
    let at_once = s.now;
    forget_what_is_done(&s[1].conn, at_once).unwrap();
    assert_eq!(kept::others(&s[1].conn).unwrap().len(), 2);
    forget_what_is_done(&s[1].conn, at_once + DAY).unwrap();
    assert!(kept::others(&s[1].conn).unwrap().is_empty());
}

/// **A device that comes back has a new key, and is another device:** what is
/// done for the one that was removed is not done for it. Its old key says
/// nothing that is heard.
#[test]
fn a_device_that_comes_back_and_goes_again_is_asked_for_again() {
    let mut s = Several::of_one_person(4);
    logs_in(&mut s, 2, "work", "Before");
    s.meet(&[0, 1, 2]);
    s.now += DAY;
    s.change(0, &[0, 1, 3], &[2]);
    s.meet(&[0, 1, 3]);
    assert_eq!(marks(&mut s, 0, "work", &[2]), Done::Yes);
    s.meet(&[0, 1, 3]);
    assert!(!is_asked(&s[1]));
    // The same machine under a new key has the same login still.
    logs_in(&mut s, 3, "work", "Before");
    s.meet(&[0, 1, 3]);
    assert!(!is_asked(&s[1]));
    s.now += DAY;
    s.change(0, &[0, 1], &[3]);
    s.meet(&[0, 1]);
    let is = "work of [3]: end Before, ran , others , check , not copied ";
    assert_eq!(
        (asked(&s, 0), asked(&s, 1)),
        (vec![is.into()], vec![is.into()])
    );
}

/// **A device's word fits, whatever it used** (rule 9): past a bound, what it
/// used longest ago goes, a vault first. It writes it again only where it says
/// something else.
#[test]
fn a_word_past_its_bounds_leaves_out_what_was_used_longest_ago() {
    let s = Several::of_one_person(1);
    let now = s.now;
    let on = &s[0];
    for v in 0..SECRET_DEVICE_VAULTS_MAX + 2 {
        for n in 0..SECRET_DEVICE_ACCESSORS_MAX + 2 {
            let (at, seen) = (vault(&format!("v{v}")), now + (100 * v + n) as i64);
            logged_in(&on.conn, &at, &format!("a{n:02}"), now + DAY, seen).unwrap();
        }
    }
    let ran = |text: &str, to: &str, at_time: i64| {
        let entry = at(to, "a").to_entry();
        cordelia_storage::secrets::ran(&on.conn, &name(text), &entry, false, at_time).unwrap();
    };
    for n in 0..SECRETS_MAX + 5 {
        ran(&format!("n{n:03}"), "v5", now + n as i64);
    }
    // Of a vault that was left long ago, and one with no login that is known.
    ran("gone", "v0", now);
    ran("late", "other", now + 5000);
    let word = own_word(&on.conn, now + 6000).unwrap();
    let vaults: Vec<&str> = word.vaults.keys().map(VaultName::as_str).collect();
    assert_eq!(vaults, ["other", "v3", "v4", "v5", "v6", "v7", "v8", "v9"]);
    assert_eq!(
        word.vaults[&vault("v9")].logins.len(),
        SECRET_DEVICE_ACCESSORS_MAX
    );
    assert!(!word.vaults[&vault("v9")].logins.contains_key("a01"));
    let names = &word.vaults[&vault("v5")].ran;
    assert_eq!(names.len(), SECRETS_MAX - 1);
    assert!(!names.contains(&name("n005")) && names.contains(&name("n006")));
    assert_eq!(DeviceWord::read(&word.to_entry()).as_ref(), Some(&word));

    assert!(says_its_word(&on.conn, &on.identity, now + 6000).unwrap());
    assert!(!says_its_word(&on.conn, &on.identity, now + 6001).unwrap());
    // Its logins end, and its word says so where it is asked again.
    assert!(says_its_word(&on.conn, &on.identity, now + 2 * DAY).unwrap());
    let word = own_word(&on.conn, now + 2 * DAY).unwrap();
    assert!(word.vaults.values().all(|at| at.logins.is_empty()));
}

/// **A fault in what is noted at a removal undoes no removal,** and what each
/// device saw before is there all the same.
#[test]
fn a_removal_is_applied_though_nothing_can_be_noted_of_it() {
    let mut s = Several::of_one_person(3);
    sets(&mut s, 0, "github", "work", "a");
    logs_in(&mut s, 2, "work", "Laptop1");
    sets(&mut s, 2, "api", "work", "b");
    s.meet(&[0, 1, 2]);
    s.now += DAY;
    for n in [0, 1] {
        let refuses = "CREATE TEMP TRIGGER no BEFORE INSERT ON secret_devices
             BEGIN SELECT RAISE(ABORT, 'invented'); END;";
        s[n].conn.execute_batch(refuses).unwrap();
    }
    s.change(0, &[0, 1], &[2]);
    s.meet(&[0, 1]);
    for n in [0, 1] {
        assert!(!s[n].counts(&s.key(2)), "{n}");
        let is = "work of [2]: end Laptop1, ran , others api github, check , not copied ";
        assert_eq!(asked(&s, n), [is], "{n}");
    }
}

/// A device that leaves its phrase keeps its own logins for its next word, and
/// nothing of the devices that it leaves.
#[test]
fn a_device_that_leaves_keeps_its_own_logins_alone() {
    let mut s = Several::of_one_person(2);
    logs_in(&mut s, 0, "work", "Desktop1");
    logs_in(&mut s, 1, "work", "Laptop1");
    s.meet(&[0, 1]);
    let on = &s[1];
    assert_eq!(kept::all(&on.conn).unwrap().len(), 2);
    crate::adding::leave(&on.conn, &on.held(), None).unwrap();
    let all = kept::all(&on.conn).unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].device, None);
}

/// Only a word and a mark stay behind at a change. What a later version writes
/// beside them goes along, in the forms that are planned and in any other.
#[test]
fn what_this_version_does_not_know_goes_along() {
    let key = encode_public_key(&crate::several::identity_of(3).public_key()).unwrap();
    for (called, goes) in [
        ("github", true),
        ("value/github", true),
        ("opener/github/1", true),
        ("policy/github", true),
        ("device/", true),
        ("device/x", true),
        (&format!("device/{key}/more"), true),
        (&format!("device/{key}"), false),
        ("done/x/work", true),
        (&format!("done/{key}/Work"), true),
        (&format!("done/{key}/work"), false),
    ] {
        assert_eq!(is_carried(called, |_| false), goes, "{called}");
        let of_a_mark = called.ends_with("/work");
        assert_eq!(is_carried(called, |_| true), goes || of_a_mark, "{called}");
    }
}
