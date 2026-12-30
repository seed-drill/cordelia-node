//! What a removal asks at a vault, on several devices (decision 2026-12-22
//! (secrets), rule 9).

use super::*;

use cordelia_core::protocol::{SECRET_FORM_DEVICE, SECRETS_CHANNEL_NAME};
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

/// The place that each name stands for on `on`.
fn references(on: &Machine) -> BTreeMap<SecretName, Reference> {
    let channel = Channel::of(&on.conn).unwrap().unwrap();
    let every = channel.every(&on.conn).unwrap().into_iter();
    let to = |(name, held): (SecretName, secret_names::InChannel)| match Points::read(
        held.version.value.bytes(),
    ) {
        Ok(Points::Vault(to)) => Some((name, to)),
        _ => None,
    };
    every.filter_map(to).collect()
}

/// Set `text` on device `n` to `path` in `to`, over what is there.
fn sets(s: &mut Several, n: usize, text: &str, to: &str, path: &str) {
    let now = s.tick();
    let on = &s[n];
    let over = references(on).remove(&name(text));
    let (to, over) = (at(to, path), over.as_ref());
    let done = secret_names::add(&on.conn, &on.identity, &name(text), &to, over, false, now);
    assert_eq!(done.unwrap(), Done::Yes, "{text}");
}

/// `text` runs on device `n`.
fn runs(s: &mut Several, n: usize, text: &str) {
    let now = s.tick();
    let on = &s[n];
    let to = references(on)[&name(text)].clone();
    let ran = secret_names::ran(&on.conn, &name(text), &to, false, now).unwrap();
    assert_eq!(ran, Done::Yes, "{text}");
    says_its_word(&on.conn, &on.identity, now).unwrap();
}

/// What `on` has to do, as text: each vault with its removed devices, and whether
/// one was seen to use it; the logins to end; and the names of each part, with a
/// `!` for a place that the name is gone from.
fn asked(s: &Several, n: usize) -> Vec<String> {
    let places = |all: &[AtAPlace]| {
        let gone = |one: &AtAPlace| if one.gone { "!" } else { "" };
        let names = all.iter().map(|one| format!("{}{}", one.name, gone(one)));
        names.collect::<Vec<_>>().join(" ")
    };
    let names = |all: &[(SecretName, Reference)]| {
        let names: Vec<&str> = all.iter().map(|(name, _)| name.as_str()).collect();
        names.join(" ")
    };
    let every = everything_to_do(&s[n].conn, s.now).unwrap();
    every
        .iter()
        .map(|one| {
            let number = |of: &ForADevice| (0..s.machines.len()).find(|n| s.key(*n) == of.device);
            let devices: Vec<usize> = one.devices.iter().filter_map(number).collect();
            let logins: Vec<&str> = one.logins.iter().map(|one| one.accessor.as_str()).collect();
            let used = match one.devices.iter().any(|of| of.used) {
                true => "used by",
                false => "open to",
            };
            format!(
                "{} {used} {devices:?}: end {}; ran {}; others {}; check {}",
                one.vault,
                logins.join(" "),
                places(&one.ran),
                places(&one.others),
                names(&one.check),
            )
        })
        .collect()
}

/// Whether anything is to be done on `on`: what each status asks.
fn is_asked(s: &Several, n: usize) -> bool {
    !to_do(&s[n].conn, s.now).unwrap().is_empty()
}

/// A person says yes on device `n` to what it shows of `to`, for the devices
/// `of`.
fn marks(s: &mut Several, n: usize, to: &str, of: &[usize]) -> Done {
    let now = s.tick();
    let of: Vec<[u8; 32]> = of.iter().map(|n| s.key(*n)).collect();
    let on = &s[n];
    let every = everything_to_do(&on.conn, now).unwrap().into_iter();
    let here = every.filter(|one| one.vault == vault(to));
    let shown = here.flat_map(|one| one.logins).map(|one| one.accessor);
    let shown: BTreeSet<String> = shown.collect();
    done(&on.conn, &on.identity, &vault(to), &of, &shown, now).unwrap()
}

/// `text` is removed on device `n`.
fn deletes(s: &mut Several, n: usize, text: &str) {
    let now = s.tick();
    let on = &s[n];
    let gone = secret_names::remove(&on.conn, &on.identity, &name(text), now);
    assert_eq!(gone.unwrap(), Done::Yes, "{text}");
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
    assert!(!is_asked(&s, 0) && !is_asked(&s, 1));
}

/// **A removal asks for everything that the device used, on every device that
/// is left** (S4): each login that any of them saw, the newest first; each name
/// that ran on it; each other name that ever had a place in that vault; and each
/// name whose place is by it. **It asks so at each vault that is known,** also one
/// that nobody saw it use. It asks for as long as nobody says that it is done,
/// also after another change of devices.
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
    assert!(!is_asked(&s, 0), "nothing is removed yet");
    s.now += DAY;
    // And two just before: the cut takes both back.
    sets(&mut s, 2, "planted", "work", "c");
    sets(&mut s, 2, "db", "work", "elsewhere");
    s.meet(&[0, 1, 2, 3]);

    let entry = s.change(0, &[0, 1, 3], &[2]);
    let is = [
        "home open to [2]: end ; ran ; others blog; check ",
        "work used by [2]: end Laptop2 Laptop1; ran github; others db db! api planted!; check api",
    ];
    assert_eq!(asked(&s, 0), is);
    // The others hear of the change by itself, before they meet the maker.
    for n in [1, 3] {
        let now = s.tick();
        crate::person::shown(&s[n].conn, &s[n].identity, &entry, now).unwrap();
        assert_eq!(asked(&s, n), is, "{n}");
    }
    s.meet(&[0, 1, 3]);
    s.now += 100 * DAY;
    s.change(1, &[0, 1, 3], &[]);
    s.meet(&[0, 1, 3]);
    for n in [0, 1, 3] {
        assert_eq!(asked(&s, n), is, "{n}");
    }

    // A name that somebody set again needs no look any more, and one that is gone
    // is there with where its value was.
    sets(&mut s, 0, "api", "work", "d");
    deletes(&mut s, 0, "github");
    s.meet(&[0, 1, 3]);
    let every = everything_to_do(&s[3].conn, s.now).unwrap();
    let github = AtAPlace {
        name: name("github"),
        at: Some(at("work", "a")),
        gone: true,
    };
    assert_eq!(every[1].ran, [github]);
    assert!(every[1].check.is_empty());
    // A login that has ended by itself is not to be ended.
    let later = everything_to_do(&s[3].conn, s.now + 400 * DAY).unwrap();
    assert!(later[1].logins.is_empty() && !later[1].others.is_empty());

    // One yes for each vault ends it on all of them.
    assert_eq!(marks(&mut s, 3, "work", &[2]), Done::Yes);
    assert_eq!((asked(&s, 3).len(), asked(&s, 0).len()), (1, 2));
    assert_eq!(marks(&mut s, 3, "home", &[2]), Done::Yes);
    assert!(!is_asked(&s, 3) && is_asked(&s, 0));
    s.meet(&[0, 1, 3]);
    assert!(!is_asked(&s, 0) && !is_asked(&s, 1));
    s.change(0, &[0, 1, 3], &[]);
    s.meet(&[0, 1, 3]);
    assert!([0, 1, 3].iter().all(|n| !is_asked(&s, *n)));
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
            "work used by [2]: end Laptop1; ran github; others ; check ",
            "else used by [2]: end More; ran ; others ; check ",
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
        [login("Shared", &[None, Some(one)]), login("Alone", &[])]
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
    let own = mark_name(&s.key(2), &vault("work"), &s.key(2)).unwrap();
    // Nor under the key of another.
    let others = mark_name(&s.key(2), &vault("work"), &s.key(0)).unwrap();
    let a_mark = || Value::Other(vec![SECRET_FORM_DEVICE]);
    writes_by_hand(&mut s, 2, &[0, 1, 3], 50, &own, a_mark());
    writes_by_hand(&mut s, 2, &[0, 1, 3], 50, &others, a_mark());
    // Long before: the cut leaves it alone. And a renewal between, at which each
    // device signs what goes along: that does not.
    s.now += DAY;
    s.change(0, &[0, 1, 2, 3], &[]);
    s.meet(&[0, 1, 2, 3]);
    s.now += DAY;
    let before = s[2].own(SECRETS_CHANNEL_NAME);
    s.change(0, &[0, 1, 3], &[2]);
    s.meet(&[0, 1, 3]);
    let is = "work used by [2]: end Laptop1; ran ; others ; check ";
    for n in [0, 1, 3] {
        assert_eq!(asked(&s, n), [is], "{n}");
    }
    // Nor after it, in the generation that it knows.
    let entry = entry_by(&s[2].identity, &before, 900, &own, a_mark(), &[]);
    let now = s.tick();
    let _ = crate::take::take(&s[0].conn, &s[0].identity, &entry, now);
    assert_eq!(asked(&s, 0), [is]);

    // Two mark at once, and one of them for one device alone.
    s.now += DAY;
    s.change(0, &[0, 1], &[3]);
    s.meet(&[0, 1]);
    let both = "work used by [2, 3]: end Laptop1 Phone1; ran ; others ; check ";
    let sorted = |s: &Several, n: usize| {
        let asked = asked(s, n)[0].replace("[3, 2]", "[2, 3]");
        asked.replace("Phone1 Laptop1", "Laptop1 Phone1")
    };
    assert_eq!((sorted(&s, 0), sorted(&s, 1)), (both.into(), both.into()));
    assert_eq!(marks(&mut s, 0, "work", &[2, 3]), Done::Yes);
    assert_eq!(marks(&mut s, 1, "work", &[2]), Done::Yes);
    assert_eq!(asked(&s, 1).len(), 1);
    s.meet(&[0, 1]);
    assert!(!is_asked(&s, 0) && !is_asked(&s, 1));
    // A second yes changes nothing, and what is not to do is not marked.
    assert_eq!(marks(&mut s, 1, "work", &[2, 3]), Done::Yes);
    assert_eq!(marks(&mut s, 1, "home", &[0]), Done::Yes);
    let channel = Channel::of(&s[1].conn).unwrap().unwrap();
    let none = mark_name(&s.key(0), &vault("home"), &s.key(1)).unwrap();
    assert!(channel.under(&s[1].conn, &none).unwrap().is_none());
}

/// **A second stolen device cannot end the list of the first** (S4): what it
/// marked goes with it, a minute after or a month after, and where another change
/// of devices came between and every device signed the mark again. *Cost:* so it
/// does where the device that the person said yes on is removed later. What
/// another device marked too stays.
#[test]
fn a_mark_goes_with_the_device_that_made_it() {
    for (later, between, both) in [
        (60, false, false),
        (30 * DAY, false, false),
        (DAY, true, false),
        (DAY, true, true),
    ] {
        let mut s = Several::of_one_person(5);
        logs_in(&mut s, 2, "work", "Laptop1");
        s.meet(&[0, 1, 2, 3, 4]);
        s.now += DAY;
        s.change(0, &[0, 1, 3, 4], &[2]);
        s.meet(&[0, 1, 3, 4]);
        assert_eq!(marks(&mut s, 3, "work", &[2]), Done::Yes);
        if both {
            assert_eq!(marks(&mut s, 1, "work", &[2]), Done::Yes);
        }
        s.meet(&[0, 1, 3, 4]);
        assert!(!is_asked(&s, 0));
        s.now += later;
        if between {
            s.change(0, &[0, 1, 3], &[4]);
            s.meet(&[0, 1, 3]);
            assert!(!is_asked(&s, 0), "it goes along");
            s.now += DAY;
        }
        let gone: &[usize] = if between { &[3] } else { &[3, 4] };
        s.change(0, &[0, 1], gone);
        s.meet(&[0, 1]);
        for n in [0, 1] {
            assert_eq!(is_asked(&s, n), !both, "{later} {between} {both}");
        }
    }
}

/// **A yes is for the logins that were shown** (S4). A device that was off while
/// the laptop logged in, and then emptied its word, does not know of that login.
/// A yes there ends what it showed. The other device, which saw it, goes on
/// asking for that login alone, until a yes there.
#[test]
fn a_yes_ends_only_what_it_showed() {
    let mut s = Several::of_one_person(3);
    sets(&mut s, 0, "github", "work", "a");
    logs_in(&mut s, 2, "work", "Older");
    s.meet(&[0, 1, 2]);
    // Device 0 is off from here.
    s.now += 20 * DAY;
    logs_in(&mut s, 2, "work", "Live");
    s.meet(&[1, 2]);
    let thief = word_name(&s.key(2)).unwrap();
    writes_by_hand(&mut s, 2, &[2, 1], 100, &thief, Value::Other(vec![1]));
    s.now += DAY;
    s.pass(2, 0);
    s.change(0, &[0, 1], &[2]);
    s.meet(&[0, 1]);
    let of = |logins: &str| format!("work used by [2]: end {logins}; ran ; others github; check ");
    assert_eq!(asked(&s, 0), [of("Older")]);
    assert_eq!(asked(&s, 1), [of("Live Older")]);
    assert_eq!(marks(&mut s, 0, "work", &[2]), Done::Yes);
    s.meet(&[0, 1]);
    assert!(!is_asked(&s, 0));
    // The names are done, and that login is not.
    let left = "work used by [2]: end Live; ran ; others ; check ";
    assert_eq!(asked(&s, 1), [left]);
    assert_eq!(marks(&mut s, 1, "work", &[2]), Done::Yes);
    s.meet(&[0, 1]);
    assert!(!is_asked(&s, 0) && !is_asked(&s, 1));
}

/// **Two devices that say yes at once each end what they showed** (S4): no yes
/// takes the place of another. And a second yes of a device keeps what its first
/// was for.
#[test]
fn a_yes_on_two_devices_at_once_ends_what_either_showed() {
    let mut s = Several::of_one_person(3);
    logs_in(&mut s, 2, "work", "One");
    s.meet(&[0, 1, 2]);
    let thief = word_name(&s.key(2)).unwrap();
    let word = |login: &str| {
        let text = format!("\x01vault work\nlogin {login} 99999999999\n");
        Value::Other(text.into_bytes())
    };
    // Each hears of a login that the other does not.
    writes_by_hand(&mut s, 2, &[0], 100, &thief, word("Zero0"));
    writes_by_hand(&mut s, 2, &[1], 101, &thief, word("One1"));
    s.now += DAY;
    s.change(0, &[0, 1], &[2]);
    s.pass(0, 1);
    for n in [0, 1] {
        assert_eq!(marks(&mut s, n, "work", &[2]), Done::Yes);
    }
    s.meet(&[0, 1]);
    assert!(!is_asked(&s, 0) && !is_asked(&s, 1));
}

/// **A vault that is new after a removal is none of the removed device's** (S4):
/// a person who adds one a month later is not asked about a laptop that is long
/// gone. What another device brings along right after the change is of before.
#[test]
fn a_vault_that_is_new_after_a_removal_is_not_asked_for() {
    let mut s = Several::of_one_person(3);
    sets(&mut s, 0, "github", "work", "a");
    logs_in(&mut s, 2, "work", "Laptop1");
    s.meet(&[0, 1, 2]);
    // Device 1 is off, and does not hear of this vault before the change.
    sets(&mut s, 0, "blog", "home", "a");
    s.now += DAY;
    s.change(0, &[0, 1], &[2]);
    s.meet(&[0, 1]);
    let is = [
        "home open to [2]: end ; ran ; others blog; check ",
        "work used by [2]: end Laptop1; ran ; others github; check ",
    ];
    assert_eq!(
        (asked(&s, 0), asked(&s, 1)),
        (is.map(String::from).to_vec(), is.map(String::from).to_vec())
    );
    s.now += DAY;
    sets(&mut s, 1, "new", "prod", "a");
    logs_in(&mut s, 1, "later", "Phone1");
    s.meet(&[0, 1]);
    for n in [0, 1] {
        assert_eq!(asked(&s, n), is, "{n}");
    }
    // It is asked for once the device that used it goes.
    s.now += DAY;
    s.change(0, &[0], &[1]);
    let of = |one: &str| asked(&s, 0).iter().any(|line| line.starts_with(one));
    assert!(of("prod open to [1]") && of("later used by [1]") && of("work"));
}

/// **A removed device that has a word at all can have had a login at each vault
/// that is known** (S4), whatever that word says: it writes it itself. Here it is
/// emptied, deleted, or names a vault that is none, before the device that makes
/// the removal ever read it. One that never had a word used none.
#[test]
fn a_word_that_says_nothing_says_that_there_was_a_login() {
    let word = |text: &str| Value::Other([b"\x01", text.as_bytes()].concat());
    let fake = "vault zz\nlogin Fake 99999999999\n";
    let known = "work open to [2]: end ; ran ; others github; check ";
    for (says, then) in [
        (Some(word("")), vec![known]),
        (Some(Value::Delete), vec![known]),
        (Some(Value::Other(vec![9])), vec![known]),
        (
            Some(word(fake)),
            vec![known, "zz used by [2]: end Fake; ran ; others ; check "],
        ),
        (None, vec![]),
    ] {
        let mut s = Several::of_one_person(3);
        sets(&mut s, 0, "github", "work", "a");
        s.meet(&[0, 1, 2]);
        if let Some(says) = says {
            let thief = word_name(&s.key(2)).unwrap();
            writes_by_hand(&mut s, 2, &[0], 100, &thief, says);
        }
        s.now += DAY;
        s.change(0, &[0, 1], &[2]);
        assert_eq!(asked(&s, 0), then);
    }
}

/// **A vault that only a removed device ever named comes last, and has a bound**
/// (S4): eight vaults that are none push out neither the one that is known, nor
/// the name in it that the thief pointed elsewhere.
#[test]
fn vaults_that_are_none_push_out_no_vault_that_is_known() {
    let mut s = Several::of_one_person(4);
    sets(&mut s, 0, "deploy", "prod", "a");
    s.meet(&[0, 1, 2, 3]);
    let thief = word_name(&s.key(2)).unwrap();
    let text: String = (0..8)
        .map(|n| format!("vault a{n}\nlogin Fake{n} 99999999999\n"))
        .collect();
    let word = Value::Other([b"\x01", text.as_bytes()].concat());
    writes_by_hand(&mut s, 2, &[2, 0, 1], 100, &thief, word);
    for n in 0..20 {
        sets(&mut s, 2, &format!("n{n}"), &format!("b{n}"), "x");
    }
    sets(&mut s, 2, "deploy", "zz", "thief");
    s.meet(&[0, 1, 2]);
    // Another change comes between: every device signs all of it again.
    s.now += DAY;
    s.change(0, &[0, 1, 2], &[3]);
    s.meet(&[0, 1, 2]);
    s.now += DAY;
    s.change(0, &[0, 1], &[2]);
    s.meet(&[0, 1]);
    for n in [0, 1] {
        let asked = asked(&s, n);
        assert_eq!(asked.len(), 1 + SECRET_DEVICE_VAULTS_MAX);
        assert_eq!(
            asked[0],
            "prod open to [2]: end ; ran ; others deploy!; check deploy"
        );
    }
    // The name to check is there with where it points now.
    let every = everything_to_do(&s[0].conn, s.now).unwrap();
    assert_eq!(every[0].check, [(name("deploy"), at("zz", "thief"))]);
}

/// **What a thief deletes or points elsewhere is in the list with where its value
/// is** (S4): its login could read it there.
#[test]
fn a_name_that_a_thief_deletes_or_moves_is_still_to_be_changed() {
    for how in ["nothing", "deletes", "moves", "moves often"] {
        let mut s = Several::of_one_person(3);
        for one in ["db", "github", "prod"] {
            sets(&mut s, 0, one, "work", one);
        }
        s.meet(&[0, 1, 2]);
        logs_in(&mut s, 2, "work", "Laptop1");
        runs(&mut s, 2, "github");
        s.meet(&[0, 1, 2]);
        s.now += DAY;
        for one in ["db", "github", "prod"] {
            match how {
                "deletes" => deletes(&mut s, 2, one),
                "moves" => sets(&mut s, 2, one, "zz", one),
                // More often than places are kept of one key.
                "moves often" => {
                    for n in 0..10 {
                        sets(&mut s, 2, one, "zz", &format!("{one}{n}"));
                        s.meet(&[0, 1, 2]);
                    }
                }
                _ => {}
            }
        }
        s.meet(&[0, 1, 2]);
        s.now += DAY;
        s.change(0, &[0, 1], &[2]);
        s.meet(&[0, 1]);
        for n in [0, 1] {
            let every = everything_to_do(&s[n].conn, s.now).unwrap();
            let first = &every[0];
            let places = first.ran.iter().chain(&first.others);
            let places: Vec<_> = places
                .map(|one| (one.at.clone().unwrap(), one.gone))
                .collect();
            let gone = how != "nothing";
            let is = ["github", "db", "prod"].map(|one| (at("work", one), gone));
            assert_eq!(places, is, "{how} {n}");
            let check: Vec<&str> = first.check.iter().map(|(name, _)| name.as_str()).collect();
            let moved = how.starts_with("moves");
            assert_eq!(check.len(), if moved { 3 } else { 0 }, "{how} {n}");
        }
    }
}

/// **Who set a place goes by the devices that are left** (S4). What the thief
/// repointed is to be checked, also where another change of devices came between
/// and every device signed it again. What a person mended is not. A thief that
/// says that it brought its place along from another device is not believed.
#[test]
fn what_the_thief_set_is_to_be_checked_whatever_came_between() {
    for (how, checks) in [
        ("plain", true),
        ("a change between", true),
        ("says it brought it", true),
        ("mended", false),
        ("mended on another", false),
        ("a thief with no word", true),
    ] {
        let mut s = Several::of_one_person(4);
        sets(&mut s, 0, "github", "work", "a");
        sets(&mut s, 0, "db", "work", "b");
        if how != "a thief with no word" {
            logs_in(&mut s, 2, "work", "Laptop1");
        }
        s.meet(&[0, 1, 2, 3]);
        s.now += DAY;
        let thief = Value::Other(at("work", "thief").to_entry());
        if how == "says it brought it" {
            let channel = s[2].own(SECRETS_CHANNEL_NAME);
            let link = Link::of(&thief, s.key(1));
            let entry = entry_by(&s[2].identity, &channel, 9, "github", thief, &[link]);
            for n in [0, 1, 3] {
                let now = s.tick();
                crate::take::take(&s[n].conn, &s[n].identity, &entry, now).unwrap();
            }
        } else {
            sets(&mut s, 2, "github", "work", "thief");
            s.meet(&[0, 1, 2, 3]);
        }
        s.now += DAY;
        match how {
            "a change between" | "says it brought it" => {
                s.change(0, &[0, 1, 2], &[3]);
                s.meet(&[0, 1, 2]);
                s.now += DAY;
            }
            "mended" => {
                sets(&mut s, 0, "github", "work", "a");
                s.meet(&[0, 1, 2, 3]);
            }
            "mended on another" => {
                sets(&mut s, 1, "github", "work", "a");
                s.meet(&[0, 1, 2, 3]);
            }
            _ => {}
        }
        s.now += DAY;
        s.change(0, &[0, 1], &[2]);
        s.meet(&[0, 1]);
        for n in [0, 1] {
            let every = everything_to_do(&s[n].conn, s.now).unwrap();
            let check: Vec<&str> = every[0].check.iter().map(|(one, _)| one.as_str()).collect();
            let is: &[&str] = if checks { &["github"] } else { &[] };
            assert_eq!(check, is, "{how} {n}");
        }
    }
}

/// A device that joins after a change of devices has every name from whichever
/// device it hears first, and each signed them all. **It blames none of them for
/// what another set:** one that is left was seen to have it of itself. That holds
/// on the device that makes the change too, before it hears from any other.
#[test]
fn a_device_that_joined_late_blames_nobody_for_a_name_that_was_brought_along() {
    let mut s = Several::of_one_person(5);
    for one in ["a", "b", "c", "d"] {
        sets(&mut s, 0, one, "work", one);
    }
    logs_in(&mut s, 2, "work", "Laptop1");
    s.meet(&[0, 1, 2, 3]);
    s.now += DAY;
    s.change(0, &[0, 1, 2, 4], &[3]);
    s.meet(&[0, 1, 2]);
    // The new device hears the laptop first, and then the phone.
    s.pass(2, 4);
    s.pass(1, 4);
    s.meet(&[0, 1, 2, 4]);
    s.now += DAY;
    // The phone never had a login. The laptop had one, and set none of them.
    s.change(4, &[0, 4], &[1, 2]);
    let is = "work used by [2]: end Laptop1; ran ; others a b c d; check ";
    assert_eq!(asked(&s, 4), [is]);
    s.meet(&[0, 4]);
    assert_eq!(
        (asked(&s, 0), asked(&s, 4)),
        (vec![is.into()], vec![is.into()])
    );
}

/// **The login that works is in the list, and first** (S4). A person logs in each
/// day with a token that lasts a month: the first sixteen that were seen are kept,
/// whatever is written later, and beside them each in the latest word.
#[test]
fn a_login_a_day_leaves_the_latest_in_the_list_and_first() {
    for days in [3, 17, 31, 60] {
        let mut s = Several::of_one_person(3);
        for day in 0..days {
            s.now += DAY;
            let now = s.tick();
            let (on, one) = (&s[2], format!("Day{day:02}"));
            logged_in(&on.conn, &vault("work"), &one, now + 30 * DAY, now).unwrap();
            says_its_word(&on.conn, &on.identity, now).unwrap();
            s.meet(&[0, 1, 2]);
        }
        s.now += 3600;
        s.change(0, &[0, 1], &[2]);
        let every = everything_to_do(&s[0].conn, s.now).unwrap();
        let logins: Vec<&str> = every[0]
            .logins
            .iter()
            .map(|one| one.accessor.as_str())
            .collect();
        assert_eq!(logins[0], format!("Day{:02}", days - 1), "{days}");
        assert!(logins.len() <= 2 * SECRET_DEVICE_ACCESSORS_MAX);
        let mut newest_first = logins.clone();
        newest_first.sort_by(|a, b| b.cmp(a));
        assert_eq!(logins, newest_first, "{days}");
    }
}

/// **A flood goes with its maker** (S1, S4), also where another change came
/// between and every device signed it again: so no mark is pushed out by it, now
/// or a month later.
#[test]
fn a_flood_goes_with_its_maker_and_pushes_out_no_mark() {
    for between in [false, true] {
        let mut s = Several::of_one_person(5);
        logs_in(&mut s, 2, "work", "Laptop1");
        s.meet(&[0, 1, 2, 3, 4]);
        s.now += DAY;
        s.change(0, &[0, 1, 3, 4], &[2]);
        s.meet(&[0, 1, 3, 4]);
        let channel = s[3].own(SECRETS_CHANNEL_NAME);
        for n in 0..700 {
            let (called, value) = (format!("x/{n:04}"), Value::Other(vec![9]));
            let entry = entry_by(&s[3].identity, &channel, 1, &called, value, &[]);
            for to in [0, 1] {
                let now = s.now;
                crate::take::take(&s[to].conn, &s[to].identity, &entry, now).unwrap();
            }
        }
        // It comes after the flood.
        assert_eq!(marks(&mut s, 0, "work", &[2]), Done::Yes);
        s.meet(&[0, 1]);
        s.now += DAY;
        if between {
            s.change(0, &[0, 1, 3], &[4]);
            s.meet(&[0, 1]);
            assert!(!is_asked(&s, 0) && !is_asked(&s, 1));
            s.now += DAY;
        }
        let gone: &[usize] = if between { &[3] } else { &[3, 4] };
        s.change(0, &[0, 1], gone);
        s.meet(&[0, 1]);
        for n in [0, 1] {
            let id = derive::channel_id(&s[n].own(SECRETS_CHANNEL_NAME)).unwrap();
            assert_eq!(
                entries::slots_held(&s[n].conn, &id).unwrap(),
                1,
                "{between}"
            );
            assert!(!is_asked(&s, n), "the one mark is there");
        }
    }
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
    assert!(!is_asked(&s, 1));
    // The same machine under a new key has the same login still.
    logs_in(&mut s, 3, "work", "Before");
    s.meet(&[0, 1, 3]);
    assert!(!is_asked(&s, 1));
    s.now += DAY;
    s.change(0, &[0, 1], &[3]);
    s.meet(&[0, 1]);
    let is = "work used by [3]: end Before; ran ; others ; check ";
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

/// **A fault in writing this device's own word undoes no removal** (rule 8), and
/// what a removal asks rests on nothing that is done at it.
#[test]
fn a_removal_is_applied_though_no_word_can_be_written() {
    let mut s = Several::of_one_person(3);
    sets(&mut s, 0, "github", "work", "a");
    logs_in(&mut s, 0, "work", "Desktop1");
    logs_in(&mut s, 2, "work", "Laptop1");
    s.meet(&[0, 1, 2]);
    s.now += DAY;
    let away = "ALTER TABLE secrets_here RENAME TO away;";
    s[0].conn.execute_batch(away).unwrap();
    s.change(0, &[0, 1], &[2]);
    assert!(!s[0].counts(&s.key(2)));
    let is = "work used by [2]: end Laptop1; ran ; others github; check ";
    assert_eq!(asked(&s, 0), [is]);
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

/// Only a word and a mark stay behind at a change: a mark goes along where its
/// device was removed before, and its maker was not. What a later version writes
/// beside them goes along, in the forms that are planned and in any other.
#[test]
fn what_this_version_does_not_know_goes_along() {
    let key = |n: u16| crate::several::identity_of(n).public_key();
    let named = |n: u16| encode_public_key(&key(n)).unwrap();
    let mark = mark_name(&key(3), &vault("work"), &key(4)).unwrap();
    for (called, goes) in [
        ("github", true),
        ("value/github", true),
        ("opener/github/1", true),
        ("policy/github", true),
        ("device/", true),
        ("device/x", true),
        (&format!("device/{}/more", named(3)), true),
        (&format!("device/{}", named(3)), false),
        ("done/x/work", true),
        (&format!("done/{}/work", named(3)), true),
        (&format!("done/{}/Work/{}", named(3), named(4)), true),
        (&mark, false),
    ] {
        assert_eq!(is_carried(called, |_| false), goes, "{called}");
        assert_eq!(is_carried(called, |_| true), goes, "{called}");
        assert_eq!(is_a_mark(called), *called == mark, "{called}");
    }
    assert!(is_carried(&mark, |device| *device == key(3)));
    assert!(!is_carried(&mark, |device| *device == key(4)));
}
