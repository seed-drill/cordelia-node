//! What a removal asks at a vault, on several devices (decision 2026-12-22
//! (secrets), rule 9).

use super::*;

use cordelia_core::protocol::{
    REV_BAND_SIZE, SECRET_LOGINS_SEEN_MAX, SECRET_PLACES_SEEN_MAX, SECRETS_CHANNEL_NAME,
    SECRETS_HELD_MAX,
};

use cordelia_crypto::derive;

use crate::secret_names::{self, Done};
use crate::several::{Machine, Several, Unreadable, entry_by, no_version};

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

/// The list of `on` for each device, as text: whether it asks; the logins, the names
/// that ran and the others of each vault, with a `!` for a place that the name is gone
/// from; and the names to check.
fn asked(s: &Several, n: usize) -> Vec<String> {
    let places = |all: &[AtAPlace]| {
        let gone = |one: &AtAPlace| if one.gone { "!" } else { "" };
        let names = all.iter().map(|one| format!(" {}{}", one.name, gone(one)));
        names.collect::<String>()
    };
    let names = |all: &[(SecretName, Reference)]| {
        let names = all.iter().map(|(name, _)| format!(" {name}"));
        names.collect::<String>()
    };
    let of_one = |of: &ToDo| {
        let number = (0..s.machines.len()).find(|n| s.key(*n) == of.device);
        let mut says = format!("{}{}", number.unwrap(), if of.asks { "?" } else { "" });
        for at in &of.vaults {
            let logins = at.logins.iter().map(|one| format!(" {}", one.accessor));
            let logins: String = logins.collect();
            let (ran, others) = (places(&at.ran), places(&at.others));
            says += &format!("; {}: end{logins}, ran{ran}, others{others}", at.vault);
        }
        says + &format!("; check{}", names(&of.check))
    };
    to_do(&s[n].conn, s.now)
        .unwrap()
        .iter()
        .map(of_one)
        .collect()
}

/// Of whom device `n` reminds the person: what each status asks.
fn reminds(s: &Several, n: usize) -> Vec<usize> {
    let waits = kept::waits(&s[n].conn).unwrap();
    let number = |key: &[u8; 32]| (0..s.machines.len()).find(|n| s.key(*n) == *key);
    waits.iter().filter_map(number).collect()
}

/// A person says yes on device `n` for the device `of`.
fn says_yes(s: &mut Several, n: usize, of: usize) {
    let now = s.tick();
    kept::done(&s[n].conn, &s.key(of), now).unwrap();
}

/// `text` is removed on device `n`.
fn deletes(s: &mut Several, n: usize, text: &str) {
    let now = s.tick();
    let on = &s[n];
    let gone = secret_names::remove(&on.conn, &on.identity, &name(text), now);
    assert_eq!(gone.unwrap(), Done::Yes, "{text}");
}

/// Device `by` writes `value` in the channel, under `called`, as a program of
/// its own would, and every other of `to` is given it.
fn writes_by_hand(s: &mut Several, by: usize, to: &[usize], rev: u64, called: &str, value: Value) {
    brings_by_hand(s, by, to, (rev, called, value, &[]));
}

/// The same, with the chain of the entry.
fn brings_by_hand(
    s: &mut Several,
    by: usize,
    to: &[usize],
    (rev, called, value, chain): (u64, &str, Value, &[Link]),
) {
    let channel = s[by].own(SECRETS_CHANNEL_NAME);
    let entry = entry_by(&s[by].identity, &channel, rev, called, value, chain);
    let now = s.tick();
    for n in to {
        crate::take::take(&s[*n].conn, &s[*n].identity, &entry, now).unwrap();
    }
}

/// A word with these lines.
fn word(lines: &str) -> Value {
    Value::Other([b"\x01", lines.as_bytes()].concat())
}

/// **A person who never used secrets sees nothing:** no device writes a word before it
/// has something to say, nothing is kept, and a removal reminds of nobody. Where they
/// take up secrets later, they are not asked about a device that was gone by then.
#[test]
fn a_person_who_never_used_secrets_is_reminded_of_nobody() {
    let mut s = Several::of_one_person(5);
    s.now += DAY;
    let words = |on: &Machine| {
        let of = derive::channel_id(&on.own(SECRETS_CHANNEL_NAME)).unwrap();
        entries::channel_entries_after(&on.conn, &of, 0, 100)
            .unwrap()
            .len()
    };
    s.change(0, &[0, 1, 2, 3], &[4]);
    s.meet(&[0, 1, 2, 3]);
    for n in 0..4 {
        assert_eq!(words(&s[n]), 0);
        assert!(kept::all(&s[n].conn).unwrap().is_empty());
        assert!(kept::reminders(&s[n].conn).unwrap().is_empty());
        assert!(asked(&s, n).is_empty());
    }
    // A year on, one of them uses a vault.
    s.now += 365 * DAY;
    sets(&mut s, 0, "github", "work", "a");
    s.meet(&[0, 1, 2, 3]);
    assert!(reminds(&s, 0).is_empty());
    // From then on each device that is removed asks its one question, also one that
    // never had a login: this device cannot know that it had none.
    s.change(0, &[0, 1, 2], &[3]);
    assert_eq!(reminds(&s, 0), [3]);
    s.meet(&[0, 1, 2]);
    assert!(reminds(&s, 1).is_empty());
    // One name is enough, and so is a login alone, or a word that says nothing: what
    // reminds is in the list too, where the yes is asked.
    for says in [false, true] {
        let mut s = Several::of_one_person(2);
        if says {
            let thief = word_name(&s.key(1)).unwrap();
            writes_by_hand(&mut s, 1, &[0], 1, &thief, word(""));
        } else {
            logs_in(&mut s, 0, "work", "Desktop1");
        }
        s.change(0, &[0], &[1]);
        assert_eq!(reminds(&s, 0), [1]);
        assert_eq!(asked(&s, 0).len(), 1, "{says}");
        says_yes(&mut s, 0, 1);
        assert!(reminds(&s, 0).is_empty() && asked(&s, 0).is_empty());
    }
}

/// **A device that never heard the other's word reminds all the same** (N1 of the
/// fourth review). The word is in one generation, and no change carries it. So the
/// device that removes can be one that was off when the laptop logged in; or one that
/// was off before another change came, while the laptop was shut; or a new one, bought
/// after the theft. Or the thief filled the channel, or wrote its word so that nobody
/// can take it.
#[test]
fn a_device_that_never_heard_the_word_reminds_all_the_same() {
    for how in [
        "was off",
        "a change between",
        "a new one",
        "a flood",
        "not to be read",
    ] {
        let mut s = Several::of_one_person(4);
        s.machines.push(Machine::new(9));
        sets(&mut s, 0, "github", "work", "a");
        s.meet(&[0, 1, 2, 3]);
        s.now += DAY;
        logs_in(&mut s, 2, "work", "Laptop1");
        let thief = word_name(&s.key(2)).unwrap();
        let channel = s[2].own(SECRETS_CHANNEL_NAME);
        let (mut maker, mut stay) = (1, vec![0, 1, 3]);
        match how {
            // The word reached another device alone.
            "was off" => drop(s.pass(2, 0)),
            "a change between" => {
                s.pass(2, 0);
                s.now += DAY;
                s.change(0, &[0, 1, 2], &[3]);
                s.pass(0, 1);
                stay = vec![0, 1];
            }
            "a new one" => {
                s.pass(2, 0);
                s.now += DAY;
                s.change(0, &[0, 1, 2], &[3]);
                assert!(matches!(s.add(0, 4), crate::adding::Accepted::Joined(_)));
                s.pass(0, 4);
                (maker, stay) = (4, vec![0, 1, 4]);
            }
            "a flood" => {
                for n in 0..SECRETS_HELD_MAX + 5 {
                    let called = format!("x/{n:04}");
                    let entry = entry_by(&s[2].identity, &channel, 1, &called, word(""), &[]);
                    crate::take::take(&s[1].conn, &s[1].identity, &entry, s.now).unwrap();
                }
                s.pass(2, 1);
            }
            _ => {
                let no_word = no_version(
                    &channel,
                    &s[2].identity,
                    &thief,
                    9 * REV_BAND_SIZE + 1,
                    Unreadable::DoesNotOpen,
                );
                crate::take::take(&s[1].conn, &s[1].identity, &no_word, s.now).unwrap();
            }
        }
        let used = kept::all(&s[maker].conn).unwrap();
        assert!(used.is_empty(), "{how}: it knows of no login");
        s.now += DAY;
        s.change(maker, &stay, &[2]);
        assert_eq!(reminds(&s, maker), [2], "{how}");
        let is = "2?; work: end, ran, others github; check";
        assert_eq!(asked(&s, maker), [is], "{how}");
    }
}

/// **The device where the person removed another one reminds them, until they say yes
/// there, and no other does** (S4). Every device shows what it knows of: each login
/// that it saw, the newest first; each name that ran there; each other name that ever
/// had a place in a vault; and each name whose place is by the removed device. Another
/// change of devices changes nothing of it.
#[test]
fn a_removal_reminds_on_the_device_where_it_was_made_until_a_yes_there() {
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
    assert!(asked(&s, 0).is_empty(), "nothing is removed yet");
    s.now += DAY;
    // And two just before: the cut takes both back.
    sets(&mut s, 2, "planted", "work", "c");
    sets(&mut s, 2, "db", "work", "elsewhere");
    s.meet(&[0, 1, 2, 3]);

    let entry = s.change(0, &[0, 1, 3], &[2]);
    let list = "work: end Laptop2 Laptop1, ran github, others db api planted! db!; \
                home: end, ran, others blog; check api";
    let (here, elsewhere) = (format!("2?; {list}"), format!("2; {list}"));
    assert_eq!(
        (asked(&s, 0), reminds(&s, 0)),
        (vec![here.clone()], vec![2])
    );
    // The others hear of the change by itself, before they meet the maker.
    for n in [1, 3] {
        let now = s.tick();
        crate::person::shown(&s[n].conn, &s[n].identity, &entry, now).unwrap();
    }
    s.meet(&[0, 1, 3]);
    s.now += 100 * DAY;
    // A change of another device's own, that removes nobody.
    s.change(1, &[0, 1, 3], &[]);
    s.meet(&[0, 1, 3]);
    for n in [1, 3] {
        assert_eq!(asked(&s, n), std::slice::from_ref(&elsewhere), "{n}");
        assert!(reminds(&s, n).is_empty(), "{n}");
    }
    assert_eq!((asked(&s, 0), reminds(&s, 0)), (vec![here], vec![2]));

    // A name that somebody set again needs no look any more, and one that is gone is
    // there with where its value was.
    sets(&mut s, 0, "api", "work", "d");
    deletes(&mut s, 0, "github");
    let list = &to_do(&s[0].conn, s.now).unwrap()[0];
    let github = AtAPlace {
        name: name("github"),
        at: Some(at("work", "a")),
        gone: true,
    };
    assert_eq!(list.vaults[0].ran, [github]);
    assert!(list.check.is_empty());
    // A login that has ended by itself is not to be ended.
    let later = &to_do(&s[0].conn, s.now + 400 * DAY).unwrap()[0];
    assert!(later.vaults[0].logins.is_empty() && !later.vaults[0].others.is_empty());

    // A yes on another device ends nothing here, and one here does, for good.
    says_yes(&mut s, 1, 2);
    assert_eq!(reminds(&s, 0), [2]);
    says_yes(&mut s, 0, 2);
    assert!(reminds(&s, 0).is_empty() && asked(&s, 0).is_empty());
    s.change(0, &[0, 1, 3], &[]);
    s.meet(&[0, 1, 3]);
    assert!(reminds(&s, 0).is_empty() && asked(&s, 0).is_empty());
    assert_eq!(asked(&s, 1).len(), 1);
}

/// **The yes is for all of that device** (rule 9): a name that comes in later at a
/// vault, a vault that the person adds a year later, and a login that another device
/// tells of bring no reminder back.
#[test]
fn what_is_heard_of_later_brings_no_reminder_back() {
    let mut s = Several::of_one_person(3);
    sets(&mut s, 0, "github", "work", "a");
    logs_in(&mut s, 2, "work", "Laptop1");
    s.meet(&[0, 2]);
    sets(&mut s, 1, "prod", "work", "b");
    s.now += DAY;
    s.change(0, &[0, 1], &[2]);
    assert_eq!(reminds(&s, 0), [2]);
    says_yes(&mut s, 0, 2);
    s.meet(&[0, 1]);
    s.now += 300 * DAY;
    sets(&mut s, 1, "new", "later", "a");
    s.meet(&[0, 1]);
    s.change(0, &[0, 1], &[]);
    assert!(reminds(&s, 0).is_empty() && asked(&s, 0).is_empty());
    // The next device that goes has all of them in its list.
    logs_in(&mut s, 1, "later", "Phone1");
    s.meet(&[0, 1]);
    s.now += DAY;
    s.change(0, &[0], &[1]);
    let is = "1?; later: end Phone1, ran, others new; work: end, ran, others github prod; check new prod";
    assert_eq!((asked(&s, 0), reminds(&s, 0)), (vec![is.into()], vec![1]));
}

/// **A device that is added after the removal shows what it knows of, and asks
/// nothing** (M5 of the third review): a yes there would end nothing.
#[test]
fn a_device_that_is_added_since_shows_the_list_and_asks_nothing() {
    let mut s = Several::of_one_person(3);
    s.machines.push(Machine::new(7));
    sets(&mut s, 0, "github", "work", "a");
    logs_in(&mut s, 2, "work", "Laptop1");
    sets(&mut s, 2, "api", "work", "api");
    s.meet(&[0, 1, 2]);
    s.now += DAY;
    s.change(0, &[0, 1], &[2]);
    s.meet(&[0, 1]);
    assert!(matches!(s.add(0, 3), crate::adding::Accepted::Joined(_)));
    s.meet(&[0, 1, 3]);
    let is = "2; work: end, ran, others github api; check api";
    assert_eq!((asked(&s, 3), reminds(&s, 3)), (vec![is.into()], vec![]));
    assert_eq!(reminds(&s, 0), [2]);
}

/// **What a thief says of itself takes nothing out of the list** (S4), and no `done/`
/// entry does anything at all: it writes its word again with less, deletes it, writes
/// what is none, or one under the key of another device. And what it writes of itself
/// is in the sets of rule 1, or is refused whole.
#[test]
fn a_thief_takes_nothing_out_of_the_list() {
    let mut s = Several::of_one_person(3);
    logs_in(&mut s, 0, "work", "Desktop1");
    sets(&mut s, 0, "github", "work", "a");
    logs_in(&mut s, 2, "work", "Laptop1");
    s.meet(&[0, 1, 2]);
    runs(&mut s, 2, "github");
    s.meet(&[0, 1, 2]);
    let of = |s: &Several, n: usize| -> Vec<Used> {
        let all = kept::all(&s[1].conn).unwrap().into_iter();
        let its = all.filter(|one| one.device == Some(s.key(n)));
        its.map(|one| one.used).collect()
    };
    let is = of(&s, 2);
    assert_eq!(is.len(), 2);
    let (thief, other) = (word_name(&s.key(2)).unwrap(), word_name(&s.key(0)).unwrap());
    let key = |s: &Several, n: usize| encode_public_key(&s.key(n)).unwrap();
    let marks = [
        format!("done/{}/work", key(&s, 2)),
        format!("done/{}/work/{}", key(&s, 2), key(&s, 0)),
        format!("done/{}", key(&s, 2)),
    ];
    let mark = Value::Other(b"\x01login Laptop1\n".to_vec());
    let tries = [
        (&thief, word("")),
        (&thief, Value::Delete),
        (&thief, word("vault work\nlogin a;curl 9\n")),
        (&thief, Value::Text("vault work\n".into())),
        // Of a device that it is not.
        (&other, word("vault work\nlogin Mine 99999999999\n")),
        (&other, word("vault evil\nran planted\n")),
        (&marks[0], mark.clone()),
        (&marks[1], mark.clone()),
        (&marks[2], mark),
    ];
    for (n, (called, value)) in tries.into_iter().enumerate() {
        writes_by_hand(&mut s, 2, &[0, 1], 100 + n as u64, called, value);
    }
    assert_eq!(of(&s, 2), is);
    assert_eq!(of(&s, 0).len(), 1, "its own word alone");
    // The device whose name it wrote under says its own word all the same.
    logs_in(&mut s, 0, "work", "Desktop2");
    s.meet(&[0, 1]);
    assert_eq!(of(&s, 0).len(), 2);
    // More of its own it can add: that is a login or a name of its own.
    let more = word("vault else\nlogin More 99999999999\n");
    writes_by_hand(&mut s, 2, &[0, 1], 200, &thief, more);
    s.now += DAY;
    s.change(0, &[0, 1], &[2]);
    s.meet(&[0, 1]);
    let is = "work: end Laptop1, ran github, others; else: end More, ran, others; check";
    assert_eq!(asked(&s, 0), [format!("2?; {is}")]);
    assert_eq!(asked(&s, 1), [format!("2; {is}")]);
    assert_eq!(reminds(&s, 0), [2]);
}

/// **A flood pushes nothing out of the list that was seen before it, nor behind what
/// is shown** (S4), and the list says that it can lack something. Here the laptop set
/// every name itself, and no change of devices came since: the thief writes more names
/// than are kept, or deletes the real ones and sets them again behind its own.
#[test]
fn a_flood_pushes_out_no_name_that_the_laptop_itself_set() {
    // The larger one, in three rounds, is more than are kept.
    let past_the_bound = SECRET_PLACES_SEEN_MAX + 36;
    for flood in [130, past_the_bound] {
        let mut s = Several::of_one_person(3);
        logs_in(&mut s, 2, "work", "Laptop1");
        for one in ["db", "github", "prod"] {
            sets(&mut s, 2, one, "work", one);
        }
        s.meet(&[0, 1, 2]);
        assert!(!kept::is_full(&s[0].conn).unwrap());
        s.now += DAY;
        let rounds = if flood == 130 { 1 } else { 3 };
        for round in 0..rounds {
            for n in 0..flood / rounds {
                let to = Value::Other(at("work", &format!("x{round}")).to_entry());
                writes_by_hand(&mut s, 2, &[0], 1 + round as u64, &format!("n{n:04}"), to);
            }
        }
        for (n, one) in ["db", "github", "prod"].into_iter().enumerate() {
            writes_by_hand(&mut s, 2, &[0], 50 + n as u64, one, Value::Delete);
            if flood == 130 {
                let to = Value::Other(at("work", one).to_entry());
                writes_by_hand(&mut s, 2, &[0], 60 + n as u64, one, to);
            }
        }
        s.now += DAY;
        s.change(0, &[0, 1], &[2]);
        let list = &to_do(&s[0].conn, s.now).unwrap()[0];
        let others = &list.vaults[0].others;
        let first: Vec<&str> = others[..3].iter().map(|one| one.name.as_str()).collect();
        assert_eq!(first, ["db", "github", "prod"], "{flood}");
        assert_eq!(others.len(), SECRETS_MAX, "{flood}");
        assert_eq!(kept::is_full(&s[0].conn).unwrap(), flood != 130, "{flood}");
        assert!(list.vaults[0].more > 0, "{flood}");
    }
}

/// **The login that works is in the list, and first** (S4). A person logs in each day
/// with a token that lasts a month: what was seen first stays, whatever is written
/// later, and what has ended makes room. A false word with sixteen logins comes after.
#[test]
fn a_login_a_day_and_a_false_word_leave_the_login_that_works_in_the_list() {
    for days in [3, 20, 28, 90] {
        let mut s = Several::of_one_person(3);
        for day in 0..days {
            s.now += DAY;
            let now = s.tick();
            let (on, one) = (&s[2], format!("Day{day:02}"));
            logged_in(&on.conn, &vault("work"), &one, now + 30 * DAY, now).unwrap();
            says_its_word(&on.conn, &on.identity, now).unwrap();
            s.meet(&[0, 1, 2]);
        }
        let logins = |s: &Several| -> Vec<String> {
            let list = &to_do(&s[0].conn, s.now).unwrap()[0];
            let logins = list.vaults[0].logins.iter();
            logins.map(|one| one.accessor.clone()).collect()
        };
        let live = format!("Day{:02}", days - 1);
        s.now += 3600;
        let thief = word_name(&s.key(2)).unwrap();
        for part in 0..5 {
            let fakes: String = (0..16)
                .map(|n| format!("login F{part}{n:02} 99999999999\n"))
                .collect();
            let says = word(&format!("vault work\n{fakes}"));
            writes_by_hand(&mut s, 2, &[0, 1], 1_000 + part, &thief, says);
        }
        writes_by_hand(&mut s, 2, &[0, 1], 2_000, &thief, word(""));
        s.now += DAY;
        s.change(0, &[0, 1], &[2]);
        let shown = logins(&s);
        assert!(shown.contains(&live), "{days}: {shown:?}");
        // One can have ended since.
        assert!(shown.len() + 1 >= SECRET_LOGINS_SEEN_MAX, "{days}");
        assert!(kept::is_full(&s[0].conn).unwrap());
        let of_the_person: Vec<&String> =
            shown.iter().filter(|one| one.starts_with("Day")).collect();
        assert_eq!(of_the_person[0], &live, "the newest first");
    }
}

/// **A second stolen device can make the list longer, and not hide what is in it**
/// (S4): of a thousand vaults that it names sixteen are shown, those first that the
/// removed device used and those that were seen first. The status says the same.
#[test]
fn a_second_thief_that_names_vaults_hides_none() {
    let mut s = Several::of_one_person(4);
    sets(&mut s, 0, "github", "work", "a");
    logs_in(&mut s, 2, "home", "Laptop1");
    s.meet(&[0, 1, 2, 3]);
    for n in 0..1000 {
        let to = Value::Other(at(&format!("a{n:03}"), "x").to_entry());
        writes_by_hand(&mut s, 3, &[0, 1], 1, &format!("n{n:04}"), to);
    }
    s.now += DAY;
    s.change(0, &[0, 1, 3], &[2]);
    let list = &to_do(&s[0].conn, s.now).unwrap()[0];
    let vaults: Vec<&str> = list.vaults.iter().map(|at| at.vault.as_str()).collect();
    assert_eq!(vaults[..3], ["home", "work", "a000"]);
    assert_eq!(
        (vaults.len(), list.more_vaults),
        (SECRET_VAULTS_SHOWN_MAX, 1002 - 16)
    );
    assert_eq!(reminds(&s, 0), [2]);
}

/// A login that two devices have is said to be the other's too: the person who ends it
/// has to log in again there.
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
    let list = to_do(&s[0].conn, s.now).unwrap();
    let of = |n: usize| {
        let its = list.iter().find(|of| of.device == s.key(n)).unwrap();
        its.vaults[0].logins.clone()
    };
    let login = |accessor: &str, also: &[Option<[u8; 32]>]| ToEnd {
        accessor: accessor.into(),
        also: also.to_vec(),
    };
    let shared = login("Shared", &[None, Some(s.key(1))]);
    assert_eq!(of(2), [login("Alone", &[]), shared.clone()]);
    assert_eq!(of(3), [shared]);
    // One yes for each of them.
    says_yes(&mut s, 0, 2);
    assert_eq!(reminds(&s, 0), [3]);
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
            let list = &to_do(&s[n].conn, s.now).unwrap()[0];
            let first = &list.vaults[0];
            let places = first.ran.iter().chain(&first.others);
            let places: Vec<_> = places
                .map(|one| (one.at.clone().unwrap(), one.gone))
                .collect();
            let gone = how != "nothing";
            let is = ["github", "db", "prod"].map(|one| (at("work", one), gone));
            assert_eq!(places, is, "{how} {n}");
            let moved = how.starts_with("moves");
            assert_eq!(list.check.len(), if moved { 3 } else { 0 }, "{how} {n}");
        }
    }
}

/// **Who set a place goes by the devices that are left** (S4). What the thief
/// repointed is to be checked, also where another change of devices came between
/// and every device signed it again. What a person mended is not. A thief that
/// says that it brought its place along from another device is not believed, where a
/// device that is left had the name stand elsewhere: with a word or with none.
#[test]
fn what_the_thief_set_is_to_be_checked_whatever_came_between() {
    for (how, checks) in [
        ("plain", true),
        ("a change between", true),
        ("says it brought it", true),
        ("mended", false),
        ("mended on another", false),
        ("a thief with no word", true),
        ("a thief with no word says it brought it", true),
    ] {
        let mut s = Several::of_one_person(4);
        sets(&mut s, 0, "github", "work", "a");
        sets(&mut s, 0, "db", "work", "b");
        if !how.starts_with("a thief with no word") {
            logs_in(&mut s, 2, "work", "Laptop1");
        }
        s.meet(&[0, 1, 2, 3]);
        s.now += DAY;
        let thief = Value::Other(at("work", "thief").to_entry());
        if how.ends_with("says it brought it") {
            let link = Link::of(&thief, s.key(1));
            brings_by_hand(&mut s, 2, &[0, 1, 3], (9, "github", thief, &[link]));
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
            "mended" | "mended on another" => {
                let by = usize::from(how != "mended");
                sets(&mut s, by, "github", "work", "a");
                s.meet(&[0, 1, 2, 3]);
            }
            _ => {}
        }
        s.now += DAY;
        s.change(0, &[0, 1], &[2]);
        s.meet(&[0, 1]);
        for n in [0, 1] {
            let check = to_do(&s[n].conn, s.now).unwrap().remove(0).check;
            let check: Vec<&str> = check.iter().map(|(one, _)| one.as_str()).collect();
            let is: &[&str] = if checks { &["github"] } else { &[] };
            assert_eq!(check, is, "{how} {n}");
        }
        assert!(reminds(&s, 0).contains(&2), "{how}");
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
    let mut is = [
        "1?; work: end, ran, others a b c d; check",
        "2?; work: end Laptop1, ran, others a b c d; check",
    ];
    let lists = |s: &Several| {
        let mut lists = asked(s, 4);
        lists.sort();
        lists
    };
    is.sort();
    assert_eq!(lists(&s), is);
    s.meet(&[0, 4]);
    assert_eq!(lists(&s), is);
}

/// **What a device wrote under a name that is no secret's goes with it** (S1), whoever
/// signed it again since: nothing here could delete it.
#[test]
fn a_flood_goes_with_its_maker() {
    for between in [false, true] {
        let mut s = Several::of_one_person(5);
        s.now += DAY;
        s.change(0, &[0, 1, 3, 4], &[2]);
        s.meet(&[0, 1, 3, 4]);
        writes_by_hand(&mut s, 0, &[1, 0], 1, "later/one", Value::Other(vec![8]));
        for n in 0..700 {
            let called = format!("x/{n:04}");
            writes_by_hand(&mut s, 3, &[0, 1], 1, &called, Value::Other(vec![9]));
        }
        s.now += DAY;
        if between {
            s.change(0, &[0, 1, 3], &[4]);
            s.meet(&[0, 1]);
            s.now += DAY;
        }
        let gone: &[usize] = if between { &[3] } else { &[3, 4] };
        s.change(0, &[0, 1], gone);
        s.meet(&[0, 1]);
        for n in [0, 1] {
            let id = derive::channel_id(&s[n].own(SECRETS_CHANNEL_NAME)).unwrap();
            let held = entries::slots_held(&s[n].conn, &id).unwrap();
            assert_eq!(held, 1, "{between}: what no removed device wrote stays");
        }
    }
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

/// **A fault here undoes no removal** (rule 8), whatever of it cannot be read or
/// written. Where only the reminder cannot be written there is none, and the log says
/// so: a removal that is refused is worse.
#[test]
fn a_fault_in_what_a_removal_keeps_undoes_no_removal() {
    for (away, reminded) in [
        ("secrets_here", vec![2]),
        ("secret_places", vec![2]),
        ("secret_devices", vec![2]),
        ("secret_reminders", vec![]),
    ] {
        let mut s = Several::of_one_person(3);
        sets(&mut s, 0, "github", "work", "a");
        logs_in(&mut s, 2, "work", "Laptop1");
        s.meet(&[0, 1, 2]);
        s.now += DAY;
        let gone = format!("ALTER TABLE {away} RENAME TO away;");
        s[0].conn.execute_batch(&gone).unwrap();
        s.change(0, &[0, 1], &[2]);
        assert!(!s[0].counts(&s.key(2)), "{away}");
        let back = format!("ALTER TABLE away RENAME TO {away};");
        s[0].conn.execute_batch(&back).unwrap();
        assert_eq!(reminds(&s, 0), reminded, "{away}");
        assert_eq!(references(&s[0]).len(), 1, "{away}: the name came along");
    }
}

/// **The lines go to the names that were seen first** (N6 of the fourth review): where
/// the one word that was heard names a vault that is none, with more names in it than
/// are shown, those that the person set are there.
#[test]
fn a_vault_that_is_none_takes_no_line_from_the_names_before_it() {
    let mut s = Several::of_one_person(3);
    for one in ["db", "github", "prod"] {
        sets(&mut s, 0, one, "work", one);
    }
    s.meet(&[0, 1, 2]);
    let thief = word_name(&s.key(2)).unwrap();
    let says = word("vault aa\nlogin Fake 99999999999\n");
    writes_by_hand(&mut s, 2, &[0], 100, &thief, says);
    for n in 0..SECRETS_MAX + 2 {
        let to = Value::Other(at("aa", "x").to_entry());
        writes_by_hand(&mut s, 2, &[0], 1, &format!("n{n:04}"), to);
    }
    s.now += DAY;
    s.change(0, &[0, 1], &[2]);
    let list = &to_do(&s[0].conn, s.now).unwrap()[0];
    let of = |n: usize| {
        let at = &list.vaults[n];
        (at.vault.as_str(), at.others.len(), at.more)
    };
    assert_eq!((of(0), of(1)), (("aa", SECRETS_MAX - 3, 5), ("work", 3, 0)));
}

/// **The device that was removed last comes first, with when that was** (N7 of the
/// fourth review): on a device that reminds, and on another. One that joined since does
/// not know when. Neither does one that was off for the removal and for a change after
/// it: it shows no day, and not one from before, and that device comes first there.
#[test]
fn the_device_that_was_removed_last_comes_first() {
    let mut s = Several::of_one_person(5);
    s.machines.push(Machine::new(9));
    sets(&mut s, 0, "github", "work", "a");
    s.meet(&[0, 1, 2, 3, 4]);
    let mut when = Vec::new();
    for (stay, gone) in [(vec![0, 1, 3, 4], 2), (vec![0, 1, 3], 4), (vec![0, 1], 3)] {
        s.now += 30 * DAY;
        when.push(s.now + 1);
        s.change(0, &stay, &[gone]);
        s.pass(0, 1);
    }
    let order = |s: &Several, n: usize| -> Vec<(usize, Option<i64>)> {
        let lists = to_do(&s[n].conn, s.now).unwrap().into_iter();
        let number = |key: &[u8; 32]| (0..6).find(|n| s.key(*n) == *key).unwrap();
        lists
            .map(|of| (number(&of.device), of.removed_at))
            .collect()
    };
    let is = [(3, Some(when[2])), (4, Some(when[1])), (2, Some(when[0]))];
    assert_eq!((order(&s, 0), order(&s, 1)), (is.to_vec(), is.to_vec()));
    assert!(matches!(s.add(0, 5), crate::adding::Accepted::Joined(_)));
    s.pass(0, 5);
    assert_eq!(order(&s, 5).len(), 3);

    s.now += 300 * DAY;
    s.change(0, &[0, 1], &[5]);
    s.now += DAY;
    let last = s.change(0, &[0, 1], &[]);
    let now = s.tick();
    crate::person::shown(&s[1].conn, &s[1].identity, &last, now).unwrap();
    assert_eq!(order(&s, 1), [&[(5, None)][..], &is].concat());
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

/// Only a device's word stays behind at a change. What a later version writes beside
/// it goes along, in the forms that are planned and in any other.
#[test]
fn what_this_version_does_not_know_goes_along() {
    let key = encode_public_key(&crate::several::identity_of(3).public_key()).unwrap();
    for (called, is) in [
        ("github", false),
        ("value/github", false),
        ("opener/github/1", false),
        ("policy/github", false),
        ("device/", false),
        ("device/x", false),
        (&format!("device/{key}/more"), false),
        (&format!("device/{key}"), true),
        (&format!("done/{key}/work"), false),
    ] {
        assert_eq!(is_a_word(called), is, "{called}");
    }
}
