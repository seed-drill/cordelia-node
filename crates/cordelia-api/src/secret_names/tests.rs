//! The names of a person's secrets on several devices (decision 2026-12-22
//! (secrets), rule 8).

use super::*;

use cordelia_storage::person as held_rows;

use crate::adding::Accepted;
use crate::names;
use crate::person::secrets_left_behind;
use crate::several::{Machine, Several, entry_by};

const DAY: i64 = 24 * 60 * 60;

fn name(text: &str) -> SecretName {
    SecretName::of(text).unwrap()
}

fn at(path: &str) -> Reference {
    Reference::of("work", "secret", path, "token").unwrap()
}

/// Add `text` on device `n`, over what it holds there.
fn adds(s: &mut Several, n: usize, text: &str, path: &str) {
    let now = s.tick();
    let on = &s[n];
    let over = of(&on.conn, &name(text)).unwrap();
    let over = over.and_then(|one| match one.kept() {
        Ok(Kept::Vault(over)) => Some(over),
        _ => None,
    });
    let (to, over) = (at(path), over.as_ref());
    let done = add(&on.conn, &on.identity, &name(text), &to, over, false, now);
    assert_eq!(done.unwrap(), Done::Yes, "{text}");
}

/// Where `text` points on `on`, and whether it waits for a yes there.
fn points(on: &Machine, text: &str) -> Option<(Reference, bool)> {
    let one = of(&on.conn, &name(text)).unwrap()?;
    match one.kept() {
        Ok(Kept::Vault(to)) => Some((to, one.waits())),
        other => panic!("{other:?}"),
    }
}

fn runs(s: &mut Several, n: usize, text: &str, path: &str) -> Done {
    let now = s.tick();
    ran(&s[n].conn, &name(text), &at(path), false, now).unwrap()
}

/// The names of `on`, in the order in which it lists them.
fn listed(on: &Machine) -> Vec<String> {
    let listed = list(&on.conn, &Default::default()).unwrap();
    listed
        .secrets
        .iter()
        .map(|one| one.name.to_string())
        .collect()
}

/// The key that `on` first saw what `text` points to now under.
fn first_seen_by(on: &Machine, text: &str) -> Option<[u8; 32]> {
    let one = of(&on.conn, &name(text)).unwrap()?;
    one.here?.new.map(|new| new.by)
}

/// Every device holds the channel from its start, with no act, and no list of
/// names has it: what is added on one device is on each other, and what is
/// removed goes there too. It says who set each.
#[test]
fn a_secret_that_is_added_reaches_every_device() {
    let mut s = Several::of_one_person(2);
    assert_eq!(listed(&s[1]), [""; 0]);
    adds(&mut s, 0, "github", "a");
    s.meet(&[0, 1]);
    assert_eq!(points(&s[1], "github"), Some((at("a"), false)));
    let there = of(&s[1].conn, &name("github")).unwrap().unwrap();
    assert_eq!((there.set_by, there.here), (Some(s.key(0)), None));
    for n in [0, 1] {
        assert!(held_rows::names(&s[n].conn).unwrap().is_empty());
        assert!(names::listed(&s[n].conn).unwrap().is_empty());
        assert!(names::not_names(&s[n].conn).unwrap().is_empty());
        assert!(
            names::channel_held(&s[n].conn, SECRETS_CHANNEL_NAME)
                .unwrap()
                .is_some()
        );
    }
    let alone = Machine::new(9);
    assert_eq!(
        names::channel_held(&alone.conn, SECRETS_CHANNEL_NAME).unwrap(),
        None
    );
    assert!(!names::is_a_name(SECRETS_CHANNEL_NAME));

    // Over what this device holds now, whoever set it.
    adds(&mut s, 1, "github", "b");
    s.meet(&[0, 1]);
    assert_eq!(points(&s[1], "github"), Some((at("b"), false)));
    let now = s.tick();
    let gone = remove(&s[1].conn, &s[1].identity, &name("github"), now);
    assert_eq!(gone.unwrap(), Done::Yes);
    s.meet(&[0, 1]);
    for n in [0, 1] {
        assert_eq!(points(&s[n], "github"), None);
        let again = remove(&s[n].conn, &s[n].identity, &name("github"), now);
        assert_eq!(again.unwrap(), Done::NoSuchSecret);
    }
}

/// What another device set meanwhile is not written over by a yes to what was
/// there before (rule 1), nor is a form that this version does not know, by an
/// `add`, an `rm` or a run.
#[test]
fn what_was_not_shown_and_what_is_newer_are_not_written_over() {
    let mut s = Several::of_one_person(2);
    adds(&mut s, 0, "github", "a");
    s.meet(&[0, 1]);
    adds(&mut s, 1, "github", "b");
    s.meet(&[0, 1]);
    let now = s.tick();
    let on = &s[0];
    let set = |over: Option<&Reference>| {
        let github = name("github");
        add(&on.conn, &on.identity, &github, &at("c"), over, false, now).unwrap()
    };
    assert_eq!(set(None), Done::NotAsShown);
    assert_eq!(set(Some(&at("a"))), Done::NotAsShown);
    assert_eq!(points(on, "github").unwrap().0, at("b"));
    assert_eq!(set(Some(&at("b"))), Done::Yes);

    let secret = s[1].own(SECRETS_CHANNEL_NAME);
    let newer = entry_by(
        &s[1].identity,
        &secret,
        1,
        "newer",
        Value::Other(vec![2, 0xff]),
        &[],
    );
    entries::store(&s[1].conn, &newer, now).unwrap();
    s.meet(&[0, 1]);
    let on = &s[0];
    let one = of(&on.conn, &name("newer")).unwrap().unwrap();
    assert_eq!(one.kept(), Ok(Kept::Newer(2)));
    for over in [None, Some(&at("c"))] {
        let done = add(
            &on.conn,
            &on.identity,
            &name("newer"),
            &at("c"),
            over,
            false,
            now,
        );
        assert_eq!(done.unwrap(), Done::Newer);
    }
    assert_eq!(
        remove(&on.conn, &on.identity, &name("newer"), now).unwrap(),
        Done::Newer
    );
    let run = ran(&on.conn, &name("newer"), &at("c"), false, now);
    assert_eq!(run.unwrap(), Done::NotAsShown);
}

/// **A name that another device repointed does not run here until a person
/// says yes** (S1), whoever signed it, and says under whose key it was first
/// seen. A name that never ran here nor was added here runs as it is.
#[test]
fn a_name_that_was_repointed_waits_for_a_yes() {
    let mut s = Several::of_one_person(3);
    adds(&mut s, 0, "github", "a");
    s.meet(&[0, 1, 2]);
    // Its first run on a device takes it as it is.
    assert_eq!(runs(&mut s, 1, "github", "a"), Done::Yes);
    adds(&mut s, 2, "github", "elsewhere");
    s.meet(&[0, 1, 2]);
    for n in [0, 1] {
        assert_eq!(
            points(&s[n], "github"),
            Some((at("elsewhere"), true)),
            "{n}"
        );
        assert_eq!(first_seen_by(&s[n], "github"), Some(s.key(2)));
        assert_eq!(runs(&mut s, n, "github", "elsewhere"), Done::NotAsShown);
        assert_eq!(runs(&mut s, n, "github", "a"), Done::NotAsShown);
    }
    // A yes is to what was shown.
    let accepts = |on: &Machine, to: &str| accept(&on.conn, &name("github"), &at(to)).unwrap();
    assert_eq!(accepts(&s[1], "a"), Done::NotAsShown);
    assert_eq!(accepts(&s[1], "elsewhere"), Done::Yes);
    assert_eq!(accepts(&s[1], "elsewhere"), Done::NotAsShown);
    assert_eq!(runs(&mut s, 1, "github", "elsewhere"), Done::Yes);
    // It is for that device alone. And where the name comes to point where it
    // did, it waits for nothing.
    assert_eq!(points(&s[0], "github"), Some((at("elsewhere"), true)));
    adds(&mut s, 2, "github", "a");
    s.meet(&[0, 1, 2]);
    assert_eq!(points(&s[0], "github"), Some((at("a"), false)));
    assert_eq!(points(&s[1], "github"), Some((at("a"), true)));

    // A name that a person removed here and another device sets again waits.
    let now = s.tick();
    remove(&s[0].conn, &s[0].identity, &name("github"), now).unwrap();
    s.meet(&[0, 1, 2]);
    adds(&mut s, 2, "github", "elsewhere");
    s.meet(&[0, 1, 2]);
    assert_eq!(points(&s[0], "github"), Some((at("elsewhere"), true)));
}

/// **So it is after this device carried the entry** at a change of the
/// person's devices, which signs it under its own key: before the removal of
/// the device that repointed it, and after. What a removed key writes later is
/// not taken (S1, S4).
#[test]
fn a_repointed_name_waits_after_a_carry_too() {
    let mut s = Several::of_one_person(3);
    adds(&mut s, 0, "github", "a");
    adds(&mut s, 0, "late", "a");
    s.meet(&[0, 1, 2]);
    assert_eq!(runs(&mut s, 1, "github", "a"), Done::Yes);
    adds(&mut s, 2, "github", "elsewhere");
    s.meet(&[0, 1, 2]);
    // Long after: what a removed device wrote in the last minutes is cut.
    s.now += DAY;
    s.pass(0, 1);
    let thief = s[2].own(SECRETS_CHANNEL_NAME);
    s.change(0, &[0, 1], &[2]);
    s.meet(&[0, 1]);
    for n in [0, 1] {
        let one = of(&s[n].conn, &name("github")).unwrap().unwrap();
        assert_ne!(one.set_by, Some(s.key(2)), "it was carried");
        assert_eq!(points(&s[n], "github"), Some((at("elsewhere"), true)));
        assert_eq!(first_seen_by(&s[n], "github"), Some(s.key(2)));
        assert_eq!(runs(&mut s, n, "github", "elsewhere"), Done::NotAsShown);
    }
    // Its key signs nothing that is taken, in either generation.
    for channel in [thief, s[0].own(SECRETS_CHANNEL_NAME)] {
        let value = Value::Other(at("later").to_entry());
        let entry = entry_by(&s[2].identity, &channel, 900, "late", value, &[]);
        let now = s.tick();
        crate::take::take(&s[0].conn, &s[0].identity, &entry, now).unwrap();
    }
    assert_eq!(points(&s[0], "late"), Some((at("a"), false)));
    // A second change keeps it all.
    s.change(0, &[0, 1], &[]);
    s.meet(&[0, 1]);
    assert_eq!(points(&s[1], "github"), Some((at("elsewhere"), true)));
    assert_eq!(first_seen_by(&s[1], "github"), Some(s.key(2)));
}

/// **What a removed device set just before its removal is cut,** as in any own
/// channel (2026-10-24, rule 7): the name goes back to where it pointed before.
#[test]
fn a_repoint_in_the_last_minutes_before_a_removal_is_cut() {
    let mut s = Several::of_one_person(3);
    adds(&mut s, 0, "github", "a");
    s.meet(&[0, 1, 2]);
    s.now += DAY;
    adds(&mut s, 2, "github", "elsewhere");
    adds(&mut s, 2, "planted", "b");
    s.meet(&[0, 1, 2]);
    assert_eq!(points(&s[0], "github"), Some((at("elsewhere"), true)));
    s.change(0, &[0, 1], &[2]);
    s.meet(&[0, 1]);
    for n in [0, 1] {
        assert_eq!(points(&s[n], "github"), Some((at("a"), false)));
        assert_eq!(points(&s[n], "planted"), None);
    }
}

/// A name with a `/` in it is no secret's: it is passed over, and carried. So
/// is any other that is none.
#[test]
fn a_name_that_is_no_secrets_is_passed_over_and_carried() {
    let mut s = Several::of_one_person(2);
    adds(&mut s, 0, "github", "a");
    let secret = s[0].own(SECRETS_CHANNEL_NAME);
    let others = ["device/abc", "later/github", "Not One"];
    for other in others {
        let value = Value::Other(vec![9, 9]);
        let entry = entry_by(&s[0].identity, &secret, 1, other, value, &[]);
        entries::store(&s[0].conn, &entry, s.now).unwrap();
    }
    assert_eq!(listed(&s[0]), ["github"]);
    assert_eq!(
        list(&s[0].conn, &Default::default()).unwrap().passed_over,
        0
    );
    s.meet(&[0, 1]);
    s.change(1, &[0, 1], &[]);
    for other in others {
        let held = s[1].slot(SECRETS_CHANNEL_NAME, other).current.unwrap();
        assert_eq!(held.value, Value::Other(vec![9, 9]), "{other}");
    }
    assert_eq!(listed(&s[1]), ["github"]);
}

/// Those that ran here come first, the latest first, then those that were added
/// here, then the newest; and past 128 a reader says how many it passed over.
/// `add` refuses then, and not for a name that is there or that was deleted
/// (rule 1).
#[test]
fn a_reader_takes_128_names_and_an_add_makes_no_more() {
    let mut s = Several::of_one_person(2);
    adds(&mut s, 0, "added", "a");
    for one in ["ran", "older", "newer"] {
        adds(&mut s, 1, one, "a");
        s.pass(1, 0);
    }
    assert_eq!(runs(&mut s, 0, "ran", "a"), Done::Yes);
    assert_eq!(listed(&s[0]), ["ran", "added", "newer", "older"]);
    for n in 0..SECRETS_MAX - 4 {
        adds(&mut s, 0, &format!("n{n}"), "a");
    }
    let now = s.tick();
    let more = |on: &Machine, new: &str| {
        add(
            &on.conn,
            &on.identity,
            &name(new),
            &at("a"),
            None,
            false,
            now,
        )
        .unwrap()
    };
    assert_eq!(more(&s[0], "one-more"), Done::NoRoom);
    adds(&mut s, 0, "n5", "b");
    remove(&s[0].conn, &s[0].identity, &name("n7"), now).unwrap();
    assert_eq!(more(&s[0], "one-more"), Done::Yes);
    // Another device that has not heard adds its own.
    for n in 0..3 {
        assert_eq!(more(&s[1], &format!("m{n}")), Done::Yes);
    }
    s.pass(1, 0);
    let read = list(&s[0].conn, &Default::default()).unwrap();
    assert_eq!((read.secrets.len(), read.passed_over), (SECRETS_MAX, 3));
    assert_eq!(read.secrets[0].name, name("ran"));
}

/// On a device that follows no phrase the names are in no channel, and work as
/// they do in one.
#[test]
fn a_device_with_no_phrase_keeps_its_names_itself() {
    let mut s = Several::new(1);
    assert!(!sync(&s[0].conn).unwrap());
    adds(&mut s, 0, "github", "a");
    adds(&mut s, 0, "db", "a");
    adds(&mut s, 0, "github", "b");
    assert_eq!(points(&s[0], "github"), Some((at("b"), false)));
    assert_eq!(runs(&mut s, 0, "github", "b"), Done::Yes);
    assert_eq!(runs(&mut s, 0, "github", "a"), Done::NotAsShown);
    assert_eq!(listed(&s[0]), ["github", "db"]);
    let now = s.tick();
    remove(&s[0].conn, &s[0].identity, &name("db"), now).unwrap();
    assert_eq!(listed(&s[0]), ["github"]);
    assert_eq!(sent_nowhere(&s[0].conn, &s[0].identity).unwrap(), 0);
}

/// The names of a device move into the channel once, and until then they work
/// as they did. A name that the channel has a word on is not written over: what
/// stands there waits for a yes on the device whose name pointed elsewhere, and
/// a delete stands (rule 8).
#[test]
fn the_names_of_a_device_move_in_once() {
    let mut s = Several::new(2);
    s.make_phrase(0);
    adds(&mut s, 0, "both", "of-0");
    adds(&mut s, 0, "gone", "of-0");
    let now = s.tick();
    remove(&s[0].conn, &s[0].identity, &name("gone"), now).unwrap();
    for one in ["both", "gone", "only"] {
        adds(&mut s, 1, one, "of-1");
    }
    assert!(matches!(s.add(0, 1), Accepted::Joined(_)));
    // Before the channel was read, each is as it was, and none is written.
    assert_eq!(points(&s[1], "both"), Some((at("of-1"), false)));
    assert_eq!(runs(&mut s, 1, "only", "of-1"), Done::Yes);
    let channel = s[1].own(SECRETS_CHANNEL_NAME);
    assert!(s[1].stored_in(&channel).is_empty());

    s.meet(&[0, 1]);
    assert_eq!(points(&s[1], "both"), Some((at("of-0"), true)));
    assert_eq!(points(&s[1], "gone"), None);
    let now = s.tick();
    // Not while the look of a recovery goes on.
    meta::set(&s[1].conn, meta::PERSON_LOOK_PENDING, "1").unwrap();
    assert_eq!(move_in(&s[1].conn, &s[1].identity, now).unwrap(), 0);
    meta::remove(&s[1].conn, meta::PERSON_LOOK_PENDING).unwrap();
    assert_eq!(move_in(&s[1].conn, &s[1].identity, now).unwrap(), 1);
    assert!(kept::apart(&s[1].conn).unwrap().is_empty());
    s.meet(&[0, 1]);
    assert_eq!(points(&s[0], "only"), Some((at("of-1"), false)));
    assert_eq!(points(&s[0], "both"), Some((at("of-0"), false)));
    // Once: a name that is deleted then does not come back by it.
    remove(&s[0].conn, &s[0].identity, &name("only"), now).unwrap();
    s.meet(&[0, 1]);
    assert_eq!(move_in(&s[1].conn, &s[1].identity, now).unwrap(), 0);
    assert_eq!(listed(&s[1]), ["both"]);
}

/// A device that leaves its phrase keeps the names that it had, and what it
/// knew of them, as `cordelia init --new-key` says; and nothing of the channel.
#[test]
fn a_device_that_leaves_keeps_its_names() {
    let mut s = Several::of_one_person(2);
    adds(&mut s, 0, "github", "a");
    adds(&mut s, 0, "gone", "a");
    s.meet(&[0, 1]);
    let now = s.tick();
    remove(&s[0].conn, &s[0].identity, &name("gone"), now).unwrap();
    s.meet(&[0, 1]);
    assert_eq!(runs(&mut s, 1, "github", "a"), Done::Yes);
    let channel = s[1].own(SECRETS_CHANNEL_NAME);
    let on = &s[1];
    crate::leaving::forget(&on.conn, &on.identity, false, now).unwrap();
    assert!(!on.follows_a_phrase() && on.stored_in(&channel).is_empty());
    assert_eq!(listed(on), ["github"]);
    let one = of(&on.conn, &name("github")).unwrap().unwrap();
    assert_eq!(one.set_by, None);
    assert!(one.here.unwrap().ran_at.is_some());
}

/// A fault in the channel whose secret is `channel`: nothing of it is dropped.
fn refuses_to_let_go(channel: &[u8; 32], raise: &str) -> String {
    format!(
        "CREATE TEMP TRIGGER refused BEFORE DELETE ON entries WHEN OLD.channel_id = X'{}'
         BEGIN SELECT RAISE({raise}, 'a fault in the channel of secrets'); END",
        hex::encode(derive::channel_id(channel).unwrap()),
    )
}

/// **A fault in this one channel undoes no removal** (rule 8): the change is
/// applied, and the memory comes along. The names do not, and nothing brings
/// them in by itself: not the next start, and not the next change. What a person
/// sets since is what stands.
#[test]
fn a_removal_is_applied_though_the_names_of_secrets_cannot_be_carried() {
    let mut s = Several::of_one_person(3);
    s.hold(&[0, 1], "notes");
    s.write(0, "notes", "a.md", "memory");
    adds(&mut s, 0, "github", "a");
    adds(&mut s, 0, "edited", "a");
    adds(&mut s, 0, "edited", "older");
    s.meet(&[0, 1, 2]);
    s.now += DAY;
    let old = s[0].own(SECRETS_CHANNEL_NAME);
    // What the carry does last fails, when all of it is written.
    s[0].conn
        .execute_batch(&refuses_to_let_go(&old, "ABORT"))
        .unwrap();
    s.change(0, &[0, 1], &[2]);
    assert_eq!(s[0].number(), 2);
    assert!(!s[0].counts(&s.key(2)));
    assert_eq!(s[0].text("notes", "a.md").as_deref(), Some("memory"));
    let left = derive::channel_id(&old).unwrap();
    assert_eq!(secrets_left_behind(&s[0].conn).unwrap(), [left]);
    // Nothing is sent to a relay under the secret that was left.
    let sends = crate::at_relays::channels(&s[0].conn, &s[0].identity).unwrap();
    assert!(!sends.iter().any(|own| own.id == left));
    assert!(listed(&s[0]).is_empty());

    s[0].conn.execute_batch("DROP TRIGGER refused").unwrap();
    adds(&mut s, 0, "edited", "newest");
    s.change(0, &[0, 1], &[]);
    assert_eq!(listed(&s[0]), ["edited"]);
    assert_eq!(points(&s[0], "edited"), Some((at("newest"), false)));
    assert_eq!(
        secrets_left_behind(&s[0].conn).unwrap(),
        [left],
        "it is said"
    );
}

// ── The bounds ───────────────────────────────────────────────────────

/// Device `by` signs `many` entries as a program of its own would, each under
/// `called` and a number, and `to` is handed them. Returns how many it took.
fn floods(s: &mut Several, by: usize, to: usize, called: &str, many: usize) -> usize {
    let channel = s[by].own(SECRETS_CHANNEL_NAME);
    let mut taken = 0;
    for n in 0..many {
        let value = Value::Other(at("planted").to_entry());
        let named = format!("{called}{n:04}");
        let entry = entry_by(&s[by].identity, &channel, 1, &named, value, &[]);
        let now = s.tick();
        let took = crate::take::take(&s[to].conn, &s[to].identity, &entry, now).unwrap();
        taken += usize::from(!matches!(took, crate::take::Taken::Refused(_)));
    }
    taken
}

/// How many names of any kind `on` holds in the channel.
fn holds(on: &Machine) -> usize {
    let channel = derive::channel_id(&on.own(SECRETS_CHANNEL_NAME)).unwrap();
    entries::slots_held(&on.conn, &channel).unwrap()
}

/// **A device that was taken over cannot fill the channel** (S1): a device holds
/// so many names, and what came first is not pushed out by what comes later. A
/// name that is held is still changed. After its removal nothing is left of what
/// it wrote under names that are no secret's, which nobody could delete.
#[test]
fn a_device_that_was_taken_over_cannot_fill_the_channel() {
    let mut s = Several::of_one_person(3);
    adds(&mut s, 0, "github", "a");
    adds(&mut s, 1, "db", "a");
    s.meet(&[0, 1, 2]);
    // What a later version of Cordelia writes beside a name.
    let later = |s: &Several, n: usize| {
        let channel = s[n].own(SECRETS_CHANNEL_NAME);
        let value = Value::Other(b"\x09of a later version".to_vec());
        entry_by(&s[n].identity, &channel, 1, "later/github", value, &[])
    };
    let value = later(&s, 1);
    for n in [0, 1] {
        let now = s.tick();
        crate::take::take(&s[n].conn, &s[n].identity, &value, now).unwrap();
    }
    assert_eq!(
        floods(&mut s, 2, 0, "x/", SECRETS_HELD_MAX + 20),
        SECRETS_HELD_MAX - 3
    );
    assert_eq!(holds(&s[0]), SECRETS_HELD_MAX);
    adds(&mut s, 1, "db", "b");
    adds(&mut s, 1, "new", "a");
    s.pass(1, 0);
    assert_eq!(points(&s[0], "db"), Some((at("b"), false)));
    assert_eq!(points(&s[0], "new"), None, "past what it holds");
    assert_eq!(listed(&s[0]).len(), 2);

    s.now += DAY;
    s.change(0, &[0, 1], &[2]);
    assert_eq!(holds(&s[0]), 3);
    s.meet(&[0, 1]);
    for n in [0, 1] {
        assert_eq!(points(&s[n], "new"), Some((at("a"), false)), "{n}");
        assert_eq!(holds(&s[n]), 4);
    }
}

/// **What goes along at a change has bounds, held longest first:** as many names
/// of secrets as a reader takes, and as many of anything else as leave room for
/// new names. So the channel is not full after a change, whoever filled it.
#[test]
fn what_goes_along_at_a_change_is_what_was_held_longest() {
    let mut s = Several::of_one_person(2);
    adds(&mut s, 0, "zoo", "a");
    s.meet(&[0, 1]);
    assert_eq!(floods(&mut s, 1, 0, "planted", 200), 200);
    assert_eq!(floods(&mut s, 1, 0, "x/", 700), 700);
    // A renewal: both devices stay, and this one signs what goes along.
    s.now += DAY;
    s.change(0, &[0, 1], &[]);
    assert_eq!(holds(&s[0]), SECRETS_MAX + SECRETS_OTHERS_CARRIED_MAX);
    let names = list(&s[0].conn, &Default::default()).unwrap();
    assert_eq!((names.secrets.len(), names.passed_over), (SECRETS_MAX, 0));
    assert_eq!(points(&s[0], "zoo"), Some((at("a"), false)));
    assert!(points(&s[0], "planted0126").is_some());
    assert!(points(&s[0], "planted0127").is_none());
    // There is room again: a person removes a name and adds one.
    let now = s.tick();
    let gone = remove(&s[0].conn, &s[0].identity, &name("planted0000"), now);
    assert_eq!(gone.unwrap(), Done::Yes);
    adds(&mut s, 0, "mine", "a");
    // Its delete goes along, so that no device brings the name back.
    s.now += DAY;
    s.change(0, &[0], &[1]);
    assert_eq!(points(&s[0], "planted0000"), None);
    let deleted = Channel::of(&s[0].conn).unwrap().unwrap();
    let deleted = deleted.under(&s[0].conn, "planted0000").unwrap().unwrap();
    assert!(deleted.version.value.is_delete());
}

/// **A yes is asked with the device whose own entry says what stands** (S1). A
/// thief repoints a name, another device of the person's mends it, and the
/// removal of the thief cuts the mend: the thief's place is back, and no device
/// of the person's is said to have set it. A name that a carry brought is said
/// to be brought.
#[test]
fn a_repointed_name_names_no_device_that_did_not_set_it() {
    let mut s = Several::of_one_person(4);
    adds(&mut s, 0, "github", "a");
    s.meet(&[0, 1, 2, 3]);
    assert_eq!(runs(&mut s, 3, "github", "a"), Done::Yes);
    let from = |s: &Several, n: usize| {
        let one = of(&s[n].conn, &name("github")).unwrap().unwrap();
        assert!(one.waits());
        let from = one.from().unwrap();
        let device = (0..4).find(|n| s.key(*n) == from.device).unwrap();
        (one.kept().unwrap(), device, from.brought)
    };
    let to = |path: &str| Kept::Vault(at(path));
    adds(&mut s, 2, "github", "thief");
    s.meet(&[0, 1, 2]);
    assert_eq!(from(&s, 0), (to("thief"), 2, false));
    s.now += DAY;
    adds(&mut s, 1, "github", "mended");
    s.meet(&[0, 1, 2]);
    assert_eq!(from(&s, 0), (to("mended"), 1, false));
    s.change(0, &[0, 1, 3], &[2]);
    // The mend is cut, and this device brought the thief's place along.
    assert_eq!(from(&s, 0), (to("thief"), 0, true));
    // One that was off all the while has it from there.
    s.pass(0, 3);
    assert_eq!(from(&s, 3), (to("thief"), 0, true));
}

/// **A fault that has the store undo everything undoes the change too,** as
/// before: the device stays as it was, whole, and goes on by the next try. No
/// half of a change is written.
#[test]
fn a_fault_that_ends_the_whole_write_leaves_no_half_of_a_change() {
    let mut s = Several::of_one_person(2);
    adds(&mut s, 0, "github", "a");
    s.meet(&[0, 1]);
    let change = s.change(0, &[0, 1], &[]);
    let old = s[1].own(SECRETS_CHANNEL_NAME);
    s[1].conn
        .execute_batch(&refuses_to_let_go(&old, "ROLLBACK"))
        .unwrap();
    let before = s[1].everything();
    let now = s.tick();
    assert!(crate::take::take(&s[1].conn, &s[1].identity, &change, now).is_err());
    assert_eq!((s[1].everything(), s[1].number()), (before, 1));
    s[1].conn.execute_batch("DROP TRIGGER refused").unwrap();
    s.pass(0, 1);
    assert_eq!(s[1].number(), 2);
    assert_eq!(points(&s[1], "github"), Some((at("a"), false)));
}

// ── Over the local API ───────────────────────────────────────────────

mod over_the_api {
    use super::*;

    use actix_web::{App, test, web};
    use serde_json::{Value as Json, json};

    use crate::several::Node;

    /// What the node of `state` answers at `path`: with `body`, or to a GET.
    async fn asks(state: &web::Data<AppState>, path: &str, body: Option<Json>) -> (u16, Json) {
        let app = App::new()
            .app_data(state.clone())
            .configure(crate::configure_device_routes);
        let app = test::init_service(app).await;
        let asked = match body {
            Some(body) => test::TestRequest::post().set_json(body),
            None => test::TestRequest::get(),
        };
        let path = format!("/api/v1/{path}");
        let answer = test::call_service(&app, asked.uri(&path).to_request()).await;
        let status = answer.status().as_u16();
        let body = test::read_body(answer).await;
        let read = serde_json::from_slice(&body);
        let text = || json!(String::from_utf8_lossy(&body));
        (status, read.unwrap_or_else(|_| text()))
    }

    /// What is in hex is a key, an ID or a sealed change, which each of two
    /// devices has of its own: how long it is stays.
    fn in_hex(said: &mut Json) {
        match said {
            Json::String(text) if text.len() >= 32 && hex::decode(&*text).is_ok() => {
                *text = format!("{} in hex", text.len());
            }
            Json::Array(all) => all.iter_mut().for_each(in_hex),
            Json::Object(all) => {
                // By the wall clock: the two are asked a moment apart.
                if let Some(at) = all.get_mut("relays_known_since") {
                    *at = Json::Null;
                }
                all.values_mut().for_each(in_hex);
            }
            _ => {}
        }
    }

    /// Everything that a node says of itself and of what it holds, but the numbers
    /// that move by themselves, and what it counts of its store as a whole.
    async fn all_that_it_says(state: &web::Data<AppState>) -> Vec<(String, Json)> {
        let mut said = Vec::new();
        for (path, body) in [
            ("devices/list", Some(json!({ "sent_to_no_relay": true }))),
            ("status", None),
            ("sync/status", Some(json!({}))),
            ("change/prepare", Some(json!({}))),
            ("channels/identity", Some(json!({}))),
            ("metrics", None),
            ("shared/list", Some(json!({}))),
            ("recover/look", Some(json!({}))),
            ("history/list", Some(json!({}))),
        ] {
            let (status, mut answer) = asks(state, path, body).await;
            if let Some(text) = answer.as_str() {
                let moves = [
                    "cordelia_uptime_seconds",
                    "cordelia_items_stored",
                    "cordelia_content_bytes_stored",
                    "cordelia_channels_active",
                    "cordelia_storage_bytes",
                ];
                let still = |line: &&str| !moves.iter().any(|at| line.contains(at));
                answer = text.lines().filter(still).collect();
            }
            if let Some(answer) = answer.as_object_mut() {
                answer.remove("uptime_secs");
            }
            in_hex(&mut answer);
            said.push((format!("{path} {status}"), answer));
        }
        said
    }

    /// **No status, no list and no count of what a device holds or has still to
    /// send says anything of the names of secrets** (rule 8): not where they wait,
    /// not where a relay has no room for them, and not where a change carried them.
    /// Each answer is what it was without them. Only `cordelia secret` speaks of
    /// them.
    #[actix_web::test]
    async fn nothing_else_says_anything_of_the_names_of_secrets() {
        let mut s = Several::of_one_person(2);
        s.hold(&[0], "lab");
        s.write(0, "lab", "notes.md", "one");
        // The names of three secrets are carried at a change, and one is written
        // after it. The device beside it has none.
        let with = |s: &mut Several, secrets: bool| {
            if secrets {
                for one in ["github", "db", "api"] {
                    adds(s, 0, one, "a");
                }
            }
            s.now = crate::several::START + 100;
            s.change(0, &[0, 1], &[]);
            if secrets {
                adds(s, 0, "later", "a");
            }
            s.now = crate::several::START + 200;
        };
        let relay = [7u8; 32];
        let mut without = Several::of_one_person(2);
        without.hold(&[0], "lab");
        without.write(0, "lab", "notes.md", "one");
        let mut said = Vec::new();
        for (mut of, secrets) in [(without, false), (s, true)] {
            with(&mut of, secrets);
            let on = &of[0];
            let channel = derive::channel_id(&on.own(SECRETS_CHANNEL_NAME)).unwrap();
            let held = entries::channel_entries_after(&on.conn, &channel, 0, 10).unwrap();
            assert_eq!(held.len(), if secrets { 4 } else { 0 });
            // The relay took everything else, and has no room for one of these.
            for own in crate::at_relays::channels(&on.conn, &on.identity).unwrap() {
                if own.id != channel {
                    for sent in [
                        cordelia_storage::at_relays::sent,
                        cordelia_storage::at_relays::carried,
                    ] {
                        sent(&on.conn, &relay, &own.id, i64::MAX / 2).unwrap();
                    }
                }
            }
            if let Some(last) = held.last() {
                cordelia_storage::at_relays::refused(&on.conn, &relay, &channel, last.seq).unwrap();
                assert_eq!(sent_nowhere(&on.conn, &on.identity).unwrap(), 4);
            }
            // Nothing of it is owed before this device says that it sent what it
            // carried.
            assert!(!crate::at_relays::carried_waits_at(&on.conn, &on.identity, &relay).unwrap());
            let state = crate::several::state_of(of.machines.remove(0));
            state
                .peers
                .write()
                .unwrap()
                .push(crate::state::PeerSnapshot {
                    key: cordelia_crypto::bech32::encode_public_key(&relay).unwrap(),
                    role: "relay".into(),
                    state: "hot".into(),
                    address: "relay.example:9474".into(),
                    connected_secs: 1000,
                    idle_secs: 0,
                });
            let state = web::Data::new(state);
            said.push(all_that_it_says(&state).await);
            let (_, listed) = asks(&state, "secrets/list", Some(json!({}))).await;
            let names = listed["secrets"].as_array().unwrap().len();
            assert_eq!(names, if secrets { 4 } else { 0 });
        }
        let (with, without) = (said.pop().unwrap(), said.pop().unwrap());
        for ((path, with), (_, without)) in with.iter().zip(&without) {
            assert!(path.ends_with("200"), "{path}: {with}");
            assert_eq!(with, without, "{path}");
            assert!(!with.to_string().contains("secrets"), "{path}: {with}");
        }
    }

    /// The local API reads and writes nothing under the reserved name (rule 8): a
    /// program that asks it does not get by the terminal that `add` and `accept`
    /// ask for. Nor does a folder map it, or a name of the person's stop it.
    #[actix_web::test]
    async fn the_local_api_takes_nothing_under_the_reserved_name() {
        let mut s = Several::of_one_person(1);
        adds(&mut s, 0, "github", "a");
        let state = crate::several::state_of(s.machines.remove(0));
        let state = web::Data::new(state);
        for (path, body) in [
            (
                "channels/publish",
                json!({ "channel": ":secrets", "key": "github", "content": "x" }),
            ),
            (
                "channels/delete-key",
                json!({ "channel": ":secrets", "key": "github" }),
            ),
            ("channels/entries", json!({ "channel": ":secrets" })),
            ("sync/map", json!({ "folder": "/work", "name": ":secrets" })),
            ("sync/unmap", json!({ "folder": ":secrets" })),
        ] {
            let (status, answer) = asks(&state, path, Some(body)).await;
            assert_eq!(status, 400, "{path}: {answer}");
            if path.starts_with("channels") {
                let says = answer["error"]["message"].as_str().unwrap();
                assert!(
                    says.contains("Only cordelia secret reads and changes them"),
                    "{says}"
                );
            }
        }
        let db = state.db.lock().unwrap();
        let one = of(&db, &name("github")).unwrap().unwrap();
        assert_eq!(one.kept(), Ok(Kept::Vault(at("a"))));
    }

    /// Where a change could not bring the names along, the status says so, with
    /// what a person can do, and so does `cordelia secret list`. Nothing is said
    /// once they came.
    #[actix_web::test]
    async fn names_that_a_change_left_behind_are_said_and_come_by_a_command() {
        let mut s = Several::of_one_person(1);
        adds(&mut s, 0, "github", "a");
        adds(&mut s, 0, "edited", "a");
        adds(&mut s, 0, "edited", "older");
        let old = s[0].own(SECRETS_CHANNEL_NAME);
        let at_the_relay = s[0].stored_in(&old);
        s[0].conn
            .execute_batch(&refuses_to_let_go(&old, "ABORT"))
            .unwrap();
        s.change(0, &[0], &[]);
        let now = s.now;
        let node = Node::of(s.machines.remove(0));
        let state = web::Data::from(node.state.clone());
        let says = async || {
            let (_, seen) = asks(&state, "devices/list", Some(json!({}))).await;
            let (_, listed) = asks(&state, "secrets/list", Some(json!({}))).await;
            let line = json!(crate::secrets::LEFT_BEHIND);
            (
                seen["says"].as_array().unwrap().contains(&line),
                listed["left_behind"] == true,
            )
        };
        assert_eq!(says().await, (true, true));
        // It is still said after a start.
        at_start(&state);
        assert_eq!(says().await, (true, true));
        state
            .db
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER refused")
            .unwrap();
        // One name is set anew since: it stands, though the relay has another
        // place at a higher revision. The other comes back as it was.
        {
            let (db, to) = (state.db.lock().unwrap(), at("newest"));
            let set = add(&db, &state.identity, &name("edited"), &to, None, false, now);
            assert_eq!(set.unwrap(), Done::Yes);
        }
        node.relay_holds(&old, &at_the_relay);
        let carry = json!({ "name": SECRETS_CHANNEL_NAME });
        assert_eq!(asks(&state, "carry", Some(carry)).await.0, 200);
        assert_eq!(says().await, (false, false));
        let db = state.db.lock().unwrap();
        let points = |text: &str| of(&db, &name(text)).unwrap().map(|one| one.kept());
        assert_eq!(points("github"), Some(Ok(Kept::Vault(at("a")))));
        assert_eq!(points("edited"), Some(Ok(Kept::Vault(at("newest")))));
        let left = derive::channel_id(&old).unwrap();
        let of_it = entries::channel_entries_after(&db, &left, 0, 1).unwrap();
        assert!(of_it.is_empty(), "what was left behind is gone");
    }

    // ── A carry by command, and a recovery ───────────────────────────────

    /// `cordelia sync carry :secrets` brings in what a device that counts had sent
    /// before a change, and the device never took (2026-10-04 §7.3). Of what a
    /// removed device set, `--from` with no name says how many, though no list has
    /// them (rule 8), and with this name lists the device. A name that comes so and
    /// points elsewhere waits for a yes.
    #[actix_web::test]
    async fn a_carry_by_command_takes_the_names_of_secrets() {
        let mut s = Several::of_one_person(3);
        adds(&mut s, 0, "github", "a");
        s.meet(&[0, 1, 2]);
        // These two reached the relay alone.
        adds(&mut s, 1, "github", "b");
        adds(&mut s, 1, "db", "b");
        cordelia_storage::secrets::stands_for(&s[0].conn, &name("db"), &at("a").to_entry(), false)
            .unwrap();
        adds(&mut s, 2, "planted", "a");
        let old = s[0].own(SECRETS_CHANNEL_NAME);
        let mut at_the_relay = s[1].stored_in(&old);
        at_the_relay.extend(s[2].stored_in(&old));
        s.change(0, &[0, 1], &[2]);
        let (one, two) = (s.key(1), s.key(2));
        let node = Node::of(s.machines.remove(0));
        node.relay_holds(&old, &at_the_relay);
        // Both wait for a pass that counts this channel: a carry judges against
        // what it read, and a change against what every relay has.
        let until = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let fetched = crate::commands::fetch(&node.state, false, until.into_std()).await;
        assert_eq!(fetched, crate::commands::Waited::Done);
        let wanted = || node.wanted.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(wanted(), 1);
        let done = crate::carrying::carry_name(&node.state, SECRETS_CHANNEL_NAME, false).await;
        assert_eq!(wanted(), 2);
        assert!(!node.state.own_channels.everything_is_wanted());
        assert_eq!(done.unwrap().tally.carried, 1);
        let state = web::Data::from(node.state.clone());
        {
            let db = state.db.lock().unwrap();
            // What the new channel has under a name stands.
            let github = of(&db, &name("github")).unwrap().unwrap();
            assert_eq!(github.kept(), Ok(Kept::Vault(at("a"))));
            let brought = of(&db, &name("db")).unwrap().unwrap();
            assert_eq!(brought.kept(), Ok(Kept::Vault(at("b"))));
            // This device ran it as something else, long ago.
            assert!(brought.waits());
            assert_eq!(brought.from().unwrap().device, one);
            assert!(!brought.from().unwrap().brought);
            assert_eq!(of(&db, &name("planted")).unwrap(), None);
        }
        let finds = async |body: Json| {
            let (status, read) = asks(&state, "carry/from/look", Some(body)).await;
            assert_eq!(status, 200, "{read}");
            let found = json!({ "found": read["read"] });
            asks(&state, "carry/from/look", Some(found)).await.1
        };
        let found = finds(json!({})).await;
        let devices = found["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 1, "{found}");
        assert_eq!(devices[0]["key"], hex::encode(two));
        assert_eq!(
            (&devices[0]["secrets"], &devices[0]["here"]),
            (&json!(1), &json!([]))
        );
        let found = finds(json!({ "name": SECRETS_CHANNEL_NAME })).await;
        assert_eq!(found["signed"][0]["key"], hex::encode(two), "{found}");
    }
}
