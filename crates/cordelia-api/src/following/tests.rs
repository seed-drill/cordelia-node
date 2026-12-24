//! Tests of following a repository (decision 2026-11-06 (joining), rules
//! 2.3 to 2.5): the plan of `cordelia subscribe` in a clone for each case
//! of rule 2.3, `--new` and the labels it makes, leaving, and the route
//! over a real clone on the disk.

use super::*;
use crate::git_list::ListAt;
use crate::several::Several;
use crate::shared::tests::{Shared, bob, holds, member, message, stores};
use cordelia_crypto::acts::Came;
use cordelia_storage::meta;
use serde_json::{Value, json};

/// The folder of every test here but the last, mapped as `project`.
const FOLDER: &str = "/home/bob/Work/project";

/// The repository's identity, as `https://example.org/team/project` names
/// it.
const REPOSITORY: &str = "example.org/team/project";

const FIRST: &str = "1111111111111111111111111111111111111111";
const SECOND: &str = "2222222222222222222222222222222222222222";

/// The key of the relay that the device knows by key, and that every
/// channel line of these tests names: a key that can be used, as a
/// relay's is.
fn relay() -> [u8; 32] {
    NodeIdentity::from_seed([0x52; 32]).unwrap().public_key()
}

/// The yes's last line, as rules 2.2 and 2.3 give it: who reads the
/// channel, every device of each person on the list (decision 2026-10-10,
/// property 19).
const WHO_READS: &str = "Who reads it: each device of each person on the list. Anyone in it \
                         can share it on. A device that only reads does not show anywhere.";

/// What the yes says subscribing does, as `subscribe <name>` says it.
const READ_AND_WRITE: &str = "Your agent project can then read and write in it, on each of your \
                              devices where it is mapped.";

fn own_relays() -> Vec<OwnRelay> {
    vec![OwnRelay {
        name: "relay.example.org:9474".into(),
        key: relay(),
    }]
}

/// Device `n` maps each folder as its name.
fn map(s: &Several, n: usize, mapped: &[(&str, &str)]) {
    let mapped: Vec<Value> = mapped
        .iter()
        .map(|(folder, name)| json!({ "folder": folder, "name": name }))
        .collect();
    meta::set(
        &s[n].conn,
        meta::SYNC_CLAUDE_MAPPINGS,
        &Value::from(mapped).to_string(),
    )
    .unwrap();
}

/// `count` devices of Bob's, each with sync on and [`FOLDER`] mapped.
fn devices(count: u16) -> Several {
    let s = bob(count);
    for n in 0..usize::from(count) {
        map(&s, n, &[(FOLDER, "project")]);
    }
    s
}

/// A key as `cordelia id` prints it.
fn id(key: &[u8; 32]) -> String {
    encode_public_key(key).unwrap()
}

/// The channel line of `channel`, at [`relay`], with `without`.
fn channel_line(channel: &Shared, without: &[[u8; 32]]) -> String {
    ChannelLine {
        channel: channel.id,
        relays: vec![relay()],
        without: without.to_vec(),
    }
    .to_line()
    .unwrap()
}

/// What device 0 read of its clone at `commit`, with `list` (or none):
/// where it follows the repository, whether `commit` comes after the last
/// one read is `comes_after`.
fn read_on(s: &Several, list: Option<&str>, commit: &str, comes_after: bool) -> ClonedRead {
    ClonedRead {
        identity: Identity::from_address("https://example.org/team/project").unwrap(),
        remote: "origin".into(),
        top: PathBuf::from(FOLDER),
        list: ClonedList {
            at: ListAt {
                commit: commit.into(),
                file: list.map(|list| list.as_bytes().to_vec()),
            },
            branch: "main".into(),
            fetched: None,
        },
        after_last: follow_row(s)
            .and_then(|row| row.last)
            .map(|last| AfterLast {
                last: last.commit,
                comes_after,
            }),
    }
}

/// The plan of device 0 in [`FOLDER`], of what was read.
fn plan_of(s: &Several, read: &ClonedRead, new: bool) -> Out<Plan<Following>> {
    plan(&s[0].conn, &s[0].identity, &own_relays(), read, new)
}

/// The plan of device 0 in [`FOLDER`], with `list` at `commit`, which
/// comes after any commit it read last.
fn planned(s: &Several, list: Option<&str>, commit: &str, new: bool) -> Out<Plan<Following>> {
    plan_of(s, &read_on(s, list, commit, true), new)
}

/// What the yes's first line says of the follow: the repository, from the
/// clone at [`FOLDER`] through `origin`, at `commit` by its first twelve
/// characters (rule 2.2).
fn follows_from(commit: &str) -> String {
    format!(
        "{REPOSITORY}, from your clone at {FOLDER} (origin, commit {})",
        &commit[..12]
    )
}

/// `template`, a line of rule 2.2 or 2.4, with each placeholder in angle
/// brackets filled by `values` in turn. The words are in the code, and no
/// record is read (decision 2026-12-19 (one model), rule 6).
fn says(template: &str, values: &[&str]) -> String {
    let mut out = String::new();
    let mut rest = template;
    let mut values = values.iter();
    while let Some(at) = rest.find('<') {
        let end = at + rest[at..].find('>').unwrap();
        out.push_str(&rest[..at]);
        out.push_str(values.next().expect("a value for each placeholder"));
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    assert!(values.next().is_none(), "a value too many for {template}");
    out
}

/// The first line of the yes of a device that waits to be handed the
/// channel of `words`, as rule 2.2 writes it, of the list at `commit`.
fn waits_for(commit: &str, words: &str) -> String {
    says(
        "This subscribes this device to <identity>, from your clone at <clone> (<remote>, commit \
         <commit>).\nIts list names channel <four words>, which you do not have, and this device \
         as <label>. A member's device shares it with you when it reads the list.\nYour agent \
         <agent> can then read and write in it, on each of your devices where it is mapped.",
        &[
            REPOSITORY,
            FOLDER,
            "origin",
            &commit[..12],
            words,
            "bob-laptop",
            "project",
        ],
    )
}

/// The word and the line of a refusal.
fn refusal<T: std::fmt::Debug>(out: Out<T>) -> (&'static str, String) {
    match out {
        Err(Failed::Refused(refusal)) => (refusal.word, refusal.line),
        other => panic!("{other:?}"),
    }
}

/// The follow of [`REPOSITORY`] on device 0.
fn follow_row(s: &Several) -> Option<follows::Follow> {
    follows::follow_of(&s[0].conn, REPOSITORY).unwrap()
}

/// Whether the agent `project` subscribes to `channel` on device 0.
fn subscribed(s: &Several, channel: &Shared) -> bool {
    crate::shared_messages::in_force(&s[0].conn)
        .unwrap()
        .iter()
        .any(|(of, agent)| *of == channel.id && agent == "project")
}

/// Device 0 says yes to `planned`, at `now`.
fn yes(s: &Several, planned: &Plan<Following>, now: i64) -> Vec<String> {
    make(&s[0].conn, &s[0].identity, &planned.what, now).unwrap()
}

/// A list that names no channel, and this device, is followed, and the
/// device waits (rule 2.3): its yes shows the repository, the commit, that
/// the list names no channel yet (rule 6), the key's label, and that
/// another yes names the channel once the list does (rule 2.8); on the
/// yes, the follow's row holds the clone, the commit read from it, and
/// the list. The plan alone writes nothing.
#[test]
fn a_list_that_names_this_device_and_no_channel_is_followed_and_waits() {
    let s = devices(1);
    let now = s.now + 10;
    let list = format!("# the team\n{}   bob-laptop\n", id(&s.key(0)));
    let planned = planned(&s, Some(&list), FIRST, false).unwrap();
    assert_eq!(
        planned.asks,
        format!(
            "This subscribes this device to {}.\nIts list names no channel yet, and this device \
             as bob-laptop. When the list names a channel, run cordelia subscribe here again. \
             Your yes then names that channel, and a member's device can share it with you.",
            follows_from(FIRST)
        )
    );
    assert!(follow_row(&s).is_none(), "a plan writes nothing");
    let said = yes(&s, &planned, now);
    assert_eq!(
        said,
        ["Subscribed. Run cordelia status to see how it goes."]
    );
    let row = follow_row(&s).unwrap();
    assert_eq!(
        (row.remote.as_str(), row.clone.as_str(), row.followed_at),
        ("origin", FOLDER, now)
    );
    assert_eq!(
        row.last,
        Some(LastRead {
            commit: FIRST.into(),
            at: now,
            from_clone: true
        })
    );
    assert_eq!(row.list.as_deref(), Some(list.as_bytes()));
}

/// A list that names a channel the person does not hold, and this device,
/// is followed, and the device waits to be handed it: the yes says rule
/// 2.3's line exactly, and shows the channel by its words.
#[test]
fn a_device_on_the_list_of_a_channel_it_does_not_hold_waits_to_be_handed_it() {
    let s = devices(1);
    let now = s.now + 10;
    let channel = Shared::of(9);
    let list = format!(
        "{}\n{} alice-laptop\n{} bob-laptop\n",
        channel_line(&channel, &[]),
        id(&member(1).public_key()),
        id(&s.key(0))
    );
    let planned = planned(&s, Some(&list), FIRST, false).unwrap();
    assert_eq!(
        planned.asks,
        [
            waits_for(FIRST, &channel_words(&channel.id)),
            says(WHO_READS, &[]),
        ]
        .join("\n")
    );
    assert!(matches!(planned.what.then, Then::Nothing));
    yes(&s, &planned, now);
    assert_eq!(follow_row(&s).unwrap().last.unwrap().commit, FIRST);
    assert!(!subscribed(&s, &channel));
}

/// The channel that a yes names is the follow's own from then on (rule
/// 2.8), whether the person holds it or waits for it; and the one that
/// `--new` makes. A yes to a list that names none names none, and leaves
/// the own channel as it was. A plan alone changes nothing.
#[test]
fn a_yes_names_the_follows_own_channel() {
    let s = devices(1);
    let now = s.now + 10;
    let own = |s: &Several| follow_row(s).unwrap().channel;
    let of = |channel: Option<&Shared>| {
        let line = channel.map(|channel| channel_line(channel, &[]));
        format!(
            "{}\n{} bob-laptop\n",
            line.unwrap_or_default(),
            id(&s.key(0))
        )
    };
    let held = holds(&s, 0, 7, "review", now);
    let waited_for = Shared::of(9);
    let plan = |list: &str, new: bool| planned(&s, Some(list), FIRST, new).unwrap();
    yes(&s, &plan(&of(None), false), now);
    assert_eq!(own(&s), None);
    let names_held = plan(&of(Some(&held)), false);
    assert_eq!(own(&s), None, "a plan names nothing");
    yes(&s, &names_held, now + 1);
    assert_eq!(own(&s), Some(held.id));
    yes(&s, &plan(&of(Some(&waited_for)), false), now + 2);
    assert_eq!(own(&s), Some(waited_for.id));
    yes(&s, &plan(&of(None), false), now + 3);
    assert_eq!(own(&s), Some(waited_for.id), "a yes that names none");
    // A yes to the channel that its own was made anew as leaves its own as
    // it was: the move takes the follow with it.
    yes(&s, &plan(&of(Some(&held)), false), now + 3);
    let alice = member(1);
    crate::members_read::tests::write_in(&s, &held, &[&alice], now + 3);
    let sealed = [alice.public_key(), s.key(0)];
    let offer = crate::members_read::tests::offer_by(&alice, &held, 21, &sealed, now + 3);
    stores(&s, 0, &offer, now + 3);
    yes(&s, &plan(&of(Some(&Shared::of(21))), false), now + 3);
    assert_eq!(own(&s), Some(held.id));
    yes(&s, &plan(&of(None), true), now + 4);
    let made = sharing::filed(&s[0].conn)
        .unwrap()
        .into_iter()
        .find(|filing| filing.name == "team/project")
        .unwrap();
    assert_eq!(own(&s), Some(made.channel));
}

/// A device that the list does not name is refused with rule 2.3's line,
/// and nothing is done: whether the list names a channel or not, and a
/// clone with no list, which is a list of no devices.
#[test]
fn a_device_not_on_the_list_is_refused_and_nothing_is_done() {
    let s = devices(1);
    let channel = Shared::of(9);
    let alice = format!("{} alice-laptop\n", id(&member(1).public_key()));
    let line = format!(
        "This device is not on the list of {REPOSITORY} at {FIRST}. Add it with a pull request. \
         Then run this command again."
    );
    for list in [
        Some(format!("{}\n{alice}", channel_line(&channel, &[]))),
        Some(alice.clone()),
        None,
    ] {
        let refused = refusal(planned(&s, list.as_deref(), FIRST, false));
        assert_eq!(refused, ("not_listed", line.clone()), "{list:?}");
    }
    assert!(follow_row(&s).is_none());
    assert!(follows::follows(&s[0].conn).unwrap().is_empty());
}

/// A list that names a twin of this device's key, and not the key as
/// `cordelia id` prints it, does not name this device: a member's share
/// to the twin is in a share pair channel this device never reads (rule
/// 4.4). It is refused plainly, with the key to list.
#[test]
fn a_twin_of_this_devices_key_on_the_list_is_refused_plainly() {
    let s = devices(1);
    let mut twin = s.key(0);
    twin[31] ^= 0x80;
    let line = format!(
        "The list of {REPOSITORY} names this device in another form. Give its device ID as \
         cordelia id prints it: {}.",
        id(&s.key(0))
    );
    let list = format!("{} bob-laptop\n", id(&twin));
    let refused = refusal(planned(&s, Some(&list), FIRST, false));
    assert_eq!(refused, ("twin_listed", line.clone()));
    let channel = Shared::of(7);
    let list = format!(
        "{}\n{} bob-laptop\n",
        channel_line(&channel, &[]),
        id(&twin)
    );
    let refused = refusal(planned(&s, Some(&list), FIRST, false));
    assert_eq!(refused, ("twin_listed", line));
    assert!(follow_row(&s).is_none());
    // The key itself is on the list.
    let list = format!("{} bob-laptop\n", id(&s.key(0)));
    let planned = planned(&s, Some(&list), FIRST, false).unwrap();
    assert!(
        planned.asks.contains(", and this device as bob-laptop."),
        "{}",
        planned.asks
    );
}

/// The line of a yes that says which channel `name` is (rule 2.8), where
/// nobody new gets it.
fn is_channel(name: &str, channel: &Shared) -> String {
    format!("\"{name}\" is channel {}.", channel_words(&channel.id))
}

/// A yes that ties a channel the person holds to a list says which channel
/// it is, by its words, and who gets it from this device by that yes (rule
/// 2.8): the devices of the list that are not in it, not after `without`,
/// and not the person's own, the first six and how many more. A yes to the
/// same list again, whose own channel it is then, says neither.
#[test]
fn a_yes_that_ties_a_channel_you_hold_says_who_gets_it() {
    let s = devices(2);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, left_out) = (member(1), member(2).public_key());
    stores(&s, 0, &message(&alice, &channel, 1, "hello", now), now);
    let list = |others: std::ops::RangeInclusive<u32>| {
        let mut list = format!("{}\n", channel_line(&channel, &[left_out]));
        for (key, label) in [(s.key(0), "bob-laptop"), (s.key(1), "bob-desktop")] {
            list.push_str(&format!("{} {label}\n", id(&key)));
        }
        list.push_str(&format!("{} alice\n", id(&alice.public_key())));
        for n in others {
            list.push_str(&format!("{} m{n}\n", id(&member(n).public_key())));
        }
        list
    };
    let plan = |list: &str| planned(&s, Some(list), FIRST, false).unwrap();
    let gets = |names: &str| {
        let is = is_channel("review", &channel);
        format!("\n{is} With this yes, this device also shares it with: {names}.\n")
    };
    let two = plan(&list(3..=4));
    assert!(two.asks.contains(&gets("m3 and m4")), "{}", two.asks);
    let many = plan(&list(3..=10));
    let named = "m3, m4, m5, m6, m7, m8 and 2 more";
    assert!(many.asks.contains(&gets(named)), "{}", many.asks);
    yes(&s, &two, now + 1);
    let again = plan(&list(3..=10));
    assert!(!again.asks.contains("is channel"), "{}", again.asks);
    assert!(!again.asks.contains("With this yes"), "{}", again.asks);
}

/// A person who holds the channel the list names follows the repository,
/// and the folder's agent is subscribed to it, with the channel shown by
/// the person's name for it (rules 2.2 and 2.3). Where the agent
/// subscribes already, it still follows, and never-back starts over (rule
/// 2.5). A holder whose key is not on the list follows too.
#[test]
fn a_holder_follows_and_its_agent_is_subscribed() {
    let mut s = devices(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let list = format!(
        "{}\n{} bob-laptop\n",
        channel_line(&channel, &[]),
        id(&s.key(0))
    );
    let first = planned(&s, Some(&list), FIRST, false).unwrap();
    assert_eq!(
        first.asks,
        [
            says(
                "This subscribes this device to <identity>, from your clone at <clone> (<remote>, \
                 commit <commit>).",
                &[REPOSITORY, FOLDER, "origin", &FIRST[..12]]
            ),
            says(
                "Its list names \"<name>\", which you have, and this device as <label>.",
                &["review", "bob-laptop"]
            ),
            READ_AND_WRITE.into(),
            format!(
                "{} With this yes, this device shares it with each device of that list.",
                is_channel("review", &channel)
            ),
            WHO_READS.into()
        ]
        .join("\n")
    );
    assert!(!subscribed(&s, &channel));
    let said = yes(&s, &first, now + 1);
    assert!(
        said[0].starts_with("Subscribed project to \"review\" from now on."),
        "{said:?}"
    );
    assert!(subscribed(&s, &channel));
    assert_eq!(follow_row(&s).unwrap().last.unwrap().commit, FIRST);

    // Subscribed already: it still follows. The yes says where this
    // device read last, and names the commit now read.
    let later = s.tick() + 10;
    let again = planned(&s, Some(&list), SECOND, false).unwrap();
    assert_eq!(
        again.asks,
        [
            format!("This subscribes this device to {}.", follows_from(SECOND)),
            "Its list names \"review\", which you have, and this device as bob-laptop.".into(),
            format!(
                "This device is subscribed to {REPOSITORY} already, from {FOLDER} at {}.",
                &FIRST[..12]
            ),
            WHO_READS.into(),
        ]
        .join("\n")
    );
    assert!(!again.asks.contains("does not come after"));
    assert_ne!(again.asks, first.asks, "the yes names the commit");
    yes(&s, &again, later);
    // Never-back starts over at the commit the yes named; the list, and
    // when it was first followed, stay (rule 2.5).
    let row = follow_row(&s).unwrap();
    let read = LastRead {
        commit: SECOND.into(),
        at: later,
        from_clone: true,
    };
    assert_eq!(
        (row.last, row.followed_at, row.list.as_deref()),
        (Some(read), now + 1, Some(list.as_bytes()))
    );

    // From this clone, at the commit last read: it says that, and nothing
    // of what the list names, which is not new.
    let same = planned(&s, Some(&list), SECOND, false).unwrap();
    assert_eq!(
        same.asks,
        [
            says(
                "This device is subscribed to <identity> already, from your clone at <clone> \
                 (<remote>, commit <commit>).",
                &[REPOSITORY, FOLDER, "origin", &SECOND[..12]]
            ),
            WHO_READS.into(),
        ]
        .join("\n")
    );

    // A holder that the list does not name follows too, and says so.
    let others = format!(
        "{}\n{} alice-laptop\n",
        channel_line(&channel, &[]),
        id(&member(1).public_key())
    );
    let unlisted = planned(&s, Some(&others), FIRST, false).unwrap();
    assert!(
        unlisted
            .asks
            .contains("Its list names \"review\", which you have, and not this device."),
        "{}",
        unlisted.asks
    );
}

/// A device that follows from this very clone, at this very commit, and
/// whose person said no yes to the channel that the list names, as after an
/// upgrade, is asked for one by its status (rule 2.8). The yes says what the
/// list names, and what it is for, and not only that this device is
/// subscribed already.
#[test]
fn a_yes_that_ties_the_channel_says_what_it_is_for() {
    let s = devices(1);
    let now = s.now + 10;
    let conn = &s[0].conn;
    let channel = holds(&s, 0, 8, "review", now);
    let list = format!(
        "{}\n{} bob-laptop\n",
        channel_line(&channel, &[]),
        id(&s.key(0))
    );
    follows::follow(conn, REPOSITORY, "origin", FOLDER, now).unwrap();
    let read = LastRead {
        commit: FIRST.into(),
        at: now,
        from_clone: true,
    };
    follows::read_done(conn, REPOSITORY, &read, list.as_bytes(), None).unwrap();
    let untied = planned(&s, Some(&list), FIRST, false).unwrap();
    for line in [
        format!("This device is subscribed to {REPOSITORY} already, from your clone at {FOLDER}"),
        "Its list names \"review\", which you have, and this device as bob-laptop.".into(),
        format!(
            "\"review\" is channel {}. With this yes, this device shares it with each device of \
             that list.",
            channel_words(&channel.id)
        ),
    ] {
        assert!(untied.asks.contains(&line), "{line}: {}", untied.asks);
    }
    // Once a yes tied it, nothing of it is new.
    yes(&s, &untied, now + 1);
    let tied = planned(&s, Some(&list), FIRST, false).unwrap();
    assert!(!tied.asks.contains("review"), "{}", tied.asks);
}

/// A channel the person dropped, or moved from, is not taken again, as
/// `accept --channel` refuses it: each said as rules 2.3 and 6 say it,
/// and nothing is done.
#[test]
fn a_dropped_channel_is_refused() {
    let s = devices(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 8, "old", now);
    let identity = &s[0].identity;
    sharing::make_drop(&s[0].conn, identity, &channel.id, "old", now + 1).unwrap();
    let list = format!(
        "{}\n{} bob-laptop\n",
        channel_line(&channel, &[]),
        id(&s.key(0))
    );
    assert_eq!(
        refusal(planned(&s, Some(&list), FIRST, false)),
        (
            "dropped",
            format!(
                "You dropped channel {}. This device does not receive a dropped channel again.",
                channel_words(&channel.id)
            )
        )
    );
    assert!(follow_row(&s).is_none());

    // A channel moved from is kept as a drop: rule 6 says what to do.
    let moved = holds(&s, 0, 9, "review", now + 2);
    let mut to = crate::lists::tests::filing(10, "review-2");
    to.came = Came::Moved(moved.id);
    crate::shared::tests::acts(&s, 0, Do::Move { from: moved.id, to }, now + 3);
    let list = format!(
        "{}\n{} bob-laptop\n",
        channel_line(&moved, &[]),
        id(&s.key(0))
    );
    assert_eq!(
        refusal(planned(&s, Some(&list), FIRST, false)),
        ("moved", MOVED_FROM.to_string())
    );
    assert!(follow_row(&s).is_none());
}

/// A list that names another follow's own channel replaces that follow: a
/// channel follows one repository (rule 2.5), and a repository
/// renamed, or a fork left for upstream, is followed anew this way. The
/// yes says which follow stops, naming the channel by the person's name
/// where they hold it, and else by its words; the plan stops nothing, and
/// the yes stops the other follow as this one begins. A follow of the same
/// repository again replaces nothing.
#[test]
fn a_channel_another_follow_names_replaces_that_follow() {
    let s = devices(1);
    let now = s.now + 10;
    let conn = &s[0].conn;
    let held = holds(&s, 0, 8, "review", now);
    let not_held = Shared::of(9);
    let other = "example.org/team/other";
    let line_of = |channel: &Shared| {
        format!(
            "{}\n{} bob-laptop\n",
            channel_line(channel, &[]),
            id(&s.key(0))
        )
    };
    for (channel, name) in [
        (&held, "\"review\"".to_string()),
        (
            &not_held,
            format!("channel {}", channel_words(&not_held.id)),
        ),
    ] {
        follows::follow(conn, other, "origin", "/home/bob/Work/other", now).unwrap();
        let read = LastRead {
            commit: FIRST.into(),
            at: now,
            from_clone: true,
        };
        follows::read_done(conn, other, &read, line_of(channel).as_bytes(), None).unwrap();
        // A list that only names it, with no yes, is no reason to stop.
        let plan = planned(&s, Some(&line_of(channel)), FIRST, false).unwrap();
        assert_eq!(plan.what.replaces, None);
        follows::set_channel(conn, other, &channel.id).unwrap();
        let planned = planned(&s, Some(&line_of(channel)), FIRST, false).unwrap();
        let stops = format!(
            "This ends the subscription of this device to {other}, which has {name} now. A \
             channel belongs to one repository only."
        );
        assert!(planned.asks.contains(&stops), "{}", planned.asks);
        assert!(
            follows::follow_of(conn, other).unwrap().is_some(),
            "a plan stops nothing"
        );
        yes(&s, &planned, now + 1);
        assert!(follows::follow_of(conn, other).unwrap().is_none());
        assert!(follow_row(&s).is_some());
        follows::unfollow(conn, REPOSITORY).unwrap();
    }
    // Its own list replaces nothing where the same repository is followed
    // again.
    let list = line_of(&held);
    yes(
        &s,
        &planned(&s, Some(&list), FIRST, false).unwrap(),
        now + 2,
    );
    let again = planned(&s, Some(&list), SECOND, false).unwrap();
    assert!(
        !again.asks.contains("This ends the subscription"),
        "{}",
        again.asks
    );
    assert_eq!(again.what.replaces, None);
}

/// The gate line of rule 6, for `label` on the list of `name`.
fn gate_line(label: &str, name: &str) -> String {
    format!(
        "{label} is on the list of {name}, but it was left out of the channel. Until its line is \
         deleted, or it writes in the channel, this device shares the channel with no one."
    )
}

/// A key left out of the channel and still listed holds the list back
/// (rule 1), but only from hand-overs and takes. A holder of the line's
/// channel is still a holder (rule 2.3): it follows, the yes says the gate
/// line of rule 6 for each such key, and the folder's agent is subscribed
/// now, as a subscription is neither a hand-over nor a take.
#[test]
fn a_key_left_out_and_still_listed_holds_the_list_back() {
    let s = devices(1);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let alice = member(1);
    let list = format!(
        "{}\n{} alice-laptop\n{} bob-laptop\n",
        channel_line(&channel, &[alice.public_key()]),
        id(&alice.public_key()),
        id(&s.key(0))
    );
    let held_back = planned(&s, Some(&list), FIRST, false).unwrap();
    assert_eq!(
        held_back.asks,
        [
            format!("This subscribes this device to {}.", follows_from(FIRST)),
            "Its list names \"review\", which you have, and this device as bob-laptop.".into(),
            READ_AND_WRITE.into(),
            is_channel("review", &channel),
            gate_line("alice-laptop", "review"),
            WHO_READS.into(),
        ]
        .join("\n")
    );
    assert!(matches!(held_back.what.then, Then::Subscribe { .. }));
    yes(&s, &held_back, now + 1);
    assert!(subscribed(&s, &channel));
    assert!(follow_row(&s).is_some());
}

/// Rule 2.3's cases are taken on the list's channel line, whatever the gate
/// says: a channel dropped, or moved from, is refused though a key left
/// out holds the list back; and a device that does not hold the channel
/// follows and is told the gate line, by the channel's words, with no
/// hand-over promised.
#[test]
fn the_cases_of_rule_2_3_are_taken_on_the_line_whatever_the_gate_says() {
    let s = devices(1);
    let now = s.now + 10;
    let alice = member(1).public_key();
    let gated_list = |channel: &Shared| {
        format!(
            "{}\n{} alice-laptop\n{} bob-laptop\n",
            channel_line(channel, &[alice]),
            id(&alice),
            id(&s.key(0))
        )
    };
    let dropped = holds(&s, 0, 8, "old", now);
    sharing::make_drop(&s[0].conn, &s[0].identity, &dropped.id, "old", now + 1).unwrap();
    assert_eq!(
        refusal(planned(&s, Some(&gated_list(&dropped)), FIRST, false)).0,
        "dropped"
    );
    let moved = holds(&s, 0, 9, "review", now + 2);
    let mut to = crate::lists::tests::filing(10, "review-2");
    to.came = Came::Moved(moved.id);
    crate::shared::tests::acts(&s, 0, Do::Move { from: moved.id, to }, now + 3);
    assert_eq!(
        refusal(planned(&s, Some(&gated_list(&moved)), FIRST, false)).0,
        "moved"
    );
    assert!(follow_row(&s).is_none());
    // Not held: it follows, and says what holds the list back.
    let other = Shared::of(11);
    let planned = planned(&s, Some(&gated_list(&other)), FIRST, false).unwrap();
    let words = channel_words(&other.id);
    assert_eq!(
        planned.asks,
        [
            format!("This subscribes this device to {}.", follows_from(FIRST)),
            format!(
                "Its list names channel {words}, which you do not have, and this device as \
                 bob-laptop."
            ),
            "When this device receives it, your agent project can read and write in it, on each \
             of your devices where it is mapped."
                .into(),
            gate_line("alice-laptop", &format!("channel {words}")),
            WHO_READS.into(),
        ]
        .join("\n")
    );
}

/// An offer read in `old` by device 0, of `maker`, making it anew as `new`,
/// sealed to `sealed_to`, none of which this device opens.
fn offer_read(
    s: &Several,
    maker: &NodeIdentity,
    old: &Shared,
    new: &Shared,
    sealed_to: Vec<[u8; 32]>,
    now: i64,
) {
    let offer = cordelia_storage::shared_anew::OfferRow {
        channel: old.id,
        maker: maker.public_key(),
        made: 0,
        new_channel: new.id,
        relays: cordelia_crypto::share::Relays::new(&[relay()])
            .unwrap()
            .to_bytes(),
        sealed_to,
        own_seal: None,
        first_held: now,
        stayed: false,
    };
    cordelia_storage::shared_anew::keep_offer(&s[0].conn, &offer).unwrap();
}

/// Device 0 holds `review`, Alice's offer for it is read there, which made
/// it anew as the channel returned second, and `list` names that one.
fn reset_by_alice(s: &Several, now: i64) -> (Shared, Shared, String) {
    use crate::members_read::tests::{offer_by, write_in};
    let old = holds(s, 0, 7, "review", now);
    let alice = member(1);
    // Alice writes in the old channel, so its offer is judged there.
    write_in(s, &old, &[&alice], now);
    let new = Shared::of(12);
    let sealed = [alice.public_key(), s.key(0)];
    stores(s, 0, &offer_by(&alice, &old, 12, &sealed, now), now);
    let list = format!(
        "{}\n{} bob-laptop\n{} mallory\n",
        channel_line(&new, &[]),
        id(&s.key(0)),
        id(&member(5).public_key())
    );
    (old, new, list)
}

/// The yes to a list that names what the follow's own channel was made anew
/// as, by an offer that this device opened, says to move to it (rules 2.8
/// and 6); nothing promises a hand-over, and the follow's own channel stays
/// so until the move.
#[test]
fn a_holder_of_the_channel_it_was_made_anew_from_is_told_to_move() {
    let s = devices(1);
    let now = s.now + 10;
    let (old, new, list) = reset_by_alice(&s, now);
    follows::follow(&s[0].conn, REPOSITORY, "origin", FOLDER, now).unwrap();
    follows::set_channel(&s[0].conn, REPOSITORY, &old.id).unwrap();
    let planned = planned(&s, Some(&list), FIRST, false).unwrap();
    assert_eq!(
        planned.asks,
        [
            format!("This subscribes this device to {}.", follows_from(FIRST)),
            format!(
                "Its list names channel {}, which you do not have, and this device as bob-laptop.",
                channel_words(&new.id)
            ),
            format!("This device is subscribed to {REPOSITORY} already, from {FOLDER}."),
            "The list names the channel after its reset. Run cordelia shared move review."
                .to_string(),
        ]
        .join("\n")
    );
    assert!(matches!(planned.what.then, Then::Nothing));
    yes(&s, &planned, now + 1);
    assert_eq!(follow_row(&s).unwrap().channel, Some(old.id));
}

/// The yes to a list that names what another channel of the person's was
/// made anew as ties nothing to that list, and says so (rule 2.8): whoever
/// can merge to it can name that channel. It says whose channel it is, and
/// who gets it by a later yes. After the move nobody on the list is handed
/// it: a channel that another list has goes on with that one, and one shared
/// by hand is no list's. The list then asks for a yes, which names who gets
/// it.
#[test]
fn a_yes_to_the_reset_of_another_channel_ties_nothing_and_says_who_would_get_it() {
    use crate::members_read::tests::{OTHER, commit, done, own_relays, read_of};
    for with_a_list in [false, true] {
        let s = devices(1);
        let now = s.now + 10;
        let (conn, identity) = (&s[0].conn, &s[0].identity);
        let (old, new, list) = reset_by_alice(&s, now);
        if with_a_list {
            follows::follow(conn, OTHER, "origin", "/home/bob/Work/other", now).unwrap();
            follows::set_channel(conn, OTHER, &old.id).unwrap();
        }
        let first = planned(&s, Some(&list), FIRST, false).unwrap();
        let whose = match with_a_list {
            true => format!("\"review\" is the channel of {OTHER}, and not of this list."),
            false => "No yes of yours ties \"review\" to this list.".to_string(),
        };
        assert_eq!(
            first.asks,
            [
                format!("This subscribes this device to {}.", follows_from(FIRST)),
                format!(
                    "Its list names channel {}, which you do not have, and this device as \
                     bob-laptop.",
                    channel_words(&new.id)
                ),
                format!(
                    "Channel {} is \"review\" after its reset. {whose} This yes shares it with no \
                     one. If you move to it and then run cordelia subscribe here again, that yes \
                     shares it with: mallory.",
                    channel_words(&new.id)
                ),
            ]
            .join("\n")
        );
        yes(&s, &first, now + 1);
        assert_eq!(follow_row(&s).unwrap().channel, None);

        let relays = own_relays();
        let plan =
            crate::shared_anew::move_plan(conn, identity, &relays, "review", None, None, now + 2);
        crate::shared_anew::make_move(conn, identity, &plan.unwrap().what, now + 2).unwrap();
        let read = done(&s, &read_of(&s, &list, &commit('b'), true), now + 3);
        let word = match with_a_list {
            true => "followed_elsewhere",
            false => "yes_needed",
        };
        assert!(
            matches!(&read, crate::members_read::Done::NotRead(not) if not.word == word),
            "{read:?}"
        );
        assert!(follows::shares_by_node(conn).unwrap().is_empty());
        let other = follows::follow_of(conn, OTHER).unwrap();
        assert_eq!(
            other.and_then(|follow| follow.channel),
            with_a_list.then_some(new.id)
        );
        let again = planned(&s, Some(&list), FIRST, false).unwrap();
        let gets = "With this yes, this device also shares it with: mallory.";
        assert!(again.asks.contains(gets), "{}", again.asks);
    }
}

/// A yes given again, to the channel that devices of the person's moved them
/// to since their last yes there, says which channel it is, who gets it,
/// which devices those are, and whom the list keeps there from then on (rule
/// 2.8): Alice, who is in the channel already, too. After it, the next yes
/// says nothing of that.
#[test]
fn a_yes_given_again_says_which_devices_moved_you_and_who_stays() {
    let s = devices(2);
    let now = s.now + 10;
    let channel = holds(&s, 0, 7, "review", now);
    let (alice, mallory) = (member(1), member(5).public_key());
    crate::members_read::tests::write_in(&s, &channel, &[&alice], now);
    let list = format!(
        "{}\n{} bob-laptop\n{} alice\n{} mallory\n",
        channel_line(&channel, &[]),
        id(&s.key(0)),
        id(&alice.public_key()),
        id(&mallory)
    );
    let conn = &s[0].conn;
    follows::follow(conn, REPOSITORY, "origin", FOLDER, now).unwrap();
    follows::set_channel(conn, REPOSITORY, &[9; 32]).unwrap();
    let by = [s.key(1), s.key(0)];
    follows::moved(conn, Some(&[9; 32]), &channel.id, &by).unwrap();
    let held = sharing::standing(conn).unwrap();
    let desktop = sharing::sender_form(conn, &held, &s.key(0), &s.key(1)).unwrap();
    assert!(desktop.starts_with("your own device ("), "{desktop}");

    let again = planned(&s, Some(&list), FIRST, false).unwrap();
    let words = channel_words(&channel.id);
    let line = format!(
        "Since your last yes here, these devices of yours moved you to \"review\" (channel \
         {words}): {desktop} and this device. With this yes, this device also shares that channel \
         with mallory. When you remove one of them, this list decides who stays there: alice and \
         mallory."
    );
    assert!(
        again.asks.lines().any(|said| said == line),
        "{}",
        again.asks
    );
    yes(&s, &again, now + 1);
    assert!(follow_row(&s).unwrap().moved_by.is_empty());
    let next = planned(&s, Some(&list), FIRST, false).unwrap();
    assert!(!next.asks.contains("Since your last yes"), "{}", next.asks);
    assert!(!next.asks.contains("also shares"), "{}", next.asks);
    // One device that moved them, and nobody on the list but who gets it.
    follows::set_channel(conn, REPOSITORY, &[9; 32]).unwrap();
    follows::moved(conn, Some(&[9; 32]), &channel.id, &[s.key(1)]).unwrap();
    let list = format!(
        "{}\n{} bob-laptop\n{} mallory\n",
        channel_line(&channel, &[]),
        id(&s.key(0)),
        id(&mallory)
    );
    let one = planned(&s, Some(&list), FIRST, false).unwrap();
    let line = format!(
        "Since your last yes here, {desktop} moved you to \"review\" (channel {words}). With \
         this yes, this device also shares that channel with mallory. They also stay in it when \
         you remove that device."
    );
    assert!(one.asks.lines().any(|said| said == line), "{}", one.asks);
}

/// A yes that takes the list from one channel to another says both (rule
/// 2.8), whether or not the person holds the new one.
#[test]
fn a_yes_that_changes_the_lists_channel_says_so() {
    let s = devices(1);
    let now = s.now + 10;
    let own = holds(&s, 0, 7, "review", now);
    let list = |channel: &Shared| {
        format!(
            "{}\n{} bob-laptop\n",
            channel_line(channel, &[]),
            id(&s.key(0))
        )
    };
    let asks = |channel: &Shared| {
        planned(&s, Some(&list(channel)), FIRST, false)
            .unwrap()
            .asks
    };
    follows::follow(&s[0].conn, REPOSITORY, "origin", FOLDER, now).unwrap();
    follows::set_channel(&s[0].conn, REPOSITORY, &own.id).unwrap();
    let says = |new: &str| {
        format!(
            "\nUntil now this list is for \"review\". With this yes it is for {new}, and not for \
             \"review\".\n"
        )
    };
    let other = Shared::of(9);
    let words = format!("channel {}", channel_words(&other.id));
    let asked = asks(&other);
    assert!(asked.contains(&says(&words)), "{asked}");
    let design = holds(&s, 0, 8, "design", now);
    let asked = asks(&design);
    assert!(asked.contains(&says("\"design\"")), "{asked}");
    assert!(!asks(&own).contains("Until now"));
}

/// An offer that says it is for another device of the person's says
/// nothing here (rule 2.8): this device cannot open it, so it is its
/// maker's word alone, and any member can name any channel in one. The
/// device waits to be handed the channel, as if it had read none.
#[test]
fn an_offer_for_your_other_device_does_not_say_to_move() {
    let s = devices(2);
    let now = s.now + 10;
    let old = holds(&s, 0, 7, "review", now);
    let alice = member(1);
    stores(&s, 0, &message(&alice, &old, 1, "hello", now), now);
    let new = Shared::of(12);
    offer_read(&s, &alice, &old, &new, vec![s.key(1)], now);
    let list = format!(
        "{}\n{} bob-laptop\n",
        channel_line(&new, &[]),
        id(&s.key(0))
    );
    let planned = planned(&s, Some(&list), FIRST, false).unwrap();
    assert!(
        planned
            .asks
            .starts_with(&waits_for(FIRST, &channel_words(&new.id))),
        "{}",
        planned.asks
    );
}

/// An offer "without you" leaves nothing to move to (rule 6): a holder of
/// the old channel that the list names only after `without`, and not as a
/// device, is refused as any device not on the list is, and nothing is
/// done (rule 2.3).
#[test]
fn an_offer_without_you_does_not_say_to_move() {
    let s = devices(1);
    let now = s.now + 10;
    let old = holds(&s, 0, 7, "review", now);
    let alice = member(1);
    stores(&s, 0, &message(&alice, &old, 1, "hello", now), now);
    let new = Shared::of(12);
    offer_read(&s, &alice, &old, &new, vec![alice.public_key()], now);
    let list = format!(
        "{}\n{} alice-laptop\n",
        channel_line(&new, &[s.key(0)]),
        id(&alice.public_key())
    );
    assert_eq!(
        refusal(planned(&s, Some(&list), FIRST, false)).0,
        "not_listed"
    );
    assert!(follow_row(&s).is_none());
}

/// Following again, the yes says where this device read last; where the
/// clone's commit does not come after it, that the list would go back
/// (rules 2.5 and 3); and it names the clone and its remote, so that a yes
/// is good for no other. A follow read again while the clone was read is
/// refused as changed.
#[test]
fn following_again_says_where_it_read_last_and_whether_the_clone_goes_back() {
    let s = devices(1);
    let now = s.now + 10;
    let list = format!("{} bob-laptop\n", id(&s.key(0)));
    yes(&s, &planned(&s, Some(&list), SECOND, false).unwrap(), now);
    let back = plan_of(&s, &read_on(&s, Some(&list), FIRST, false), false).unwrap();
    let asks: Vec<&str> = back.asks.lines().collect();
    assert!(
        asks[0].starts_with(&format!(
            "This subscribes this device to {}.",
            follows_from(FIRST)
        )),
        "{}",
        back.asks
    );
    assert_eq!(
        asks[2..],
        [
            says(
                "This device is subscribed to <identity> already, from <clone> at <commit>.",
                &[REPOSITORY, FOLDER, &SECOND[..12]]
            )
            .as_str(),
            &says(
                "Your clone is at <commit>, which does not come after that commit. With a yes, \
                 this device reads an older list, or another list.",
                &[&FIRST[..12]]
            ),
        ]
    );
    let on = planned(&s, Some(&list), FIRST, false).unwrap();
    assert!(!on.asks.contains("does not come after"), "{}", on.asks);
    // Another remote, or another clone, at the same commit: another yes.
    let mut upstream = read_on(&s, Some(&list), FIRST, true);
    upstream.remote = "upstream".into();
    assert_ne!(plan_of(&s, &upstream, false).unwrap().asks, on.asks);
    let mut elsewhere = read_on(&s, Some(&list), FIRST, true);
    elsewhere.top = PathBuf::from("/home/bob/Work/project-2");
    assert_eq!(refusal(plan_of(&s, &elsewhere, false)).0, "not_mapped");
    map(
        &s,
        0,
        &[
            (FOLDER, "project"),
            ("/home/bob/Work/project-2", "project-2"),
        ],
    );
    assert_ne!(plan_of(&s, &elsewhere, false).unwrap().asks, on.asks);
    // A read that checked another last commit than the follow now has.
    let mut stale = read_on(&s, Some(&list), FIRST, true);
    stale.after_last = None;
    assert_eq!(refusal(plan_of(&s, &stale, false)).0, "changed");
}

/// Following again keeps what the node's reads need (rule 2.5): the list
/// last read, and when it was read, the notices, the last key handed, and
/// when it was first followed. The commit the yes named is where
/// never-back starts now; the list read with it is not kept, so the next
/// read is compared with the earlier one (rule 4.6), and notices each key
/// first held since that one (rule 4.5).
#[test]
fn following_again_keeps_the_list_and_the_notices() {
    let s = devices(1);
    let now = s.now + 10;
    let conn = &s[0].conn;
    let list = format!("{} bob-laptop\n", id(&s.key(0)));
    yes(&s, &planned(&s, Some(&list), FIRST, false).unwrap(), now);
    let dropped = follows::Notice {
        of: follows::NoticeOf::Dropped {
            key: member(1).public_key(),
            label: "alice-laptop".into(),
        },
        commit: FIRST.into(),
        at: now,
    };
    follows::notice(conn, REPOSITORY, &dropped).unwrap();
    follows::set_last_handed(conn, REPOSITORY, &member(2).public_key()).unwrap();
    let changed = format!("# the team\n{list}");
    yes(
        &s,
        &planned(&s, Some(&changed), SECOND, false).unwrap(),
        now + 5,
    );
    let row = follow_row(&s).unwrap();
    let read = LastRead {
        commit: SECOND.into(),
        at: now,
        from_clone: true,
    };
    assert_eq!(row.last, Some(read));
    assert_eq!(row.followed_at, now);
    assert_eq!(row.list.as_deref(), Some(list.as_bytes()));
    assert_eq!(row.last_handed, Some(member(2).public_key()));
    assert_eq!(follows::notices(conn, REPOSITORY).unwrap(), [dropped]);
}

/// A list that does not parse is refused, naming its line, and nothing is
/// done.
#[test]
fn a_list_that_does_not_parse_is_refused_naming_its_line() {
    let s = devices(1);
    let list = format!("{} bob-laptop\nnot a list\n", id(&s.key(0)));
    assert_eq!(
        refusal(planned(&s, Some(&list), FIRST, false)),
        (
            "not_a_list",
            format!(
                "This device cannot read the list of {REPOSITORY} at commit {FIRST}. Line 2 of \
                 the list is not a device ID and a name. Fix it in a pull request. Nothing was \
                 done."
            )
        )
    );
    assert!(follow_row(&s).is_none());
}

/// A folder that is not mapped is refused with today's line, before the
/// list is looked at.
#[test]
fn a_folder_that_is_not_mapped_is_refused() {
    let s = bob(1);
    let list = format!("{} bob-laptop\n", id(&s.key(0)));
    let (word, line) = refusal(planned(&s, Some(&list), FIRST, false));
    assert_eq!(word, "not_mapped");
    assert!(
        line.ends_with("Map it with cordelia sync map /home/bob/Work/project <name>"),
        "{line}"
    );
}

/// `--new` (rule 2.4) makes the channel at the person's relays, filed as
/// the repository's `owner/name`; subscribes the folder's agent; follows
/// the repository; and says the record's lines to add: the channel line,
/// `without 0`, and a line for each device of the person's that the list
/// does not name yet, labelled from its own label. The lines, added to
/// the list, read as the list of that channel and those devices.
#[test]
fn new_makes_the_channel_follows_and_says_the_lines_to_add() {
    let s = devices(2);
    let now = s.now + 10;
    // The list names Bob's other device already, and Alice's.
    let list = format!(
        "{} bob-desktop\n{} alice-laptop\n",
        id(&s.key(1)),
        id(&member(1).public_key())
    );
    let planned = planned(&s, Some(&list), FIRST, true).unwrap();
    let relay_shown = format!(
        "relay.example.org:9474 ({})",
        cordelia_crypto::fingerprint::shown(&relay())
    );
    assert_eq!(
        planned.asks,
        [
            says(
                "This makes the shared channel \"<owner/name>\" at <relay>. It carries messages \
                 between your agents and the agents of other people. It never carries memory.\n\
                 Your agent <agent> can read and write in it, on each of your devices where it is \
                 mapped.\nIt also subscribes this device to <identity>, from your clone at <clone> \
                 (<remote>, commit <commit>). Its list names no channel yet, and this device as \
                 <label>.",
                &[
                    "team/project",
                    &relay_shown,
                    "project",
                    REPOSITORY,
                    FOLDER,
                    "origin",
                    &FIRST[..12],
                    "<label>",
                ],
            )
            .replace(", and this device as <label>.", ", and not this device."),
            says(
                "Who reads it: your devices now. When your pull request is merged, each device of \
                 each person on the list reads it too. Anyone in it can share it on. A device that \
                 only reads does not show anywhere. Only a reset takes anyone out.",
                &[]
            ),
        ]
        .join("\n")
    );
    let said = yes(&s, &planned, now);
    let filing = sharing::filed(&s[0].conn)
        .unwrap()
        .into_iter()
        .find(|filing| filing.name == "team/project")
        .expect("the channel is filed as owner/name");
    let channel = Shared {
        secret: filing.card.secret().unwrap(),
        id: filing.channel,
    };
    assert!(subscribed(&s, &channel));
    assert_eq!(follow_row(&s).unwrap().last.unwrap().commit, FIRST);
    assert_eq!(
        said[0],
        format!(
            "Made \"team/project\". It is channel {}.",
            channel_words(&channel.id)
        )
    );
    assert_eq!(
        said[1],
        "Add these lines to .cordelia/members in a pull request:"
    );
    assert_eq!(said[2], channel_line(&channel, &[]));
    assert!(said[2].ends_with(" without 0"), "{}", said[2]);
    assert_eq!(
        said[4],
        "Subscribed. Run cordelia status to see how it goes."
    );
    // One line for this device, the one the list does not name: before the
    // last.
    assert_eq!(said.len(), 5, "{said:?}");
    let own_label =
        crate::reader::label_of(&s[0].conn, &s[0].held().statement.statement, &s.key(0)).unwrap();
    let label = list_labels(&[own_label], &["bob-desktop".into(), "alice-laptop".into()]);
    assert_eq!(said[3], format!("{}   {}", id(&s.key(0)), label[0]));
    // Added to the list, the lines read as the list of the new channel.
    let added = format!("{list}{}\n{}\n", said[2], said[3]);
    let read = members::read(added.as_bytes()).unwrap();
    assert_eq!(read.channel.as_ref().unwrap().channel, channel.id);
    assert_eq!(read.devices.len(), 3);
    assert!(read.lists(&s.key(0)));
}

/// `--new` is refused where the list has a channel line already, held
/// back or not; where a folder of the person's is mapped as `owner/name`;
/// and where another channel is filed as it, with rule 6's line; and
/// nothing is done.
#[test]
fn new_is_refused_where_the_list_names_a_channel_or_the_name_is_taken() {
    let s = devices(1);
    let now = s.now + 10;
    let me = format!("{} bob-laptop\n", id(&s.key(0)));
    let channel = Shared::of(9);
    for line in [
        channel_line(&channel, &[]),
        channel_line(&channel, &[member(1).public_key()]),
    ] {
        let list = format!("{line}\n{me}");
        assert_eq!(
            refusal(planned(&s, Some(&list), FIRST, true)),
            (
                "names_a_channel",
                format!(
                    "The list of {REPOSITORY} at commit {FIRST} names a channel already, so \
                     --new makes no channel. Run cordelia subscribe without --new."
                )
            )
        );
    }
    // A folder of the person's mapped as the name.
    map(
        &s,
        0,
        &[(FOLDER, "project"), ("/home/bob/notes", "team/project")],
    );
    assert_eq!(
        refusal(planned(&s, Some(&me), FIRST, true)),
        (
            "name_taken",
            "You sync a folder as team/project. To free the name, unmap it with cordelia sync \
             unmap /home/bob/notes. Then map it under another name."
                .to_string()
        )
    );
    map(&s, 0, &[(FOLDER, "project")]);
    holds(&s, 0, 5, "team/project", now);
    let filed = sharing::filed(&s[0].conn).unwrap().len();
    assert_eq!(
        refusal(planned(&s, Some(&me), FIRST, true)),
        (
            "name_taken",
            "Another channel of yours has the name team/project. Rename it with cordelia shared \
             rename."
                .to_string()
        )
    );
    assert_eq!(sharing::filed(&s[0].conn).unwrap().len(), filed);
    assert!(follow_row(&s).is_none());
}

/// `--new` whose subscription is refused, the agents holding the most
/// subscriptions there may be, makes nothing: no channel is filed or held,
/// nothing is stored, and nothing is followed, as the channel it made is
/// undone with the refusal.
#[test]
fn new_whose_subscription_is_refused_makes_nothing() {
    use cordelia_core::protocol::SHARED_MAX_SUBSCRIPTIONS;
    let s = devices(1);
    let now = s.now + 10;
    let review = holds(&s, 0, 7, "review", now);
    for n in 0..SHARED_MAX_SUBSCRIPTIONS {
        let subscription = Subscription {
            channel: review.id,
            agent: format!("agent-{n}"),
            subscribed: true,
        };
        crate::shared::tests::acts(&s, 0, Do::Subscribe(subscription), now);
    }
    let me = format!("{} bob-laptop\n", id(&s.key(0)));
    let filed = sharing::filed(&s[0].conn).unwrap();
    let held = kept::channels(&s[0].conn).unwrap().len();
    let stored = s[0].stored().len();
    let planned = planned(&s, Some(&me), FIRST, true).unwrap();
    let refused = make(&s[0].conn, &s[0].identity, &planned.what, now + 1);
    assert_eq!(refusal(refused).0, "too_many_subscriptions");
    assert_eq!(sharing::filed(&s[0].conn).unwrap(), filed);
    assert_eq!(kept::channels(&s[0].conn).unwrap().len(), held);
    assert_eq!(s[0].stored().len(), stored);
    assert!(follow_row(&s).is_none());
}

/// `--new` is refused where the list, with the lines it would say to add,
/// would name more than 48 devices (rule 1; 64 before decision 2026-12-16
/// (post-quantum seals), rule 15, whence the name); at 48 it is not.
#[test]
fn new_is_refused_where_the_list_would_pass_64_devices() {
    let s = devices(1);
    let others = |count: u32| -> String {
        (1..=count)
            .map(|n| format!("{} member-{n}\n", id(&member(n).public_key())))
            .collect()
    };
    assert!(planned(&s, Some(&others(47)), FIRST, true).is_ok());
    assert_eq!(
        refusal(planned(&s, Some(&others(48)), FIRST, true)),
        (
            "channel_full",
            format!(
                "With your devices added, the list of {REPOSITORY} names 49 devices. A list names \
                 48 at most. First delete some lines in a pull request. Nothing was made."
            )
        )
    );
}

/// The whole read of a clone is given one deadline: past it, no step of git
/// begins, and it says so plainly (the route's twenty seconds).
#[test]
fn a_read_past_its_deadline_is_refused_plainly() {
    let tmp = tempfile::tempdir().unwrap();
    let git = Git::under(tmp.path()).unwrap();
    let past = Instant::now();
    assert_eq!(
        refusal(read_with(&git, tmp.path(), None, &[], past, 20)),
        (
            "late",
            "Git did not answer in 20 seconds, so nothing was done.".to_string()
        )
    );
}

/// Where the subscription is refused after the channel is made, what was
/// made is undone with it: a refusal part of the way leaves nothing.
#[test]
fn a_refusal_part_of_the_way_undoes_what_was_made() {
    let s = devices(1);
    let now = s.now + 10;
    let conn = &s[0].conn;
    let filings = sharing::filed(conn).unwrap().len();
    let undone: Out<()> = in_one_or_none(conn, || {
        follows::follow(conn, REPOSITORY, "origin", FOLDER, now)?;
        sharing::refused("too_many_subscriptions", "refused".into())
    });
    assert_eq!(refusal(undone).0, "too_many_subscriptions");
    assert!(follow_row(&s).is_none(), "the follow was undone");
    assert_eq!(sharing::filed(conn).unwrap().len(), filings);
}

/// Labels for the list are made from each device's own label (rule 2.4):
/// lower case, every other character a `-`, runs and ends of `-` taken
/// off, cut to 32; one that ends up empty or the same as another, or one
/// the list has, gets `-2`, `-3` and so on. Each is a label the list
/// takes.
#[test]
fn labels_for_the_list_are_made_from_each_devices_label() {
    let given = |labels: &[&str], taken: &[&str]| -> Vec<String> {
        let labels: Vec<String> = labels.iter().map(|l| l.to_string()).collect();
        let taken: Vec<String> = taken.iter().map(|l| l.to_string()).collect();
        let made = list_labels(&labels, &taken);
        for label in &made {
            assert!(members::is_a_label(label), "{label:?}");
        }
        made
    };
    assert_eq!(
        given(
            &[
                "Bob's Laptop",
                "MacBook-Pro.local",
                "x--y__z..",
                "-lead-",
                "Ünïcode",
                "desk  top",
            ],
            &[]
        ),
        [
            "bob-s-laptop",
            "macbook-pro.local",
            "x-y__z..",
            "lead",
            "n-code",
            "desk-top"
        ]
    );
    // Cut to 32, and a `-` the cut leaves at the end taken off.
    let long = "a".repeat(40);
    let dash_at_32 = format!("{}-b", "a".repeat(31));
    assert_eq!(
        given(&[&long, &dash_at_32], &[]),
        ["a".repeat(32), "a".repeat(31)]
    );
    // The same twice, or one the list has: -2, then -3.
    assert_eq!(
        given(&["laptop", "Laptop", "LAPTOP"], &["laptop-2"]),
        ["laptop", "laptop-3", "laptop-4"]
    );
    // One cut to make room for its number.
    assert_eq!(
        given(&[&long, &long], &[]),
        ["a".repeat(32), format!("{}-2", "a".repeat(30))]
    );
    // Empty: a number alone.
    assert_eq!(given(&["", "笔记本", "!!"], &[]), ["-2", "-3", "-4"]);
}

/// A device that leaves its person follows nothing after (rule 2.5): every
/// follow goes, in the leave's write.
#[test]
fn leaving_deletes_every_follow() {
    let s = devices(1);
    let now = s.now + 10;
    let conn = &s[0].conn;
    for repository in ["example.org/team/a", "example.org/team/b"] {
        follows::follow(conn, repository, "origin", FOLDER, now).unwrap();
    }
    assert_eq!(follows::follows(conn).unwrap().len(), 2);
    assert!(crate::leaving::forget(conn, &s[0].identity, false, now).unwrap());
    assert!(follows::follows(conn).unwrap().is_empty());
}

// ── The route, over a real clone ─────────────────────────────────────

/// Git, as a test runs it, in `dir`, with nothing of the person's.
fn git(home: &Path, dir: &Path, args: &[&str]) -> String {
    let output = std::process::Command::new("git")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// A clone of `https://example.org/team/project` with no network: a
/// repository whose `origin` names it, and whose copy of the remote's
/// default branch, `refs/remotes/origin/main`, is the commit of the list.
pub(crate) struct OnDisk {
    home: PathBuf,
    pub(crate) top: PathBuf,
}

impl OnDisk {
    pub(crate) fn new(under: &Path) -> Self {
        let home = under.join("home");
        let top = under.join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(top.join(".cordelia")).unwrap();
        let top = top.canonicalize().unwrap();
        git(&home, &top, &["init", "--quiet"]);
        git(&home, &top, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        git(
            &home,
            &top,
            &[
                "remote",
                "add",
                "origin",
                "https://example.org/team/project",
            ],
        );
        Self { home, top }
    }

    /// Commit `list`, and make it the remote's default branch as a fetch
    /// would. Returns the commit.
    pub(crate) fn fetched(&self, list: &str) -> String {
        std::fs::write(self.top.join(".cordelia/members"), list).unwrap();
        git(&self.home, &self.top, &["add", "-A"]);
        git(&self.home, &self.top, &["commit", "--quiet", "-m", "list"]);
        let commit = git(&self.home, &self.top, &["rev-parse", "HEAD"]);
        git(
            &self.home,
            &self.top,
            &["update-ref", "refs/remotes/origin/main", &commit],
        );
        git(
            &self.home,
            &self.top,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );
        commit
    }

    /// Commit `list` on a branch with no history, and make it the remote's
    /// default branch: a commit that comes after no other. Returns it.
    pub(crate) fn rewritten(&self, list: &str) -> String {
        git(
            &self.home,
            &self.top,
            &["checkout", "--quiet", "--orphan", "side"],
        );
        self.fetched(list)
    }

    /// Make `commit` the remote's default branch.
    fn at(&self, commit: &str) {
        git(
            &self.home,
            &self.top,
            &["update-ref", "refs/remotes/origin/main", commit],
        );
    }
}

/// What the route answered: its status, and its body.
async fn asked(state: &actix_web::web::Data<crate::state::AppState>, body: Value) -> (u16, Value) {
    let req = actix_web::test::TestRequest::default().to_http_request();
    let body: crate::shared_routes::FollowRequest = serde_json::from_value(body).unwrap();
    let answered = crate::shared_routes::follow(req, state.clone(), actix_web::web::Json(body))
        .await
        .unwrap();
    let status = answered.status().as_u16();
    let bytes = actix_web::body::to_bytes(answered.into_body())
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// Whether the node was asked to read the lists it follows, since it was
/// last asked.
async fn read_asked(state: &crate::state::AppState) -> bool {
    tokio::time::timeout(
        std::time::Duration::from_millis(50),
        state.own_channels.wait_members_read(),
    )
    .await
    .is_ok()
}

/// The route, over a real clone on the disk and no server: it follows the
/// repository at the commit its yes named, from the clone and remote its
/// yes named, and asks the node to read the list; a second subscribe, at a
/// new commit, needs a new yes, and a yes to the old one is refused as
/// changed, with nothing done; its yes says where this device read last,
/// and that a commit that does not come after it would read an older or
/// another list, and, once given, starts never-back over and keeps the
/// list; a mapped folder below the clone's top follows the clone, by its
/// top, and the command itself sends the top from any folder of it; a
/// folder that is not mapped, and a mapped one in no repository, are
/// refused.
#[actix_web::test]
async fn a_clone_on_the_disk_is_followed_through_the_route() {
    let tmp = tempfile::tempdir().unwrap();
    let clone = OnDisk::new(tmp.path());
    let mut s = devices(1);
    let top = clone.top.display().to_string();
    let docs = clone.top.join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    let docs = docs.display().to_string();
    std::fs::create_dir_all(tmp.path().join("elsewhere")).unwrap();
    let elsewhere = tmp.path().join("elsewhere").canonicalize().unwrap();
    let elsewhere = elsewhere.display().to_string();
    map(
        &s,
        0,
        &[(&top, "project"), (&docs, "docs"), (&elsewhere, "notes")],
    );
    let me = format!("{} bob-laptop\n", id(&s.key(0)));
    let first = clone.fetched(&me);
    let mut state = crate::several::state_of(s.machines.remove(0));
    state.home_dir = tmp.path().join("node");
    let state = actix_web::web::Data::new(state);
    let row = |state: &crate::state::AppState| {
        let conn = state.db.lock().unwrap();
        follows::follow_of(&conn, REPOSITORY).unwrap()
    };

    let (status, looked) = asked(&state, json!({ "folder": top, "look": true })).await;
    assert_eq!(status, 200, "{looked}");
    let asks = looked["asks"].as_str().unwrap().to_string();
    assert!(
        asks.starts_with(&format!(
            "This subscribes this device to {REPOSITORY}, from your clone at {top} (origin, commit \
             {}).\nIts list names no channel yet, and this device as bob-laptop.",
            &first[..12]
        )),
        "{asks}"
    );
    assert!(row(&state).is_none(), "a look does nothing");
    assert!(!read_asked(&state).await);
    // The yes binds the whole commit the look read, which the look
    // answers: the text shows only its first twelve characters. A yes
    // that sends none, or another, is refused as changed.
    assert_eq!(looked["commit"], first.as_str());
    let mut another = first.clone();
    another.replace_range(39.., if first.ends_with('0') { "1" } else { "0" });
    for commit in [None, Some(another.as_str())] {
        let yes = json!({ "folder": top, "said_yes_to": asks, "commit": commit });
        let (status, refused) = asked(&state, yes).await;
        assert_eq!(status, 409, "{commit:?}");
        assert_eq!(refused["error"]["code"], "changed", "{refused}");
        assert!(row(&state).is_none(), "{commit:?}");
    }
    let yes = json!({ "folder": top, "said_yes_to": asks, "commit": first });
    let (status, done) = asked(&state, yes).await;
    assert_eq!(status, 200, "{done}");
    let followed = row(&state).unwrap();
    assert_eq!(followed.clone, top);
    assert_eq!(followed.remote, "origin");
    assert_eq!(followed.last.unwrap().commit, first);
    assert!(
        read_asked(&state).await,
        "the node is asked to read the list"
    );

    // A new commit: the yes to the old one is refused, and nothing done.
    let second = clone.fetched(&format!("# the team\n{me}"));
    let yes = json!({ "folder": top, "said_yes_to": asks, "commit": first });
    let (status, refused) = asked(&state, yes).await;
    assert_eq!(status, 409);
    assert_eq!(refused["error"]["code"], "changed", "{refused}");
    assert_eq!(row(&state).unwrap().last.unwrap().commit, first);
    assert!(!read_asked(&state).await);
    let (_, looked) = asked(&state, json!({ "folder": top, "look": true })).await;
    let again = looked["asks"].as_str().unwrap().to_string();
    let follows_already = format!(
        "This device is subscribed to {REPOSITORY} already, from {top} at {}.",
        &first[..12]
    );
    assert!(again.contains(&second[..12]), "{again}");
    assert!(again.contains(&follows_already), "{again}");
    assert!(!again.contains("does not come after"), "{again}");
    // A history rewritten: its commit does not come after the last one
    // read, and the yes says so, as git in the clone finds it.
    let side = clone.rewritten(&format!("# rewritten\n{me}"));
    let (_, looked) = asked(&state, json!({ "folder": top, "look": true })).await;
    let back = looked["asks"].as_str().unwrap();
    assert!(
        back.contains(&format!(
            "{follows_already}\nYour clone is at {}, which does not come after that commit. \
             With a yes, this device reads an older list, or another list.",
            &side[..12]
        )),
        "{back}"
    );
    clone.at(&second);
    let yes = json!({ "folder": top, "said_yes_to": again, "commit": second });
    let (status, _) = asked(&state, yes).await;
    assert_eq!(status, 200);
    let again = row(&state).unwrap();
    // Never-back starts over at the commit the yes named; the list
    // stays as it was last read.
    let last = again.last.unwrap();
    assert_eq!(
        (last.commit.as_str(), last.from_clone),
        (second.as_str(), true)
    );
    assert_eq!(again.followed_at, followed.followed_at);
    assert_eq!(again.list.as_deref(), Some(me.as_bytes()));

    // A mapped folder below the top follows the clone, by its top.
    {
        let conn = state.db.lock().unwrap();
        follows::unfollow(&conn, REPOSITORY).unwrap();
    }
    clone.fetched(&format!("{}\n{me}", channel_line(&Shared::of(9), &[])));
    let (_, looked) = asked(&state, json!({ "folder": docs, "look": true })).await;
    let asks = looked["asks"].as_str().unwrap().to_string();
    // The agent the yes names is the one mapped at the top, which a take
    // subscribes, and not that of the folder given (rule 4.4).
    assert!(asks.contains(&format!("\n{READ_AND_WRITE}")), "{asks}");
    let yes = json!({ "folder": docs, "said_yes_to": asks, "commit": looked["commit"] });
    let (status, done) = asked(&state, yes).await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(row(&state).unwrap().clone, top);
    // And the command sends the top, from any folder of the clone.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    assert_eq!(
        crate::found::memory_root_by(Path::new(&docs), deadline),
        Some(clone.top.clone())
    );

    // A folder that is not mapped, and one in no repository.
    let unmapped = tmp.path().join("project/docs/unmapped");
    std::fs::create_dir_all(&unmapped).unwrap();
    let unmapped = unmapped.display().to_string();
    let (status, refused) = asked(&state, json!({ "folder": unmapped, "look": true })).await;
    assert_eq!(status, 409);
    assert_eq!(refused["error"]["code"], "not_mapped", "{refused}");
    let (status, refused) = asked(&state, json!({ "folder": elsewhere, "look": true })).await;
    assert_eq!(status, 409);
    assert_eq!(refused["error"]["code"], "not_a_repository", "{refused}");
    assert_eq!(refused["error"]["message"], NOT_IN_A_CLONE);
}

/// A device follows 16 repositories at most, as many as the shared
/// channels it can hold: `subscribe` in a clone of a 17th is refused, and
/// nothing is done; following one of the 16 again is not refused.
#[test]
fn a_seventeenth_follow_is_refused() {
    let s = devices(1);
    let now = s.now + 10;
    for n in 0..cordelia_core::protocol::SHARED_MAX_CHANNELS {
        follows::follow(
            &s[0].conn,
            &format!("example.org/team/p{n}"),
            "origin",
            FOLDER,
            now,
        )
        .unwrap();
    }
    let list = format!("{}   bob-laptop\n", id(&s.key(0)));
    assert_eq!(
        refusal(planned(&s, Some(&list), FIRST, false)),
        (
            "too_many_follows",
            "This device is subscribed to 16 repositories, which is the most. To subscribe to \
             another, first run cordelia unsubscribe in a clone of one of them. Nothing was done."
                .to_string()
        )
    );
    assert!(follow_row(&s).is_none());
    // One of the sixteen, followed again from another clone, is a follow
    // no more.
    follows::unfollow(&s[0].conn, "example.org/team/p0").unwrap();
    follows::follow(&s[0].conn, REPOSITORY, "origin", FOLDER, now).unwrap();
    assert!(planned(&s, Some(&list), FIRST, false).is_ok());
}

/// `cordelia unsubscribe` with no name, in a clone (rule 2.5): this device
/// follows no more the repository it follows from that clone, or whose
/// identity the clone's remote names, and keeps nothing of it; the other
/// follows stay. A clone it follows nothing from is refused.
#[test]
fn unsubscribe_in_a_clone_stops_the_follow_of_its_repository() {
    let s = devices(1);
    let now = s.now + 10;
    let conn = &s[0].conn;
    let other = "example.org/team/other";
    follows::follow(conn, REPOSITORY, "origin", FOLDER, now).unwrap();
    follows::follow(conn, other, "origin", "/home/bob/Work/other", now).unwrap();
    let notice = follows::Notice {
        of: follows::NoticeOf::LineChanged,
        commit: FIRST.into(),
        at: now,
    };
    follows::notice(conn, REPOSITORY, &notice).unwrap();
    let here = CloneOf {
        top: PathBuf::from(FOLDER),
        identity: None,
    };
    assert_eq!(
        unfollow(conn, &here).unwrap(),
        [format!(
            "This device is no longer subscribed to {REPOSITORY}."
        )]
    );
    assert!(follow_row(&s).is_none());
    assert!(follows::notices(conn, REPOSITORY).unwrap().is_empty());
    assert!(follows::follow_of(conn, other).unwrap().is_some());
    assert_eq!(
        refusal(unfollow(conn, &here)),
        (
            "not_followed",
            format!("This device is not subscribed to a repository from your clone at {FOLDER}.")
        )
    );
    // A clone elsewhere whose remote names the repository followed.
    let moved = CloneOf {
        top: PathBuf::from("/home/bob/elsewhere"),
        identity: Some(other.into()),
    };
    assert_eq!(
        unfollow(conn, &moved).unwrap(),
        [format!("This device is no longer subscribed to {other}.")]
    );
    assert!(follows::follows(conn).unwrap().is_empty());
}
