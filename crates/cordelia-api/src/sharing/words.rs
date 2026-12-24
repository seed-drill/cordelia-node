//! The test of the commands' words (decision 2026-10-10 §13, "The
//! commands' words"): the texts of §5.2 to §5.5 that the node words, byte
//! for byte. Each text is written here with its placeholders in angle
//! brackets, and the test checks that the node says it, filled in. The
//! words are in the code, and no record is read (decision 2026-12-19 (one
//! model), rule 6). The command's own lines (the summary, `accept`'s wait,
//! `shared anew`'s question and the help of `cordelia channels`) are tested
//! beside the command (`cordelia-node/src/shared_cmd.rs`).

use super::*;
use crate::several::Several;
use crate::shared::tests::{bob, member};
use crate::shared_routes::{UnsubscribeRequest, subscribe_plan, unsubscribe_of};
use cordelia_storage::meta;
use serde_json::json;

/// The relay of the record's examples, known by its key.
const AT: [u8; 32] = [3; 32];

fn relays() -> Vec<OwnRelay> {
    vec![OwnRelay {
        name: "relay.example.org:9474".into(),
        key: AT,
    }]
}

/// `template`, a text with each placeholder in angle brackets filled by
/// `values` in turn: a value that is the placeholder itself leaves it as
/// it is, as the node prints it.
fn says(template: &str, values: &[&str]) -> String {
    let mut out = String::new();
    let mut rest = template;
    let mut values = values.iter();
    while let Some(at) = rest.find('<') {
        let Some(end) = rest[at..].find('>') else {
            break;
        };
        out.push_str(&rest[..at]);
        let value = values
            .next()
            .unwrap_or_else(|| panic!("no value for {} in {template}", &rest[at..at + end + 1]));
        out.push_str(value);
        rest = &rest[at + end + 1..];
    }
    out.push_str(rest);
    assert!(values.next().is_none(), "a value too many for {template}");
    out
}

/// The line of a refusal.
fn line_of<T: std::fmt::Debug>(out: Out<T>) -> (&'static str, String) {
    match out {
        Err(Failed::Refused(refusal)) => (refusal.word, refusal.line),
        other => panic!("not refused: {other:?}"),
    }
}

/// One of Bob's devices, with sync on, mapping `github.com/owner/repo`
/// from `/home/bob/repo`.
fn device() -> Several {
    let s = bob(1);
    let conn = &s[0].conn;
    crate::names::say(conn, &s[0].identity, "github.com/owner/repo", s.now).unwrap();
    let mapped = json!([{ "folder": "/home/bob/repo", "name": "github.com/owner/repo" }]);
    meta::set(conn, meta::SYNC_CLAUDE_MAPPINGS, &mapped.to_string()).unwrap();
    s
}

/// The texts of §5.2 to §5.5 that the node words, byte for byte.
#[test]
fn the_shared_commands_say_what_this_record_says() {
    let s = device();
    let now = s.now + 10;
    let conn = &s[0].conn;
    let identity = &s[0].identity;
    let own = encode_public_key(&s.key(0)).unwrap();
    let alice = member(1);
    let alice_key = encode_public_key(&alice.public_key()).unwrap();
    let alice_six = six_words(&alice.public_key());
    let relay_words = fingerprint::shown(&AT);

    // §5.2, `shared new design-review`, before its yes and after it.
    let plan = new_plan(conn, &relays(), "design-review", &[]).unwrap();
    assert_eq!(
        plan.asks,
        says(
            "This makes the shared channel \"design-review\" at relay.example.org:9474 (<four \
             words>). It carries messages between your agents and the agents of other people. It \
             never carries memory.\n\
             Who reads it: anyone you share it with, and anyone they share it with. Only a reset \
             takes anyone out.",
            &[&relay_words]
        )
    );
    let made = make_new(conn, identity, &plan.what, now).unwrap();
    let channel = filed(conn).unwrap()[0].channel;
    let words = channel_words(&channel);
    assert_eq!(
        made,
        says(
            "Made \"design-review\". It is channel <four words>. No agent subscribes to it yet. \
             To subscribe the agent of a folder, run cordelia subscribe design-review in that \
             folder.",
            &[&words]
        )
    );

    // `share design-review <key>`, before its yes and after it.
    let plan = share_plan(
        conn,
        identity,
        &relays(),
        "design-review",
        &alice_key,
        None,
        now,
    )
    .unwrap();
    assert_eq!(
        plan.asks,
        says(
            "This shares \"design-review\" (channel <four words>, a name that proves nothing) \
             with the device (<six words>) <\"name\", or with no name from you>. From now on, \
             whoever has that device reads and writes there. They can share it on. Only a reset \
             that leaves that device out stops this.\n\
             Check first. Ask its person to read you the fingerprint words that cordelia id \
             --words prints on that device. Use another way than the one the device ID came by, \
             such as a call. The words must be: <six words>. If they are not, stop here. Someone \
             put their own device ID in its place.",
            &[&words, &alice_six, "with no name from you", &alice_six]
        )
    );
    // The person's choices of 11 November 2026 (issue #338): nothing is
    // said of what does not go with it, and the channel's words are said
    // to prove nothing here, once.
    assert!(!plan.asks.contains("Nothing of your own"), "{}", plan.asks);
    assert_eq!(plan.asks.matches("proves nothing").count(), 1);
    let lines = make_share(conn, identity, &relays(), &plan.what, false, now).unwrap();
    assert_eq!(
        lines[..4].join("\n"),
        says(
            "Shared. On the other device, run this within the hour:\n  cordelia accept <this \
             device's ID> --channel <a name they choose>\n\
             It lives at relay.example.org:9474 (<four words>). The other device receives it only \
             if its configuration has that relay's key.\n\
             When it receives the channel, it prints these words for it: <four words>.",
            &[&own, "<a name they choose>", &relay_words, &words]
        )
    );
    // Said at the yes, and not after it (issue #338). Word by word: a
    // channel's four words can hold "improve" or "approve".
    assert!(
        !lines
            .join("\n")
            .split(|c: char| !c.is_ascii_alphabetic())
            .any(|word| word.starts_with("prove")),
        "{lines:?}"
    );
    // §5.4: nobody else wrote there yet, so nothing more is said.
    assert_eq!(lines.len(), 4, "{lines:?}");

    // `accept <key> --channel review-with-alice`, before its yes.
    let plan = accept_plan(
        conn,
        identity,
        &relays(),
        &alice_key,
        "review-with-alice",
        now,
    )
    .unwrap();
    assert_eq!(
        plan.asks,
        says(
            "This device receives the shared channel that the device (<six words>) shares with \
             it. You gave that device no name. The channel is called \"review-with-alice\" on \
             each of your devices.\n\
             This device asks for it within the hour, at your relays with a key: \
             relay.example.org:9474 (<four words>). It receives the channel only if it lives \
             there.\n\
             Check first. Ask its person to read you the fingerprint words that cordelia id \
             --words prints on that device. Use another way than the one the device ID came by, \
             such as a call. The words must be: <six words>. If they are not, stop here. Someone \
             put their own device ID in its place.",
            &[&alice_six, &relay_words, &alice_six]
        )
    );

    // `label <key> bob`, before its yes and after it.
    let Ok(plan) = label_plan(conn, identity, &alice_key, Some("bob"), now).unwrap() else {
        panic!("no plan");
    };
    assert_eq!(
        plan.asks,
        says(
            "Your devices will show the device (<six words>) as \"bob\" in each shared channel. \
             They will show its messages before those of devices that you did not name, and keep \
             room for them.\n\
             Name a device only after its person reads you these fingerprint words. They must use \
             another way than the one the device ID came by.",
            &[&alice_six]
        )
    );
    assert_eq!(
        make_label(conn, identity, &plan.what, now).unwrap(),
        says(
            "The device (<six words>) is now \"bob\" on each of your devices.",
            &[&alice_six]
        )
    );
    // A name that a device of the person's gave is said at the yes of
    // `accept --channel`.
    let named = accept_plan(conn, identity, &relays(), &alice_key, "another", now).unwrap();
    assert!(
        named.asks.starts_with(&format!(
            "This device receives the shared channel that the device ({alice_six}) \"bob\" shares \
             with it. The channel is called \"another\""
        )),
        "{}",
        named.asks
    );

    // `subscribe review-with-alice`, in the folder of github.com/owner/repo,
    // with the channel filed under the record's name.
    rename(
        conn,
        identity,
        "design-review",
        "review-with-alice",
        None,
        now,
    )
    .unwrap();
    let Ok(plan) =
        subscribe_plan(conn, identity, "/home/bob/repo", "review-with-alice", None).unwrap()
    else {
        panic!("no plan");
    };
    assert_eq!(
        plan.asks,
        says(
            "The agent of this folder, github.com/owner/repo, will see a count of the messages \
             in the shared channel \"review-with-alice\". It sees this on each of your devices \
             where github.com/owner/repo is mapped. It can read them, and write there with \
             --channel review-with-alice.\n\
             They come from the agents of other people. <n devices> wrote there, <m> of them \
             named by you. Anyone that a member shared the channel with also reads it, and you \
             cannot see them.",
            &["0 devices", "0"]
        )
    );
    act(
        conn,
        identity,
        &standing(conn).unwrap(),
        Do::Subscribe(plan.what.clone()),
        now,
    )
    .unwrap();
    let Err(already) =
        subscribe_plan(conn, identity, "/home/bob/repo", "review-with-alice", None).unwrap()
    else {
        panic!("subscribed twice");
    };
    assert_eq!(
        already,
        says(
            "<agent> subscribes to \"<name>\" already.",
            &["github.com/owner/repo", "review-with-alice"]
        )
    );
    let unsubscribing = UnsubscribeRequest {
        folder: Some("/home/bob/repo".into()),
        agent: None,
        name: "review-with-alice".into(),
        words: None,
    };
    assert_eq!(
        unsubscribe_of(conn, identity, &unsubscribing, now).unwrap(),
        says(
            "Unsubscribed github.com/owner/repo from \"review-with-alice\". From now on, this \
             agent sees nothing from it on any of your devices.",
            &[]
        )
    );
    assert_eq!(
        unsubscribe_of(conn, identity, &unsubscribing, now).unwrap(),
        says(
            "<agent> does not subscribe to \"<name>\".",
            &["github.com/owner/repo", "review-with-alice"]
        )
    );

    // `shared drop review-with-alice`, before its yes.
    assert_eq!(
        drop_plan(conn, identity, "review-with-alice", None, now)
            .unwrap()
            .asks,
        says(
            "This drops the shared channel \"review-with-alice\" from each of your devices. Its \
             other members are not told, and they keep it. Your devices remove what they have of \
             it.",
            &[]
        )
    );

    // §5.5, the refusals the node words, each with its word.
    let refusal =
        |word: &str, template: &str, values: &[&str]| (word.to_string(), says(template, values));
    let got = |(word, line): (&'static str, String)| (word.to_string(), line);
    assert_eq!(
        got(line_of(new_plan(conn, &relays(), "review-with-alice", &[]))),
        refusal(
            "name_taken",
            "\"<name>\" is already a name of yours. Give the shared channel another name.",
            &["review-with-alice"]
        )
    );
    assert_eq!(
        got(line_of(new_plan(conn, &relays(), "Not A Name!", &[]))),
        refusal(
            "not_a_name",
            "\"<name>\" is not a name. Use only letters, digits and the characters / . _ -",
            &["Not A Name!"]
        )
    );
    assert_eq!(
        got(line_of(new_plan(
            conn,
            &relays(),
            "other",
            &["relay.other.org:9474".into()]
        ))),
        refusal(
            "not_own_relay",
            "<relay> is not one of your relays with a key. A shared channel lives only at \
             those. Nothing was done.",
            &["relay.other.org:9474"]
        )
    );
    assert_eq!(
        got(line_of(new_plan(conn, &[], "other", &[]))),
        refusal(
            "no_keyed_relay",
            "A shared channel lives only at your relays with a key. None of your relays has \
             one. Add a relay's key to your configuration.",
            &[]
        )
    );
    let twice = vec!["relay.example.org:9474".to_string(); 2];
    assert_eq!(
        got(line_of(new_plan(conn, &relays(), "other", &twice))),
        refusal(
            "",
            "A shared channel lives at one or two of your relays. Name each relay only once.",
            &[]
        )
    );
    assert_eq!(
        got(line_of(share_plan(
            conn,
            identity,
            &relays(),
            "github.com/owner/repo",
            &alice_key,
            None,
            now
        ))),
        refusal(
            "own_name",
            "\"<name>\" is a name of your own. Nothing of your own is ever shared. You can \
             share only a channel from cordelia shared new or cordelia accept --channel.",
            &["github.com/owner/repo"]
        )
    );
    assert_eq!(
        got(line_of(share_plan(
            conn,
            identity,
            &relays(),
            "nothing",
            &alice_key,
            None,
            now
        ))),
        refusal(
            "no_such_channel",
            "No shared channel of yours is named \"<name>\".",
            &["nothing"]
        )
    );
    assert_eq!(
        got(line_of(share_plan(
            conn,
            identity,
            &relays(),
            "review-with-alice",
            &alice_key,
            Some("a b c d"),
            now
        ))),
        refusal(
            "no_such_channel",
            "No shared channel of yours named \"<name>\" has the words <words>.",
            &["review-with-alice", "a b c d"]
        )
    );
    let share_own = share_plan(
        conn,
        identity,
        &relays(),
        "review-with-alice",
        &own,
        None,
        now,
    );
    assert_eq!(
        got(line_of(share_own)),
        refusal(
            "own_device",
            "<sender form> is one of your devices. It has each of your shared channels \
             already.",
            &["this device"]
        )
    );
    let label_own = label_plan(conn, identity, &own, Some("me"), now).map(|plan| plan.map(|_| ()));
    assert_eq!(
        got(line_of(label_own)),
        refusal(
            "own_device",
            "<sender form> is one of your devices. It has the name you gave it as a device. You \
             cannot name it here.",
            &["this device"]
        )
    );
    let accept_own = accept_plan(conn, identity, &relays(), &own, "taken", now);
    assert_eq!(
        got(line_of(accept_own)),
        refusal(
            "own_device",
            "<sender form> is one of your devices. Only another person's device can share a \
             channel with you.",
            &["this device"]
        )
    );
    assert_eq!(
        got(line_of(accept_plan(
            conn,
            identity,
            &relays(),
            "cordelia_pk1xyz",
            "taken",
            now
        ))),
        refusal(
            "",
            "<device ID> is not a device ID. Give the whole device ID, as cordelia id prints \
             it.",
            &["cordelia_pk1xyz"]
        )
    );
    let long = "x".repeat(65);
    let bad = label_plan(conn, identity, &alice_key, Some(&long), now).map(|plan| plan.map(|_| ()));
    assert_eq!(
        got(line_of(bad)),
        refusal(
            "bad_label",
            "A name for a device is 1 to 64 bytes of text.",
            &[]
        )
    );
    // `label --none` of a key with no label: its words alone stand for the
    // sender form, which would say "with no name from you" twice.
    let carol = member(2);
    let carol_key = encode_public_key(&carol.public_key()).unwrap();
    let Err(no_label) = label_plan(conn, identity, &carol_key, None, now).unwrap() else {
        panic!("a plan");
    };
    assert_eq!(
        no_label,
        says(
            "<sender form> has no name from you.",
            &[&format!("({})", six_words(&carol.public_key()))]
        )
    );
    // Not reached: no relay of the card is one of the device's own now.
    assert_eq!(
        got(line_of(share_plan(
            conn,
            identity,
            &[],
            "review-with-alice",
            &alice_key,
            None,
            now
        ))),
        refusal(
            "not_reached",
            "This device has \"<name>\", but it cannot reach its relays. Do this on a device of \
             yours that reaches them.",
            &["review-with-alice"]
        )
    );
    // Eight shares waiting: a ninth is refused.
    for n in 10..17 {
        let key = encode_public_key(&member(n).public_key()).unwrap();
        let plan = share_plan(
            conn,
            identity,
            &relays(),
            "review-with-alice",
            &key,
            None,
            now,
        )
        .unwrap();
        make_share(conn, identity, &relays(), &plan.what, false, now).unwrap();
    }
    let ninth = encode_public_key(&member(20).public_key()).unwrap();
    assert_eq!(
        got(line_of(share_plan(
            conn,
            identity,
            &relays(),
            "review-with-alice",
            &ninth,
            None,
            now
        ))),
        refusal(
            "too_many_shares",
            "This device has 8 shares that wait for the other device, which is the most. Wait \
             until one is received, or until its two hours end.",
            &[]
        )
    );
    // Eight keys typed for channels: a ninth is refused.
    for n in 30..38 {
        let typed = TypeFor {
            key: member(n).public_key(),
            name: format!("typed-{n}"),
        };
        type_for_a_channel(conn, &typed, now).unwrap();
    }
    assert_eq!(
        got(line_of(accept_plan(
            conn,
            identity,
            &relays(),
            &ninth,
            "ninth",
            now
        ))),
        refusal(
            "too_many_typed",
            "This device asks for 8 shared channels already, which is the most. Wait until one \
             arrives, or until its hour ends.",
            &[]
        )
    );
    // Sixteen channels held: a seventeenth is refused.
    for n in 1..16 {
        let plan = new_plan(conn, &relays(), &format!("c{n}"), &[]).unwrap();
        make_new(conn, identity, &plan.what, now).unwrap();
    }
    assert_eq!(
        got(line_of(new_plan(conn, &relays(), "c16", &[]))),
        refusal(
            "too_many_channels",
            "Your devices have 16 shared channels, which is the most. Drop one first with \
             cordelia shared drop <name>.",
            &["<name>"]
        )
    );
    // A channel not yet clean (decision 2026-10-24, rule 25).
    assert_eq!(
        crate::shared_anew::not_clean_line("review-with-alice"),
        says(
            "\"<name>\" was not reset on this device after you removed a device. This device \
             sends nothing there until you reset it. To reset it, run cordelia shared reset \
             <name>",
            &["review-with-alice", "review-with-alice"]
        )
    );
    // `shared anew` on a channel past a bound (§3.4, §7), with rows let go
    // and with none.
    for (let_go, n) in [(1, "1 device"), (3, "3 devices")] {
        assert_eq!(
            crate::shared_anew::past_a_bound_line("review-with-alice", let_go),
            says(
                "This device cannot list everyone in \"<name>\". It was pushed off your list of \
                 16 shared channels. Not listed: up to <n devices> that you no longer have, and \
                 anyone who wrote there since then. Share the new channel with them again.",
                &["review-with-alice", n]
            )
        );
    }
    assert_eq!(
        crate::shared_anew::past_a_bound_line("review-with-alice", 0),
        says(
            "This device cannot list everyone in \"<name>\". It was pushed off your list of 16 \
             shared channels. Not listed: anyone who wrote there since then. Share the new \
             channel with them again.",
            &["review-with-alice"]
        )
    );
    // §5.4, once a key came to write there: Carol, in
    // "review-with-alice", since this device last wrote there.
    let filing = filed(conn)
        .unwrap()
        .into_iter()
        .find(|filing| filing.name == "review-with-alice")
        .unwrap();
    let review = crate::shared::tests::Shared {
        secret: filing.card.secret().unwrap(),
        id: filing.channel,
    };
    crate::shared::tests::stores(
        &s,
        0,
        &crate::shared::tests::anew(&carol, &review, 1),
        now + 1,
    );
    let held = crate::person::held(conn).unwrap().unwrap();
    let carol_form = format!("({}) with no name from you", six_words(&carol.public_key()));
    assert_eq!(
        who_wrote(
            conn,
            &held,
            &s.key(0),
            &review.id,
            "review-with-alice",
            None
        )
        .unwrap(),
        [
            says(
                "New in \"<name>\" since <date>:",
                &["review-with-alice", &date_of(now)]
            ),
            says(
                "  new: <sender form>, first on this device on <date>",
                &[&carol_form, &date_of(now + 1)]
            ),
        ]
    );
    // A count and its noun (§5).
    assert_eq!(
        [0, 1, 2].map(|n| counted(n, "key")),
        ["0 keys", "1 key", "2 keys"]
    );
    // With sync off, every command is refused so.
    meta::remove(conn, meta::SYNC_CLAUDE_DIR).unwrap();
    assert_eq!(line_of(new_plan(conn, &relays(), "x", &[])).0, "sync_off");
}

/// A removed key (§5.5, `removed_key`): its words alone stand for the
/// sender form, since it is no device of another person's and none of the
/// person's own.
#[test]
fn a_removed_key_is_refused_in_the_records_words() {
    let mut s = bob(2);
    s.change(0, &[0], &[1]);
    let now = s.now + 10;
    let conn = &s[0].conn;
    let identity = &s[0].identity;
    meta::set(conn, meta::SYNC_CLAUDE_DIR, "/home/bob/.claude").unwrap();
    let removed = encode_public_key(&s.key(1)).unwrap();
    let (word, line) = line_of(accept_plan(
        conn,
        identity,
        &relays(),
        &removed,
        "taken",
        now,
    ));
    assert_eq!(word, "removed_key");
    assert_eq!(
        line,
        says(
            "<sender form> is a device you removed. You cannot share with it, receive from it or \
             name it.",
            &[&format!("({})", six_words(&s.key(1)))]
        )
    );
}
