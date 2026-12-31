//! End to end: the commands a person types for the devices under a
//! recovery phrase (decision 2026-10-04 §5 to §8), each run as a person
//! runs it, at a terminal.
//!
//! Every node is a process of its own, started through the harness on
//! this machine, with a relay of the test's own. Each command is the
//! binary, run at a pseudo-terminal whose other end the test holds: it
//! reads what the command says, and types what a person would.

mod common;

use serde_json::{Value, json};

use common::*;

// ── Nodes ────────────────────────────────────────────────────────────

/// What the node says of its device and its person.
fn look(node: &Node) -> Value {
    node.post("/api/v1/devices/list", json!({}))
}

/// Ask the node's API as a program of the same user can, with no command
/// and no terminal: the status of the answer, and what it says.
fn asks(node: &Node, path: &str, body: Value) -> (u16, String) {
    let (status, said) = node.post_told(path, &body);
    let message = said["error"]["message"].as_str().map(str::to_string);
    (status, message.unwrap_or_else(|| said.to_string()))
}

/// What the node says that its device holds of its person: [`look`],
/// without what it says of its relays, which changes as it reaches them,
/// and without the times its passes note of them (when it woke, and since
/// when it has known its relays, which its first pass writes).
fn holds(node: &Node) -> Value {
    let mut seen = look(node);
    for of_its_relays in [
        "relays",
        "waiting",
        "not_reached",
        "says",
        "woke_at",
        "relays_known_since",
    ] {
        seen.as_object_mut().unwrap().remove(of_its_relays);
    }
    seen
}

/// Wait until `node` shows every device of the last change as having
/// sent what it carried. Each device says so by itself, a pass or two
/// after it applies a change (decision 2026-10-04 §8): what a device
/// shows is set against what it showed before only once that is said.
fn all_have_sent(node: &Node, all: &[&Node]) {
    wait_for(
        "every device says that it has sent what it carried",
        all,
        60,
        || {
            let seen = look(node);
            let devices = seen["devices"].as_array()?;
            (!devices.is_empty() && devices.iter().all(|device| device["sent"] == true))
                .then_some(())
        },
    );
}

/// What `cordelia accept` sends for the key `key` once its yes is said
/// on `node`: the key, and the row of 5.1 that the device stands in, by
/// which the yes went. A device that takes no key in any row names the
/// third.
fn typed_on(node: &Node, key: &str) -> Value {
    let seen = look(node);
    let row = match (text(&seen, "state"), text(&seen, "among")) {
        ("no_phrase", _) => "no_phrase",
        ("not_listed" | "not_opened", _) => "not_listed",
        (_, "alone") => "alone",
        _ => "several",
    };
    json!({ "key": key, "row": row })
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().unwrap_or_default()
}

/// Whether `relay`, by its one name in `node`'s look, holds the latest
/// change that the device keeps.
fn relay_holds_latest(node: &Node) -> Option<()> {
    let seen = look(node);
    let relays = seen["relays"].as_array()?;
    (!relays.is_empty() && relays.iter().all(|relay| relay["holds_latest"] == true)).then_some(())
}

// ── cordelia phrase ──────────────────────────────────────────────────

/// A new install follows no phrase, and says so, in the words of §5.2
/// and §5.1, in `status`, in `status --json` and in `devices`. `cordelia
/// phrase` makes one at a terminal: the words are shown once, after an
/// Enter, and typed back whole, and the command says first what a phrase
/// is for and that it is no wallet's. The device then follows it, alone,
/// and its relay is shown the change entry and holds it.
#[test]
fn a_phrase_is_made_at_a_terminal_and_the_relay_holds_its_first_change() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let all = [&relay, &laptop];

    // Before there is a phrase.
    let status = laptop.cli(&["status"]);
    assert!(
        status.contains("Devices:   no recovery phrase yet"),
        "{status}"
    );
    // Where it stands, and then the three ways on, each on a line of
    // its own and in this order: a person who has lost every device is
    // pointed to `cordelia recover`, and told to make no new phrase
    // first.
    assert!(
        status.contains(
            "    no recovery phrase yet. Memory stays on this machine.\n      - If this is your \
             first machine, make a recovery phrase here. Run `cordelia phrase`.\n      - If \
             another machine is under the recovery phrase, add this machine from it. Run \
             `cordelia add-device` there. Then run `cordelia accept` here.\n      - If you lost \
             every device under the recovery phrase, recover here with it. Run `cordelia \
             recover`. Do not make a new recovery phrase first.\n"
        ),
        "{status}"
    );
    let json: Value = serde_json::from_str(&laptop.cli(&["status", "--json"])).unwrap();
    assert_eq!(json["person"]["state"], "no_phrase");
    assert_eq!(json["person"]["short"], "no recovery phrase yet");
    let says = json["person"]["says"][0].as_str().unwrap();
    assert!(says.starts_with("no recovery phrase yet."), "{json}");
    assert_eq!(
        json["person"]["says"].as_array().unwrap().len(),
        4,
        "{json}"
    );
    let devices = laptop.cli(&["devices"]);
    assert!(devices.contains("no recovery phrase yet."), "{devices}");
    assert!(
        devices.contains("\n  - If you lost every device under the recovery phrase, recover here"),
        "{devices}"
    );

    // The phrase, made at a terminal.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    at.says("Press Enter when you have");
    let words = words_shown(&at.said);
    at.types("");
    let rows = rows_shown(&at.said).to_string();
    at.says("Now type the words back");
    at.types(&words);
    let said = at.done();
    println!("{said}");
    // What a phrase is for, who has it, and that it is no wallet's:
    // before anything is shown.
    let before_anything = "Your recovery phrase is twelve words.\r\n\r\n  - You need it to \
                           remove a device, or to recover on a new machine.\r\n    (You can add \
                           a device without it.)\r\n  - Nobody else has it, and this device does \
                           not keep it. It is shown once, now.\r\n  - It is not a wallet phrase. \
                           Never type it into a wallet. Never type the words of a wallet \
                           here.\r\n";
    assert!(said.starts_with(before_anything), "{said:?}");
    // On a machine that follows no phrase: a person who has a phrase
    // already, and has lost every device, is pointed to `cordelia
    // recover` before any word of a new phrase is shown.
    let has_one_already = "\r\nIf you have a recovery phrase already, and you lost every device, \
                           do not make a new one.\r\nPress Ctrl-C. Then recover with the \
                           recovery phrase that you have:\r\n  cordelia recover\r\n";
    let pointed_at = said.find(has_one_already).expect("the way to recover");
    // The words wait for an Enter after it: the warning is read first.
    let see_the_words = said
        .find("If not, press Enter to see your new recovery phrase. ")
        .expect("an Enter is asked for");
    assert!(
        pointed_at < see_the_words
            && see_the_words < said.find("Your recovery phrase (shown once):").unwrap(),
        "{said:?}"
    );
    for says in [
        "Your recovery phrase (shown once):\r\n\r\n   1. ",
        "Write the twelve words down, in order. Keep them where only you can read them.\r\nPress \
         Enter when you have written them. Then the screen clears them. ",
        "\r\nAll twelve match.\r\n",
        "It is on the list as (",
    ] {
        assert!(
            said.contains(says),
            "the command did not say {says:?}:\n{said}"
        );
    }
    // The words are shown once. And they are shown on the terminal's
    // other screen, which is put away once they are written down.
    assert_eq!(said.matches(&rows).count(), 1, "{said}");
    let shown_at = said.find(&rows).unwrap();
    let (other_screen, put_away) = (
        said.find("\u{1b}[?1049h").expect("the other screen"),
        said.find("\u{1b}[?1049l")
            .expect("the other screen is put away"),
    );
    assert!(other_screen < shown_at && shown_at < put_away, "{said}");
    assert_eq!(words.split(' ').count(), 12);
    // What was typed back is not shown: after the screen is put away
    // the terminal shows the line that asks, each number with its tick,
    // and no letter, star or count of what was typed.
    let typed_back = format!(
        "\u{1b}[?1049l{ASKS_THE_WORDS_BACK}\r\n\r\n{}\r\nAll twelve match.\r\n",
        ticks(1, 12)
    );
    assert!(said[put_away..].starts_with(&typed_back), "{said:?}");

    // It follows the phrase, alone, and has applied change 1.
    let seen = look(&laptop);
    assert_eq!(
        (text(&seen, "state"), text(&seen, "among"), &seen["change"]),
        ("applied", "alone", &json!(1))
    );
    assert_eq!(seen["devices"].as_array().unwrap().len(), 1);
    assert_eq!(seen["devices"][0]["label"], "laptop");
    assert_eq!(seen["devices"][0]["this_device"], true);
    // The relay is shown the change, and holds it.
    wait_for("the relay holds the first change", &all, 60, || {
        relay_holds_latest(&laptop)
    });
    let devices = laptop.cli(&["devices"]);
    assert!(devices.contains("change 1"), "{devices}");
    assert!(devices.contains("this device"), "{devices}");
    assert!(
        devices.contains("has the latest change to your devices"),
        "{devices}"
    );
    let status = laptop.cli(&["status"]);
    assert!(
        status.contains("Devices:   this device alone, under a recovery phrase"),
        "{status}"
    );
    // The node was handed no word of it: nothing it logged has the
    // phrase.
    let log = std::fs::read_to_string(laptop.log()).unwrap();
    assert!(!log.contains(&words));
}

/// A relay that a device is set up with and whose name does not resolve
/// is one of its relays all the same (decision 2026-10-04 §4.6). The
/// device cannot tell what that relay holds: a change made while it was
/// off may be there, and nowhere else.
///
/// - When the device wakes it shows its change entry to the relay that
///   answers, and then neither sends to a channel of its own nor takes
///   from one until the 30 seconds have gone by. Then it goes on with the
///   relay that answers.
/// - Its status, and `cordelia devices`, name the relay it has not heard
///   from.
/// - A command that makes a change says of that relay that it could not
///   be fetched from, and that it does not hold the change: it never says
///   that the machine may be closed.
#[test]
fn a_relay_whose_name_does_not_resolve_is_waited_for_and_named() {
    use std::time::{Duration, Instant};
    let relay = relay_started();
    let reached = format!("127.0.0.1:{}", relay.p2p);
    let mut laptop = node_with_relays(
        "laptop",
        "personal",
        &[(reached.clone(), None), (NO_SUCH_NAME.to_string(), None)],
    );
    assert_eq!(laptop.will_dial(), [reached.as_str(), NO_SUCH_NAME]);
    laptop.start();
    let all = [&relay, &laptop];
    wait_for("device healthy", &all, 30, || healthy(&laptop));
    wait_for("device reaches its relay", &all, 60, || {
        has_hot_peer(&laptop)
    });
    // What the device says of one of its relays, by the relay's name.
    let of = |name: &str| -> Option<Value> {
        let seen = look(&laptop);
        let relays = seen["relays"].as_array()?;
        relays.iter().find(|relay| relay["relay"] == name).cloned()
    };
    // How many of its channels have something that waits to be sent to
    // the relay it reaches.
    let waits = || -> Option<u64> {
        let seen = look(&laptop);
        let waiting = seen["waiting"].as_array()?;
        waiting.first()?["waits"].as_u64()
    };

    // The device wakes when it first has a change entry to show: the
    // relay that answers is shown it, and holds it.
    let words = makes_a_phrase(&laptop, "laptop");
    let woke = Instant::now();
    wait_for("the relay that answers holds the change", &all, 20, || {
        (of(&reached)?["holds_latest"] == true).then_some(())
    });
    let named = of(NO_SUCH_NAME).expect("the relay whose name does not resolve is listed");
    assert_eq!(named["heard_since_woke"], false, "{named}");
    assert_eq!(named["holds_latest"], Value::Null, "{named}");
    // `cordelia peers`, and the status that a panel reads, list it too,
    // with why it is not reached.
    let unresolved = |relays: &[Value]| -> Option<()> {
        let named = relays.iter().find(|relay| relay["host"] == NO_SUCH_NAME)?;
        (named["state"] == "unreachable" && named["error"] == "its name does not resolve")
            .then_some(())
    };
    wait_for("the relay that cannot be found is listed", &all, 20, || {
        unresolved(&relays_of(&laptop))
    });
    let status: Value = serde_json::from_str(&laptop.cli(&["status", "--json"])).unwrap();
    let listed = status["peers"]["relays"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(listed.len(), 2, "{status}");
    assert!(unresolved(&listed).is_some(), "{status}");
    let peers = laptop.cli(&["peers"]);
    assert!(
        peers.contains(&format!(
            "{NO_SUCH_NAME}  unreachable (its name does not resolve)"
        )),
        "{peers}"
    );

    // While it wakes it sends nothing in a channel of its own: half of
    // the wait on, what it wrote in its personal channel still waits.
    std::thread::sleep(Duration::from_secs(15).saturating_sub(woke.elapsed()));
    assert!(
        woke.elapsed() < Duration::from_secs(25),
        "the test was slow"
    );
    assert_eq!(waits(), Some(1), "{}", look(&laptop));
    // The status, and `cordelia devices`, name the relay not heard from
    // (decision 2026-10-19 §5, T1 and D2): it is not out of reach yet.
    let status = laptop.cli(&["status"]);
    let t1 = format!("has not heard from {NO_SUCH_NAME} since it started or woke at ");
    let t1_ends = ". A change made while this device was off is possibly there, and did not \
                   reach this device";
    assert!(
        status
            .lines()
            .any(|line| line.contains(&t1) && line.ends_with(t1_ends)),
        "{status}"
    );
    let devices = laptop.cli(&["devices"]);
    let d2 = format!("  {NO_SUCH_NAME}: has not answered since this device started or woke at ");
    let d2_ends = " UTC. A change made while this device was off is possibly there, and did not \
                   reach this device.";
    assert!(
        devices
            .lines()
            .any(|line| line.starts_with(&d2) && line.ends_with(d2_ends)),
        "{devices}"
    );
    assert!(
        devices.contains(&format!("{reached}: has the latest change to your devices")),
        "{devices}"
    );

    // Once the 30 seconds have gone by it goes on with the other relay.
    wait_for("the device sends what waits", &all, 60, || {
        (waits()? == 0).then_some(())
    });
    assert!(
        woke.elapsed() >= Duration::from_secs(25),
        "the device did not wait for the relay it had not heard from: it sent after {:?}",
        woke.elapsed()
    );

    // A command that makes a change says what it could not fetch, and
    // which relay does not hold the change. It goes on saying so.
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 2).");
    assert!(
        at.said
            .contains(&format!("Could not get: {NO_SUCH_NAME} did not answer.")),
        "{}",
        at.said
    );
    at.says(&format!("{reached} has the change"));
    let said = at.hears_for(Duration::from_secs(5)).to_string();
    assert!(
        said.contains(&format!(
            "keep this machine on, because {NO_SUCH_NAME} does not have the change yet"
        )),
        "{said}"
    );
    assert!(!said.contains("Every relay has the change"), "{said}");
}

// ── cordelia add-device, cordelia accept, cordelia devices ───────────

/// The notices that a device shows, by what each says.
fn notices(node: &Node) -> Vec<String> {
    look(node)["notices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|notice| text(notice, "says").to_string())
        .collect()
}

/// A device is added by two commands, each at a terminal with its yes:
/// `add-device` on a device that is in, which says what it hands over
/// and shows the new key's words, and `accept` on the new one, which
/// says what will happen to it. The new device then follows the phrase,
/// and both list both. Every device shows the addition until a person
/// clears it there, at a terminal: clearing on one clears nothing on the
/// other.
#[test]
fn a_device_is_added_by_two_commands_and_each_device_shows_it_until_it_is_cleared() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let all = [&relay, &laptop, &desktop];
    makes_a_phrase(&laptop, "laptop");
    wait_for("the relay holds the first change", &all, 60, || {
        relay_holds_latest(&laptop)
    });
    let (laptop_key, desktop_key) = (key_of(&laptop), key_of(&desktop));
    let words_of = |key: &str| {
        let key = cordelia_crypto::bech32::decode_public_key(key).unwrap();
        cordelia_crypto::fingerprint::shown(&key)
    };

    // Without its yes nothing is added.
    let mut at = laptop.at_terminal(&["add-device", &desktop_key, "--name", "desktop"]);
    at.says("Type yes to go on").types("");
    assert!(at.done().contains("That was not a yes. Nothing was done."));
    assert!(look(&laptop)["added"].as_array().unwrap().is_empty());
    assert!(notices(&laptop).is_empty());

    // `add-device`: what it hands over, the words of the key beside the
    // label, its yes, and what to run on the other device.
    let mut at = laptop.at_terminal(&["add-device", &desktop_key, "--name", "desktop"]);
    at.says(&format!(
        "This gives ({}) \"desktop\" every name's memory, and the means to read what your devices \
         write from now on.",
        words_of(&desktop_key)
    ));
    at.says("Type yes to go on").types("yes");
    let added = at.done();
    println!("{added}");
    // After its yes, three lines and no more: what to run there, and the
    // words it shows there (made terser on 11 November 2026, issue #338).
    let lines: Vec<&str> = added
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    let at = lines.len() - 4;
    assert!(lines[at].contains("Type yes to go on"), "{added}");
    assert_eq!(
        lines[at + 1..],
        [
            "On the other device, within the hour, run:".to_string(),
            format!("  cordelia accept {laptop_key}"),
            format!(
                "Before it asks for a yes, it shows these words for this device: {}",
                words_of(&laptop_key)
            ),
        ],
        "{added}"
    );

    // `accept`, on a device that follows no phrase: what will happen,
    // with the words of the key that was typed, and its yes.
    let mut at = desktop.at_terminal(&["accept", &laptop_key]);
    at.says(&format!(
        "This device will join the devices of the device ({}).",
        words_of(&laptop_key)
    ));
    at.says("Type yes to go on").types("n");
    assert!(at.done().contains("That was not a yes. Nothing was done."));
    assert!(look(&desktop)["accepting"].as_array().unwrap().is_empty());
    let mut at = desktop.at_terminal(&["accept", &laptop_key]);
    at.says("Type yes to go on").types("yes");
    let accepted = at.done();
    println!("{accepted}");
    assert!(
        accepted.contains("\nThis device joined") && accepted.contains("It is up to date"),
        "{accepted}"
    );

    // Both list both, and the new one has applied the change.
    let seen = look(&desktop);
    assert_eq!(
        (text(&seen, "state"), text(&seen, "among")),
        ("applied", "several")
    );
    assert_eq!(seen["added"][0]["label"], "desktop");
    assert_eq!(seen["added"][0]["this_device"], true);
    assert_eq!(seen["added"][0]["by"]["label"], "laptop");
    wait_for(
        "the laptop hears that the desktop applied",
        &all,
        90,
        || {
            let seen = look(&laptop);
            (seen["added"][0]["applied"] == 1).then_some(())
        },
    );
    for device in [&laptop, &desktop] {
        let listed = device.cli(&["devices"]);
        println!("{listed}");
        for says in [
            format!("({}) \"laptop\"", words_of(&laptop_key)),
            format!("({}) \"desktop\", added from (", words_of(&desktop_key)),
            laptop_key.clone(),
            desktop_key.clone(),
            "has the latest change to your devices".to_string(),
        ] {
            assert!(
                listed.contains(&says),
                "{}: {says:?}\n{listed}",
                device.name
            );
        }
    }
    let listed = laptop.cli(&["devices"]);
    assert!(
        listed.contains("\"desktop\", added from (")
            && (listed.contains("is up to date") || listed.contains("is on the last change, and")),
        "{listed}"
    );

    // The notice, on each device, in its status too, until a person
    // clears it there.
    let told = format!(
        "new device: ({}) \"desktop\", added from ({}) \"laptop\"",
        words_of(&desktop_key),
        words_of(&laptop_key)
    );
    assert_eq!(notices(&laptop), std::slice::from_ref(&told));
    assert_eq!(
        notices(&desktop),
        [format!(
            "this device was added from ({}) \"laptop\"",
            words_of(&laptop_key)
        )]
    );
    assert!(laptop.cli(&["status"]).contains(&told));
    let json: Value = serde_json::from_str(&laptop.cli(&["status", "--json"])).unwrap();
    assert_eq!(json["person"]["notices"][0]["says"], told.as_str());
    assert_eq!(json["person"]["notices"][0]["kind"], "added");
    // Not cleared without a yes. What is asked begins with the notice,
    // on the first line and with a capital.
    let asked = told.replacen("new device", "New device", 1);
    let mut at = laptop.at_terminal(&["devices", "--clear"]);
    at.says(&asked).says("Type yes to go on").types("no");
    let said = at.done();
    assert!(said.starts_with(&asked), "{said:?}");
    assert!(said.contains("It stays."), "{said}");
    assert_eq!(notices(&laptop), std::slice::from_ref(&told));
    // Cleared with one, on that device and on no other.
    let mut at = laptop.at_terminal(&["devices", "--clear"]);
    at.says(&asked).says("Type yes to go on").types("yes");
    assert!(at.done().contains("It is cleared on this device."));
    assert!(notices(&laptop).is_empty());
    assert!(!laptop.cli(&["status"]).contains("new device:"));
    assert_eq!(notices(&desktop).len(), 1);
    // The device still counts: clearing changes what is shown, and
    // nothing else.
    assert_eq!(look(&laptop)["added"][0]["counted"], true);
    let at = laptop.at_terminal(&["devices", "--clear"]);
    assert!(at.done().contains("nothing to clear"));
}

// ── A command without a terminal, and a phrase typed back wrongly ────

/// Every command that asks refuses where its input is no terminal, says
/// so, and changes nothing: a yes stops a command that is run by a
/// script that has none (decision 2026-10-04 §5). The commands that only
/// read are not refused. A phrase whose words are typed back wrongly
/// three times makes nothing, and nor does a yes that is not given, or
/// anything but an Enter before the words of a first phrase.
#[test]
fn a_command_without_a_terminal_refuses_and_a_phrase_typed_back_wrongly_makes_nothing() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let other = key_of(&relay);
    let before = holds(&laptop);
    let key_before = key_of(&laptop);

    let commands: [&[&str]; 9] = [
        &["phrase"],
        &["phrase", "--name", "laptop"],
        &["add-device", &other],
        &["accept", &other],
        &["remove-device", &other],
        &["renew"],
        &["settle"],
        &["devices", "--clear"],
        &["init", "--new-key"],
    ];
    for args in commands {
        let said = laptop.refused(args);
        assert!(
            said.contains("it asks at a terminal. Its input is not a terminal. Nothing was done."),
            "cordelia {args:?}: {said}"
        );
    }
    assert_eq!(holds(&laptop), before);
    assert_eq!(key_of(&laptop), key_before);
    assert_eq!(text(&before, "state"), "no_phrase");
    // It refuses before it asks or does anything: on a device whose
    // node is not running, each says that it has no terminal, and not
    // that it could not reach the node. It never asked it.
    let idle = node("idle", "personal", None);
    for args in commands {
        let out = idle.command(args);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "cordelia {args:?}");
        assert!(
            said.contains("it asks at a terminal. Its input is not a terminal. Nothing was done."),
            "cordelia {args:?}: {said}"
        );
        assert!(
            out.stdout.is_empty(),
            "cordelia {args:?} said something first"
        );
    }
    // What only reads asks nothing, and is not refused.
    laptop.cli(&["devices"]);
    laptop.cli(&["status"]);
    // The commands are in the help. Those of the older kind of device
    // are gone with it (decision 2026-10-04 §10): no command has their
    // names.
    let help = laptop.cli(&["--help"]);
    for command in [
        "phrase",
        "add-device",
        "accept",
        "remove-device",
        "renew",
        "settle",
    ] {
        assert!(
            help.contains(&format!("\n  {command} ")),
            "{command}: {help}"
        );
    }
    assert!(!help.contains("old-"), "{help}");
    for gone in [
        "old-devices",
        "old-add-device",
        "old-accept",
        "old-remove-device",
        "old-invites",
    ] {
        let said = laptop.refused(&[gone]);
        assert!(said.contains("unrecognized subcommand"), "{gone}: {said}");
    }

    // On a device that follows no phrase, nothing can be added: the
    // refusal says the way on.
    let said = laptop.at_terminal(&["add-device", &other]).refused();
    assert!(
        said.contains(
            "this device is not under a recovery phrase yet.\r\n  - If this is your first"
        ),
        "{said}"
    );
    assert!(
        said.contains(
            "recover here with it. Run `cordelia recover`. Do not make a new recovery phrase \
             first."
        ),
        "{said}"
    );
    // Nor removed, renewed or settled.
    for args in [&["renew"][..], &["remove-device", &other], &["settle"]] {
        let said = laptop.at_terminal(args).refused();
        assert!(
            said.contains("is not under a recovery phrase yet"),
            "{said}"
        );
    }

    // The routes behind the commands refuse what the commands refuse,
    // whoever asks: a program of the same user gets no further than a
    // person does.
    for (path, body) in [
        ("/api/v1/change/prepare", json!({})),
        ("/api/v1/change/prepare", json!({ "settle": true })),
        ("/api/v1/devices/add/look", json!({ "device": other })),
        (
            "/api/v1/devices/add",
            json!({ "device": other, "would": "add" }),
        ),
    ] {
        let (status, said) = asks(&laptop, path, body);
        assert_eq!(status, 400, "{path}: {said}");
        assert!(
            said.contains("is not under a recovery phrase yet"),
            "{path}: {said}"
        );
    }
    // A key that is this device's own has no pair channel with it, and
    // is not kept; nor is one that is no key.
    for key in [key_before.as_str(), "cordelia_pk1nothing"] {
        let (status, said) = asks(&laptop, "/api/v1/devices/accept", typed_on(&laptop, key));
        assert_eq!(status, 400, "{said}");
    }
    assert!(look(&laptop)["accepting"].as_array().unwrap().is_empty());
    // A notice that the device does not show is not cleared, and what
    // is no name of a notice is refused.
    let (status, _) = asks(
        &laptop,
        "/api/v1/devices/clear",
        json!({ "notice": hex::encode([7u8; 32]) }),
    );
    assert_eq!(status, 404);
    let (status, _) = asks(&laptop, "/api/v1/devices/clear", json!({ "notice": "07" }));
    assert_eq!(status, 400);
    // What is no change entry makes no phrase, and nor does a change
    // entry that is said to be from where the device does not stand.
    let made = {
        let phrase = cordelia_crypto::phrase::Phrase::generate().unwrap();
        let key = cordelia_crypto::bech32::decode_public_key(&key_before).unwrap();
        let kem = cordelia_crypto::identity::NodeIdentity::generate()
            .unwrap()
            .kem_public_key()
            .unwrap();
        cordelia_api::person::first_entry(&phrase, &key, &kem, "laptop").unwrap()
    };
    let entry = hex::encode(made.entry.to_wire());
    let statement_key = hex::encode(made.statement_key);
    for (body, refused_as) in [
        (
            json!({ "entry": "zz", "statement_key": statement_key, "from": "no_phrase" }),
            400,
        ),
        (
            json!({ "entry": entry, "statement_key": "00", "from": "no_phrase" }),
            400,
        ),
        (
            json!({ "entry": entry, "statement_key": statement_key, "from": "nowhere" }),
            400,
        ),
        (
            json!({ "entry": entry, "statement_key": hex::encode([9u8; 32]), "from": "no_phrase" }),
            400,
        ),
        (
            json!({ "entry": entry, "statement_key": statement_key, "from": "alone" }),
            409,
        ),
        (
            json!({ "entry": entry, "statement_key": statement_key, "from": "several" }),
            409,
        ),
    ] {
        let (status, said) = asks(&laptop, "/api/v1/phrase/make", body.clone());
        assert_eq!(status, refused_as, "{body}: {said}");
    }
    assert_eq!(holds(&laptop), before);

    // Anything but an Enter before the words, `cordelia recover` typed
    // there by mistake among it: no word is shown, and nothing is made.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("cordelia recover");
    let stopped = at.says_one_of(&["Nothing was done.", "(shown once)"]);
    assert_eq!(stopped, 0, "{}", at.said);
    let said = at.done();
    assert!(said.ends_with("Nothing was done.\r\n"), "{said:?}");
    assert!(!said.contains("(shown once)"), "{said}");
    assert_eq!(holds(&laptop), before);

    // Three words typed back that are not the words shown: nothing is
    // made.
    let soon = std::time::Duration::from_secs(60);
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    at.says("Press Enter when you have");
    let words = words_shown(&at.said);
    at.types("");
    at.says("Now type the words back");
    let another = another_word_than(words.split(' ').next().unwrap());
    for _ in 0..2 {
        at.types(another);
        // It is said, and the number is asked again.
        at.says("That does not match word 1. Check what you wrote, and type it again.\r\n   1. ");
    }
    at.types(another);
    let said = at.refused_within(soon);
    assert!(
        said.contains(
            "Three tries did not match. Nothing was made. The words that you saw are not a \
             recovery phrase. Do not keep them. Run `cordelia phrase` again."
        ),
        "{said}"
    );
    assert!(!said.contains("All twelve match."), "{said}");
    assert_eq!(holds(&laptop), before);
    // Words that are no words of the list are asked for again, and the
    // command is ended there: nothing either.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    at.says("Press Enter when you have").types("");
    at.says("Now type the words back")
        .types("these are not twelve words");
    at.says("That is not a word from the list. Type word 1 again.\r\n   1. ")
        .ends_the_input();
    let said = at.refused_within(soon);
    // The input ended: what a command says of that anywhere, and that
    // the words that were shown are no phrase.
    assert!(
        said.ends_with(
            "   1. \r\nError: nothing was typed. Nothing was made. The words that you saw are \
             not a recovery phrase. Do not keep them.\r\n"
        ),
        "{said:?}"
    );
    assert_eq!(holds(&laptop), before);

    // A phrase is made, and then: a yes that is not given replaces
    // nothing.
    let words = makes_a_phrase(&laptop, "laptop");
    all_have_sent(&laptop, &[&relay, &laptop]);
    let made = look(&laptop);
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says(
        "This replaces the recovery phrase that this device is under. The old recovery phrase \
         stops working here. What the relays keep under it stays behind.",
    );
    at.says("Type yes to go on").types("y");
    let said = at.done();
    assert!(
        said.contains("That was not a yes. Nothing was done."),
        "{said}"
    );
    assert!(
        !said.contains("Your recovery phrase (shown once):"),
        "{said}"
    );
    let now = look(&laptop);
    assert_eq!(now["devices"], made["devices"]);
    assert_eq!(now["change"], made["change"]);

    // With its yes it replaces it: the device follows a new phrase,
    // alone, at change 1 again, and the old words are another phrase.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("Type yes to go on").types("yes");
    at.says("Press Enter when you have");
    let new_words = words_shown(&at.said);
    at.types("");
    at.says("Now type the words back").types(&new_words);
    at.done();
    assert_ne!(new_words, words);
    let now = look(&laptop);
    assert_eq!((text(&now, "among"), &now["change"]), ("alone", &json!(1)));
    // The old phrase signs nothing here any more.
    let mut at = laptop.at_terminal(&["renew"]);
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    let said = at.refused();
    assert!(
        said.contains(
            "that is a recovery phrase, but not the recovery phrase that this device is under. \
             Nothing was made."
        ),
        "{said}"
    );
    assert_eq!(look(&laptop)["change"], 1);

    // The node's half of a change, asked without a command: what is no
    // entry, an entry that is no change the device can apply, and a
    // change that is said to be made over another entry than the one
    // the device keeps, make nothing.
    let handed = laptop.post("/api/v1/change/prepare", json!({}));
    let (over, kept) = (text(&handed, "over"), text(&handed, "entry"));
    for (body, refused_as) in [
        (json!({ "entry": "zz", "over": over }), 400),
        (json!({ "entry": kept, "over": "00" }), 400),
        (
            json!({ "entry": kept, "over": hex::encode([3u8; 32]) }),
            409,
        ),
        (json!({ "entry": entry, "over": over }), 400),
        (json!({ "entry": kept, "over": over, "heads": [over] }), 409),
    ] {
        let (status, said) = asks(&laptop, "/api/v1/change/make", body.clone());
        assert_eq!(status, refused_as, "{body}: {said}");
    }
    let (status, said) = asks(&laptop, "/api/v1/change/prepare", json!({ "settle": true }));
    assert_eq!(status, 400, "{said}");
    assert!(said.contains("nothing to settle"), "{said}");
    assert_eq!(look(&laptop)["change"], 1);
    // Alone under a phrase, with sync on: a key is not kept.
    let claude = laptop.home().join(".claude");
    std::fs::create_dir_all(&claude).unwrap();
    laptop.cli(&["sync", "claude", "--dir", claude.to_str().unwrap()]);
    let typed = typed_on(&laptop, &other);
    let (status, said) = asks(&laptop, "/api/v1/devices/accept", typed.clone());
    assert_eq!(status, 400, "{said}");
    assert!(said.contains("`cordelia sync off` first"), "{said}");
    assert!(look(&laptop)["accepting"].as_array().unwrap().is_empty());
    laptop.cli(&["sync", "off"]);
    // With the yes for another row than the device stands in, nothing is
    // kept: the command asks again.
    let elsewhere = json!({ "key": other, "row": "no_phrase" });
    let (status, said) = asks(&laptop, "/api/v1/devices/accept", elsewhere);
    assert_eq!(status, 409, "{said}");
    assert!(look(&laptop)["accepting"].as_array().unwrap().is_empty());
    let (status, said) = asks(&laptop, "/api/v1/devices/accept", typed);
    assert_eq!(status, 200, "{said}");
    assert_eq!(look(&laptop)["accepting"].as_array().unwrap().len(), 1);
}

// ── What a device serves ─────────────────────────────────────────────

/// A device serves none of the Channels API of the older kind (decision
/// 2026-10-04 §10): it carries no channel of that kind, so there is
/// nothing to subscribe to, no group, no direct channel and no key to
/// rotate, before it follows a phrase and after. Nor does a relay
/// (decision 2026-11-10 (older kind), rule 2): of that scope it serves
/// its identity alone. What a device serves under the same scope is the
/// local API for the names it holds.
#[test]
fn a_device_serves_none_of_the_channels_api_of_the_older_kind() {
    const OLDER: [&str; 14] = [
        "subscribe",
        "listen",
        "list",
        "info",
        "unsubscribe",
        "dm",
        "list-dms",
        "group",
        "group/invite",
        "group/remove",
        "list-groups",
        "rotate-psk",
        "delete-item",
        "search",
    ];
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    // An empty request: a path that is served answers it, if only to
    // refuse it, and a path that is not served is not found.
    let served = |node: &Node, path: &str| {
        asks(node, &format!("/api/v1/channels/{path}"), json!({})).0 != 404
    };
    for path in OLDER {
        assert!(!served(&laptop, path), "{path}, with no phrase");
        assert!(!served(&relay, path), "{path}, on the relay");
    }
    for path in ["publish", "entries", "delete-key"] {
        assert!(!served(&relay, path), "{path}, on the relay");
    }
    assert!(served(&relay, "identity"));
    makes_a_phrase(&laptop, "laptop");
    for path in OLDER {
        assert!(!served(&laptop, path), "{path}, with a phrase");
    }
    for path in ["publish", "entries", "delete-key", "identity"] {
        assert!(served(&laptop, path), "{path}");
    }
}

// ── cordelia remove-device ───────────────────────────────────────────

/// Wait until `device` has applied change `number`.
fn applies(device: &Node, number: u64, all: &[&Node]) {
    wait_for(
        &format!("{} applies change {number}", device.name),
        all,
        120,
        || (look(device)["change"] == number).then_some(()),
    );
}

/// The first four words of the fingerprint of a key, as it is written.
fn words_of(key: &str) -> String {
    let key = cordelia_crypto::bech32::decode_public_key(key).unwrap();
    cordelia_crypto::fingerprint::shown(&key)
}

/// A removal, as a person makes it: `remove-device` shows the device to
/// be removed, and removes with it, with no question and in one line, each
/// device it added since the last change (decision 2026-10-24 (removal),
/// rule 6, as the person ruled on 8 November); it shows the lists that the
/// phrase will sign, asks its yes and then the phrase, and stays until the
/// relay holds the change. A mistyped phrase is told from a wrong one, and
/// neither makes anything: and no word of either is told from another
/// before the twelfth is typed. The removed devices stop, the removed
/// device says why, `devices` lists the removed keys, and the removed key
/// is refused when it is added again. A device that was added by a device
/// added since may not add.
#[test]
fn a_device_is_removed_with_the_phrase_and_stops_and_the_others_apply() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let tablet = device_started("tablet", &relay);
    let all = [&relay, &laptop, &desktop, &tablet];
    let words = makes_a_phrase(&laptop, "laptop");
    let (laptop_key, desktop_key, tablet_key) =
        (key_of(&laptop), key_of(&desktop), key_of(&tablet));
    // The laptop adds the desktop, and the desktop adds the tablet.
    adds(&laptop, &desktop, "desktop");
    adds(&desktop, &tablet, "tablet");
    wait_for("the laptop hears of the tablet", &all, 120, || {
        (look(&laptop)["added"].as_array()?.len() == 2).then_some(())
    });

    // A chain is two long at most: the tablet may not add.
    let said = tablet
        .at_terminal(&["add-device", &key_of(&relay)])
        .refused();
    assert!(
        said.contains(
            "this device cannot add another yet. A device added since the last change added it."
        ),
        "{said}"
    );
    // The device that makes a change is always among its devices.
    let said = laptop
        .at_terminal(&["remove-device", &laptop_key])
        .refused();
    assert!(
        said.contains("that is the device ID of this device"),
        "{said}"
    );
    // A key that is nobody's device: the command says so, and asks a
    // typed answer before anything else. No answer is suggested: Enter
    // answers nothing, and nothing is made.
    let mut at = laptop.at_terminal(&["remove-device", &key_of(&relay)]);
    at.says("is not a device of yours that this device knows");
    at.says("Type refuse to refuse this device for good, or type anything else to stop")
        .types("");
    let said = at.refused();
    assert!(
        said.contains("That was not refuse. Nothing was done."),
        "{said}"
    );
    assert!(!said.contains("Make this change?"), "{said}");
    assert_eq!(look(&laptop)["change"], 1);

    // A wrong phrase: one that is a phrase, and not this device's.
    let other_phrase =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let removes = |phrases: &[&str]| {
        let mut at = laptop.at_terminal(&["remove-device", &desktop_key]);
        at.says(&format!(
            "The device to remove: ({}) \"desktop\".",
            words_of(&desktop_key)
        ));
        // The tablet was added by the device that is being removed: it is
        // removed with it, with no question, and named with its device ID.
        at.says("It added one device since the last change, which goes with it:");
        at.says(&format!(
            "({}) \"tablet\": {tablet_key}",
            words_of(&tablet_key)
        ));
        // The lists, from the bytes that will be signed.
        at.says("The change that the recovery phrase will sign (change 2):");
        at.says(&format!("made on ({}) \"laptop\"", words_of(&laptop_key)));
        at.says("devices (1):");
        at.says(&format!(
            "({}) \"laptop\"  (this device)",
            words_of(&laptop_key)
        ));
        at.says("removed devices (2):");
        at.says(&format!(
            "({}), known here as \"desktop\"",
            words_of(&desktop_key)
        ));
        at.says("Make this change?")
            .says("Type yes to go on")
            .types("yes");
        for phrase in phrases {
            at.says(ASKS_THE_PHRASE).types(phrase);
        }
        at
    };
    // Without its yes nothing is made, and the phrase is not asked for.
    let mut at = laptop.at_terminal(&["remove-device", &desktop_key]);
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("no");
    let said = at.done();
    assert!(
        said.contains("That was not a yes. Nothing was done."),
        "{said}"
    );
    assert!(
        !said.contains("Type your recovery phrase, one word at a time"),
        "{said}"
    );
    assert_eq!(look(&laptop)["change"], 1);

    let said = removes(&[other_phrase]).refused();
    assert!(
        said.contains(
            "that is a recovery phrase, but not the recovery phrase that this device is under. \
             Nothing was made."
        ),
        "{said}"
    );
    assert_eq!(look(&laptop)["change"], 1);
    // The words are never shown as they are typed: each of the twelve
    // got a tick, as the words of the device's own phrase would, and
    // nothing else was shown of them.
    let typed = format!("{ASKS_THE_PHRASE}\r\n\r\n{}", ticks(1, 12));
    assert!(said.contains(&typed), "{said:?}");
    let other_words: Vec<&str> = other_phrase.split(' ').collect();
    assert_eq!(two_words_in_a_row(said.as_bytes(), &other_words), None);

    // A mistyped phrase is told from a wrong one, and is typed again:
    // a word changed for another of the list. It may be typed three
    // times in all: here twice mistyped, and the third time as it is,
    // which is taken. And a word that is none is asked for again by its
    // number, and is no try: the third try is still to come after it.
    let (first, second) = (mistyped(&words, 3), mistyped(&words, 8));
    assert_ne!(first, second);
    let mut at = removes(&[&first, &second, "xyzzy"]);
    at.says("That is not a word from the list. Type word 1 again.\r\n   1. ")
        .types(&words);
    at.says("The change is made (change 2).");
    at.says("Do not make it again on another device, even if this command stops now.");
    // What the person can do at once is said before the wait.
    at.says("Take the access of the removed device away in each repository that it could push to.");
    at.says(
        "This command waits until every relay has the change, and then says what is left to do. \
         Let it run to its end. If you stop it, the node goes on. The times are in UTC.",
    );
    let said = at.done();
    println!("{said}");
    assert!(
        said.contains("these words are not a recovery phrase") && said.contains("It was mistyped"),
        "{said}"
    );
    // Each mistyped phrase got its twelve ticks before anything was
    // said of it, and so did the phrase itself, after the word that is
    // none: three times the phrase was asked for.
    let mistyped_says = format!(
        "{typed}these words are not a recovery phrase. At least one of them is not the word that \
         it was. It was mistyped, and nothing was made. Type it again.\r\n"
    );
    assert_eq!(said.matches(&mistyped_says).count(), 2, "{said:?}");
    assert_eq!(said.matches(ASKS_THE_PHRASE).count(), 3, "{said:?}");
    assert!(
        said.contains(&format!(
            "{ASKS_THE_PHRASE}\r\n\r\n   1. \u{2717}  That is not a word from the list. Type \
             word 1 again.\r\n{}",
            ticks(1, 12)
        )),
        "{said:?}"
    );
    assert!(said.contains("has the change"), "{said}");
    assert!(
        said.contains("has sent all that it has to send. You can close this machine"),
        "{said}"
    );
    let own_words: Vec<&str> = words.split(' ').collect();
    assert_eq!(
        two_words_in_a_row(said.as_bytes(), &own_words),
        None,
        "the phrase is not shown as it is typed"
    );

    // The laptop has applied its own change, and the tablet, removed with
    // the desktop, learns that it was removed.
    assert_eq!(look(&laptop)["change"], 2);
    wait_for("the tablet learns that it was removed", &all, 120, || {
        (text(&look(&tablet), "state") == "removed").then_some(())
    });
    let listed = laptop.cli(&["devices"]);
    println!("{listed}");
    assert!(listed.contains("Removed devices:"), "{listed}");
    // The tablet is among them, by its words: its record, which gave its
    // label, was under the change before.
    let removed_keys = listed.split("Removed devices:").nth(1).unwrap_or_default();
    assert!(
        removed_keys.contains(&tablet_key) && removed_keys.contains(&words_of(&tablet_key)),
        "{listed}"
    );
    // A statement lists a removed key bare: it is shown by the label
    // that this device knew it by.
    assert!(
        listed.contains(&format!(
            "  ({}) \"desktop\"  {desktop_key}",
            words_of(&desktop_key)
        )),
        "{listed}"
    );

    // The removed device stops, and says why.
    wait_for("the desktop learns that it was removed", &all, 120, || {
        (text(&look(&desktop), "state") == "removed").then_some(())
    });
    let status = desktop.cli(&["status"]);
    assert!(
        status.contains("Devices:   this device was removed"),
        "{status}"
    );
    assert!(
        status.contains(
            "this device was removed from your devices. To use it again, run `cordelia init \
             --new-key`. Then add it as a new device"
        ),
        "{status}"
    );
    assert!(
        desktop
            .cli(&["devices"])
            .contains("This device cannot go on: this device was removed")
    );
    // It adds nothing, removes nothing, and is handed nothing.
    let said = desktop.at_terminal(&["add-device", &tablet_key]).refused();
    assert!(said.contains("this device was removed"), "{said}");
    let said = desktop.at_terminal(&["accept", &laptop_key]).refused();
    assert!(
        said.contains("this device was removed. Run `cordelia init --new-key` first"),
        "{said}"
    );
    let said = desktop.at_terminal(&["renew"]).refused();
    assert!(said.contains("this device was removed"), "{said}");
    // It makes no phrase of its own: no words are shown.
    let said = desktop
        .at_terminal(&["phrase", "--name", "desktop"])
        .refused();
    assert!(
        said.contains("A device that has stopped cannot make a recovery phrase of its own"),
        "{said}"
    );
    assert!(
        !said.contains("Your recovery phrase (shown once):"),
        "{said}"
    );
    assert_eq!(text(&look(&desktop), "state"), "removed");
    // The route keeps no key for it either, whoever asks.
    let (status, said) = asks(
        &desktop,
        "/api/v1/devices/accept",
        typed_on(&desktop, &laptop_key),
    );
    assert_eq!(status, 400, "{said}");
    assert!(said.contains("this device was removed"), "{said}");
    assert!(
        look(&desktop)["accepting"]
            .as_array()
            .unwrap()
            .iter()
            .all(|typed| typed["key"] != laptop_key.as_str() || typed["taken"] == true)
    );

    // Its key is refused when it is added again.
    let said = laptop
        .at_terminal(&["add-device", &desktop_key, "--name", "desktop"])
        .refused();
    assert!(
        said.contains("that device was removed, and you cannot add a removed device again"),
        "{said}"
    );
    // And when it is removed again.
    let said = laptop
        .at_terminal(&["remove-device", &desktop_key])
        .refused();
    assert!(
        said.contains("an earlier change removed that device already"),
        "{said}"
    );
}

/// A key that this device knows nothing of is removed by key (decision
/// 2026-10-04 §10): a key that is in no list is refused by nothing, and
/// the two commands would add it. `cordelia remove-device <key>` says that
/// this is no device it knows of, and that removing it refuses that key
/// for good, and asks a typed answer, with none suggested: a yes is not
/// the answer. It then goes on as any removal: the key is among the
/// removed keys that the phrase signs, every device of the person's
/// applies the change, and the key is added by none of them after it.
#[test]
fn a_key_that_no_device_knows_is_removed_by_key_and_refused_for_good() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    // A machine that was a device of the person's before every device
    // was added again, say: it has a key, and is in no list.
    let old = device_started("tablet", &relay);
    let all = [&relay, &laptop, &desktop, &old];
    let words = makes_a_phrase(&laptop, "laptop");
    let (laptop_key, desktop_key, old_key) = (key_of(&laptop), key_of(&desktop), key_of(&old));
    adds(&laptop, &desktop, "desktop");

    let asks_its_answer = |answer: &str| {
        let mut at = laptop.at_terminal(&["remove-device", &old_key]);
        at.says(&format!(
            "The device ({}) is not a device of yours that this device knows. It is in no list \
             of the last change, and it was not added since",
            words_of(&old_key)
        ));
        at.says("If you remove it, your devices refuse that device ID for good");
        at.says("Type refuse to refuse this device for good, or type anything else to stop")
            .types(answer);
        at
    };
    // A yes is not the answer, and nor is the word that removes a device
    // which is known: nothing is made, and nothing more is asked.
    for not_it in ["yes", "removed"] {
        let said = asks_its_answer(not_it).refused();
        assert!(
            said.contains("That was not refuse. Nothing was done."),
            "{said}"
        );
        assert!(!said.contains("Type stays or removed"), "{said}");
        assert!(
            !said.contains("Type your recovery phrase, one word at a time"),
            "{said}"
        );
    }
    assert_eq!(look(&laptop)["change"], 1);

    // The answer, typed: it goes on as any removal. The desktop was added
    // since the last change, and is asked about; the lists that the
    // phrase will sign have the key among the removed, by its words, with
    // no label, for this device knew none.
    let mut at = asks_its_answer("refuse");
    at.says(&format!(
        "({}) \"desktop\", added since the last change",
        words_of(&desktop_key)
    ));
    at.says("Type stays or removed").types("stays");
    at.says("The change that the recovery phrase will sign (change 2):");
    at.says("devices (2):");
    at.says("removed devices (1):");
    at.says(&format!("({})", words_of(&old_key)));
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The change is made (change 2).");
    let said = at.done();
    assert!(
        !said.contains(&format!("({}), known here as", words_of(&old_key))),
        "{said}"
    );
    assert!(
        said.contains("has sent all that it has to send. You can close this machine"),
        "{said}"
    );

    // The statement that the laptop has applied lists the key as removed,
    // and the desktop applies it.
    assert_eq!(look(&laptop)["change"], 2);
    applies(&desktop, 2, &all);
    for device in [&laptop, &desktop] {
        let removed = look(device)["removed"].clone();
        assert_eq!(removed.as_array().unwrap().len(), 1, "{removed}");
        assert_eq!(removed[0]["key"], old_key.as_str(), "{removed}");
    }
    let listed = laptop.cli(&["devices"]);
    assert!(listed.contains("Removed devices:"), "{listed}");
    assert!(listed.contains(&old_key), "{listed}");

    // The key is refused for good: no device of the person's adds it.
    for device in [&laptop, &desktop] {
        let said = device
            .at_terminal(&["add-device", &old_key, "--name", "tablet"])
            .refused();
        assert!(
            said.contains("that device was removed, and you cannot add a removed device again"),
            "{said}"
        );
    }
    // And it is removed once: a second time says that it was.
    let said = laptop.at_terminal(&["remove-device", &old_key]).refused();
    assert!(
        said.contains("an earlier change removed that device already"),
        "{said}"
    );
    // The machine of that key followed no phrase, and follows none.
    assert_eq!(text(&look(&old), "state"), "no_phrase");
    let _ = laptop_key;
}

// ── cordelia renew ───────────────────────────────────────────────────

/// A renewal: of each device added since the last change the person
/// says whether it stays, and one that stays is among the devices of the
/// next. A record of an addition that arrives after the prompt never has
/// the command ask again: its key is in no list. That device says that
/// it is not in the change, the device that made the change shows its
/// key as "not in the last change" until a person clears it, and
/// `add-device` shows the key as that before its yes. It is added again
/// by the same two commands: `accept`, on a device that is in no list,
/// takes the change that stopped it, by hand.
#[test]
fn a_renewal_lists_who_stays_and_a_record_that_arrives_after_the_prompt_restarts_nothing() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let tablet = device_started("tablet", &relay);
    let all = [&relay, &laptop, &desktop, &tablet];
    let words = makes_a_phrase(&laptop, "laptop");
    let (laptop_key, desktop_key, tablet_key) =
        (key_of(&laptop), key_of(&desktop), key_of(&tablet));
    adds(&laptop, &desktop, "desktop");

    // The prompt: the desktop was added since, from this device, and an
    // answer is suggested for it. The lists are then shown.
    let mut at = laptop.at_terminal(&["renew"]);
    at.says(&format!(
        "({}) \"desktop\", added since the last change, from ({}) \"laptop\"",
        words_of(&desktop_key),
        words_of(&laptop_key)
    ));
    // No answer is suggested for a device added since, whoever added it
    // (decision 2026-10-04 §6): pressing Enter answers nothing.
    at.says("Type stays or removed").types("");
    at.says("That is not one of the answers. No answer is suggested. Type one of them.");
    at.says("Type stays or removed").types("stays");
    at.says("The change that the recovery phrase will sign (change 2):");
    at.says("devices (2):");
    at.says("Make this change?").says("Type yes to go on");

    // While the prompt stands, the desktop adds the tablet, and the
    // record reaches the laptop.
    adds(&desktop, &tablet, "tablet");
    wait_for("the laptop hears of the tablet", &all, 120, || {
        (look(&laptop)["added"].as_array()?.len() == 2).then_some(())
    });
    at.types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The change is made (change 2).");
    let said = at.done();
    assert!(!said.contains("This command asks again"), "{said}");
    assert!(
        !said.contains("tablet"),
        "the tablet was never asked about:\n{said}"
    );

    // The desktop is among the devices of the change, and applies it.
    applies(&desktop, 2, &all);
    let seen = look(&laptop);
    let labels: Vec<&str> = seen["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|device| text(device, "label"))
        .collect();
    assert_eq!(labels, ["laptop", "desktop"]);
    assert!(seen["added"].as_array().unwrap().is_empty());

    // The tablet is in no list: it says so, and adds nothing.
    wait_for("the tablet learns that it is in no list", &all, 120, || {
        (text(&look(&tablet), "state") == "not_listed").then_some(())
    });
    let status = tablet.cli(&["status"]);
    assert!(
        status.contains(&format!(
            "this device is not in a change made on ({}) \"laptop\". If it is yours, add it \
             again from a device that is in that change",
            words_of(&laptop_key)
        )),
        "{status}"
    );
    let said = tablet.at_terminal(&["add-device", &desktop_key]).refused();
    assert!(
        said.contains("this device is not in the last change. Add it again from a device that is"),
        "{said}"
    );

    // The laptop counted it before the change: it shows it as not in
    // the last change, by its label and its words and never by its key.
    let not_in = format!(
        "({}) \"tablet\" is not in the last change. If you did not mean to remove it, add it \
         again",
        words_of(&tablet_key)
    );
    assert_eq!(notices(&laptop), std::slice::from_ref(&not_in));
    let listed = laptop.cli(&["devices"]);
    assert!(listed.contains("Not in the last change"), "{listed}");
    assert!(!listed.contains(&tablet_key), "{listed}");

    // It is added again, by the same two commands. `add-device` shows
    // the key as not in the last change before its yes.
    let mut at = laptop.at_terminal(&["add-device", &tablet_key, "--name", "tablet"]);
    at.says("That device was not in the last change. This device knew it as \"tablet\"");
    at.says("Type yes to go on").types("yes");
    at.done();
    let mut at = tablet.at_terminal(&["accept", &laptop_key]);
    at.says(&format!(
        "Within the hour, this device takes only what the device ({}) sends under the recovery \
         phrase that it is already under. That must bring the change that stopped this device, \
         or a later change. This device keeps its folders, and copies over what it has.",
        words_of(&laptop_key)
    ));
    at.says("Type yes to go on").types("yes");
    // Where the command itself says what became of the key, that is its
    // last line, and it begins with a capital: read from what the command
    // printed, and from nothing that the harness made of it.
    let printed = at.done();
    if !printed.contains("Nothing was received yet") {
        assert!(
            printed.ends_with("\nThis device received a change, and it is up to date.\r\n"),
            "{printed:?}"
        );
    }
    // The command stays a minute: where the hand-over is read later than
    // that, the node says what became of the key, in its own words.
    let said = became_of_the_key(&tablet, &laptop_key, printed);
    assert!(
        said.to_lowercase()
            .contains("this device received a change, and it is up to date"),
        "{said}"
    );
    let seen = look(&tablet);
    assert_eq!(
        (text(&seen, "state"), &seen["change"]),
        ("applied", &json!(2))
    );
    // It is told that it was added, and nothing of itself as a key
    // that a change left out.
    assert_eq!(
        notices(&tablet),
        [format!(
            "this device was added from ({}) \"laptop\"",
            words_of(&laptop_key)
        )]
    );

    // The key is still shown as not in the last change until a person
    // clears it there: and the addition beside it.
    let told = notices(&laptop);
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(told.contains(&not_in), "{told:?}");
    let mut at = laptop.at_terminal(&["devices", "--clear"]);
    for _ in 0..2 {
        at.says("Type yes to go on").types("yes");
    }
    at.done();
    assert!(notices(&laptop).is_empty());
    assert!(!laptop.cli(&["devices"]).contains("Not in the last change"));

    // At the next change the tablet, added since, is asked about, and
    // the person says that it is removed: it is among the removed keys
    // of the change, which the lists show before the yes, and it stops.
    let mut at = laptop.at_terminal(&["renew"]);
    at.says(&format!(
        "({}) \"tablet\", added since the last change",
        words_of(&tablet_key)
    ));
    at.says("Type stays or removed").types("removed");
    at.says("The change that the recovery phrase will sign (change 3):");
    at.says("devices (2):");
    at.says("removed devices (1):");
    at.says(&format!(
        "({}), known here as \"tablet\"",
        words_of(&tablet_key)
    ));
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The change is made (change 3).");
    at.done();
    wait_for("the tablet learns that it was removed", &all, 120, || {
        (text(&look(&tablet), "state") == "removed").then_some(())
    });
    applies(&desktop, 3, &all);
    assert_eq!(look(&laptop)["removed"][0]["key"], tablet_key.as_str());
}

/// A person types the key of the wrong device at `cordelia accept`, and
/// then the right one (decision 2026-10-04 §16). The second command names
/// the first key and says that it gives way. After a "no", it says that the
/// first still stands. After a yes, the first command, still open, says
/// that another took its place. The wrong device hands this one what it
/// needs to join, within the hour, and nothing moves: the device joins the
/// right one.
#[test]
fn the_right_key_typed_after_a_wrong_one_takes_its_place() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let other = device_started("other", &relay);
    let all = [&relay, &laptop, &desktop, &other];
    makes_a_phrase(&laptop, "laptop");
    makes_a_phrase(&other, "other");

    let mut first = desktop.at_terminal(&["accept", &key_of(&other)]);
    first.says("Type yes to go on").types("yes");
    first.says("This device asks the relays for what the device (");
    let mut at = desktop.at_terminal(&["accept", &key_of(&laptop)]);
    at.says("Type yes to go on").types("no");
    let said = at.done();
    let stands = format!(
        "This device still waits for the device ({}), until ",
        words_of(&key_of(&other))
    );
    assert!(said.contains(&stands), "{said}");
    // Keys are read in the order of the second they were typed in: were the
    // wrong one still read, it would be read first.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut at = desktop.at_terminal(&["accept", &key_of(&laptop)]);
    at.says(&format!(
        "You typed the device ({}) here before. After your yes, this device waits for the device \
         ({}) in its place.",
        words_of(&key_of(&other)),
        words_of(&key_of(&laptop))
    ));
    at.says("Type yes to go on").types("yes");
    at.says("This device asks the relays for what the device (");
    let said = first.refused();
    let gave_way = format!(
        "Another device ID was typed here since, and it took the place of this one. This device \
         now waits for the device ({}).",
        words_of(&key_of(&laptop))
    );
    assert!(said.contains(&gave_way), "{said}");
    assert!(!said.contains("Type it again"), "{said}");

    // The wrong device sends first, and its hand-over is at the relay.
    let mut wrong = other.at_terminal(&["add-device", &key_of(&desktop), "--name", "desktop"]);
    wrong.says("Type yes to go on").types("yes");
    wrong.done();
    wait_for(
        "the wrong device's relay has what it sent",
        &all,
        60,
        || {
            let seen = look(&other);
            (seen["waiting"][0]["waits"] == 0).then_some(())
        },
    );
    let mut right = laptop.at_terminal(&["add-device", &key_of(&desktop), "--name", "desktop"]);
    right.says("Type yes to go on").types("yes");
    right.done();
    let became = became_of_the_key(&desktop, &key_of(&laptop), at.done());
    assert!(became.contains("This device joined"), "{became}");
    let seen = look(&desktop);
    let devices: Vec<&str> = seen["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|device| text(device, "key"))
        .collect();
    assert!(devices.contains(&key_of(&laptop).as_str()), "{seen}");
    assert!(!devices.contains(&key_of(&other).as_str()), "{seen}");
}

/// The wrong device's hand-over is taken while the prompt for the right key
/// is open (decision 2026-10-04 §16). The yes is refused, since the device
/// stands elsewhere now, and the command says which device this one joined
/// and what to do about it.
#[test]
fn a_yes_after_a_wrong_key_was_taken_says_which_device_was_joined() {
    let relay = relay_started();
    let desktop = device_started("desktop", &relay);
    let other = device_started("other", &relay);
    let all = [&relay, &desktop, &other];
    makes_a_phrase(&other, "other");

    let mut first = desktop.at_terminal(&["accept", &key_of(&other)]);
    first.says("Type yes to go on").types("yes");
    first.says("This device asks the relays for what the device (");
    let mut at = desktop.at_terminal(&["accept", &key_of(&relay)]);
    at.says("Type yes to go on");
    let mut adds = other.at_terminal(&["add-device", &key_of(&desktop), "--name", "desktop"]);
    adds.says("Type yes to go on").types("yes");
    adds.done();
    wait_for("the desktop joined by the first key", &all, 120, || {
        (text(&look(&desktop), "state") == "applied").then_some(())
    });
    at.types("yes");
    let said = at.refused();
    let joined = format!(
        "This device joined the device ({}), whose device ID was typed here before. If that is \
         not a device of yours, run `cordelia init --new-key` here.",
        words_of(&key_of(&other))
    );
    assert!(said.contains(&joined), "{said}");
}

/// A statement that arrives between the prompt and the phrase: nothing
/// is made, and the command asks again, with what the device holds then.
/// And a device that is one of several takes nothing that is handed over
/// under another phrase: it says so, and nothing moves.
#[test]
fn a_change_that_arrives_between_the_prompt_and_the_phrase_has_the_command_ask_again() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let other = device_started("other", &relay);
    let all = [&relay, &laptop, &desktop, &other];
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");

    // The laptop's command stands at its phrase prompt.
    let mut at = laptop.at_terminal(&["renew"]);
    at.says("Type stays or removed").types("stays");
    at.says("The change that the recovery phrase will sign (change 2):");
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time");

    // Meanwhile the desktop makes a change, and the laptop applies it.
    // The desktop was added since the last change. Before a change lists
    // it, the command shows it as an addition, from the record of its
    // own addition, and its listing is confirmed by a typed answer
    // (decision 2026-10-04 §16; decision 2026-10-24, rule 1).
    let mut not_confirmed = desktop.at_terminal(&["renew"]);
    not_confirmed
        .says("Type list to list this machine and go on.")
        .types("yes");
    let said = not_confirmed.refused();
    assert!(
        said.contains("You did not type list. Nothing was changed."),
        "{said}"
    );
    assert!(!said.contains("Make this change?"), "{said}");
    let mut on_desktop = desktop.at_terminal(&["renew"]);
    on_desktop
        .says("A change is the list of your devices that your recovery phrase signs.")
        .says("Your last change (change 1, made on ")
        .says("laptop")
        .says("was signed before this machine was added")
        .says("laptop")
        .says("added this machine at ")
        .says("desktop")
        .says("This command makes change 2.")
        .says("will list this machine as ")
        .says("desktop")
        .says("Type list to list this machine and go on.")
        .types("list");
    on_desktop
        .says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    on_desktop
        .says("Type your recovery phrase, one word at a time")
        .types(&words);
    on_desktop.done();
    assert_eq!(look(&desktop)["change"], 2);
    applies(&laptop, 2, &all);

    // The phrase is typed: nothing is made over what the prompt showed,
    // and the command asks again, with what the device holds now.
    at.types(&words);
    at.says("A change reached this device while you answered.");
    at.says("This command asks again");
    at.says("The change that the recovery phrase will sign (change 3):");
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The change is made (change 3).");
    let said = at.done();
    // What is typed is shown again once the phrase has been read: each
    // of the two yeses is on the terminal, and the phrase never is.
    assert_eq!(
        said.matches("anything else to stop: yes").count(),
        2,
        "{said}"
    );
    assert!(!said.contains(&words), "{said}");
    assert_eq!(look(&laptop)["change"], 3);
    applies(&desktop, 3, &all);
    // One change was made by each command, and no two apart.
    for device in [&laptop, &desktop] {
        assert_eq!(text(&look(device), "state"), "applied");
    }

    // A key that the last change lists is handed that change again by
    // the same two commands, with no record: `add-device` says that it
    // is one of the person's devices already. The desktop has applied
    // the change: what it is handed brings none, and nothing is done.
    let mut at = laptop.at_terminal(&["add-device", &key_of(&desktop), "--name", "another"]);
    at.says(&format!(
        "({}) \"desktop\" is one of your devices already. This sends it the last change again, \
         and adds nothing.",
        words_of(&key_of(&desktop))
    ));
    at.says("Type yes to go on").types("yes");
    let said = at.done();
    assert!(
        said.contains(&format!("  cordelia accept {}", key_of(&laptop))),
        "{said}"
    );
    assert!(notices(&laptop).is_empty(), "no record was made");
    let mut at = desktop.at_terminal(&["accept", &key_of(&laptop)]);
    at.says("This device is one of several.");
    at.says("Type yes to go on").types("yes");
    at.says(
        "So far: what was sent has no change that this device does not have already. Nothing was \
         done.",
    );
    drop(at);
    assert_eq!(look(&desktop)["change"], 3);

    // Another person's device, under a phrase of its own, hands the
    // desktop what it would hand a device of its own. The desktop is one
    // of several: its yes says that it takes only a change under the
    // phrase it follows, and nothing moves.
    makes_a_phrase(&other, "other");
    all_have_sent(&desktop, &all);
    let before = holds(&desktop);
    let mut at = other.at_terminal(&["add-device", &key_of(&desktop), "--name", "desktop"]);
    at.says("Type yes to go on").types("yes");
    at.done();
    let mut at = desktop.at_terminal(&["accept", &key_of(&other)]);
    at.says("This device is one of several. Within the hour, it takes only what the device (");
    at.says("Anything else moves nothing.");
    at.says("Type yes to go on").types("yes");
    at.says(
        "So far: what was sent is under another recovery phrase than this device, and this \
         device is one of several devices. Nothing moved.",
    );
    drop(at);
    let mut now = holds(&desktop);
    // What is new is the key that was typed, and what became of it.
    let typed: Vec<&Value> = now["accepting"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|typed| typed["key"] == key_of(&other).as_str())
        .collect();
    assert_eq!(typed.len(), 1);
    assert_eq!(typed[0]["taken"], false);
    now["accepting"] = before["accepting"].clone();
    assert_eq!(now, before);
}

/// A key file that is not whole, as a power cut could leave it on a version
/// before, stops each command that reads it, and each says what happened
/// and what to do (decision 2026-10-04 §16). What it says works: with the
/// file removed, `cordelia init` makes a new device ID; `cordelia init
/// --new-key` has the device forget what it was under the ID that is gone;
/// and another device adds it again.
#[test]
fn a_device_whose_key_file_is_not_whole_says_so_and_is_added_again() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let mut desktop = device_started("desktop", &relay);
    makes_a_phrase(&laptop, "laptop");
    wait_for(
        "the relay holds the first change",
        &[&relay, &laptop],
        60,
        || relay_holds_latest(&laptop),
    );
    adds(&laptop, &desktop, "desktop");
    let before = key_of(&desktop);

    desktop.stop();
    let key_file = desktop.data_dir().join("identity.key");
    let whole = std::fs::read(&key_file).unwrap();
    for bytes in [0, 16] {
        std::fs::write(&key_file, &whole[..bytes]).unwrap();
        for args in [&["init"][..], &["init", "--force"], &["id"], &["start"]] {
            let said = desktop.refused(args);
            for says in [
                format!(
                    "this device's ID is not whole in the file {}.",
                    key_file.display()
                ),
                format!("The file has {bytes} bytes, and a whole one has 32."),
                "If you have none, remove the file, and run `cordelia init`.".to_string(),
                "start the node, run `cordelia init --new-key`, and then add it again.".to_string(),
            ] {
                assert!(said.contains(&says), "cordelia {args:?}: {says:?}\n{said}");
            }
        }
        assert_eq!(std::fs::read(&key_file).unwrap(), whole[..bytes]);
    }

    std::fs::remove_file(&key_file).unwrap();
    desktop.cli(&["init"]);
    desktop.start();
    wait_for("the desktop's node answers", &[&desktop], 60, || {
        healthy(&desktop)
    });
    assert_ne!(key_of(&desktop), before);
    wait_for(
        "the desktop reaches its relay",
        &[&relay, &desktop],
        60,
        || has_hot_peer(&desktop),
    );
    let mut at = desktop.at_terminal(&["init", "--new-key"]);
    at.says("Type yes to go on").types("yes");
    let said = at.done();
    assert!(said.contains("This device has a new device ID:"), "{said}");
    desktop.stop();
    desktop.start();
    wait_for(
        "the desktop reaches its relay",
        &[&relay, &desktop],
        60,
        || has_hot_peer(&desktop),
    );
    let (_, accepted) = adds(&laptop, &desktop, "desktop again");
    println!("{accepted}");
    // Each device counts the other: it is one of the person's devices
    // again, under its new device ID.
    let all = [&relay, &laptop, &desktop];
    wait_for("the laptop hears from the desktop", &all, 90, || {
        let seen = look(&laptop);
        let added = seen["added"].as_array()?;
        let again = added.iter().find(|one| one["key"] == key_of(&desktop))?;
        (again["counted"] == true && again["applied"] == 1).then_some(())
    });
}

// ── Leaving: cordelia phrase on one of several, cordelia init --new-key ──

/// A device that is one of several and makes a phrase of its own leaves
/// the others, and says so: each device it left shows that it left until
/// a person clears it there. A device that is alone under a phrase is not
/// moved by `accept` while sync is on, and with sync off its yes says
/// that its phrase stops working there. `cordelia init --new-key` gives a
/// device a new key: it says that it has left, keeps what sync was set
/// to, follows no phrase, and is added as a new device.
#[test]
fn a_device_that_leaves_says_so_and_a_new_key_starts_it_afresh() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let mut tablet = device_started("tablet", &relay);
    makes_a_phrase(&laptop, "laptop");
    let (laptop_key, desktop_key, tablet_key) =
        (key_of(&laptop), key_of(&desktop), key_of(&tablet));
    adds(&laptop, &desktop, "desktop");
    adds(&laptop, &tablet, "tablet");
    wait_for(
        "the desktop hears of the tablet",
        &[&relay, &laptop, &desktop],
        120,
        || {
            (text(&look(&desktop), "among") == "several" && look(&desktop)["others"] == 2)
                .then_some(())
        },
    );

    // `cordelia phrase` on one of several: it asks first.
    let mut at = desktop.at_terminal(&["phrase", "--name", "desktop"]);
    at.says(
        "This device leaves the 2 devices that it is with, and starts again alone under a new \
         recovery phrase.",
    );
    at.says("Type yes to go on").types("yes");
    at.says("Press Enter when you have");
    let new_words = words_shown(&at.said);
    at.types("");
    at.says("Now type the words back").types(&new_words);
    at.done();
    let seen = look(&desktop);
    assert_eq!(
        (
            text(&seen, "among"),
            &seen["change"],
            seen["devices"].as_array().unwrap().len()
        ),
        ("alone", &json!(1), 1)
    );

    // Each device it left shows that it left, until a person clears it
    // there.
    let left = format!(
        "({}) \"desktop\" left, and started again under another recovery phrase. It still has \
         the secret that it had, and it is still on your list of devices. To cut it off, run \
         `cordelia remove-device` with your recovery phrase",
        words_of(&desktop_key)
    );
    for device in [&laptop, &tablet] {
        wait_for(
            "a device it left shows that it left",
            &[&relay, device, &desktop],
            120,
            || notices(device).contains(&left).then_some(()),
        );
        assert!(device.cli(&["status"]).contains(&left));
    }
    let listed = laptop.cli(&["devices"]);
    assert!(listed.contains("It said that it left"), "{listed}");
    // The laptop is told three things: the two additions, and this. A
    // person clears the last there, and it is shown there no more.
    assert_eq!(notices(&laptop).len(), 3);
    let mut at = laptop.at_terminal(&["devices", "--clear"]);
    at.says("New device: (")
        .says(") \"desktop\", added from")
        .says("Type yes to go on")
        .types("no");
    at.says("New device: (")
        .says(") \"tablet\", added from")
        .says("Type yes to go on")
        .types("no");
    at.says("left, and started again")
        .says("Type yes to go on")
        .types("yes");
    at.done();
    assert_eq!(notices(&laptop).len(), 2);
    assert!(!notices(&laptop).contains(&left));
    assert!(notices(&tablet).contains(&left));

    // The desktop is alone under a phrase. The laptop hands it what it
    // holds again: it still counts there.
    let mut at = laptop.at_terminal(&["add-device", &desktop_key, "--name", "desktop"]);
    at.says("That device already counts as one of your devices");
    at.says("Type yes to go on").types("yes");
    at.done();
    // While sync is on there, `accept` is refused: sending its folders
    // to another set of devices takes two acts.
    let claude = desktop.home().join(".claude");
    std::fs::create_dir_all(&claude).unwrap();
    desktop.cli(&["sync", "claude", "--dir", claude.to_str().unwrap()]);
    let said = desktop.at_terminal(&["accept", &laptop_key]).refused();
    assert!(
        said.contains(
            "sync is on here, and this device is alone under a recovery phrase. To join other \
             devices, run `cordelia sync off` first. Then run this again."
        ),
        "{said}"
    );
    assert_eq!(text(&look(&desktop), "among"), "alone");
    desktop.cli(&["sync", "off"]);
    let mut at = desktop.at_terminal(&["accept", &laptop_key]);
    at.says("This device leaves its own recovery phrase, which then stops working here.");
    at.says("Type yes to go on").types("yes");
    let said = at.done();
    assert!(
        said.contains("This device left the recovery phrase that it was alone under, and joined"),
        "{said}"
    );
    assert_eq!(text(&look(&desktop), "among"), "several");

    // `cordelia init --new-key` on the tablet, with sync on there.
    let claude = tablet.home().join(".claude");
    std::fs::create_dir_all(&claude).unwrap();
    tablet.cli(&["sync", "claude", "--dir", claude.to_str().unwrap()]);
    let sync_before = tablet.post("/api/v1/sync/status", json!({}));
    assert_eq!(sync_before["enabled"], true);
    // Without its yes nothing is done: it has the key it had, and
    // follows the phrase it followed.
    let mut at = tablet.at_terminal(&["init", "--new-key"]);
    at.says("Type yes to go on").types("");
    assert!(at.done().contains("That was not a yes. Nothing was done."));
    assert_eq!(key_of(&tablet), tablet_key);
    assert_eq!(text(&look(&tablet), "among"), "several");
    assert!(
        notices(&laptop)
            .iter()
            .all(|says| !says.starts_with("tablet"))
    );

    let mut at = tablet.at_terminal(&["init", "--new-key"]);
    at.says("This gives this device a new device ID. It leaves the 2 devices that it is with");
    at.says("It keeps its memory folders and their mappings");
    at.says("Type yes to go on").types("yes");
    let said = at.done();
    // It waited for its relay to be sent what it leaves behind, before
    // the key that could send it was gone.
    assert!(
        said.contains("This device tells the relays what it leaves behind..."),
        "{said}"
    );
    assert!(!said.contains("Could not send it"), "{said}");
    assert!(said.contains("This device has a new device ID:"), "{said}");
    let new_key = key_of(&tablet);
    assert_ne!(new_key, tablet_key);
    assert!(said.contains(&new_key), "{said}");
    // It ends with the command that restarts the node as the service on
    // this system, on a line of its own, and `cordelia status` after it.
    let restart = cordelia_api::commands::restart_command(std::env::consts::OS);
    assert!(
        said.contains(&format!(
            "The node still runs with the old device ID. Before anything else, restart the \
             node:\r\n  {restart}\r\nThen run cordelia status.\r\n"
        )),
        "{said}"
    );
    assert!(!said.contains("cordelia start"), "{said}");
    // Until the node is started again it makes nothing for a command,
    // under a key that is the device's no longer: and says the same.
    let said = tablet.refused(&["devices"]);
    assert!(
        said.contains(&format!(
            "this device has a new device ID, but the node still runs under the old one. Restart \
             the node:\n  {restart}\nThen run cordelia status.\n"
        )),
        "{said}"
    );
    assert!(!said.contains("cordelia start"), "{said}");
    // So does `cordelia accept`, which is what a person runs next.
    let said = tablet.at_terminal(&["accept", &laptop_key]).refused();
    assert!(
        said.contains(&format!("Restart the node:\r\n  {restart}\r\n")),
        "{said}"
    );
    tablet.stop();
    tablet.start();
    wait_for("the tablet is up under its new key", &[&tablet], 60, || {
        healthy(&tablet)
    });
    // It follows no phrase, under its new key, and sync is set as it was.
    let seen = look(&tablet);
    assert_eq!(text(&seen, "state"), "no_phrase");
    assert_eq!(text(&seen, "this_device"), new_key);
    assert!(tablet.cli(&["status"]).contains("no recovery phrase yet"));
    // Nothing that it held under the phrase is in its store: no entry
    // of any channel, its own word that it left among them, which is
    // not sent in the name of a key that the device has no more.
    {
        let db = rusqlite::Connection::open_with_flags(
            tablet.data_dir().join("cordelia.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let held: i64 = db
            .query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
            .unwrap();
        assert_eq!(held, 0);
    }
    let sync_after = tablet.post("/api/v1/sync/status", json!({}));
    assert_eq!(sync_after["enabled"], true);
    assert_eq!(sync_after["dir"], sync_before["dir"]);
    assert_eq!(sync_after["mappings"], sync_before["mappings"]);
    // The devices it left show that it left, under the key they knew.
    let left = format!(
        "({}) \"tablet\" left, and started again under another recovery phrase.",
        words_of(&tablet_key)
    );
    wait_for(
        "the laptop shows that the tablet left",
        &[&relay, &laptop, &tablet],
        120,
        || {
            notices(&laptop)
                .iter()
                .any(|says| says.starts_with(&left))
                .then_some(())
        },
    );
    // It is added as a new device.
    wait_for(
        "the tablet reaches its relay",
        &[&relay, &tablet],
        60,
        || has_hot_peer(&tablet),
    );
    adds(&laptop, &tablet, "tablet-2");
    let seen = look(&tablet);
    assert_eq!(
        (text(&seen, "state"), text(&seen, "among")),
        ("applied", "several")
    );
}

// ── Two changes made apart, and cordelia settle ──────────────────────

/// Two devices each make a change while neither can hear the other: the
/// relay keeps both, as heads made apart (decision 2026-10-24 (removal),
/// rule 14), and hands each device the head it lacks at its next show
/// (rule 16), so each sees both. Both are clear, so each sets the other's
/// aside and goes on (rules 8 and 11): it says so, with both lists, and is
/// amber. Any change made there joins the two (rule 21): `cordelia renew`,
/// on one of them, shows both statements, asks of the other device whether
/// it stays, and makes the settlement with the phrase, as `cordelia settle`
/// does. Both devices apply it.
#[test]
fn two_changes_made_apart_are_settled_with_the_phrase() {
    let mut relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    // A change that lists both.
    renews(&laptop, &["stays"], &words).done();
    applies(&desktop, 2, &[&relay, &laptop, &desktop]);
    // On a device that has seen no two changes made apart there is
    // nothing to settle.
    let said = laptop.at_terminal(&["settle"]).refused();
    assert!(
        said.contains(
            "this device has seen no two changes made separately. There is nothing to \
                       settle"
        ),
        "{said}"
    );

    // The relay is out of reach, and each makes a change.
    relay.stop();
    for device in [&laptop, &desktop] {
        let mut at = renews(device, &[], &words);
        at.says("The change is made (change 3).");
        at.says("keep this machine on, because");
        // It stays, and does not say that the machine may be closed:
        // no relay holds the change.
        let said = at.hears_for(std::time::Duration::from_secs(3));
        assert!(
            !said.contains("has sent all that it has to send. You can close this machine"),
            "{said}"
        );
        drop(at);
        assert_eq!(look(device)["change"], 3);
    }
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    let all = [&relay, &laptop, &desktop];

    // Each sees both, and sets the other's aside: the one that showed its
    // change first is handed the other's at its next pass.
    let sets_aside = |device: &Node| {
        look(device)["set_aside"]
            .as_array()
            .is_some_and(|heads| !heads.is_empty())
    };
    wait_for("each device sees both changes", &all, 180, || {
        (sets_aside(&laptop) && sets_aside(&desktop)).then_some(())
    });
    let (forked, other) = (&laptop, &desktop);
    // Each goes on: neither is stopped.
    for device in [forked, other] {
        assert_eq!(text(&look(device), "state"), "applied", "{}", device.name);
    }
    let set_aside = "was put aside. To settle it, run `cordelia settle` with your recovery phrase";
    let status = forked.cli(&["status"]);
    assert!(
        status.contains("Devices:   a change to your devices was made separately, and put aside"),
        "{status}"
    );
    assert!(status.contains(set_aside), "{status}");
    let listed = forked.cli(&["devices"]);
    assert!(listed.contains(set_aside), "{listed}");
    assert!(
        listed.contains("The change made separately (change 3, made on"),
        "{listed}"
    );
    // A change made there is the settlement (rule 21): the route hands
    // the head set aside to a renewal as to `cordelia settle`.
    let handed = forked.post("/api/v1/change/prepare", json!({}));
    assert_eq!(
        handed["heads"].as_array().map(Vec::len),
        Some(1),
        "{handed}"
    );

    // The settlement, made by `cordelia renew`.
    let mut at = forked.at_terminal(&["renew"]);
    at.says("2 changes were made separately. This shows each from its signed bytes.");
    at.says("Change 3 (this device is on):");
    at.says("Change 3 (put aside):");
    at.says("undoes no removal");
    at.says(&format!(
        "({}) {:?}, a device of every change shown:",
        words_of(&key_of(other)),
        other.name
    ));
    at.says("Type stays or removed, or neither (it goes in no list, and you add it again by hand)")
        .types("stays");
    at.says("The change that the recovery phrase will sign (change 4):");
    at.says("devices (2):");
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The change is made (change 4).");
    at.done();
    let seen = look(forked);
    assert_eq!(
        (text(&seen, "state"), &seen["change"]),
        ("applied", &json!(4))
    );
    assert!(seen["apart"].is_null());
    applies(other, 4, &all);
    assert_eq!(text(&look(other), "state"), "applied");
}

// ── The phrase stays in the command's process ────────────────────────

/// The recovery phrase never leaves the command's process (decision
/// 2026-10-04 §5). Through a removal, with the phrase typed at the
/// terminal: nothing that the node was sent on its API has a word of the
/// phrase, and nor has anything that it logged, or anything in any file
/// of its directory afterwards, or what the terminal showed. The same is
/// so of the other device and of the relay, which were sent what the
/// node made of it.
#[test]
fn no_word_of_the_phrase_reaches_the_node_its_log_or_its_files_at_a_removal() {
    use cordelia_crypto::phrase::Phrase;
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let all = [&relay, &laptop, &desktop];

    // A phrase whose words this test chose. The first statement is made
    // here with it, as the command makes it, and the node is handed the
    // entry and the statement key.
    let words = a_phrase_of_words_that_nothing_else_says();
    {
        let phrase = Phrase::parse(&words).unwrap();
        let key = cordelia_crypto::bech32::decode_public_key(&key_of(&laptop)).unwrap();
        let made =
            cordelia_api::person::first_entry(&phrase, &key, &kem_of(&laptop), "laptop").unwrap();
        laptop.post(
            "/api/v1/phrase/make",
            json!({
                "entry": hex::encode(made.entry.to_wire()),
                "statement_key": hex::encode(made.statement_key),
                "from": "no_phrase",
            }),
        );
    }
    adds(&laptop, &desktop, "desktop");

    // The removal, with everything that the command sends the node
    // passed on by this test, and kept.
    let through = PassesOn::to(&laptop);
    let mut at =
        laptop.at_terminal_through(&through.data_dir, &["remove-device", &key_of(&desktop)]);
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The change is made (change 2).");
    let shown = at.done();
    wait_for("the desktop learns that it was removed", &all, 120, || {
        (text(&look(&desktop), "state") == "removed").then_some(())
    });

    // The node was asked through this test: what it was sent is here.
    let sent = through.sent();
    let sent_text = String::from_utf8_lossy(&sent);
    assert!(
        sent_text.contains("POST /api/v1/change/prepare"),
        "{sent_text}"
    );
    assert!(
        sent_text.contains("POST /api/v1/change/make"),
        "{sent_text}"
    );
    assert!(sent_text.contains("\"entry\""), "{sent_text}");

    // No word of the phrase, anywhere.
    let phrase_words: Vec<&str> = words.split(' ').collect();
    // Nor what only the phrase gives, and no device is given: the seed
    // of its signing key, the secret of its channel, and the key that
    // seals the part of a change entry that is for it.
    let only_the_phrases: Vec<[u8; 32]> = {
        let phrase = Phrase::parse(&words).unwrap();
        vec![
            *phrase.signing_key().unwrap().seed(),
            *phrase.channel_secret().unwrap(),
            *phrase.seal_key().unwrap(),
        ]
    };
    let mut searched: Vec<(String, Vec<u8>)> = vec![
        ("what the node was sent".into(), sent),
        ("what the terminal showed".into(), shown.into_bytes()),
    ];
    for node in all {
        searched.push((
            format!("the log of {}", node.name),
            std::fs::read(node.log()).unwrap(),
        ));
        for (path, bytes) in files_under(&node.data_dir()) {
            searched.push((format!("{} of {}", path.display(), node.name), bytes));
        }
    }
    assert!(searched.len() > 8, "{}", searched.len());
    let mut bytes_searched = 0;
    for (what, bytes) in &searched {
        bytes_searched += bytes.len();
        // The terminal shows the first words of keys' fingerprints,
        // which are from the list that a phrase's words are from: one
        // of them can be a word of the phrase by chance, and two in a
        // row cannot.
        if what == "what the terminal showed" {
            let two = two_words_in_a_row(bytes, &phrase_words);
            assert_eq!(two, None, "two words of the phrase are in {what}");
        } else {
            let found = words_in(bytes);
            for word in &phrase_words {
                assert!(!found.contains(*word), "the word {word:?} is in {what}");
            }
        }
        let has = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
        for secret in &only_the_phrases {
            assert!(!has(secret), "what only the phrase gives is in {what}");
            assert!(
                !has(hex::encode(secret).as_bytes()),
                "what only the phrase gives is in {what}, in hex"
            );
        }
    }
    // The search finds what is there: the label of a device, which the
    // node was sent, logged and wrote.
    assert!(bytes_searched > 100_000, "{bytes_searched}");
    assert!(words_in(&searched[0].1).contains("entry"));
    let in_files = searched
        .iter()
        .filter(|(what, _)| what.contains("cordelia.db"))
        .any(|(_, bytes)| words_in(bytes).contains("laptop"));
    assert!(in_files, "the search reads the node's database");
}

// ── Where a phrase is shown ──────────────────────────────────────────

/// A recovery phrase is shown only where what the command writes to is
/// a terminal too, and is cleared from it before the words are typed
/// back (decision 2026-10-04 §16). With a terminal for its input and a
/// pipe for what it writes, as `cordelia phrase | tee log` runs it, each
/// command that shows or reads a phrase refuses before it reads
/// anything, and nothing of a phrase is in the pipe. At a terminal, the
/// screen is cleared, with what scrolled off it, before the other screen
/// is put away and the words are asked for.
#[test]
fn a_phrase_is_shown_only_on_a_terminal_and_is_cleared_from_it() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));
    let other = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    let other = cordelia_crypto::bech32::encode_public_key(&other.public_key()).unwrap();

    for args in [
        &["phrase", "--name", "laptop"][..],
        &["renew"],
        &["remove-device", &other],
        &["settle"],
    ] {
        let (ended, out, err) = laptop.at_terminal_into_a_pipe(args);
        assert_eq!(ended, Some(false), "{args:?}: it wrote {out:?} and {err:?}");
        assert!(
            err.contains("what it writes to is not a terminal"),
            "{args:?}: {err}"
        );
        assert!(err.contains("Nothing was done."), "{args:?}: {err}");
        // Nothing of a phrase is in the pipe: no line that is one, and
        // nothing at all.
        for line in out.lines().chain(err.lines()) {
            let a_phrase = cordelia_crypto::phrase::Phrase::parse(line).is_ok();
            assert!(!a_phrase, "{args:?} wrote a phrase into the pipe");
        }
        assert_eq!(out, "", "{args:?}");
    }
    assert_eq!(text(&look(&laptop), "state"), "no_phrase");

    // At a terminal: the words are shown on the other screen, which is
    // cleared, with what scrolled off, before it is put away.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    at.says("Press Enter when you have");
    let words = words_shown(&at.said);
    let rows = rows_shown(&at.said).to_string();
    at.types("");
    at.says("Now type the words back").types(&words);
    let said = at.done();
    let shown = said.find(&rows).expect("the words were shown");
    let cleared_and_left = "\x1b[H\x1b[2J\x1b[3J\x1b[?1049l";
    let cleared = said[shown..]
        .find(cleared_and_left)
        .map(|at| shown + at)
        .unwrap_or_else(|| panic!("the screen was not cleared before it was left: {said:?}"));
    let asked = said.find("Now type the words back").unwrap();
    assert!(shown < cleared && cleared < asked, "{said:?}");
    // They were shown once, and on the other screen.
    assert_eq!(said.matches(&rows).count(), 1);
    assert!(said[..shown].contains("\x1b[?1049h"), "{said:?}");
}

/// `cordelia phrase` shows nothing on a terminal that is known to keep
/// what is shown (decision 2026-10-04 §16). The words are taken away by
/// the terminal's other screen and by the clearing of what scrolled off
/// it, and GNU `screen` honours neither as it is set up by itself: what
/// was shown stays in its scrollback. Where the environment says that
/// the command runs inside it (`STY` is set), the command stops before
/// anything is shown or made, and says where to run it.
///
/// A command that only reads the phrase shows no word, and is not
/// stopped there: here `cordelia renew`.
#[test]
fn a_phrase_is_not_shown_inside_a_terminal_that_keeps_what_is_shown() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let inside_screen = [("STY", "4242.pts-1.laptop")];

    let mut at = laptop.at_terminal_given(&inside_screen, &["phrase", "--name", "laptop"]);
    let stopped = at.says_one_of(&["outside `screen`", "Press Enter when you have"]);
    assert_eq!(stopped, 0, "{}", at.said);
    let said = at.refused_within(std::time::Duration::from_secs(60));
    assert_eq!(
        said,
        "Error: this terminal can keep what it shows in its scrollback.\r\nRun `cordelia phrase` \
         in a terminal outside `screen`. Nothing was made.\r\n"
    );
    assert_eq!(text(&look(&laptop), "state"), "no_phrase");

    // Outside it, a phrase is made. And inside it, a command that reads
    // the phrase asks for it as anywhere.
    let words = makes_a_phrase(&laptop, "laptop");
    let mut at = laptop.at_terminal_given(&inside_screen, &["renew"]);
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says(ASKS_THE_PHRASE).types(&words);
    at.says("The change is made (change 2).");
    drop(at);
    assert_eq!(look(&laptop)["change"], 2);
}

/// **On a terminal narrower than a row of four words, the words are
/// shown one to a line** (decision 2026-10-04 §5), each after its
/// number: no row is broken over two lines, and no number parted from
/// its word. A row of four can take 59 columns. On a terminal of 58 the
/// twelve words are on twelve lines, and are typed back as shown; on
/// one of 59 they are in three rows.
#[test]
fn on_a_terminal_narrower_than_the_rows_the_words_are_shown_one_to_a_line() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));

    let mut at = laptop.at_terminal_of(58, 19, &["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    let shown = at.says_one_of(&["Press Enter when you have", "too small"]);
    assert_eq!(shown, 0, "{}", at.said);
    let rows = rows_shown(&at.said).to_string();
    let words = words_shown(&at.said);
    let each: Vec<&str> = words.split(' ').collect();
    let lines: Vec<&str> = rows.split("\r\n").collect();
    assert_eq!(lines.len(), 12, "{rows:?}");
    for (at_line, line) in lines.iter().enumerate() {
        assert_eq!(*line, format!("  {:>2}. {}", at_line + 1, each[at_line]));
    }
    at.types("");
    at.says(ASKS_THE_WORDS_BACK).types(&words);
    let said = at.done();
    assert!(said.contains("All twelve match."), "{said}");
    assert_eq!(look(&laptop)["change"], 1);

    // A column more: three rows of four.
    let mut at = laptop.at_terminal_of(59, 10, &["phrase", "--name", "laptop"]);
    at.says("Type yes to go on").types("yes");
    let shown = at.says_one_of(&["Press Enter when you have", "too small"]);
    assert_eq!(shown, 0, "{}", at.said);
    let rows = rows_shown(&at.said).to_string();
    assert_eq!(rows.split("\r\n").count(), 3, "{rows:?}");
    assert!(
        rows.starts_with("   1. ") && rows.contains("   4. "),
        "{rows:?}"
    );
}

/// **On a terminal too small for the twelve words, nothing is shown and
/// nothing is made** (decision 2026-10-04 §5): what does not fit would
/// scroll off the top of a screen that keeps no lines. The command stops
/// before there is a phrase, and says the size that the terminal has and
/// the size that the words need:
///
/// - wide enough for the rows of four, and a line too short for them;
/// - narrower than a row, and a line too short for twelve lines of one
///   word each;
/// - narrower than one word with its number, however many lines it has.
///
/// With the line that was missing, the words are shown.
#[test]
fn on_a_terminal_too_small_for_the_twelve_words_nothing_is_shown_or_made() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));
    let soon = std::time::Duration::from_secs(60);

    for (has, needs) in [
        ((80, 7), (80, 8)),
        ((58, 18), (58, 19)),
        ((13, 200), (14, 28)),
    ] {
        let mut at = laptop.at_terminal_of(has.0, has.1, &["phrase", "--name", "laptop"]);
        at.says("press Enter to see your new recovery phrase")
            .types("");
        let stopped = at.says_one_of(&["too small", "Press Enter when you have"]);
        assert_eq!(stopped, 0, "{has:?}:\n{}", at.said);
        let said = at.refused_within(soon);
        let too_small = format!(
            "Error: this terminal is too small to show the twelve words. It has {} columns and \
             {} lines.\r\nThe words need {} columns and {} lines. Nothing was made.\r\n",
            has.0, has.1, needs.0, needs.1
        );
        assert!(said.ends_with(&too_small), "{has:?}:\n{said:?}");
        for never in ["(shown once)", "\x1b[?1049h", "Now type the words back"] {
            assert!(!said.contains(never), "{has:?}: {never:?} in\n{said:?}");
        }
        assert_eq!(text(&look(&laptop), "state"), "no_phrase", "{has:?}");
    }

    // With the eighth line, the rows of four are shown.
    let mut at = laptop.at_terminal_of(80, 8, &["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    let shown = at.says_one_of(&["Press Enter when you have", "too small"]);
    assert_eq!(shown, 0, "{}", at.said);
    let words = words_shown(&at.said);
    assert_eq!(rows_shown(&at.said).split("\r\n").count(), 3);
    at.types("");
    at.says(ASKS_THE_WORDS_BACK).types(&words);
    at.done();
    assert_eq!(look(&laptop)["change"], 1);
}

// ── A new key that is stopped ────────────────────────────────────────

/// `cordelia init --new-key` on a device that is one of several, with no
/// relay in reach (decision 2026-10-04 §5.2, §16). It says that it has
/// left, cannot send that, and asks whether to go on without having told
/// the others. Stopped there, the device keeps its key and leaves nobody:
/// its word that it left is taken back, by a delete in its place, so that
/// no relay is sent the word. Gone on with, the new key takes the place
/// of the old one whole: the key file is another file, the device's alone
/// to read, and nothing is left beside it.
#[test]
fn a_new_key_that_is_stopped_takes_back_the_word_that_the_device_left() {
    let mut relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let tablet = device_started("tablet", &relay);
    makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &tablet, "tablet");
    has_applied(&tablet, 1, &[&relay, &laptop, &tablet]);
    relay.stop();

    let key_file = tablet.data_dir().join("identity.key");
    let key_before = std::fs::read(&key_file).unwrap();
    let own = cordelia_crypto::bech32::decode_public_key(&key_of(&tablet)).unwrap();
    // The entries of its own in its store: how many stand, and how many
    // are deletes.
    let own_entries = || -> (i64, i64) {
        store_of(&tablet)
            .query_row(
                "SELECT COALESCE(SUM(is_delete = 0), 0), COALESCE(SUM(is_delete = 1), 0)
                 FROM entries WHERE author = ?1",
                [own.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    };
    let (stood, deleted) = own_entries();
    assert_eq!(deleted, 0);

    // Stopped at the second yes.
    let mut at = tablet.at_terminal(&["init", "--new-key"]);
    at.says("This gives this device a new device ID")
        .says("Type yes to go on")
        .types("yes");
    at.says("This device tells the relays what it leaves behind");
    assert_eq!(own_entries(), (stood + 1, 0), "its word that it left");
    at.says("Go on, although they do not know that it left?")
        .says("Type yes to go on")
        .types("no");
    at.says(
        "Stopped. This device keeps its device ID and what it has, and it no longer says \
             that it left",
    );
    at.done();
    assert_eq!(std::fs::read(&key_file).unwrap(), key_before);
    assert_eq!(
        own_entries(),
        (stood, 1),
        "a delete stands in the word's place"
    );
    assert_eq!(text(&look(&tablet), "state"), "applied");
    assert_eq!(key_of(&tablet), text(&look(&tablet), "this_device"));

    // Gone on with: the key file is replaced whole.
    let mut at = tablet.at_terminal(&["init", "--new-key"]);
    at.says("Type yes to go on").types("yes");
    at.says("Go on, although they do not know that it left?")
        .says("Type yes to go on")
        .types("yes");
    at.says("This device has a new device ID");
    at.done();
    let key_after = std::fs::read(&key_file).unwrap();
    assert_eq!(key_after.len(), 32);
    assert_ne!(key_after, key_before);
    assert!(!tablet.data_dir().join("identity.key.new").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

// ── Keys at a prompt ─────────────────────────────────────────────────

/// Ctrl-C at a prompt that hides what is typed, or while the other screen
/// is up, is read as a key (decision 2026-10-04 §16): the terminal is put
/// back as it was, with the other screen cleared and put away, and the
/// command ends with nothing made. And what was typed ahead of a prompt
/// is dropped: an Enter pressed twice at a yes does not take away the
/// screen that shows a new phrase.
#[test]
fn ctrl_c_is_read_as_a_key_and_what_was_typed_ahead_answers_nothing() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));
    let ctrl_c = [0x03u8];

    // While the screen that shows a new phrase is up.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    at.says("Press Enter when you have");
    assert_eq!(at.is_as_it_was(), (false, false), "each key is read");
    let shown = rows_shown(&at.said).to_string();
    at.presses(&ctrl_c);
    at.says("Interrupted: the terminal is as it was, and nothing was made.");
    assert_eq!(at.is_as_it_was(), (true, true));
    let said = at.refused();
    let cleared_and_left = "\x1b[H\x1b[2J\x1b[3J\x1b[?1049l";
    let after_the_words = &said[said.find(&shown).unwrap()..];
    assert!(after_the_words.contains(cleared_and_left), "{said:?}");
    assert_eq!(text(&look(&laptop), "state"), "no_phrase");

    // While what is typed is hidden: at the words typed back, in the
    // middle of a word, and at the phrase of a change.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    at.says("Press Enter when you have").types("");
    at.says("Now type the words back");
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(at.is_as_it_was(), (false, false), "hidden, and signals off");
    at.presses(b"lega").presses(&ctrl_c);
    at.says("Interrupted: the terminal is as it was, and nothing was made.");
    assert_eq!(at.is_as_it_was(), (true, true));
    let said = at.refused();
    // Nothing of what was typed was shown, and the number's line was
    // ended before the command said that it was interrupted. (What the
    // terminal showed before the words were asked for is not looked at:
    // one of the words that were shown may hold these letters.)
    let from_the_asking = format!(
        "{ASKS_THE_WORDS_BACK}\r\n\r\n   1. \r\nError: Interrupted: the terminal is as it was, \
         and nothing was made.\r\n"
    );
    assert!(said.ends_with(&from_the_asking), "{said:?}");
    assert_eq!(text(&look(&laptop), "state"), "no_phrase");

    // The keys that take back what was typed are acted on, where each
    // key is read as it is pressed, for the word that is being typed: a
    // letter, and the word by either of the keys that take back a word
    // or a line. The words are typed back with all three, and are the
    // phrase: no word got a cross.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    at.says("Press Enter when you have");
    let words = words_shown(&at.said);
    at.types("");
    at.says("Now type the words back");
    let shown: Vec<&str> = words.split(' ').collect();
    // No word of the list ends in a q.
    at.presses(format!("{}q\x7f ", shown[0]).as_bytes());
    at.presses(format!("mistaken\x15{} ", shown[1]).as_bytes());
    at.presses(format!("mistaken\x17{}\n", shown[2]).as_bytes());
    at.types(&shown[3..].join(" "));
    let typed_back = at.says_one_of(&["All twelve match.", "\u{2717}"]);
    assert_eq!(typed_back, 0, "a word got a cross:\n{}", at.said);
    let said = at.done();
    assert!(said.contains("is under the new recovery phrase"), "{said}");
    assert!(
        said.contains(&format!("{ASKS_THE_WORDS_BACK}\r\n\r\n{}", ticks(1, 12))),
        "{said:?}"
    );
    assert!(!said.contains("mistaken"), "{said}");

    let mut at = laptop.at_terminal(&["renew"]);
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time");
    at.presses(&ctrl_c);
    at.says("Interrupted: the terminal is as it was, and nothing was made.");
    assert_eq!(at.is_as_it_was(), (true, true));
    at.refused();
    assert_eq!(look(&laptop)["change"], 1);

    // An Enter pressed twice at the yes: the second is dropped before the
    // screen that shows the new phrase goes up, and the screen stays.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("This replaces the recovery phrase that this device is under")
        .says("Type yes to go on")
        .presses(b"yes\n\n");
    at.says("Press Enter when you have");
    let said = at
        .hears_for(std::time::Duration::from_millis(1500))
        .to_string();
    assert!(!said.contains("Now type the words back"), "{said:?}");
    let _ = words;
}

// ── The phrase, a word at a time ─────────────────────────────────────

/// What a terminal showed from the `nth` time (the first is 0) that a
/// command said `asks` there, to the end of the line of the twelfth
/// number: where a phrase is proved, everything that is said of it
/// before it is judged.
fn to_the_twelfth<'a>(said: &'a str, asks: &str, nth: usize) -> &'a str {
    let (from, _) = said
        .match_indices(asks)
        .nth(nth)
        .unwrap_or_else(|| panic!("{asks:?} was not said {} times:\n{said}", nth + 1));
    let twelfth = said[from..]
        .find("\r\n  12. ")
        .unwrap_or_else(|| panic!("no twelfth word was asked for:\n{said}"));
    let line = from + twelfth + 2;
    let end = said[line..]
        .find("\r\n")
        .map_or(said.len(), |end| line + end + 2);
    &said[from..end]
}

/// What a terminal shows where what was typed for word `number` is not
/// in the list: the number, a cross and a few words, on one line.
fn not_in_the_list(number: usize) -> String {
    format!(
        "  {number:>2}. \u{2717}  That is not a word from the list. Type word {number} again.\r\n"
    )
}

/// What it shows, at `cordelia phrase`, where what was typed back for
/// word `number` is a word of the list and not the word that was shown.
fn does_not_match(number: usize) -> String {
    format!(
        "  {number:>2}. \u{2717}  That does not match word {number}. Check what you wrote, and \
         type it again.\r\n"
    )
}

/// `cordelia renew` on `device`, run to where it asks for the phrase.
fn renews_to_the_phrase(device: &Node) -> AtTerminal {
    let mut at = device.at_terminal(&["renew"]);
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says(ASKS_THE_PHRASE);
    at
}

/// A `cordelia phrase` that is about to show its words, run to where it
/// asks for them to be typed back: the command, and the words that it
/// showed.
fn makes_a_phrase_to_the_typing_back(mut at: AtTerminal) -> (AtTerminal, String) {
    at.says("Press Enter when you have");
    let words = words_shown(&at.said);
    at.types("");
    at.says(ASKS_THE_WORDS_BACK);
    (at, words)
}

/// Wherever a command reads the recovery phrase, it asks for the twelve
/// words by number, one at a time, and nothing that is typed is shown
/// (decision 2026-10-04 §5, §16): no letter, no star, no count of
/// letters. After each word its number has a tick beside it, on that
/// line, and the next number is asked for.
///
/// That is so where the words are typed back at `cordelia phrase`, and
/// where a phrase is proved, here at `cordelia renew`. Before each word
/// is typed, everything that the terminal has shown since the line that
/// asks is a tick for each word so far and the number that is asked for.
#[test]
fn each_word_of_the_list_gets_a_tick_and_nothing_that_is_typed_is_shown() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    // Type `words` one at a time where a command has said `asks`, each
    // when its number is asked for.
    let types_each = |at: &mut AtTerminal, asks: &str, words: &str| {
        for (typed, word) in words.split(' ').enumerate() {
            let number = format!("  {:>2}. ", typed + 1);
            at.says(&number);
            let so_far = format!("{asks}\r\n\r\n{}{number}", ticks(1, typed));
            assert!(
                at.said.ends_with(&so_far),
                "before word {} was typed, the terminal showed:\n{:?}",
                typed + 1,
                at.said
            );
            at.types(word);
        }
    };

    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    let (mut at, words) = makes_a_phrase_to_the_typing_back(at);
    types_each(&mut at, ASKS_THE_WORDS_BACK, &words);
    let said = at.done();
    let typed_back = format!(
        "{ASKS_THE_WORDS_BACK}\r\n\r\n{}\r\nAll twelve match.\r\n",
        ticks(1, 12)
    );
    assert!(said.contains(&typed_back), "{said:?}");
    assert_eq!(look(&laptop)["change"], 1);

    let mut at = renews_to_the_phrase(&laptop);
    types_each(&mut at, ASKS_THE_PHRASE, &words);
    at.says("The change is made (change 2).");
    let said = at.said.clone();
    drop(at);
    let typed = format!(
        "{ASKS_THE_PHRASE}\r\n\r\n{}\r\nThe change is made (change 2).",
        ticks(1, 12)
    );
    assert!(said.contains(&typed), "{said:?}");
    assert_eq!(look(&laptop)["change"], 2);
}

/// A word ends at a space or at Enter, so twelve words typed or pasted
/// on one line are taken in their order, each to the next number
/// (decision 2026-10-04 §5): with more than one space between them, a
/// tab, space before the first, and upper case, which is taken as lower.
/// Typed last first, the same twelve are other words at each number:
/// they get their ticks, and are not the phrase.
#[test]
fn twelve_words_on_one_line_are_taken_in_their_order() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let all_ticks = |asks: &str| format!("{asks}\r\n\r\n{}", ticks(1, 12));

    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    let (mut at, words) = makes_a_phrase_to_the_typing_back(at);
    let shown: Vec<&str> = words.split(' ').collect();
    let one_line = format!(
        "  {}  {}{}\t{}",
        shown[0].to_uppercase(),
        shown[1][..1].to_uppercase(),
        &shown[1][1..],
        shown[2..].join("   ")
    );
    assert_ne!(one_line.to_lowercase(), words);
    at.types(&one_line);
    let typed_back = at.says_one_of(&["All twelve match.", "\u{2717}"]);
    assert_eq!(typed_back, 0, "a word got a cross:\n{}", at.said);
    let said = at.done();
    assert!(
        said.contains(&format!(
            "{}\r\nAll twelve match.",
            all_ticks(ASKS_THE_WORDS_BACK)
        )),
        "{said:?}"
    );

    // Where a phrase is proved. Last first, they are twelve words of
    // the list, and another twelve than the phrase: nothing is made.
    let last_first: Vec<&str> = shown.iter().rev().copied().collect();
    assert_ne!(last_first, shown);
    let mut at = renews_to_the_phrase(&laptop);
    at.types(&last_first.join(" "));
    let judged = at.says_one_of(&[
        "It was mistyped, and nothing was made.",
        "but not the recovery phrase that this device is under. Nothing was made.",
        "The change is made",
        "\u{2717}",
    ]);
    assert!(judged < 2, "{}", at.said);
    assert_eq!(
        to_the_twelfth(&at.said, ASKS_THE_PHRASE, 0),
        all_ticks(ASKS_THE_PHRASE)
    );
    drop(at);
    assert_eq!(look(&laptop)["change"], 1);

    // In their order, on the one line: the phrase.
    let mut at = renews_to_the_phrase(&laptop);
    at.types(&one_line);
    let judged = at.says_one_of(&[
        "The change is made (change 2).",
        "It was mistyped",
        "but not the recovery phrase that this device is under",
        "\u{2717}",
    ]);
    assert_eq!(judged, 0, "{}", at.said);
    assert_eq!(
        to_the_twelfth(&at.said, ASKS_THE_PHRASE, 0),
        all_ticks(ASKS_THE_PHRASE)
    );
    drop(at);
    assert_eq!(look(&laptop)["change"], 2);
}

/// A word that is not in the list is no guess at a word (decision
/// 2026-10-04 §16): it gets a cross and a few plain words, the same
/// number is asked again, and that has no bound.
///
/// - **It is no miss.** At `cordelia phrase`, four words that are no
///   words of the list are typed back among two words that are, and are
///   not the word shown: the third miss would stop the command, and
///   none of the four is one. The phrase is made.
/// - **What was typed ahead of it is dropped.** Where a phrase is
///   proved, a line of twelve whose third is no word of the list gets
///   two ticks and a cross, and the third number is asked again: the
///   nine words after it were not taken for the third and the ones
///   after. Typed from the third on, the words are the phrase.
#[test]
fn a_word_that_is_not_in_the_list_is_asked_again_and_is_no_miss() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);

    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    let (mut at, words) = makes_a_phrase_to_the_typing_back(at);
    let shown: Vec<&str> = words.split(' ').collect();
    let another = another_word_than(shown[0]);
    let mut crosses = String::new();
    for (typed, is_of_the_list) in [
        ("xyzzy", false),
        (another, true),
        ("abandon,", false),
        ("zo", false),
        (another, true),
        ("12345", false),
    ] {
        at.types(typed);
        // Either cross ends so, and the first number is asked again.
        let asked_again = at.says_one_of(&["again.\r\n   1. ", "Three tries did not match"]);
        assert_eq!(asked_again, 0, "after {typed:?}:\n{}", at.said);
        crosses.push_str(&match is_of_the_list {
            true => does_not_match(1),
            false => not_in_the_list(1),
        });
        let so_far = format!("{ASKS_THE_WORDS_BACK}\r\n\r\n{crosses}   1. ");
        assert!(
            at.said.ends_with(&so_far),
            "after {typed:?}:\n{:?}",
            at.said
        );
    }
    at.types(&words);
    let typed_back = at.says_one_of(&["All twelve match.", "Three tries did not match"]);
    assert_eq!(typed_back, 0, "{}", at.said);
    let said = at.done();
    assert!(
        said.contains(&format!(
            "{ASKS_THE_WORDS_BACK}\r\n\r\n{crosses}{}\r\nAll twelve match.",
            ticks(1, 12)
        )),
        "{said:?}"
    );
    assert_eq!(look(&laptop)["change"], 1);

    // Where a phrase is proved: the third word of a line is none.
    let mut at = renews_to_the_phrase(&laptop);
    at.types(&format!(
        "{} {} xyzzy {}",
        shown[0],
        shown[1],
        shown[3..].join(" ")
    ));
    at.says(&not_in_the_list(3)).says("   3. ");
    at.types(&shown[2..].join(" "));
    let judged = at.says_one_of(&[
        "The change is made (change 2).",
        "It was mistyped",
        "but not the recovery phrase that this device is under",
        "Type word",
    ]);
    assert_eq!(judged, 0, "{}", at.said);
    let typed = format!(
        "{ASKS_THE_PHRASE}\r\n\r\n{}{}{}\r\nThe change is made (change 2).",
        ticks(1, 2),
        not_in_the_list(3),
        ticks(3, 12)
    );
    assert!(at.said.contains(&typed), "{:?}", at.said);
    drop(at);
    assert_eq!(look(&laptop)["change"], 2);
}

/// **Where a phrase is proved, the command never says whether a word is
/// the right one** (decision 2026-10-04 §16): a tick says that a word is
/// a word of the list, and nothing more. Here at `cordelia renew`:
///
/// - a phrase whose fourth word is another word of the list, of another
///   length, is typed one word at a time: the wrong word gets its tick
///   when it is typed, as the three before it did, and the fifth number
///   is asked for. Nothing is said of the twelve until the twelfth is
///   typed;
/// - what the terminal shows for that phrase, from the line that asks to
///   the end of the twelfth word, is byte for byte what it shows for the
///   device's own phrase, and for another person's phrase, of which
///   every word is wrong;
/// - the transcripts of two runs of the command, one with another
///   person's phrase and one with the device's own, are the same from
///   their first byte to the end of the twelfth word;
/// - nothing waits here, as a miss does where words are typed back: of
///   the twelve words of another person's phrase, typed one at a time,
///   the quickest gets its tick in less than that pause.
///
/// Only after the twelfth word do they differ: by what is said of a
/// phrase once it is whole.
#[test]
fn where_a_phrase_is_proved_a_wrong_word_of_the_list_gets_the_tick_of_the_right_one() {
    use cordelia_core::protocol::PHRASE_MISS_PAUSE_SECS;
    use cordelia_crypto::phrase::Phrase;
    use std::time::{Duration, Instant};
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    let own: Vec<&str> = words.split(' ').collect();
    let all_ticks = format!("{ASKS_THE_PHRASE}\r\n\r\n{}", ticks(1, 12));
    wait_for(
        "the relay holds the first change",
        &[&relay, &laptop],
        60,
        || relay_holds_latest(&laptop),
    );

    // Another person's phrase: every word of it is a wrong one.
    let anothers = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    // And the device's own, with another word of the list as its fourth,
    // of another length: no phrase at all.
    let mistyped = [
        "zoo", "wrong", "able", "about", "above", "absent", "abandon",
    ]
    .iter()
    .filter(|other| other.len() != own[3].len())
    .map(|other| {
        let mut mistyped = own.clone();
        mistyped[3] = other;
        mistyped.join(" ")
    })
    .find(|mistyped| Phrase::parse(mistyped).is_err())
    .expect("one of these words in the place of another fails the checksum");

    // Another person's phrase, a word at a time, in a run of its own:
    // nothing is made. Each word of it is a wrong one, and none waits
    // for its tick.
    let mut at = renews_to_the_phrase(&laptop);
    let mut quickest = Duration::MAX;
    for word in anothers.split(' ') {
        let typed = Instant::now();
        at.types(word);
        at.says("\u{2713}\r\n");
        quickest = quickest.min(typed.elapsed());
    }
    assert!(
        quickest < Duration::from_secs(PHRASE_MISS_PAUSE_SECS),
        "a wrong word of the list waited {quickest:?} for its tick"
    );
    let with_anothers = at.refused_within(Duration::from_secs(60));
    assert!(
        with_anothers.contains(&format!(
            "{all_ticks}Error: that is a recovery phrase, but not the recovery phrase that this \
             device is under. Nothing was made."
        )),
        "{with_anothers:?}"
    );
    assert_eq!(look(&laptop)["change"], 1);

    // The mistyped phrase, a word at a time.
    let mut at = renews_to_the_phrase(&laptop);
    for (typed, word) in mistyped.split(' ').enumerate() {
        let number = format!("  {:>2}. ", typed + 1);
        at.says(&number);
        let so_far = format!("{ASKS_THE_PHRASE}\r\n\r\n{}{number}", ticks(1, typed));
        assert!(
            at.said.ends_with(&so_far),
            "before word {} was typed, the terminal showed:\n{:?}",
            typed + 1,
            at.said
        );
        at.types(word);
    }
    at.says(
        "these words are not a recovery phrase. At least one of them is not the word that it \
         was. It was mistyped, and nothing was made. Type it again.",
    );
    // And then the device's own, at the same command.
    at.says(ASKS_THE_PHRASE).types(&words);
    at.says("The change is made (change 2).");
    let with_its_own = at.said.clone();
    drop(at);

    // From the line that asks to the end of the twelfth word: the same
    // bytes for the three phrases, a tick for each word.
    let for_the_mistyped = to_the_twelfth(&with_its_own, ASKS_THE_PHRASE, 0);
    let for_its_own = to_the_twelfth(&with_its_own, ASKS_THE_PHRASE, 1);
    let for_anothers = to_the_twelfth(&with_anothers, ASKS_THE_PHRASE, 0);
    assert_eq!(for_its_own, all_ticks);
    assert_eq!(for_the_mistyped, for_its_own);
    assert_eq!(for_anothers, for_its_own);
    // Only what follows the twelfth word differs.
    assert!(
        with_its_own.contains(&format!("{all_ticks}these words are not a recovery phrase")),
        "{with_its_own:?}"
    );
    assert!(
        with_its_own.contains(&format!("{all_ticks}\r\nThe change is made (change 2).")),
        "{with_its_own:?}"
    );

    // Two runs of the command, each with one phrase typed on a line:
    // another person's, and the device's own. Their transcripts are the
    // same from their first byte to the end of the twelfth word, but for
    // the number of the change that each would make. (What a command
    // could not fetch is of the relay's moment, and not of a phrase
    // that was not asked for yet: a run that says so is held against the
    // other from the line that asks.)
    let mut at = renews_to_the_phrase(&laptop);
    at.types(&words);
    at.says("The change is made (change 3).");
    let with_the_right = at.said.clone();
    drop(at);
    assert_eq!(
        to_the_twelfth(&with_anothers, ASKS_THE_PHRASE, 0),
        to_the_twelfth(&with_the_right, ASKS_THE_PHRASE, 0)
    );
    let to_its_twelfth = |said: &str, change: &str| {
        let asked = said.find(ASKS_THE_PHRASE).expect("the phrase is asked for");
        let to = asked + to_the_twelfth(said, ASKS_THE_PHRASE, 0).len();
        said[..to].replace(change, "(change N)")
    };
    let fetched = |said: &str| !said.contains("Could not get");
    if fetched(&with_anothers) && fetched(&with_the_right) {
        assert_eq!(
            to_its_twelfth(&with_anothers, "(change 2)"),
            to_its_twelfth(&with_the_right, "(change 3)")
        );
    }
    assert_eq!(look(&laptop)["change"], 3);
}

/// **Only at `cordelia phrase`, where the words were shown a moment ago
/// and are typed back, is each word held against the word that was shown
/// at its number** (decision 2026-10-04 §5, §16). A word of the list
/// that is not that word gets a cross and plain words, and the same
/// number is asked again. The third such miss, over the whole typing
/// back and not for each word, stops the command: nothing is made, and
/// the node was asked to make nothing. Two misses followed by the right
/// words make the phrase.
#[test]
fn a_word_typed_back_that_is_not_the_word_shown_is_said_and_the_third_stops_the_command() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));
    // What the command asks of the node is passed on by this test, and
    // kept.
    let through = Answers::in_the_place_of(&laptop, |_, _| {});
    let asked_to_make = || {
        let asked = through.asked();
        asked
            .iter()
            .filter(|(path, _)| path == "/api/v1/phrase/make")
            .count()
    };
    // Type the words back to the ninth: the first as it was shown, the
    // second and the fifth first as another word of the list and then
    // as they were shown, and the rest as they were shown. What the
    // terminal then shows of it.
    let two_misses = |at: &mut AtTerminal, shown: &[&str]| -> String {
        at.types(shown[0]);
        let first = at.says_one_of(&["\u{2713}\r\n   2. ", "\u{2717}"]);
        assert_eq!(first, 0, "at word 1:\n{}", at.said);
        for (missed, then) in [(1, 4), (4, 8)] {
            let number = missed + 1;
            at.types(another_word_than(shown[missed]));
            // It is said, and the same number is asked again.
            let said = at.says_one_of(&[
                &format!(
                    "That does not match word {number}. Check what you wrote, and type it \
                     again.\r\n  {number:>2}. "
                ),
                "\u{2713}",
                "Three tries did not match",
            ]);
            assert_eq!(said, 0, "at word {number}:\n{}", at.said);
            // The word as it was shown, and the ones after it: each
            // gets its tick, and the next number is asked for.
            at.types(&shown[missed..then].join(" "));
            let next = format!("\u{2713}\r\n  {:>2}. ", then + 1);
            let ticked = at.says_one_of(&[&next, "\u{2717}"]);
            assert_eq!(ticked, 0, "after word {number}:\n{}", at.said);
        }
        format!(
            "{ASKS_THE_WORDS_BACK}\r\n\r\n{}{}{}{}{}",
            ticks(1, 1),
            does_not_match(2),
            ticks(2, 4),
            does_not_match(5),
            ticks(5, 8)
        )
    };

    // The third miss, at a third word: the command stops.
    let mut at = laptop.at_terminal_through(&through.data_dir, &["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    let (mut at, words) = makes_a_phrase_to_the_typing_back(at);
    let shown: Vec<&str> = words.split(' ').collect();
    let to_the_ninth = two_misses(&mut at, &shown);
    at.types(another_word_than(shown[8]));
    let stopped = at.says_one_of(&[
        "Three tries did not match.",
        "That does not match word 9.",
        "\u{2713}",
    ]);
    assert_eq!(stopped, 0, "{}", at.said);
    let said = at.refused_within(std::time::Duration::from_secs(60));
    assert!(
        said.contains(&format!(
            "{to_the_ninth}   9. \u{2717}\r\nError: Three tries did not match. Nothing was made. \
             The words that you saw are not a recovery phrase. Do not keep them. Run `cordelia \
             phrase` again."
        )),
        "{said:?}"
    );
    assert!(!said.contains("All twelve match."), "{said}");
    assert!(!said.contains("is under the new recovery phrase"), "{said}");
    // Nothing was made, and the node was asked to make nothing.
    assert_eq!(asked_to_make(), 0);
    assert!(
        through
            .asked()
            .iter()
            .any(|(path, _)| path == "/api/v1/devices/list"),
        "the command asked the node through this test"
    );
    assert_eq!(text(&look(&laptop), "state"), "no_phrase");

    // Two misses, and then each word as it was shown: the phrase.
    let mut at = laptop.at_terminal_through(&through.data_dir, &["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    let (mut at, words) = makes_a_phrase_to_the_typing_back(at);
    let shown: Vec<&str> = words.split(' ').collect();
    let to_the_ninth = two_misses(&mut at, &shown);
    at.types(&shown[8..].join(" "));
    let typed_back = at.says_one_of(&["All twelve match.", "Three tries did not match"]);
    assert_eq!(typed_back, 0, "{}", at.said);
    let said = at.done();
    assert!(
        said.contains(&format!(
            "{to_the_ninth}{}\r\nAll twelve match.\r\n",
            ticks(9, 12)
        )),
        "{said:?}"
    );
    assert!(said.contains("is under the new recovery phrase"), "{said}");
    assert_eq!(asked_to_make(), 1);
    let seen = look(&laptop);
    assert_eq!(
        (text(&seen, "state"), &seen["change"]),
        ("applied", &json!(1))
    );
}

/// **A miss is said after a pause** (decision 2026-10-04 §16), at
/// `cordelia phrase` and nowhere else: two seconds before the first is
/// said, four before the second, and none before the third, which ends
/// the command. Measured here, from when each word is sent to when the
/// terminal shows what is said of it:
///
/// - a word that is the word shown, and a word that is not in the list,
///   are answered with no pause: of three of each, the quickest is
///   answered in less than the pause;
/// - the first miss is said no sooner than the pause after it was sent,
///   and nothing is shown for the whole of the pause, less a margin;
/// - the second is said no sooner than twice the pause, with nothing
///   shown meanwhile;
/// - the third is said at once: in less than the pause.
#[test]
fn a_miss_is_said_after_its_pause_and_any_other_word_is_answered_at_once() {
    use cordelia_core::protocol::PHRASE_MISS_PAUSE_SECS;
    use std::time::{Duration, Instant};
    let pause = Duration::from_secs(PHRASE_MISS_PAUSE_SECS);
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));

    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    let (mut at, words) = makes_a_phrase_to_the_typing_back(at);
    let shown: Vec<&str> = words.split(' ').collect();
    let line = |word: &str| format!("{word}\n").into_bytes();
    // What follows a cross: its words, and then the same number asked
    // again. (The number before the cross is not in these: it was said,
    // and waited for, before its word was sent.)
    let no_word_says = "That is not a word from the list. Type word 1 again.\r\n";
    let a_miss_says = "That does not match word 4. Check what you wrote, and type it again.\r\n";
    // Hear the terminal out to a quarter of a second before `long` has
    // gone by since `sent`: nothing was shown by then, and it shows what
    // it showed when the word was sent, which ends with `asked`. (Where
    // the test itself was held up to the end of the pause, this says
    // nothing: the miss may have been said by then.)
    let nothing_is_shown = |at: &mut AtTerminal, sent: Instant, long: Duration, asked: &str| {
        let margin = Duration::from_millis(250);
        let until = sent + long - margin;
        let meanwhile = at
            .hears_for(until.saturating_duration_since(Instant::now()))
            .to_string();
        if sent.elapsed() < long {
            assert!(
                meanwhile.ends_with(asked),
                "{:?} after the word was sent, the terminal showed:\n{meanwhile:?}",
                sent.elapsed()
            );
        }
    };

    // No pause: a word that is not in the list, and the word shown.
    let mut quickest = Duration::MAX;
    for no_word in ["xyzzy", "legul", "qqq"] {
        at.says("   1. ");
        let sent = at.sends(&line(no_word));
        at.says(no_word_says);
        quickest = quickest.min(sent.elapsed());
    }
    assert!(
        quickest < pause,
        "a word that is not in the list waited {quickest:?}"
    );
    let mut quickest = Duration::MAX;
    for (typed_so_far, word) in shown[..3].iter().enumerate() {
        at.says(&format!("  {:>2}. ", typed_so_far + 1));
        let sent = at.sends(&line(word));
        at.says("\u{2713}\r\n");
        quickest = quickest.min(sent.elapsed());
    }
    assert!(quickest < pause, "the word shown waited {quickest:?}");

    // The first miss: nothing is shown for the pause, and then that it
    // does not match.
    let another = another_word_than(shown[3]);
    at.says("   4. ");
    let sent = at.sends(&line(another));
    nothing_is_shown(&mut at, sent, pause, &format!("{}   4. ", ticks(3, 3)));
    at.says(a_miss_says);
    let waited = sent.elapsed();
    assert!(waited >= pause, "the first miss was said after {waited:?}");

    // The second: twice as long.
    at.says("   4. ");
    let sent = at.sends(&line(another));
    let asked_again = format!("{}   4. ", does_not_match(4));
    nothing_is_shown(&mut at, sent, 2 * pause, &asked_again);
    at.says(a_miss_says);
    let waited = sent.elapsed();
    assert!(
        waited >= 2 * pause,
        "the second miss was said after {waited:?}"
    );

    // The third: at once, and the command ends.
    at.says("   4. ");
    let sent = at.sends(&line(another));
    let stopped = at.says_one_of(&["Three tries did not match.", a_miss_says]);
    let waited = sent.elapsed();
    assert_eq!(stopped, 0, "{}", at.said);
    assert!(waited < pause, "the third miss was said after {waited:?}");
    let said = at.refused_within(Duration::from_secs(60));
    let all = format!(
        "{ASKS_THE_WORDS_BACK}\r\n\r\n{}{}{}   4. \u{2717}\r\nError: Three tries did not match. \
         Nothing was made. The words that you saw are not a recovery phrase. Do not keep them. \
         Run `cordelia phrase` again.\r\n",
        not_in_the_list(1).repeat(3),
        ticks(1, 3),
        does_not_match(4).repeat(2),
    );
    assert!(said.ends_with(&all), "{said:?}");
    assert_eq!(text(&look(&laptop), "state"), "no_phrase");
}

/// **What is typed while a miss waits is not taken as the next word**
/// (decision 2026-10-04 §16): it is dropped before the same number is
/// asked again, so that neither a key held down nor a line that was
/// pasted spends every miss at once.
///
/// - While the second miss waits, which is the longer wait, three things
///   are typed, each with its Enter: a word that is no word of the list,
///   the word that was shown, and the ten words after it on one line.
///   None is answered: the miss is said, the same number is asked again,
///   and the words typed then, from that number on, are the phrase.
/// - Ctrl-C while a miss waits ends the command then, and not when the
///   wait is over, with the terminal put back as it was.
#[test]
fn what_is_typed_while_a_miss_waits_is_not_taken_as_the_next_word() {
    use cordelia_core::protocol::PHRASE_MISS_PAUSE_SECS;
    use std::time::Duration;
    let pause = Duration::from_secs(PHRASE_MISS_PAUSE_SECS);
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));
    let line = |words: &str| format!("{words}\n").into_bytes();
    let a_moment = Duration::from_millis(100);
    // What follows a miss at word `number`: its words, and the same
    // number asked again.
    let a_miss_says = |number: usize| {
        format!(
            "That does not match word {number}. Check what you wrote, and type it again.\r\n  \
             {number:>2}. "
        )
    };

    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    let (mut at, words) = makes_a_phrase_to_the_typing_back(at);
    let shown: Vec<&str> = words.split(' ').collect();
    let another = another_word_than(shown[1]);
    at.types(shown[0]);
    at.says("\u{2713}\r\n   2. ");
    at.types(another);
    at.says(&a_miss_says(2));
    // The second miss, and what is typed while it waits.
    let sent = at.sends(&line(another));
    for typed_meanwhile in ["xyzzy", shown[1], &shown[2..].join(" ")] {
        std::thread::sleep(a_moment);
        at.sends(&line(typed_meanwhile));
    }
    assert!(sent.elapsed() < 2 * pause, "the test was slow");
    at.says(&a_miss_says(2));
    assert!(sent.elapsed() >= 2 * pause, "{:?}", sent.elapsed());
    // Each word from the second on, as it was shown.
    at.types(&shown[1..].join(" "));
    let typed_back = at.says_one_of(&[
        "All twelve match.",
        "Three tries did not match",
        "That is not a word from the list. Type word 2 again.",
        "That does not match word",
    ]);
    assert_eq!(typed_back, 0, "{}", at.said);
    let said = at.done();
    // Of what was typed while the miss waited, nothing was answered:
    // no cross for the word that is none, and no tick before the miss
    // was said.
    let all = format!(
        "{ASKS_THE_WORDS_BACK}\r\n\r\n{}{}{}\r\nAll twelve match.\r\n",
        ticks(1, 1),
        does_not_match(2).repeat(2),
        ticks(2, 12),
    );
    assert!(said.contains(&all), "{said:?}");
    assert_eq!(look(&laptop)["change"], 1);

    // Ctrl-C while a miss waits: the command ends then, and not when
    // the pause is over. It is pressed while the second miss waits.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("Type yes to go on").types("yes");
    let (mut at, words) = makes_a_phrase_to_the_typing_back(at);
    let another = another_word_than(words.split(' ').next().unwrap());
    at.types(another);
    at.says(&a_miss_says(1));
    let sent = at.sends(&line(another));
    std::thread::sleep(3 * a_moment);
    at.sends(&[0x03]);
    let ended = at.says_one_of(&[
        "Interrupted: the terminal is as it was, and nothing was made.",
        "That does not match word 1.",
    ]);
    let waited = sent.elapsed();
    assert_eq!(ended, 0, "{}", at.said);
    assert!(waited < 2 * pause, "Ctrl-C was acted on after {waited:?}");
    assert_eq!(at.is_as_it_was(), (true, true));
    let said = at.refused();
    assert!(said.contains("   1. \r\nError: Interrupted"), "{said:?}");
    // The phrase that the device follows is the one made before.
    assert_eq!(look(&laptop)["change"], 1);
    let key = cordelia_crypto::phrase::Phrase::parse(&words)
        .unwrap()
        .public_key()
        .unwrap();
    assert_ne!(
        text(&look(&laptop), "phrase_words"),
        cordelia_crypto::fingerprint::shown(&key)
    );
}

/// **A phrase that is mistyped may be typed three times in all, and no
/// more** (decision 2026-10-04 §5). Where a phrase is proved, here at
/// `cordelia renew`, twelve words of the list that are no recovery
/// phrase are told from a wrong phrase by its checksum, and are asked
/// for again: twice. After the third the command says the same of them,
/// asks no more, and ends: nothing is made.
#[test]
fn a_phrase_mistyped_three_times_is_refused_and_nothing_is_made() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    let no_phrase = mistyped(&words, 3);
    let says = "these words are not a recovery phrase. At least one of them is not the word that \
                it was. It was mistyped, and nothing was made.";

    let mut at = renews_to_the_phrase(&laptop);
    for _ in 0..2 {
        at.types(&no_phrase);
        // Said, and asked for again.
        let again = at.says_one_of(&[
            &format!("{says} Type it again.\r\n"),
            &format!("{says}\r\n"),
        ]);
        assert_eq!(again, 0, "{}", at.said);
        at.says(ASKS_THE_PHRASE);
    }
    at.types(&no_phrase);
    let again = at.says_one_of(&[
        &format!("Error: {says}\r\n"),
        &format!("{says} Type it again."),
    ]);
    assert_eq!(again, 0, "{}", at.said);
    let said = at.refused_within(std::time::Duration::from_secs(60));
    // Three times it was asked for, each time with its twelve ticks,
    // and the third was the last.
    assert_eq!(said.matches(ASKS_THE_PHRASE).count(), 3, "{said:?}");
    let all_ticks = format!("{ASKS_THE_PHRASE}\r\n\r\n{}", ticks(1, 12));
    assert_eq!(said.matches(&all_ticks).count(), 3, "{said:?}");
    assert!(
        said.ends_with(&format!("{all_ticks}Error: {says}\r\n")),
        "{said:?}"
    );
    assert_eq!(look(&laptop)["change"], 1);
}

/// **Where a phrase is proved, a right word and a wrong word of the list
/// get their ticks alike in time** (decision 2026-10-04 §16): nothing
/// waits for some words and not for others. Here at `cordelia renew`
/// another person's phrase, of which every word is a wrong one, and
/// then the device's own are typed one word at a time, and the time
/// from when each word is sent to when its tick is shown is taken. At
/// each of the twelve numbers the two times are within three quarters
/// of the pause that a miss has where words are typed back.
///
/// The bound is a wide one: it is there to catch a wait that is added
/// after some words, and not to measure the looking up of a word.
#[test]
fn where_a_phrase_is_proved_a_right_word_and_a_wrong_one_are_ticked_alike_in_time() {
    use cordelia_core::protocol::PHRASE_MISS_PAUSE_SECS;
    use std::time::Duration;
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    let anothers = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    // Type `words` one at a time: how long each took to get its tick.
    let ticked_in = |at: &mut AtTerminal, words: &str| -> Vec<Duration> {
        let mut each = Vec::new();
        for (typed, word) in words.split(' ').enumerate() {
            at.says(&format!("  {:>2}. ", typed + 1));
            let sent = at.sends(format!("{word}\n").as_bytes());
            at.says("\u{2713}\r\n");
            each.push(sent.elapsed());
        }
        each
    };

    let mut at = renews_to_the_phrase(&laptop);
    let wrong = ticked_in(&mut at, anothers);
    let said = at.refused_within(Duration::from_secs(60));
    assert!(
        said.contains("but not the recovery phrase that this device is under. Nothing was made."),
        "{said}"
    );
    let mut at = renews_to_the_phrase(&laptop);
    let right = ticked_in(&mut at, &words);
    at.says("The change is made (change 2).");
    drop(at);

    let bound = Duration::from_secs(PHRASE_MISS_PAUSE_SECS) * 3 / 4;
    assert_eq!((right.len(), wrong.len()), (12, 12));
    for (number, (right, wrong)) in right.iter().zip(&wrong).enumerate() {
        assert!(
            right.abs_diff(*wrong) < bound,
            "word {}: a right word got its tick in {right:?}, and a wrong one in {wrong:?}",
            number + 1
        );
    }
}

/// At `cordelia phrase` the words are shown numbered, in rows of four
/// with the columns lined up, so that the numbers a person writes down
/// are the numbers that the words are asked for by (decision 2026-10-04
/// §5). They are shown once, on the other screen, and are gone from the
/// terminal afterwards: the screen is cleared, with what scrolled off
/// it, before it is put away, and nothing that the command says after
/// that has the rows, or two of the words one after the other.
#[test]
fn the_words_are_shown_numbered_and_are_gone_from_the_screen_afterwards() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));

    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    at.says("Press Enter when you have");
    let rows = rows_shown(&at.said).to_string();
    let words = words_shown(&at.said);
    let shown: Vec<&str> = words.split(' ').collect();
    assert!(
        cordelia_crypto::phrase::Phrase::parse(&words).is_ok(),
        "the words shown are a phrase"
    );
    // Three rows of four. A word is at most eight letters: each column
    // is as wide as that, its number before it, right-aligned, and
    // three spaces after it. No row ends in a space.
    let lines: Vec<&str> = rows.split("\r\n").collect();
    assert_eq!(lines.len(), 3, "{rows:?}");
    for (row, line) in lines.iter().enumerate() {
        let mut is = String::from("  ");
        for column in 0..4 {
            let number = row * 4 + column + 1;
            let word = shown[number - 1];
            match column {
                3 => is.push_str(&format!("{number:>2}. {word}")),
                _ => is.push_str(&format!("{number:>2}. {word:<8}   ")),
            }
        }
        assert_eq!(*line, is);
    }
    // What is said around them.
    assert!(
        at.said.ends_with(&format!(
            "\x1b[?1049h\x1b[H\x1b[2J\x1b[3JYour recovery phrase (shown \
             once):\r\n\r\n{rows}\r\n\r\nWrite the twelve words down, in order. Keep them where \
             only you can read them.\r\nPress Enter when you have written them. Then the \
             screen clears them. "
        )),
        "{:?}",
        at.said
    );

    // The word at each number is the word that is asked for by it.
    at.types("");
    at.says(ASKS_THE_WORDS_BACK);
    for (typed, word) in shown.iter().enumerate() {
        at.says(&format!("  {:>2}. ", typed + 1)).types(word);
    }
    let typed_back = at.says_one_of(&["All twelve match.", "\u{2717}"]);
    assert_eq!(typed_back, 0, "{}", at.said);
    let said = at.done();

    // Shown once, on the other screen, which is cleared before it is
    // put away: and gone afterwards.
    assert_eq!(said.matches(&rows).count(), 1, "{said:?}");
    let put_away = said.find("\x1b[?1049l").expect("the screen is put away");
    assert!(
        said[..put_away].ends_with("clears them. \x1b[H\x1b[2J\x1b[3J"),
        "{said:?}"
    );
    let afterwards = &said[put_away..];
    assert!(!afterwards.contains(&rows), "{afterwards:?}");
    assert_eq!(two_words_in_a_row(afterwards.as_bytes(), &shown), None);
    assert!(
        afterwards.contains(&format!(
            "{ASKS_THE_WORDS_BACK}\r\n\r\n{}\r\nAll twelve match.",
            ticks(1, 12)
        )),
        "{afterwards:?}"
    );
}

/// **After a cross, the command waits for the person to stop typing**
/// (decision 2026-10-04 §16): what is typed is dropped until nothing has
/// been typed for a second, and only then is the same number asked
/// again. A person who types the words from paper without looking goes
/// on typing after a slip, and the words they go on with are not taken
/// for the number that is asked again.
///
/// Here, at `cordelia phrase`, the third word typed back is another word
/// of the list, and the words that were shown for the fourth, fifth and
/// sixth follow it with no waiting: the fourth while the miss waits to
/// be said, and the others once it is said. One miss is spent, and not
/// three: nothing is answered, the third number is asked again no
/// sooner than a second after the last of them was typed, and the words
/// typed then, from the third on, are the phrase.
#[test]
fn a_person_who_goes_on_typing_after_a_miss_spends_one_miss_and_not_three() {
    use cordelia_core::protocol::PHRASE_QUIET_AFTER_CROSS_SECS;
    use std::time::{Duration, Instant};
    let quiet = Duration::from_secs(PHRASE_QUIET_AFTER_CROSS_SECS);
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));

    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    let (mut at, words) = makes_a_phrase_to_the_typing_back(at);
    let shown: Vec<&str> = words.split(' ').collect();
    let line = |word: &str| format!("{word}\n").into_bytes();
    at.types(&shown[..2].join(" "));
    at.says("\u{2713}\r\n   3. ");
    // The slip, and the next word at once.
    at.sends(&line(another_word_than(shown[2])));
    at.sends(&line(shown[3]));
    // The miss is said: and the person types on.
    at.says("That does not match word 3. Check what you wrote, and type it again.\r\n");
    at.sends(&line(shown[4]));
    std::thread::sleep(Duration::from_millis(300));
    let last = at.sends(&line(shown[5]));
    // The third number is asked again, a second after they stopped.
    at.says("   3. ");
    let asked_again = Instant::now();
    assert!(
        asked_again.duration_since(last) >= quiet,
        "the number was asked again {:?} after the last word was typed",
        asked_again.duration_since(last)
    );
    let so_far = format!(
        "{ASKS_THE_WORDS_BACK}\r\n\r\n{}{}   3. ",
        ticks(1, 2),
        does_not_match(3)
    );
    assert!(at.said.ends_with(&so_far), "{:?}", at.said);
    // Each word from the third on, as it was shown.
    at.types(&shown[2..].join(" "));
    let typed_back = at.says_one_of(&[
        "All twelve match.",
        "Three tries did not match",
        "That does not match word",
    ]);
    assert_eq!(typed_back, 0, "{}", at.said);
    let said = at.done();
    let all = format!(
        "{ASKS_THE_WORDS_BACK}\r\n\r\n{}{}{}\r\nAll twelve match.\r\n",
        ticks(1, 2),
        does_not_match(3),
        ticks(3, 12),
    );
    assert!(said.contains(&all), "{said:?}");
    assert_eq!(look(&laptop)["change"], 1);
}

/// The same where a phrase is proved, after the one cross that is said
/// there, which is for a word that is not in the list and says nothing
/// of right or wrong (decision 2026-10-04 §16). Here at `cordelia
/// renew` the third word is no word of the list, and the device's own
/// fourth, fifth and sixth words follow the cross with no waiting. None
/// is taken for the third: it is asked again no sooner than a second
/// after the last of them was typed, and the words typed then, from the
/// third on, are the phrase.
#[test]
fn where_a_phrase_is_proved_what_is_typed_on_after_a_cross_is_not_taken_for_the_word() {
    use cordelia_core::protocol::PHRASE_QUIET_AFTER_CROSS_SECS;
    use std::time::{Duration, Instant};
    let quiet = Duration::from_secs(PHRASE_QUIET_AFTER_CROSS_SECS);
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    let own: Vec<&str> = words.split(' ').collect();
    let line = |word: &str| format!("{word}\n").into_bytes();

    let mut at = renews_to_the_phrase(&laptop);
    at.types(&own[..2].join(" "));
    at.says("\u{2713}\r\n   3. ");
    at.sends(&line("xyzzy"));
    at.says("That is not a word from the list. Type word 3 again.\r\n");
    at.sends(&line(own[3]));
    std::thread::sleep(Duration::from_millis(300));
    at.sends(&line(own[4]));
    std::thread::sleep(Duration::from_millis(300));
    let last = at.sends(&line(own[5]));
    at.says("   3. ");
    let asked_again = Instant::now();
    assert!(
        asked_again.duration_since(last) >= quiet,
        "the number was asked again {:?} after the last word was typed",
        asked_again.duration_since(last)
    );
    let so_far = format!(
        "{ASKS_THE_PHRASE}\r\n\r\n{}{}   3. ",
        ticks(1, 2),
        not_in_the_list(3)
    );
    assert!(at.said.ends_with(&so_far), "{:?}", at.said);
    at.types(&own[2..].join(" "));
    let judged = at.says_one_of(&[
        "The change is made (change 2).",
        "It was mistyped",
        "but not the recovery phrase that this device is under",
        "Type word",
    ]);
    assert_eq!(judged, 0, "{}", at.said);
    let all = format!(
        "{ASKS_THE_PHRASE}\r\n\r\n{}{}{}\r\nThe change is made (change 2).",
        ticks(1, 2),
        not_in_the_list(3),
        ticks(3, 12)
    );
    assert!(at.said.contains(&all), "{:?}", at.said);
    drop(at);
    assert_eq!(look(&laptop)["change"], 2);
}

/// **A prompt for the phrase ends with the line that the twelfth word
/// is on** (decision 2026-10-04 §16): once that word is taken the
/// command reads on, with what is typed still hidden, to the Enter, and
/// drops whatever else is on the line. So a thirteenth word (a word
/// typed twice, or one split into two words of the list) is never
/// shown, and never reaches the shell. At both prompts:
///
/// - thirteen words on one line: twelve ticks, and nothing else;
/// - twelve words and a space, with no Enter: the twelfth has its tick,
///   and the command waits for the line's end, saying nothing more. A
///   thirteenth word typed then, with its Enter, is not shown.
///
/// Each time the terminal is read once the command has ended, as a
/// shell would read it: nothing is there.
#[test]
fn the_prompt_ends_with_the_line_that_the_twelfth_word_is_on() {
    use std::time::Duration;
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    // The twelve words and a space are sent, and no Enter: the twelfth
    // gets its tick, and nothing follows it while the line is not ended.
    let twelve_and_a_space = |at: &mut AtTerminal, words: &str| {
        at.sends(format!("{words} ").as_bytes());
        at.says(&ticks(12, 12));
        let so_far = at.hears_for(Duration::from_millis(700)).to_string();
        assert!(
            so_far.ends_with(&ticks(1, 12)),
            "the command did not wait for the end of the line:\n{so_far:?}"
        );
    };

    // The words typed back. Thirteen on one line.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    let (mut at, words) = makes_a_phrase_to_the_typing_back(at);
    at.sends(format!("{words} thirteenth\n").as_bytes());
    let (made, said, left) = at.ends_and_leaves();
    assert!(made, "{said}");
    let typed_back = format!(
        "{ASKS_THE_WORDS_BACK}\r\n\r\n{}\r\nAll twelve match.\r\n",
        ticks(1, 12)
    );
    assert!(said.contains(&typed_back), "{said:?}");
    assert!(!said.contains("thirteenth"), "{said}");
    assert_eq!(left, "", "after thirteen words on a line");
    // A thirteenth after the twelfth's space.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("Type yes to go on").types("yes");
    let (mut at, words) = makes_a_phrase_to_the_typing_back(at);
    twelve_and_a_space(&mut at, &words);
    at.types("thirteenth");
    let (made, said, left) = at.ends_and_leaves();
    assert!(made, "{said}");
    assert!(said.contains(&typed_back), "{said:?}");
    assert!(!said.contains("thirteenth"), "{said}");
    assert_eq!(left, "", "after a thirteenth word on the twelfth's line");
    assert_eq!(look(&laptop)["change"], 1);

    // Where a phrase is proved. Thirteen on one line.
    let mut at = renews_to_the_phrase(&laptop);
    at.sends(format!("{words} thirteenth\n").as_bytes());
    let (made, said, left) = at.ends_and_leaves();
    assert!(made, "{said}");
    let typed = |change: u64| {
        format!(
            "{ASKS_THE_PHRASE}\r\n\r\n{}\r\nThe change is made (change {change}).",
            ticks(1, 12)
        )
    };
    assert!(said.contains(&typed(2)), "{said:?}");
    assert!(!said.contains("thirteenth"), "{said}");
    assert_eq!(left, "", "after thirteen words on a line");
    // A thirteenth after the twelfth's space: the phrase is not judged
    // before the line is ended.
    let mut at = renews_to_the_phrase(&laptop);
    twelve_and_a_space(&mut at, &words);
    at.types("thirteenth");
    let (made, said, left) = at.ends_and_leaves();
    assert!(made, "{said}");
    assert!(said.contains(&typed(3)), "{said:?}");
    assert!(!said.contains("thirteenth"), "{said}");
    assert_eq!(left, "", "after a thirteenth word on the twelfth's line");
    assert_eq!(look(&laptop)["change"], 3);
}

/// **Every way out of a prompt for the phrase drops what was typed
/// ahead** (decision 2026-10-04 §16), before the terminal is put back:
/// the rest of a line that was pasted is words of a phrase, and is not
/// handed to the shell. Here the terminal is read once the command has
/// ended, as a shell would read it, and nothing is there:
///
/// - after Ctrl-C in the middle of a pasted line;
/// - after a word that is too long, which the command says is a word;
/// - where the input is ended, with a line typed after that.
#[test]
fn every_way_out_of_the_prompt_drops_what_was_typed_ahead() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));
    // `cordelia phrase`, run to where the words are typed back; then
    // `typed` is sent at once, as a line that is pasted is. What the
    // command said from the line that asks, and what it left.
    let typed_back = |typed: &dyn Fn(&[&str]) -> Vec<u8>| -> (String, String) {
        let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
        at.says("press Enter to see your new recovery phrase")
            .types("");
        let (mut at, words) = makes_a_phrase_to_the_typing_back(at);
        let shown: Vec<&str> = words.split(' ').collect();
        at.says("   1. ");
        at.sends(&typed(&shown));
        let (success, said, left) = at.ends_and_leaves();
        assert!(!success, "{said}");
        let asked = said
            .find(ASKS_THE_WORDS_BACK)
            .expect("the words are asked for");
        (said[asked..].to_string(), left)
    };

    // Ctrl-C after the second word of a pasted line.
    let (said, left) = typed_back(&|shown| {
        format!("{} {} \x03{}\n", shown[0], shown[1], shown[2..].join(" ")).into_bytes()
    });
    assert_eq!(
        said,
        format!(
            "{ASKS_THE_WORDS_BACK}\r\n\r\n{}   3. \r\nError: Interrupted: the terminal is as it \
             was, and nothing was made.\r\n",
            ticks(1, 2)
        )
    );
    assert_eq!(left, "", "after Ctrl-C");

    // A word that is longer than any line this command asks for, and a
    // line after it.
    let (said, left) = typed_back(&|shown| {
        format!(
            "{} {}\n{}\n",
            shown[0],
            "a".repeat(2000),
            shown[2..].join(" ")
        )
        .into_bytes()
    });
    assert_eq!(
        said,
        format!(
            "{ASKS_THE_WORDS_BACK}\r\n\r\n{}   2. \r\nError: that word is longer than anything \
             this command asks for\r\n",
            ticks(1, 1)
        )
    );
    assert_eq!(left, "", "after a word that is too long");

    // The input is ended before anything is typed, and a line is typed
    // after that.
    let (said, left) = typed_back(&|shown| format!("\x04{}\n", shown.join(" ")).into_bytes());
    assert!(
        said.starts_with(&format!(
            "{ASKS_THE_WORDS_BACK}\r\n\r\n   1. \r\nError: nothing was typed"
        )),
        "{said:?}"
    );
    assert_eq!(left, "", "after the end of the input");
    assert_eq!(text(&look(&laptop), "state"), "no_phrase");
}

// ── A chain of two, at a removal ─────────────────────────────────────

/// A chain of two at a removal (decision 2026-10-04 §6, §16; decision
/// 2026-10-24 (removal), rule 6, as the person ruled on 8 November). The
/// desktop makes the phrase, and adds the laptop and the tablet; the
/// tablet adds the phone. On the laptop, which the last change does not
/// list, the desktop is removed.
///
/// - The laptop is shown its own addition, and its listing is confirmed
///   by a typed answer; where the input ends there, nothing is made.
/// - The tablet, which the device being removed added, and the phone,
///   which the tablet added, are asked about by no question: both are
///   removed with it, named in one line.
#[test]
fn a_chain_of_two_is_removed_with_the_device_that_added_it() {
    let relay = relay_started();
    let desktop = device_started("desktop", &relay);
    let laptop = device_started("laptop", &relay);
    let tablet = device_started("tablet", &relay);
    let phone = device_started("phone", &relay);
    let all = [&relay, &desktop, &laptop, &tablet, &phone];
    let words = makes_a_phrase(&desktop, "desktop");
    for (adder, new) in [(&desktop, &laptop), (&desktop, &tablet), (&tablet, &phone)] {
        adds(adder, new, new.name);
        has_applied(new, 1, &all);
    }
    wait_for("the laptop counts each device added", &all, 120, || {
        let seen = look(&laptop);
        let counted = seen["added"]
            .as_array()?
            .iter()
            .filter(|added| added["counted"] == true)
            .count();
        (counted == 3).then_some(())
    });
    let desktop_key = key_of(&desktop);

    // The input ends at the confirmation of this machine: nothing is made.
    let mut at = laptop.at_terminal(&["remove-device", &desktop_key]);
    at.says("Type list to list this machine and go on.")
        .ends_the_input();
    let said = at.refused_within(std::time::Duration::from_secs(60));
    assert!(!said.contains("Make this change?"), "{said}");
    assert_eq!(look(&laptop)["change"], 1);

    let mut at = laptop.at_terminal(&["remove-device", &desktop_key]);
    at.says("The device to remove:");
    // The tablet and the phone go with it, with no question.
    at.says("It added these devices since the last change, which go with it:")
        .says("tablet")
        .says("phone");
    at.says("was signed before this machine was added. So it does not list this machine.")
        .says("Type list to list this machine and go on.")
        .types("list");
    at.says("The change that the recovery phrase will sign (change 2):");
    at.says("devices (1):");
    at.says("(this device)");
    at.says("removed devices (3):");
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The change is made (change 2).");
    let said = at.done();
    // Neither was asked about.
    assert!(!said.contains("Type stays or removed"), "{said}");
    let seen = look(&laptop);
    assert_eq!(seen["change"], 2, "{seen}");
    assert_eq!(seen["devices"].as_array().unwrap().len(), 1, "{seen}");
    assert_eq!(seen["devices"][0]["key"], key_of(&laptop), "{seen}");
    assert_eq!(seen["removed"].as_array().unwrap().len(), 3, "{seen}");
}

// ── A word that outlives a change ────────────────────────────────────

/// A device's word that it left outlives the next change, for as long as
/// its key is listed and nobody has cleared it (decision 2026-10-04
/// §5.2, §7.1). The tablet leaves, and the laptop and the desktop are
/// told. The laptop is then off while the desktop makes a change that
/// still lists the tablet: its prompt asks about the tablet as a device
/// that has said that it left. Afterwards the desktop still shows that
/// the tablet left, and so does the laptop once it has applied the
/// change, though the word itself is in a channel that neither reads
/// again. At the change after that the tablet, which the last change
/// lists, is asked about as that, with no answer suggested.
#[test]
fn a_devices_word_that_it_left_outlives_the_next_change() {
    let relay = relay_started();
    let mut laptop = device_started("laptop", &relay);
    let tablet = device_started("tablet", &relay);
    let desktop = device_started("desktop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    for new in [&tablet, &desktop] {
        adds(&laptop, new, new.name);
        has_applied(new, 1, &[&relay, &laptop, &tablet, &desktop]);
    }

    // The tablet leaves, by a person's own command there.
    let mut at = tablet.at_terminal(&["phrase", "--name", "tablet"]);
    at.says("This device leaves the ")
        .says("Type yes to go on")
        .types("yes");
    at.says("Press Enter when you have");
    let its_own = words_shown(&at.said);
    at.types("");
    at.says("Now type the words back").types(&its_own);
    at.done();
    let told_it_left = |node: &Node| -> Option<()> {
        notices(node)
            .iter()
            .any(|says| says.contains("tablet") && says.contains("left, and started again"))
            .then_some(())
    };
    wait_for(
        "the laptop and the desktop are told that the tablet left",
        &[&relay, &laptop, &tablet, &desktop],
        120,
        || told_it_left(&laptop).and(told_it_left(&desktop)),
    );

    // The laptop is off while the desktop makes a change. The desktop
    // was added since the last change, and so was the tablet: the tablet
    // is asked about, and that it has said it left is said.
    laptop.stop();
    let mut at = desktop.at_terminal(&["renew"]);
    at.says("Type list to list this machine and go on.")
        .types("list");
    at.says("tablet")
        .says("added since the last change, from")
        .says("It said that it left, and started again under another recovery phrase");
    at.says("Type stays or removed").types("stays");
    at.says("devices (3):");
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The change is made (change 2).");
    drop(at);
    assert_eq!(look(&desktop)["change"], 2);
    // The notice is still on the desktop afterwards.
    assert!(told_it_left(&desktop).is_some(), "{}", look(&desktop));

    // The laptop comes back, and applies the change: the word is still
    // shown there.
    laptop.start();
    wait_for("the laptop is up again", &[&laptop], 30, || {
        healthy(&laptop)
    });
    has_applied(&laptop, 2, &[&relay, &laptop, &desktop]);
    assert!(told_it_left(&laptop).is_some(), "{}", look(&laptop));
    for node in [&laptop, &desktop] {
        let seen = look(node);
        let listed = seen["devices"].as_array().unwrap();
        let of_the_tablet = listed
            .iter()
            .find(|device| device["label"] == "tablet")
            .unwrap_or_else(|| panic!("the tablet is not listed: {seen}"));
        assert_eq!(of_the_tablet["left"], true, "{}: {seen}", node.name);
    }

    // At the next change the tablet is a device of the last change, and
    // is asked about as one that has said that it left: no answer is
    // suggested.
    let mut at = desktop.at_terminal(&["renew"]);
    at.says("tablet")
        .says("a device of the last change. It said that it left");
    at.says("Type stays or removed").types("");
    at.says("That is not one of the answers. No answer is suggested. Type one of them.");
    at.says("Type stays or removed").types("removed");
    at.says("devices (2):");
    at.says("removed devices (1):");
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The change is made (change 3).");
    drop(at);
    has_applied(&laptop, 3, &[&relay, &laptop, &desktop]);
    // The word goes with the device.
    for node in [&laptop, &desktop] {
        assert!(told_it_left(node).is_none(), "{}", look(node));
    }
}

// ── The process that holds the phrase ────────────────────────────────

/// The command line that the system says process `pid` runs.
fn command_line(pid: u32) -> String {
    let out = std::process::Command::new("ps")
        .args(["-o", "args=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Whether the system says that process `pid` cannot be dumped or traced
/// by its user, and the most that it may leave as a core file. What the
/// system keeps of a process that can be dumped belongs to its user, as
/// what it keeps of this test does; of one that cannot, it does not.
#[cfg(target_os = "linux")]
fn guarded(pid: u32) -> (bool, String) {
    use std::os::unix::fs::MetadataExt;
    let owner = |pid: &str| {
        std::fs::metadata(format!("/proc/{pid}/stat"))
            .unwrap()
            .uid()
    };
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let core = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .unwrap_or_default();
    let core: Vec<&str> = core.split_whitespace().skip(4).take(2).collect();
    (owner(&pid.to_string()) != owner("self"), core.join(" "))
}

/// On Linux, a process that makes or reads a recovery phrase cannot be
/// dumped or traced, from before it reads anything (what the guard holds
/// on macOS is not read back here). On each system, the wait that follows a
/// change runs in a new image of the program, which never held the phrase
/// (decision 2026-10-04 §16). Read back from the system: the flag and the
/// size of a core file, for `cordelia phrase` and `cordelia renew`, and
/// not for a command that reads no phrase; and the command line of the
/// process that waits, which is another than the one that signed, in the
/// same process.
#[test]
fn a_process_that_holds_the_phrase_cannot_be_dumped_and_the_wait_is_in_another_image() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);

    // The control: a command that reads no phrase is as any process is.
    let other = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    let other = cordelia_crypto::bech32::encode_public_key(&other.public_key()).unwrap();
    let mut at = laptop.at_terminal(&["accept", &other]);
    at.says("Type yes to go on");
    #[cfg(target_os = "linux")]
    assert!(!guarded(at.pid()).0, "a command that reads no phrase");
    drop(at);

    // `cordelia phrase`, while the words are on the screen.
    let mut at = laptop.at_terminal(&["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    at.says("Press Enter when you have");
    #[cfg(target_os = "linux")]
    assert_eq!(guarded(at.pid()), (true, "0 0".to_string()));
    let words = words_shown(&at.said);
    at.types("");
    at.says("Now type the words back").types(&words);
    at.done();

    // `cordelia renew`, from before its yes.
    let mut at = laptop.at_terminal(&["renew"]);
    at.says("Make this change?").says("Type yes to go on");
    let pid = at.pid();
    let signs = command_line(pid);
    assert!(signs.ends_with(" renew"), "{signs}");
    #[cfg(target_os = "linux")]
    assert_eq!(guarded(pid), (true, "0 0".to_string()));
    at.types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The change is made (change 2).");

    // The wait: the same process, and another image of the program in
    // it, which was given the change's number and its entry, and nothing
    // else.
    let began = std::time::Instant::now();
    let waits = loop {
        let line = command_line(pid);
        if line.contains("change-made") || began.elapsed() > std::time::Duration::from_secs(20) {
            break line;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let entry = waits
        .split_once(" change-made 2 --entry ")
        .map_or("", |(_, entry)| entry);
    assert!(
        entry.len() == 64 && entry.chars().all(|c| c.is_ascii_hexdigit()),
        "{waits:?} after {signs:?}"
    );
    assert!(!waits.contains("renew"), "{waits}");
    // A new image can be dumped as any process can: it holds no phrase.
    // (It may have ended by now: then there is nothing to read.)
    #[cfg(target_os = "linux")]
    if std::path::Path::new(&format!("/proc/{pid}/stat")).exists() {
        let unguarded = !guarded(pid).0;
        if command_line(pid).contains("change-made") {
            assert!(unguarded, "the image that waits");
        }
    }
    at.says("This command waits until every relay has the change");
    let said = at.done();
    assert!(
        said.contains("has sent all that it has to send. You can close this machine"),
        "{said}"
    );
}

// ── What answers at the node's address ───────────────────────────────

/// No word of a new phrase reaches the node (decision 2026-10-04 §5).
/// `cordelia phrase` makes the words in its own process, and hands the
/// node the change entry of the first statement, the statement key, and
/// where the device stood: those three, and nothing else. Nothing that
/// only the phrase gives is in what the node was asked, in its log, or
/// in any file of its directory afterwards, and nor are three of the
/// words in a row. (One word of a new phrase may be a word that the
/// program says anyway: the words are from a list of common ones.)
#[test]
fn no_word_of_a_new_phrase_reaches_the_node() {
    use cordelia_crypto::entry::Entry;
    use cordelia_crypto::phrase::Phrase;
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));

    let through = Answers::in_the_place_of(&laptop, |_, _| {});
    let mut at = laptop.at_terminal_through(&through.data_dir, &["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    at.says("Press Enter when you have");
    let words = words_shown(&at.said);
    at.types("");
    at.says("Now type the words back").types(&words);
    at.done();
    assert_eq!(look(&laptop)["change"], 1);
    let phrase = Phrase::parse(&words).unwrap();

    // What the command asked of the node to make the phrase: three
    // things, each of a form that holds no word.
    let asked = through.asked();
    let made: Vec<&Asked> = asked
        .iter()
        .filter(|(path, _)| path == "/api/v1/phrase/make")
        .collect();
    assert_eq!(
        made.len(),
        1,
        "{:?}",
        asked.iter().map(|a| &a.0).collect::<Vec<_>>()
    );
    let body: Value = serde_json::from_slice(&made[0].1).unwrap();
    let mut fields: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(fields, ["entry", "from", "statement_key"]);
    assert_eq!(body["from"], "no_phrase");
    // The statement key, which every device that follows the phrase is
    // given.
    assert_eq!(
        body["statement_key"],
        hex::encode(*phrase.statement_key().unwrap())
    );
    // The change entry: what every relay is shown. Its author is the
    // phrase's public key, and its content is sealed.
    let entry = Entry::from_wire(&hex::decode(text(&body, "entry")).unwrap())
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(entry.author, phrase.public_key().unwrap());

    // What only the phrase gives, and no device is given.
    let only_the_phrases: Vec<[u8; 32]> = vec![
        *phrase.signing_key().unwrap().seed(),
        *phrase.channel_secret().unwrap(),
        *phrase.seal_key().unwrap(),
    ];
    let mut searched: Vec<(String, Vec<u8>)> = asked
        .iter()
        .map(|(path, body)| (format!("what the node was asked at {path}"), body.clone()))
        .collect();
    searched.push((
        "the node's log".into(),
        std::fs::read(laptop.log()).unwrap(),
    ));
    for (path, bytes) in files_under(&laptop.data_dir()) {
        searched.push((path.display().to_string(), bytes));
    }
    let in_a_row: Vec<&str> = words.split(' ').collect();
    for (what, bytes) in &searched {
        let has = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
        for secret in &only_the_phrases {
            assert!(!has(secret), "what only the phrase gives is in {what}");
            assert!(
                !has(hex::encode(secret).as_bytes()),
                "what only the phrase gives is in {what}, in hex"
            );
        }
        // Every run of letters, in its order.
        let said: Vec<String> = bytes
            .split(|byte| !byte.is_ascii_alphabetic())
            .filter(|word| !word.is_empty())
            .map(|word| String::from_utf8_lossy(word).to_lowercase())
            .collect();
        for three in in_a_row.windows(3) {
            assert!(
                !said.windows(3).any(|run| run == three),
                "three words of the phrase are in {what}"
            );
        }
    }
    // The search reads what is there: the device's label, which the
    // phrase's first statement lists, is in the node's database.
    assert!(searched.len() > 4, "{}", searched.len());
    let in_the_database = searched
        .iter()
        .filter(|(what, _)| what.contains("cordelia.db"))
        .any(|(_, bytes)| words_in(bytes).contains("laptop"));
    assert!(in_the_database, "the search reads the node's database");
}

/// What a command shows as this device, signs for and prints is its own
/// reading of the key file, never the node's word (decision 2026-10-04
/// §16). Whatever answers at the node's address names a key of its own
/// as this device, with a record of an addition for it, which the node
/// itself signed: any program of the same user can have it
/// sign one. `cordelia renew` refuses before it asks anything, and the
/// phrase is never asked for; `cordelia phrase` shows no word; and
/// `cordelia add-device` asks no yes and prints no key to type.
#[test]
fn a_command_refuses_what_names_another_key_as_this_device() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    makes_a_phrase(&laptop, "laptop");

    // A key of the stand-in's own, and the record that adds it.
    let its_own = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    let its_key = cordelia_crypto::bech32::encode_public_key(&its_own.public_key()).unwrap();
    knows_the_kem_key_of(&laptop, &its_own);
    laptop.post(
        "/api/v1/devices/add",
        json!({ "device": its_key, "label": "laptop", "would": "add" }),
    );
    let named = its_key.clone();
    let stand_in = Answers::in_the_place_of(&laptop, move |_, answer| {
        if answer.get("this_device").is_some() {
            answer["this_device"] = named.clone().into();
        }
    });
    // The control: a stand-in that changes nothing is a way to the node,
    // and through it the record is among what a change asks about.
    let passes_on = Answers::in_the_place_of(&laptop, |_, _| {});
    let said = laptop
        .at_terminal_through(&passes_on.data_dir, &["devices"])
        .done();
    assert!(said.contains("Added since the last change:"), "{said}");
    let mut at = laptop.at_terminal_through(&passes_on.data_dir, &["renew"]);
    at.says("added since the last change")
        .says("Type stays or removed");
    drop(at);

    // A command that is refused here asks nothing first: it ends by
    // itself, and is not waited for where it asks.
    let soon = std::time::Duration::from_secs(60);
    let refusal = "does not name this device (";
    let said = laptop
        .at_terminal_through(&stand_in.data_dir, &["renew"])
        .refused_within(soon);
    assert!(said.contains(refusal), "{said}");
    // It says how the node is restarted on this system, and names no
    // command that restarts no service.
    let restart = cordelia_api::commands::restart_command(std::env::consts::OS);
    assert!(
        said.contains(&format!(
            "If this device got a new device ID, restart the node:\r\n  {restart}\r\n"
        )),
        "{said}"
    );
    assert!(!said.contains("cordelia start"), "{said}");
    for never in [
        "Type your recovery phrase, one word at a time",
        "Make this change?",
        "Type stays",
        "(this device)",
    ] {
        assert!(!said.contains(never), "{never:?} in:\n{said}");
    }

    let said = laptop
        .at_terminal_through(&stand_in.data_dir, &["phrase", "--name", "laptop"])
        .refused_within(soon);
    assert!(said.contains(refusal), "{said}");
    assert!(!said.contains("shown once"), "{said}");

    // A device whose ML-KEM key the node holds, so that the look waits
    // for nothing at the relays (decision 2026-12-16 (post-quantum seals),
    // rule 9).
    let other = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    knows_the_kem_key_of(&laptop, &other);
    let other = cordelia_crypto::bech32::encode_public_key(&other.public_key()).unwrap();
    let said = laptop
        .at_terminal_through(
            &stand_in.data_dir,
            &["add-device", &other, "--name", "desktop"],
        )
        .refused_within(soon);
    assert!(said.contains(refusal), "{said}");
    assert!(!said.contains("Type yes to go on"), "{said}");
    assert!(!said.contains("cordelia accept"), "{said}");
    // And `cordelia devices`, which only shows.
    let said = laptop
        .at_terminal_through(&stand_in.data_dir, &["devices"])
        .refused_within(soon);
    assert!(said.contains(refusal), "{said}");

    // Where only the answer to the adding itself names another key, the
    // yes was asked by then: the command prints no key to type on the
    // other device, neither that one nor its own.
    let named = its_key.clone();
    let at_the_add = Answers::in_the_place_of(&laptop, move |path, answer| {
        if path == "/api/v1/devices/add" && answer.get("this_device").is_some() {
            answer["this_device"] = named.clone().into();
        }
    });
    let mut at = laptop.at_terminal_through(
        &at_the_add.data_dir,
        &["add-device", &other, "--name", "desktop"],
    );
    at.says("Type yes to go on").types("yes");
    let said = at.refused_within(soon);
    assert!(said.contains(refusal), "{said}");
    assert!(!said.contains("cordelia accept"), "{said}");

    // Nothing was made of any of it: the device is where it was.
    let seen = look(&laptop);
    assert_eq!(seen["change"], 1, "{seen}");
    assert_eq!(seen["this_device"], key_of(&laptop), "{seen}");
}

/// Where a command cannot learn whether the node made what it was
/// handed, because the answer was lost, it asks the node again before it
/// says anything (decision 2026-10-04 §16). A phrase whose answer was
/// lost after the node made it is said to be made; so is a change. Where
/// the node still does not say that it made a new phrase, the command
/// says that it is not known, and that the words are to be KEPT until
/// `cordelia devices` shows which phrase the device follows: it does not
/// say that nothing was made.
#[test]
fn a_command_whose_answer_was_lost_asks_the_node_again_before_it_says_anything() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let phrase_words = |node: &Node| text(&look(node), "phrase_words").to_string();

    // The request for a new phrase never reaches the node: the node
    // does not follow it, and the command cannot know that it never
    // will.
    let never = Answers::losing(
        &laptop,
        |_, _| {},
        |path| (path == "/api/v1/phrase/make").then_some(false),
    );
    let mut at = laptop.at_terminal_through(&never.data_dir, &["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    at.says("Press Enter when you have");
    let words = words_shown(&at.said);
    at.types("");
    at.says("Now type the words back").types(&words);
    at.says("The node's answer was lost. This command asks the node again...");
    let said = at.refused();
    assert!(
        said.contains("it is not known if the node made the new recovery phrase"),
        "{said}"
    );
    assert!(
        said.contains("KEEP the twelve words until `cordelia devices` shows"),
        "{said}"
    );
    assert!(!said.contains("Do not keep them"), "{said}");
    assert!(!said.contains("Nothing was made"), "{said}");
    // It names the words that the new phrase's key is told by.
    let key = cordelia_crypto::phrase::Phrase::parse(&words)
        .unwrap()
        .public_key()
        .unwrap();
    let told_by = cordelia_crypto::fingerprint::shown(&key);
    assert!(
        said.contains(&format!("It shows the new one as ({told_by})")),
        "{said}"
    );
    assert_eq!(text(&look(&laptop), "state"), "no_phrase");

    // The answer is lost once the node has made the phrase: the command
    // asks again, and says that it is made.
    let after = Answers::losing(
        &laptop,
        |_, _| {},
        |path| (path == "/api/v1/phrase/make").then_some(true),
    );
    let mut at = laptop.at_terminal_through(&after.data_dir, &["phrase", "--name", "laptop"]);
    at.says("press Enter to see your new recovery phrase")
        .types("");
    at.says("Press Enter when you have");
    let words = words_shown(&at.said);
    at.types("");
    at.says("Now type the words back").types(&words);
    at.says("The node's answer was lost. This command asks the node again...");
    let said = at.done();
    assert!(said.contains("is under the new recovery phrase"), "{said}");
    assert!(!said.contains("it is not known"), "{said}");
    let key = cordelia_crypto::phrase::Phrase::parse(&words)
        .unwrap()
        .public_key()
        .unwrap();
    assert_eq!(
        phrase_words(&laptop),
        cordelia_crypto::fingerprint::shown(&key)
    );
    // `cordelia devices` shows which phrase it is.
    let listed = laptop.cli(&["devices"]);
    assert!(
        listed.contains(&format!(
            "The recovery phrase that it is under: ({}).",
            phrase_words(&laptop)
        )),
        "{listed}"
    );

    // A change whose answer is lost once the node has made it.
    let after = Answers::losing(
        &laptop,
        |_, _| {},
        |path| (path == "/api/v1/change/make").then_some(true),
    );
    let mut at = laptop.at_terminal_through(&after.data_dir, &["renew"]);
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The node's answer was lost. This command asks the node again...");
    at.says("The change is made (change 2).");
    drop(at);
    assert_eq!(look(&laptop)["change"], 2);

    // And one whose request never reached the node: it is not known,
    // and it is not to be made again until `cordelia devices` shows.
    let never = Answers::losing(
        &laptop,
        |_, _| {},
        |path| (path == "/api/v1/change/make").then_some(false),
    );
    let mut at = laptop.at_terminal_through(&never.data_dir, &["renew"]);
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The node's answer was lost. This command asks the node again...");
    let said = at.refused();
    assert!(
        said.contains("it is not known if the node made the change"),
        "{said}"
    );
    assert!(said.contains("Do not make the change again"), "{said}");
    assert!(!said.contains("Nothing was made"), "{said}");
    assert_eq!(look(&laptop)["change"], 2);
}

// ── A node of another version ────────────────────────────────────────

/// A command that changes anything is refused where the node's version
/// could not be learned, and sends the node nothing (decision 2026-10-04
/// §10.1, rule 6): here the node's status is answered by nobody. Turning
/// sync off is sent all the same, and what only shows is answered.
#[test]
fn a_command_that_changes_anything_refuses_a_node_whose_version_it_cannot_learn() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));
    let claude = laptop.home().join(".claude");
    std::fs::create_dir_all(&claude).unwrap();
    laptop.cli(&["sync", "claude", "--dir", claude.to_str().unwrap()]);
    let silent = Answers::losing(
        &laptop,
        |_, _| {},
        |path| (path == "/api/v1/status").then_some(false),
    );
    let other = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    let other = cordelia_crypto::bech32::encode_public_key(&other.public_key()).unwrap();
    let home = laptop.home();
    let folder = home.to_str().unwrap();
    let soon = std::time::Duration::from_secs(60);

    let changes: [&[&str]; 12] = [
        &["sync", "claude"],
        &["sync", "map", folder, "notes"],
        &["sync", "home", "off"],
        &["restore", "an-id"],
        &["history", "drop", "--all"],
        &["init", "--new-key"],
        &["phrase", "--name", "laptop"],
        &["add-device", &other],
        &["accept", &other],
        &["devices", "--clear"],
        &["remove-device", &other],
        &["renew"],
    ];
    for args in changes {
        let before = silent.asked().len();
        let said = laptop
            .at_terminal_through(&silent.data_dir, args)
            .refused_within(soon);
        assert!(
            said.contains("Cordelia could not find the version of the running node."),
            "{args:?}: {said}"
        );
        assert!(said.contains("Nothing was done."), "{args:?}: {said}");
        // It holds its lock, so it runs, and nobody is told to start it
        // (decision 2026-12-23 (socket), rule 8).
        assert!(
            said.contains("The node runs, but it did not answer in time."),
            "{args:?}: {said}"
        );
        assert!(!said.contains("Start it with"), "{args:?}: {said}");
        let asked = silent.asked();
        assert!(asked.len() > before, "{args:?} did not ask the node");
        for (path, _) in &asked[before..] {
            assert_eq!(path, "/api/v1/status", "{args:?} asked the node for more");
        }
    }
    assert_eq!(text(&look(&laptop), "state"), "no_phrase");
    let settings = laptop.post("/api/v1/sync/status", json!({}));
    assert_eq!(settings["enabled"], true, "{settings}");
    assert_eq!(settings["mappings"], json!([]), "{settings}");

    // What only shows is answered, and turning sync off is sent.
    let said = laptop
        .at_terminal_through(&silent.data_dir, &["devices"])
        .done();
    assert!(said.contains("This device: "), "{said}");
    let said = laptop
        .at_terminal_through(&silent.data_dir, &["sync", "off"])
        .done();
    assert!(said.contains("Sync is off."), "{said}");
    let settings = laptop.post("/api/v1/sync/status", json!({}));
    assert_eq!(settings["enabled"], false, "{settings}");
}

/// A command that makes or asks for a recovery phrase asks how the node
/// stands first, and shows no word and asks for none where the node is
/// held up (decision 2026-10-04 §10.1): it says why the node is, and has
/// asked the node for nothing but how it stands. Here the node is behind
/// a stand-in that says it is held up by a database from before alpha.19.
#[test]
fn a_command_of_a_phrase_shows_no_word_where_the_node_is_held_up() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));
    let why = "This database is from a Cordelia before 0.2.0-alpha.19.";
    let held = Answers::in_the_place_of(&laptop, move |path, answer| {
        if path == "/api/v1/status" {
            answer["held"] = json!({ "by": "earlier_database", "why": why });
        }
    });
    let other = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    let other = cordelia_crypto::bech32::encode_public_key(&other.public_key()).unwrap();
    let soon = std::time::Duration::from_secs(60);
    let of_a_phrase: [&[&str]; 4] = [
        &["phrase", "--name", "laptop"],
        &["remove-device", &other],
        &["renew"],
        &["settle"],
    ];
    for args in of_a_phrase {
        let before = held.asked().len();
        let said = laptop
            .at_terminal_through(&held.data_dir, args)
            .refused_within(soon);
        assert!(said.contains(why), "{args:?}: {said}");
        assert!(
            said.contains("No recovery phrase was shown or asked for, and nothing was done."),
            "{args:?}: {said}"
        );
        for shown in [
            "Your recovery phrase is twelve words",
            "Your recovery phrase (shown once)",
            "Now type the words back",
            "Type your recovery phrase, one word at a time",
        ] {
            assert!(!said.contains(shown), "{args:?}: {said}");
        }
        let asked = held.asked();
        assert!(asked.len() > before, "{args:?} did not ask the node");
        for (path, _) in &asked[before..] {
            assert_eq!(path, "/api/v1/status", "{args:?} asked the node for more");
        }
    }
    assert_eq!(text(&look(&laptop), "state"), "no_phrase");

    // The control: the node itself is not held up, and a phrase is made.
    makes_a_phrase(&laptop, "laptop");
    assert_eq!(look(&laptop)["change"], 1);
}

/// A command that changes anything refuses a node of another version
/// than its own, with the note that says how to restart it, and sends it
/// nothing (decision 2026-10-04 §10.1, rule 6; §16): every `sync`
/// command but `status` and `off`, `restore`, `history drop`, `init
/// --new-key`, and each command of a person's devices but `devices` with
/// no act. Turning sync off is sent to any node. `cordelia status`,
/// `cordelia sync status`, `cordelia devices`
/// and `cordelia history` still answer beside such a node, with the
/// note. And a look that says
/// nothing of where the device stands is no look of this version: it is
/// refused.
///
/// The node here is of this version, behind a stand-in that says it is
/// of another.
#[test]
fn a_command_that_changes_anything_refuses_a_node_of_another_version() {
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));
    let claude = laptop.home().join(".claude");
    std::fs::create_dir_all(&claude).unwrap();
    laptop.cli(&["sync", "claude", "--dir", claude.to_str().unwrap()]);
    let another = Answers::in_the_place_of(&laptop, |path, answer| {
        if path == "/api/v1/status" {
            answer["version"] = "0.0.0-another".into();
        }
    });
    let other = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    let other = cordelia_crypto::bech32::encode_public_key(&other.public_key()).unwrap();
    let home = laptop.home();
    let folder = home.to_str().unwrap();
    let note = "The running node is version 0.0.0-another and this command is version";
    let soon = std::time::Duration::from_secs(60);

    // Each command that changes something: refused, with the note, and
    // the node is asked for nothing but its version.
    let changes: [&[&str]; 15] = [
        &["sync", "claude"],
        &["sync", "claude", "--mapped-only"],
        &["sync", "map", folder, "notes"],
        &["sync", "unmap", "notes"],
        &["sync", "home", "on"],
        &["sync", "home", "off"],
        &["restore", "an-id"],
        &["history", "drop", "--all"],
        &["init", "--new-key"],
        &["phrase", "--name", "laptop"],
        &["add-device", &other],
        &["accept", &other],
        &["devices", "--clear"],
        &["remove-device", &other],
        &["renew"],
    ];
    for args in changes.iter().copied().chain([&["settle"][..]]) {
        let before = another.asked().len();
        let said = laptop
            .at_terminal_through(&another.data_dir, args)
            .refused_within(soon);
        assert!(said.contains(note), "{args:?}: {said}");
        assert!(
            said.contains(
                "so Cordelia does not send it to a node of another version. Nothing was \
                           done."
            ),
            "{args:?}: {said}"
        );
        assert!(said.contains("restart"), "{args:?}: {said}");
        let asked = another.asked();
        for (path, _) in &asked[before..] {
            assert_eq!(path, "/api/v1/status", "{args:?} asked the node for more");
        }
        assert!(
            asked.len() > before,
            "{args:?} did not ask the node its version"
        );
    }
    assert_eq!(text(&look(&laptop), "state"), "no_phrase");
    let settings = laptop.post("/api/v1/sync/status", json!({}));
    assert_eq!(settings["enabled"], true, "{settings}");

    // What is no more is refused before the node is asked anything at
    // all, its version included (decision 2026-10-04 §10.1): whatever
    // version the node is, nothing is sent to it.
    let no_more: [&[&str]; 4] = [
        &["sync", "claude", "--all"],
        &[
            "sync",
            "claude",
            "--exclude",
            "github.com/someone/something",
        ],
        &["sync", "exclude", "github.com/someone/something"],
        &["sync", "include", "github.com/someone/something"],
    ];
    for args in no_more {
        let before = another.asked().len();
        let said = laptop
            .at_terminal_through(&another.data_dir, args)
            .refused_within(soon);
        assert!(
            said.contains("Only mapped folders sync"),
            "{args:?}: {said}"
        );
        assert!(said.contains("nothing changed"), "{args:?}: {said}");
        assert!(!said.contains(note), "{args:?}: {said}");
        assert_eq!(another.asked().len(), before, "{args:?} asked the node");
    }

    // What only shows is answered, with the note.
    let shows: [&[&str]; 5] = [
        &["status"],
        &["sync", "status"],
        &["devices"],
        &["history"],
        &["history", "notes"],
    ];
    for args in shows {
        let (ended, said) = laptop
            .at_terminal_through(&another.data_dir, args)
            .ends_within(soon);
        assert!(said.contains(note), "{args:?}: {said}");
        assert!(
            !said.contains("does not send it to a node"),
            "{args:?}: {said}"
        );
        // `cordelia history` of a name that keeps nothing says so, and
        // is not refused for the node's version.
        if args != ["history", "notes"] {
            assert!(ended, "{args:?}: {said}");
        }
    }
    let said = laptop
        .at_terminal_through(&another.data_dir, &["devices"])
        .done();
    assert!(said.contains("This device: "), "{said}");

    // Turning sync off is sent to any node.
    let before = another.asked().len();
    let said = laptop
        .at_terminal_through(&another.data_dir, &["sync", "off"])
        .done();
    assert!(said.contains(note), "{said}");
    assert!(said.contains("Sync is off."), "{said}");
    let asked = another.asked();
    assert!(
        asked[before..]
            .iter()
            .any(|(path, body)| path == "/api/v1/sync/claude"
                && serde_json::from_slice::<Value>(body)
                    .is_ok_and(|sent| sent["enabled"] == false)),
        "{:?}",
        asked[before..]
            .iter()
            .map(|(path, body)| (path, String::from_utf8_lossy(body)))
            .collect::<Vec<_>>()
    );
    let settings = laptop.post("/api/v1/sync/status", json!({}));
    assert_eq!(settings["enabled"], false, "{settings}");

    // The control: against the node itself, of this version, a command
    // that changes something is sent, and nothing of a version is said.
    let said = laptop.cli(&["sync", "claude", "--dir", claude.to_str().unwrap()]);
    assert!(!said.contains("The running node is version"), "{said}");
    let settings = laptop.post("/api/v1/sync/status", json!({}));
    assert_eq!(settings["enabled"], true, "{settings}");
    // `--mapped-only` is sent, as the only scope there is: `all: false`
    // (decision 2026-10-04 §10.1). Seen at a stand-in that changes
    // nothing of what the node answers.
    let same = Answers::in_the_place_of(&laptop, |_, _| {});
    let said = laptop
        .at_terminal_through(&same.data_dir, &["sync", "claude", "--mapped-only"])
        .done();
    assert!(
        said.contains("Only mapped folders sync. There is no other scope."),
        "{said}"
    );
    let sent: Vec<Value> = same
        .asked()
        .iter()
        .filter(|(path, _)| path == "/api/v1/sync/claude")
        .filter_map(|(_, body)| serde_json::from_slice(body).ok())
        .collect();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(
        (&sent[0]["enabled"], &sent[0]["all"]),
        (&json!(true), &json!(false))
    );

    // A node of another version is one of the things that a status
    // holds, where something is mapped and a cycle has reported: only
    // the command knows of it, and so the level is the command's
    // (decision 2026-10-04 §10.1). Beside the node as it is, it is not.
    let notes = home.join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    laptop.cli(&["sync", "map", notes.to_str().unwrap(), "notes"]);
    let status_through = |of: &Answers| -> Value {
        let said = laptop
            .at_terminal_through(&of.data_dir, &["status", "--json"])
            .done();
        let from = said.find('{').unwrap_or_else(|| panic!("{said}"));
        serde_json::from_str(&said[from..]).unwrap_or_else(|e| panic!("{e}: {said}"))
    };
    let whats = |status: &Value| -> Vec<String> {
        let all = status["holds"].as_array().into_iter().flatten();
        all.filter_map(|holds| holds["what"].as_str().map(str::to_string))
            .collect()
    };
    wait_for("a cycle has reported the folder", &[&laptop], 60, || {
        (status_through(&same)["sync"]["folders"] == 1).then_some(())
    });
    assert_eq!(whats(&status_through(&same)), ["no_phrase"]);
    // A status asks the node what it holds of its person, and asks for
    // no count of what the device has sent to no relay: the node works
    // that out only where a request asks for it (decision 2026-10-04
    // §16).
    let looks_asked = |of: &Answers, from: usize| -> Vec<Value> {
        let asked = of.asked();
        let looks = asked[from..]
            .iter()
            .filter(|(path, _)| path == "/api/v1/devices/list");
        looks
            .filter_map(|(_, body)| serde_json::from_slice(body).ok())
            .collect()
    };
    let by_a_status = looks_asked(&same, 0);
    assert!(!by_a_status.is_empty(), "a status asks for the look");
    for sent in &by_a_status {
        assert!(sent.get("sent_to_no_relay").is_none(), "{by_a_status:?}");
    }
    let beside_another = status_through(&another);
    assert_eq!(whats(&beside_another), ["no_phrase", "other_version"]);
    assert_eq!(beside_another["level"], "red", "{beside_another}");
    assert_eq!(beside_another["node_version"], "0.0.0-another");
    laptop.cli(&["sync", "unmap", "notes"]);

    // A look that says nothing of where the device stands: refused, by
    // a command that only shows as by one that acts.
    let no_state = Answers::in_the_place_of(&laptop, |path, answer| {
        if path == "/api/v1/devices/list"
            && let Some(look) = answer.as_object_mut()
        {
            look.remove("state");
        }
    });
    //
    // **Each command that has the device begin again asks the look for
    // how much the device has sent to no relay,** which it says before
    // its yes: `accept`, `phrase` and `init --new-key`. A command that
    // only shows does not ask.
    for (args, asks) in [
        (&["devices"][..], false),
        (&["accept", &other][..], true),
        (&["phrase"][..], true),
        (&["init", "--new-key"][..], true),
    ] {
        let before = no_state.asked().len();
        let said = laptop
            .at_terminal_through(&no_state.data_dir, args)
            .refused_within(soon);
        assert!(
            said.contains("does not say the state of this device"),
            "{args:?}: {said}"
        );
        // It says how the node is restarted on this system, and names no
        // command that restarts no service.
        let restart = cordelia_api::commands::restart_command(std::env::consts::OS);
        assert!(
            said.contains(&format!("Restart the node:\r\n  {restart}\r\n")),
            "{args:?}: {said}"
        );
        assert!(!said.contains("cordelia start"), "{args:?}: {said}");
        assert!(!said.contains("Type yes to go on"), "{args:?}: {said}");
        assert!(!said.contains("shown once"), "{args:?}: {said}");
        let looks = looks_asked(&no_state, before);
        assert_eq!(looks.len(), 1, "{args:?}: {looks:?}");
        assert_eq!(
            looks[0].get("sent_to_no_relay"),
            asks.then_some(&json!(true)),
            "{args:?}: {looks:?}"
        );
    }
}

/// A command that opens the node's database itself asks the data
/// directory's lock, the one a node holds for as long as it runs, before
/// it opens the database, and asks the port only where the lock tells
/// nothing (decision 2026-10-04 §10.1, rule 6).
///
/// - **Where the directory has no lock file,** as one where a node from
///   before the lock runs, or its lock could not be asked (a folder in its
///   place), the lock tells nothing, and the node on the directory's
///   socket is asked: a node of another version there
///   (here a stand-in that says it is) refuses `cordelia stats`, `cordelia
///   channels` and `cordelia init --force`, and the database stays at
///   alpha.19's schema, byte for byte.
/// - **Where the lock file is there and no node holds it,** a node on
///   another data directory never refuses them, whatever it answers at
///   the port: none of them asks the node anything. Each leaves the step to
///   the node, which keeps a copy (decision 2026-12-24 (a copy before a
///   step), rule 1). `stats` and `channels` say how it is started, and `init
///   --force` does the rest of its work.
/// - **Where the lock is held** (here by the test, in the place of a node
///   of another version, over a database as alpha.19 left it), `cordelia init --force` opens nothing and names the command
///   that stops the node; `stats` and `channels` open nothing at a
///   schema that is not theirs, and name what to run instead; `cordelia
///   status` says that the database was not read. Nothing is stepped:
///   the database is as it was, byte for byte.
/// - **Beside a node that runs on the data directory,** `cordelia init
///   --force` refuses, and writes nothing; `stats`
///   and `channels` read the node's database, for reading only.
#[test]
fn a_command_that_opens_the_database_asks_the_data_directorys_lock() {
    use cordelia_storage::schema::{ALPHA_19_VERSION, SCHEMA_VERSION};
    let mut laptop = node("laptop", "personal", None);
    laptop.start();
    wait_for("the laptop is up", &[&laptop], 30, || healthy(&laptop));
    let another = Answers::in_the_place_of(&laptop, |path, answer| {
        if path == "/api/v1/status" {
            answer["version"] = "0.0.0-another".into();
        }
    });

    // A data directory as alpha.19 left one (decision 2026-11-10 (older
    // kind), rule 10).
    let beside = laptop.dir.path().join("beside");
    let as_alpha_19_left_it = || {
        let _ = std::fs::remove_dir_all(&beside);
        std::fs::create_dir(&beside).unwrap();
        let key = "identity.key";
        std::fs::copy(laptop.data_dir().join(key), beside.join(key)).unwrap();
        // The node of another version answers on the directory's socket.
        let socket = cordelia_node::api_socket::API_SOCKET;
        std::os::unix::fs::symlink(another.data_dir.join(socket), beside.join(socket)).unwrap();
        let db = rusqlite::Connection::open(beside.join("cordelia.db")).unwrap();
        cordelia_storage::schema::init_db_as_alpha_19(&db).unwrap();
        drop(db);
    };
    let database = beside.join("cordelia.db");
    let schema_version = || -> u32 {
        let db = rusqlite::Connection::open_with_flags(
            &database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        db.pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap()
    };
    const { assert!(ALPHA_19_VERSION < SCHEMA_VERSION) };
    let directory = beside.to_str().unwrap();
    let through = [("CORDELIA_DATA_DIR", directory)];

    let opens: [&[&str]; 4] = [
        &["stats"],
        &["stats", "--json"],
        &["channels"],
        &["init", "--force"],
    ];
    let note = "The running node is version 0.0.0-another and this command is version";
    // The directory has no lock file, as where a node could take no lock:
    // the lock tells nothing, so the node is asked, and the
    // node of another version that answers there refuses each command.
    // Nothing is opened, and nothing is stepped.
    as_alpha_19_left_it();
    let as_it_was = std::fs::read(&database).unwrap();
    for args in opens {
        let before = another.asked().len();
        let out = laptop.command_given(&through, args);
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success(), "{args:?}: {said}");
        assert!(said.contains(note), "{args:?}: {said}");
        assert!(
            said.contains(
                "It does not do that while a node of another version runs. Nothing was \
                           opened."
            ),
            "{args:?}: {said}"
        );
        assert!(
            another.asked().len() > before,
            "{args:?} did not ask the node"
        );
        assert_eq!(schema_version(), ALPHA_19_VERSION, "{args:?}");
        assert_eq!(std::fs::read(&database).unwrap(), as_it_was, "{args:?}");
    }
    assert!(!beside.join("node.lock").exists());
    // `cordelia status -v` says the note, and reads nothing of the
    // database: no size.
    let out = laptop.command_given(&through, &["status", "-v"]);
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{said}");
    assert!(said.contains("Storage:\n  Not read:  "), "{said}");
    assert!(said.contains(note), "{said}");
    assert!(!said.contains("DB size:"), "{said}");
    assert_eq!(std::fs::read(&database).unwrap(), as_it_was);

    // A folder stands in the place of the lock's file, as on a volume
    // where a node runs without the lock: the lock could not be asked, so
    // the port is asked too, and the node of another version refuses
    // each command. Nothing is stepped.
    std::fs::create_dir(beside.join("node.lock")).unwrap();
    for args in opens {
        let out = laptop.command_given(&through, args);
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success(), "{args:?}: {said}");
        assert!(said.contains(note), "{args:?}: {said}");
        assert_eq!(schema_version(), ALPHA_19_VERSION, "{args:?}");
        assert_eq!(std::fs::read(&database).unwrap(), as_it_was, "{args:?}");
    }

    // The directory has its lock file, and no node holds it: the node at
    // the port runs on another data directory, and refuses nothing. Each
    // command asks it nothing, and leaves the step to the node: the database
    // is as it was, and there is no copy of it.
    for args in opens {
        as_alpha_19_left_it();
        std::fs::File::create(beside.join("node.lock")).unwrap();
        assert_eq!(schema_version(), ALPHA_19_VERSION);
        let as_it_was = std::fs::read(&database).unwrap();
        let before = another.asked().len();
        let out = laptop.command_given(&through, args);
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        let init = args[0] == "init";
        assert_eq!(out.status.success(), init, "{args:?}: {said}");
        let left = "is still as an earlier version of Cordelia left it. The node changes it";
        assert_eq!(said.contains(left), !init, "{args:?}: {said}");
        assert!(!said.contains("0.0.0-another"), "{args:?}: {said}");
        assert_eq!(another.asked().len(), before, "{args:?} asked the node");
        assert_eq!(schema_version(), ALPHA_19_VERSION, "{args:?}");
        assert_eq!(std::fs::read(&database).unwrap(), as_it_was, "{args:?}");
        assert_eq!(cordelia_storage::before_step::copy(&database), None);
    }

    // The lock on the data directory is held, as a node holds it.
    as_alpha_19_left_it();
    let as_it_was = std::fs::read(&database).unwrap();
    let key = std::fs::read(beside.join("identity.key")).unwrap();
    let lock = std::fs::File::create(beside.join("node.lock")).unwrap();
    lock.try_lock().unwrap();
    let os = std::env::consts::OS;
    let stop = cordelia_api::commands::stop_command(os);
    let restart = cordelia_api::commands::restart_command(os);
    let refusals: [(&[&str], String); 4] = [
        (
            &["init", "--force"],
            format!(
                "a node runs on the data directory {directory}, and this command opens the \
                 node's database itself. Nothing was opened, and nothing was changed. Stop the \
                 node first, then run this command again. Where the node runs as the service \
                 that the install script set up, this command stops it:\n  {stop}"
            ),
        ),
        (
            &["stats"],
            format!("a node of another version runs on the data directory {directory}"),
        ),
        (
            &["stats", "--json"],
            "It does not do that while a node of another version runs. Nothing was opened.".into(),
        ),
        (
            &["channels"],
            format!(
                "Or restart the node, so that it runs the version of this command:\n  {restart}"
            ),
        ),
    ];
    for (args, says) in &refusals {
        let out = laptop.command_given(&through, args);
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success(), "{args:?}: {said}");
        assert!(said.contains(says.as_str()), "{args:?}: {said}");
        assert_eq!(schema_version(), ALPHA_19_VERSION, "{args:?}");
        assert_eq!(std::fs::read(&database).unwrap(), as_it_was, "{args:?}");
    }
    assert_eq!(std::fs::read(beside.join("identity.key")).unwrap(), key);
    // `cordelia status -v` still answers, and reads nothing of the
    // database: no size.
    let out = laptop.command_given(&through, &["status", "-v"]);
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{said}");
    assert!(
        said.contains(&format!(
            "Storage:\n  Not read:  a node of another version runs on the data directory \
             {directory}"
        )),
        "{said}"
    );
    assert!(!said.contains("DB size:"), "{said}");
    assert_eq!(std::fs::read(&database).unwrap(), as_it_was);
    // Let go of, the lock holds nothing back, once the step is taken.
    drop(lock);
    drop(cordelia_storage::db::open(&database).unwrap());
    let out = laptop.command_given(&through, &["stats"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(schema_version(), SCHEMA_VERSION);

    // Beside the laptop's own node, on its own data directory.
    let key = std::fs::read(laptop.data_dir().join("identity.key")).unwrap();
    let refused = laptop.refused(&["init", "--force"]);
    assert!(
        refused.contains(&format!(
            "a node runs on the data directory {}",
            laptop.data_dir().display()
        )),
        "{refused}"
    );
    assert!(
        refused.contains("Nothing was opened, and nothing was changed."),
        "{refused}"
    );
    assert_eq!(
        std::fs::read(laptop.data_dir().join("identity.key")).unwrap(),
        key
    );
    let stats = laptop.cli(&["stats"]);
    assert!(stats.contains("Names:            0\n"), "{stats}");
    let channels = laptop.cli(&["channels"]);
    assert!(channels.starts_with("No names yet."), "{channels}");
}

// ── A change made while a pass is in flight ──────────────────────────

/// A node's database, opened for reading while the node runs.
fn store_of(node: &Node) -> rusqlite::Connection {
    let db = rusqlite::Connection::open_with_flags(
        node.data_dir().join("cordelia.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    db
}

/// A command that changes the change entry which a device keeps is run
/// while the node's passes are in flight, one after another without a
/// gap. Nothing that a pass asked under the entry before is written down
/// after the change: when it is over, the device keeps nothing of a relay
/// for a channel that it holds no more, every device has applied the last
/// change, and none is in a fork.
#[test]
fn changes_made_while_passes_are_in_flight_leave_nothing_of_a_channel_left() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let all = [&relay, &laptop, &desktop];
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");

    // Whole passes on the laptop, back to back: each asking for a
    // change to be prepared has the node make one, and waits for it.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let passes = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let data_dir = laptop.data_dir();
    let asking = {
        let (stop, passes) = (stop.clone(), passes.clone());
        std::thread::spawn(move || {
            use std::sync::atomic::Ordering;
            while !stop.load(Ordering::SeqCst) {
                let asked = cordelia_node::api_socket::ask(
                    &data_dir,
                    "POST",
                    "/api/v1/change/prepare",
                    Some(&json!({ "settle": false })),
                    None,
                );
                if asked.is_ok_and(|answer| answer.is_success()) {
                    passes.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
        })
    };

    // Three changes, one after another, each made while that goes on.
    renews(&laptop, &["stays"], &words).done();
    for number in [3, 4] {
        let mut at = renews(&laptop, &[], &words);
        at.says(&format!("The change is made (change {number})."));
        at.done();
    }
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    asking.join().unwrap();
    assert!(
        passes.load(std::sync::atomic::Ordering::SeqCst) >= 10,
        "passes were in flight all the while"
    );

    // Every device has applied the last change, and none is in a fork.
    applies(&desktop, 4, &all);
    for device in [&laptop, &desktop] {
        let seen = look(device);
        assert_eq!(
            (text(&seen, "state"), &seen["change"]),
            ("applied", &json!(4))
        );
        wait_for("the relay holds the last change", &all, 60, || {
            relay_holds_latest(device)
        });
        // A pass shows the change first, and reads the channels after that.
        let db = store_of(device);
        wait_for("a place at the relay is kept", &all, 60, || {
            let kept: i64 = db
                .query_row("SELECT COUNT(*) FROM at_relays", [], |row| row.get(0))
                .unwrap();
            (kept >= 1).then_some(())
        });
    }
    // Nothing is kept of a relay for a channel that the device holds no
    // more: no pass wrote down, after a change, what it had asked before
    // it. The names of secrets are a channel that each device holds, and
    // here nobody has one: it can have a place there, and has no entry.
    for device in [&laptop, &desktop] {
        let db = store_of(device);
        let secrets = cordelia_core::protocol::SECRETS_CHANNEL_NAME;
        let secrets = cordelia_api::names::channel_held(&db, secrets).unwrap();
        let secrets = secrets.expect("it follows a phrase");
        for table in ["at_relays", "at_relays_refused"] {
            let left: i64 = db
                .query_row(
                    &format!(
                        "SELECT COUNT(*) FROM {table}
                         WHERE channel NOT IN (SELECT channel_id FROM entries)
                         AND channel != ?1"
                    ),
                    [secrets.as_slice()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(left, 0, "{}: {table}", device.name);
        }
    }
    // And the relay took no breach of its limits from either.
    let log = std::fs::read_to_string(relay.log()).unwrap();
    assert!(!log.contains("breach"), "the relay counted a breach");
}

/// What another device wrote as a name and is none is never printed
/// (decision 2026-10-04 §16): not at the prompt of a removal, just before
/// the yes and the phrase, and not by `cordelia devices` or `cordelia
/// status`, with `--json` or without. It is counted, and said as a number.
///
/// The laptop's words are written here as only a device that does not run
/// this code would write them: under its own key, in the personal channel,
/// with an escape sequence, a new line, a great length, and another
/// spelling.
#[test]
fn a_word_that_is_no_name_is_printed_by_no_command() {
    use cordelia_crypto::entry::{Entry, Inside, Value as Held};
    let relay = relay_started();
    let desktop = device_started("desktop", &relay);
    let laptop = device_started("laptop", &relay);
    let all = [&relay, &desktop, &laptop];
    let words = pair(&desktop, &laptop, "laptop", &all).unwrap();

    // The laptop's words, in the desktop's own store, as if the desktop
    // had been given them.
    let no_names = [
        "\x1b[2J\x1b[31mNOT-A-NAME-escape".to_string(),
        "NOT-A-NAME-two\nlines".to_string(),
        format!("NOT-A-NAME-long-{}", "x".repeat(50_000)),
        "NOT-A-NAME-In-Capitals".to_string(),
        "not-a-name-NOT-A-NAME.git".to_string(),
    ];
    {
        let store = rusqlite::Connection::open(desktop.data_dir().join("cordelia.db")).unwrap();
        store
            .busy_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        let secret: [u8; 32] = store
            .query_row(
                "SELECT secret FROM person_secrets WHERE left_at IS NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let personal = cordelia_crypto::derive::personal_secret(&secret).unwrap();
        let by = cordelia_crypto::identity::NodeIdentity::from_file(
            &laptop.data_dir().join("identity.key"),
        )
        .unwrap();
        for no_name in &no_names {
            let inside = Inside {
                name: format!("{}{no_name}", cordelia_core::protocol::PERSONAL_NAME_PREFIX),
                value: Held::Text(String::new()),
                chain: Some(Vec::new()),
            };
            let word = Entry::seal(&personal, &by, 1, &inside)
                .unwrap()
                .check()
                .unwrap();
            cordelia_storage::entries::store(&store, &word, 1_790_000_000).unwrap();
        }
    }
    let counted = format!(
        "{} names that cannot be shown are listed by a device",
        no_names.len()
    );
    let shows_none = |said: &str| {
        assert!(!said.to_uppercase().contains("NOT-A-NAME"), "{said}");
        assert!(!said.contains('\x1b'), "{said:?}");
        assert!(said.len() < 20_000, "{}", said.len());
    };

    let devices = desktop.cli(&["devices"]);
    assert!(devices.contains(&counted), "{devices}");
    shows_none(&devices);
    let status = desktop.cli(&["status"]);
    assert!(status.contains(&counted), "{status}");
    shows_none(&status);
    let as_json = desktop.cli(&["status", "--json"]);
    shows_none(&as_json);
    let seen: Value = serde_json::from_str(&as_json).unwrap();
    assert_eq!(seen["person"]["names_not_shown"], no_names.len(), "{seen}");

    // The prompt of a removal: the number, and nothing of what they hold.
    let mut at = desktop.at_terminal(&["remove-device", &key_of(&laptop)]);
    at.says("Make this change?").says("Type yes to go on");
    let said = at.said.clone();
    assert!(
        said.contains(&format!(
            "{} names that cannot be shown stay behind too",
            no_names.len()
        )),
        "{said}"
    );
    assert!(!said.to_uppercase().contains("NOT-A-NAME"), "{said}");
    assert!(said.len() < 20_000, "{}", said.len());
    at.types("no");
    let said = at.done();
    assert!(!said.to_uppercase().contains("NOT-A-NAME"), "{said}");
    let _ = words;
}

// ── What is said of a device that has not been heard from ────────────

/// "Not heard from yet" is said only for five minutes from a time that
/// this device's own clock gave (decision 2026-10-04 §8): when it took a
/// typed key, or when it added the device. Here the laptop made the
/// phrase, and took no key; the desktop was added from it, and then added
/// a tablet, which never accepts. On the laptop the tablet's record holds
/// the desktop's time, written by the desktop's clock: it holds nothing
/// back, and the tablet's line gives the advice at once. On the desktop,
/// which added the tablet a moment ago, it is "not heard from yet".
#[test]
fn not_heard_from_yet_runs_only_from_a_time_of_this_devices_own() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let tablet = node("tablet", "personal", None);
    let all = [&relay, &laptop, &desktop];
    pair(&laptop, &desktop, "desktop", &all);

    // The tablet never starts: the desktop holds its ML-KEM key as if it
    // had read it at the relay.
    let tablet_key = key_of(&tablet);
    let tablet_identity =
        cordelia_crypto::identity::NodeIdentity::from_file(&tablet.data_dir().join("identity.key"))
            .unwrap();
    knows_the_kem_key_of(&desktop, &tablet_identity);
    let mut at = desktop.at_terminal(&["add-device", &tablet_key, "--name", "tablet"]);
    at.says("Type yes to go on").types("yes");
    at.done();
    wait_for("the laptop holds the tablet's record", &all, 90, || {
        let added = person_of(&laptop)["added"].as_array()?.clone();
        added
            .iter()
            .any(|device| device["label"] == "tablet")
            .then_some(())
    });

    let line_of = |device: &Node| -> String {
        let said = device.cli(&["devices"]);
        let line = said
            .lines()
            .find(|line| line.contains("\"tablet\", added from"));
        line.unwrap_or_else(|| panic!("no line for the tablet:\n{said}"))
            .to_string()
    };
    let on_the_laptop = line_of(&laptop);
    assert!(
        on_the_laptop.contains("yet, as far as this device knows. To send it the change, add it"),
        "{on_the_laptop}"
    );
    assert!(
        !on_the_laptop.contains("not heard from yet"),
        "{on_the_laptop}"
    );
    let on_the_desktop = line_of(&desktop);
    assert!(
        on_the_desktop.ends_with(": not heard from yet"),
        "{on_the_desktop}"
    );
}

// ── The wait after a change, and its three ends ──────────────────────

/// How long a wait after a change is given to end where a relay is out of
/// reach: its five minutes, the time of an attempt, and room for a slow
/// machine (decision 2026-10-19 §1).
const OUT_OF_REACH_WAITED: std::time::Duration = std::time::Duration::from_secs(600);

/// A laptop set up with `relays`, by name and key, started and reaching
/// `relay`, with a phrase made: the laptop, and the phrase's words.
fn phrase_made_at(relay: &Node, relays: &[(String, Option<String>)]) -> (Node, String) {
    let mut laptop = node_with_relays("laptop", "personal", relays);
    laptop.start();
    let all = [relay, &laptop];
    wait_for("device healthy", &all, 30, || healthy(&laptop));
    wait_for("device reaches its relay", &all, 60, || {
        has_hot_peer(&laptop)
    });
    let words = makes_a_phrase(&laptop, "laptop");
    (laptop, words)
}

/// Whether `cordelia status` at `node` is amber, and says `says` among
/// what holds (decision 2026-10-19, rule 11).
fn amber_with(node: &Node, says: &str) -> Option<()> {
    let status: Value = serde_json::from_str(&node.cli(&["status", "--json"])).ok()?;
    let holds = status["holds"].as_array()?;
    let said = holds.iter().any(|holds| holds["says"] == says);
    (status["level"] == "amber" && said).then_some(())
}

/// What no line of a wait that ends without success says: that the
/// machine may be closed, at end 1 or at end 2.
fn says_not_that_it_may_be_closed(said: &str) {
    assert!(
        !said.contains("has sent all that it has to send. You can close this machine"),
        "{said}"
    );
    assert!(!said.contains("You can close this machine."), "{said}");
}

/// A change ends not done where a relay that lacks it cannot be reached
/// (decision 2026-10-19 §4, rule 8, end 3). The laptop is set up with a
/// relay that answers and with one whose name does not resolve, and
/// renews. Within the five minutes the command goes on, and says that
/// the second does not have the change yet. After them it says S2, S8, S9
/// and S10, and ends with status 3. It never says that the machine may be
/// closed.
#[test]
#[ignore = "it waits out a relay's five minutes out of reach: about six minutes"]
fn a_change_ends_not_done_where_a_relay_that_lacks_it_cannot_be_reached() {
    use std::time::{Duration, Instant};
    let relay = relay_started();
    let reached = format!("127.0.0.1:{}", relay.p2p);
    let (laptop, words) = phrase_made_at(
        &relay,
        &[(reached.clone(), None), (NO_SUCH_NAME.to_string(), None)],
    );
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 2).");
    let made = Instant::now();
    at.says(&format!("{reached} has the change"));
    let (status, said) = at.ends_with_status_within(OUT_OF_REACH_WAITED);
    // Said as the wait goes on, before or after that line: the first look
    // after the change may still be of the entry before it, and then
    // neither relay is said to hold the change. So it is looked for in
    // all that was said, once the command has ended.
    assert!(
        said.contains(&format!(
            "keep this machine on, because {NO_SUCH_NAME} does not have the change yet"
        )),
        "{said}"
    );
    assert!(
        made.elapsed() >= Duration::from_secs(290),
        "it ended after {:?}:\n{said}",
        made.elapsed()
    );
    assert_eq!(status, Some(3), "{said}");
    // Each says that it cannot be reached from here, and since what
    // (decision 2026-10-24, rules 6 and 7): it has never answered, so
    // since this device applied the change.
    for line in [
        format!(
            "keep this machine on, because {NO_SUCH_NAME} cannot be reached from here. It \
             possibly does not have the change yet. It has not answered since this device took \
             in the latest change at "
        ),
        format!(
            "  {NO_SUCH_NAME} cannot be reached from here. It possibly does not have the change. \
             It has not answered since this device took in the latest change at "
        ),
        format!(
            "A device of yours that reaches only {NO_SUCH_NAME} possibly does not know of \
                 the change."
        ),
        "It looks its name up every 30 seconds.".to_string(),
        format!(
            "The change is not known to be at {NO_SUCH_NAME}. This command ends here, with \
             status 3. It does not say that you can close this machine."
        ),
    ] {
        assert!(said.contains(&line), "{line}\n{said}");
    }
    says_not_that_it_may_be_closed(&said);
    // The status line says so, with sync off and nothing mapped (rule
    // 11), and that the relay is out of reach (decision 2026-10-24, rule
    // 7): the command ends at five minutes, and the line once they are
    // over, at the node's next pass. `cordelia devices` says D4.
    let says = "memory: a relay is out of reach and may not have the latest change to your devices";
    wait_for("the status line is amber", &[&relay, &laptop], 30, || {
        amber_with(&laptop, says)
    });
    let status: Value = serde_json::from_str(&laptop.cli(&["status", "--json"])).unwrap();
    assert_eq!(status["summary"], says, "{status}");
    let devices = laptop.cli(&["devices"]);
    assert!(
        devices.contains(&format!(
            "  {NO_SUCH_NAME}: cannot be reached from here. It possibly does not have the latest \
             change to your devices. It has not answered since this device took in the latest \
             change at "
        )),
        "{devices}"
    );
}

/// The case that was seen (decision 2026-10-19 §1, rule 11): a removal
/// made on alpha.12 that one relay never got, then the upgrade. The
/// laptop removes the desktop with one relay, and its database is then
/// put in alpha.12's form: nothing is kept of what each relay is known to
/// hold. It is set up with a second relay, whose name does not resolve,
/// and started on this version. The kept statement is not statement 1, so
/// nothing is marked: the relay that answers holds the change once it
/// answers, and the other lacks it. Five minutes on, the status line is
/// amber with a relay not known to hold the latest change, with sync off
/// and nothing mapped, however old the removal: its seven days run from
/// this version's first start.
#[test]
#[ignore = "it waits out a relay's five minutes: about six minutes"]
fn a_removal_made_on_alpha_12_leaves_a_relay_that_never_answers_lacking_after_the_upgrade() {
    let relay = relay_started();
    let mut laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    let mut at = removes(&laptop, &key_of(&desktop), &[], &words);
    at.says("The change is made (change 2).");
    drop(at);
    let all = [&relay, &laptop, &desktop];
    wait_for("the relay holds the removal", &all, 60, || {
        let seen = look(&laptop);
        (seen["change"] == 2 && seen["relays"][0]["reach"]["holds"] == "holds").then_some(())
    });

    laptop.stop();
    let db = rusqlite::Connection::open(laptop.data_dir().join("cordelia.db")).unwrap();
    let gone = db
        .execute(
            "DELETE FROM node_meta WHERE key = 'person.relays_known'",
            [],
        )
        .unwrap();
    assert_eq!(gone, 1, "what is known of the relays was kept");
    drop(db);
    laptop.add_relay(NO_SUCH_NAME, None);
    laptop.start();
    let all = [&relay, &laptop];
    wait_for("the laptop is healthy", &all, 30, || healthy(&laptop));
    wait_for("the relay that answers holds the change", &all, 60, || {
        (look(&laptop)["relays"][0]["reach"]["holds"] == "holds").then_some(())
    });
    let seen = look(&laptop);
    assert_eq!(seen["relays"][1]["reach"]["holds"], "lacks", "{seen}");
    // It never answers, and so is out of reach by then too: the line says
    // so (decision 2026-10-24, rule 7).
    let says = "memory: a relay is out of reach and may not have the latest change to your devices";
    // Not before five minutes, in either form of the line.
    for early in [
        says,
        "memory: a relay may not have the latest change to your devices",
    ] {
        assert!(
            amber_with(&laptop, early).is_none(),
            "amber before five minutes: {early}"
        );
    }
    wait_for("the status line is amber", &all, 360, || {
        amber_with(&laptop, says)
    });
    let status: Value = serde_json::from_str(&laptop.cli(&["status", "--json"])).unwrap();
    assert_eq!(status["summary"], says, "{status}");
}

/// A change ends not done where the relay that it reaches refuses it
/// (decision 2026-10-19 §4, rule 8, end 3). Relay A may hold no new
/// channel: the laptop never showed it a change entry that it took, so
/// the change is a new channel there, refused for room. Relay B's name
/// does not resolve. After five minutes the command says S8 for both, S9
/// and S10, and ends with status 3, though what was carried waits at A.
#[test]
#[ignore = "it waits out a relay's five minutes of refusals: about six minutes"]
fn a_change_ends_not_done_where_the_relay_it_reaches_refuses_it() {
    use std::time::{Duration, Instant};
    let mut relay = node("relay", "relay", None);
    relay.max_storage_bytes(1);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let reached = format!("127.0.0.1:{}", relay.p2p);
    let (laptop, words) = phrase_made_at(
        &relay,
        &[(reached.clone(), None), (NO_SUCH_NAME.to_string(), None)],
    );
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 2).");
    let made = Instant::now();
    let (status, said) = at.ends_with_status_within(OUT_OF_REACH_WAITED);
    assert!(
        made.elapsed() >= Duration::from_secs(290),
        "it ended after {:?}:\n{said}",
        made.elapsed()
    );
    assert_eq!(status, Some(3), "{said}");
    for line in [
        format!("  {reached} is reached, but has not stored the change. It had no room for it at"),
        "(it is full).".to_string(),
        format!(
            "  {NO_SUCH_NAME} cannot be reached from here. It possibly does not have the change. \
             It has not answered since"
        ),
        format!(
            "{reached} refuses the change. A device that reaches it hears of it only once it \
             stores it, or from another relay."
        ),
        format!(
            "The change is not known to be at {reached} and {NO_SUCH_NAME}. This command ends \
             here, with status 3."
        ),
    ] {
        assert!(said.contains(&line), "{line}\n{said}");
    }
    says_not_that_it_may_be_closed(&said);
}

/// A change ends not done where the other relay has the wrong key at the
/// same address (decision 2026-10-19 §1; §4, rule 8). The laptop is set up
/// with the test's one relay under two names, one with another key: that
/// one is never dialled while the other is connected, and each tick that
/// passes it over is a failed attempt. The command ends at end 3, with
/// S9's words for a relay that cannot be dialled.
#[test]
#[ignore = "it waits out a relay's five minutes out of reach: about six minutes"]
fn a_change_ends_not_done_where_the_other_relay_has_the_wrong_key_at_the_same_address() {
    let relay = relay_started();
    let another = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
    let another = cordelia_crypto::bech32::encode_public_key(&another.public_key()).unwrap();
    let right = format!("127.0.0.1:{}", relay.p2p);
    let wrong = format!("localhost:{}", relay.p2p);
    let (laptop, words) = phrase_made_at(
        &relay,
        &[
            (right.clone(), Some(key_of(&relay))),
            (wrong.clone(), Some(another)),
        ],
    );
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 2).");
    let (status, said) = at.ends_with_status_within(OUT_OF_REACH_WAITED);
    assert_eq!(status, Some(3), "{said}");
    for line in [
        format!(
            "  {wrong} cannot be reached from here. It possibly does not have the change. It has \
             not answered since"
        ),
        format!("It cannot dial {wrong} while another relay answers at its address."),
        format!("The change is not known to be at {wrong}."),
    ] {
        assert!(said.contains(&line), "{line}\n{said}");
    }
    says_not_that_it_may_be_closed(&said);
}

/// A relay that comes back within five minutes does not end the wait
/// (decision 2026-10-19 §1, §4, rule 8). Relay B is stopped at the
/// change, and started again two minutes later: it takes the change, the
/// laptop writes that it has sent what it carried, and the command ends at
/// end 1, with status 0.
#[test]
#[ignore = "it waits two minutes for a relay to come back"]
fn a_relay_that_comes_back_within_five_minutes_does_not_end_the_wait() {
    use std::time::Duration;
    let a = relay_started();
    let mut b = relay_started();
    let (laptop, words) = phrase_made_at(
        &a,
        &[
            (format!("127.0.0.1:{}", a.p2p), None),
            (format!("127.0.0.1:{}", b.p2p), None),
        ],
    );
    wait_for(
        "both relays hold the first change",
        &[&a, &b, &laptop],
        60,
        || relay_holds_latest(&laptop),
    );
    b.stop();
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 2).");
    let said = at.hears_for(Duration::from_secs(120)).to_string();
    assert!(!said.contains("This command ends here"), "{said}");
    says_not_that_it_may_be_closed(&said);
    b.start();
    let (status, said) = at.ends_with_status_within(OUT_OF_REACH_WAITED);
    assert_eq!(status, Some(0), "{said}");
    assert!(
        said.contains("has sent all that it has to send. You can close this machine"),
        "{said}"
    );
    assert!(!said.contains("This command ends here"), "{said}");
}

/// A relay that holds the change and cannot be reached ends the wait at
/// end 2 (decision 2026-10-19 §4, rule 8), on the path where the laptop
/// wrote `sent`. Relays A and B take the change and all that was carried,
/// and the command that made it ends at end 1. Then B is stopped, and the
/// wait after that change is run again: after five minutes it says S6 (B
/// holds all that this device carried) and S7, and ends with status 0.
/// The laptop's node is then started again: `cordelia devices` says D5 of
/// B, from what is kept across the start.
#[test]
#[ignore = "it waits out a relay's five minutes out of reach twice: about twelve minutes"]
fn a_relay_that_holds_the_change_and_cannot_be_reached_ends_at_end_two() {
    use std::time::Duration;
    let a = relay_started();
    let mut b = relay_started();
    let (name_a, name_b) = (
        format!("127.0.0.1:{}", a.p2p),
        format!("127.0.0.1:{}", b.p2p),
    );
    // Each is given its key: a relay given none holds the change only
    // while the device is connected to it (decision 2026-10-19 §1).
    let (laptop, words) = phrase_made_at(
        &a,
        &[
            (name_a.clone(), Some(key_of(&a))),
            (name_b.clone(), Some(key_of(&b))),
        ],
    );
    let said = renews(&laptop, &[], &words).done();
    assert!(
        said.contains("has sent all that it has to send. You can close this machine"),
        "{said}"
    );
    b.stop();
    wait_for("the laptop sees that B is gone", &[&a, &laptop], 90, || {
        (look(&laptop)["relays"][1]["reach"]["reached"] == false).then_some(())
    });
    let at = laptop.at_terminal(&["change-made", "2"]);
    let (status, said) = at.ends_with_status_within(OUT_OF_REACH_WAITED + Duration::from_secs(300));
    assert_eq!(status, Some(0), "{said}");
    for line in [
        format!(
            "  {name_b} has the change and all that this device copied over, but cannot be \
             reached from here. It has not been reached since"
        ),
        "Every relay has the change. You can close this machine.".to_string(),
        format!("All that this device copied over is at {name_a} and {name_b}."),
        format!("What this device writes from now on waits for {name_b}."),
    ] {
        assert!(said.contains(&line), "{line}\n{said}");
    }
    assert!(!said.contains("This command ends here"), "{said}");
    // The laptop's node starts again: what is known of B is kept across
    // the start, and once B is out of reach again `cordelia devices` says
    // D5 of it (decision 2026-10-19, rule 12).
    let mut laptop = laptop;
    laptop.stop();
    laptop.start();
    wait_for("the laptop's node is back", &[&a, &laptop], 30, || {
        healthy(&laptop)
    });
    let d5 = format!(
        "  {name_b}: cannot be reached from here, and has the latest change to your devices (as it \
         said at "
    );
    wait_for("D5 is said of B", &[&a, &laptop], 420, || {
        let devices = laptop.cli(&["devices"]);
        let line = devices.lines().find(|line| line.starts_with(&d5))?;
        line.contains("). It has not answered since this device started at ")
            .then_some(())
    });
}

/// **A device added since the last change is asked to list itself**
/// (decision 2026-10-24, rule 1). The laptop makes change 2, and adds the
/// desktop after it. The desktop's `cordelia renew` says what a change is,
/// its last change and who made it, who added it, and the change that the
/// command makes; it asks for `list`. Another word stops it with nothing
/// changed, and `stays` is such a word; `list` goes on, to the change
/// that the phrase will sign, numbered as the question said.
#[test]
fn a_device_added_since_the_last_change_is_asked_to_list_itself() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let all = [&relay, &laptop, &desktop];
    let words = makes_a_phrase(&laptop, "laptop");
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 2).");
    drop(at);
    adds(&laptop, &desktop, "desktop");
    has_applied(&desktop, 2, &all);

    let mut at = desktop.at_terminal(&["renew"]);
    at.says("A change is the list of your devices that your recovery phrase signs.")
        .says("Your last change (change 2, made on ")
        .says("laptop")
        .says("was signed before this machine was added. So it does not list this machine.")
        .says("laptop")
        .says("added this machine at ")
        .says("This command makes change 3. The machine that makes a change is always in it, ")
        .says(
            "Type list to list this machine and go on. Anything else stops here, and nothing \
               is changed:",
        )
        .types("stays");
    let said = at.refused();
    assert!(
        said.contains("You did not type list. Nothing was changed."),
        "{said}"
    );
    assert!(!said.contains("Make this change?"), "{said}");
    assert_eq!(look(&desktop)["change"], 2);
    assert!(
        desktop
            .cli(&["devices"])
            .contains("The last change that it is on: change 2."),
    );

    let mut at = desktop.at_terminal(&["renew"]);
    at.says("This command makes change 3.")
        .says("Type list to list this machine and go on.")
        .types("list");
    at.says("The change that the recovery phrase will sign (change 3):");
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("no");
    at.done();
    assert_eq!(look(&desktop)["change"], 2);
}

/// **The wait names a relay as it is configured** (decision 2026-10-24,
/// rule 2). The laptop is set up with a relay given no key, by a name
/// that resolves to its address (`localhost:<port>`). The relay has no
/// room, so what this device has to send waits there for as long as the
/// test looks. The wait's line of what waits there names the relay by
/// that name, and never by the address it was reached at.
#[test]
fn the_wait_names_a_relay_as_configured() {
    let mut relay = node("relay", "relay", None);
    relay.max_storage_bytes(1);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let name = format!("localhost:{}", relay.p2p);
    let (laptop, words) = phrase_made_at(&relay, &[(name.clone(), None)]);
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 2).");
    at.says(&format!(" to send to {name}"));
    let said = at.said.clone();
    drop(at);
    let port = format!(":{}", relay.p2p);
    for address in [format!("127.0.0.1{port}"), format!("[::1]{port}")] {
        assert!(!said.contains(&address), "{address}: {said}");
    }
}

/// The wait that cannot be started ends with status 3 (decision
/// 2026-10-19 §4, rule 8): the program that made the change is taken away
/// before the change is made, so that it cannot be run again for the
/// wait. The command says where to look, and that the machine is to be
/// kept on, and ends with status 3: the change is made.
#[test]
fn the_wait_that_cannot_start_ends_with_3() {
    let relay = relay_started();
    let mut laptop = device_started("laptop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    let away = laptop.home().join("taken-away");
    std::fs::create_dir_all(&away).unwrap();
    let program = away.join("cordelia");
    std::fs::copy(common::BIN, &program).unwrap();
    laptop.bin = Some(program.clone());
    let mut at = renews_to_the_phrase(&laptop);
    laptop.bin = None;
    std::fs::remove_file(&program).unwrap();
    at.types(&words);
    at.says("The change is made (change 2).");
    let (status, said) = at.ends_with_status_within(std::time::Duration::from_secs(60));
    assert_eq!(status, Some(3), "{said}");
    assert!(
        said.contains("This command could not continue to say what is not done yet"),
        "{said}"
    );
    assert!(
        said.contains(
            "Keep this machine on until every relay has the change, and nothing is left to send."
        ),
        "{said}"
    );
    assert_eq!(look(&laptop)["change"], 2);
}

/// The wait after a change ends with status 3 where the device no longer
/// stands in its phrase (decision 2026-10-19 §4, rule 8): the laptop is
/// removed from the desktop, and the wait of the change it applied last
/// is run on it. It shows the change to no relay, so no end would hold:
/// the wait says why, and ends at once, never saying that the machine may
/// be closed.
#[test]
fn the_wait_ends_with_3_where_the_device_no_longer_stands_in_its_phrase() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let all = [&relay, &laptop, &desktop];
    let words = makes_a_phrase(&desktop, "desktop");
    adds(&desktop, &laptop, "laptop");
    let mut at = removes(&desktop, &key_of(&laptop), &[], &words);
    at.says("The change is made");
    drop(at);
    wait_for("the laptop learns that it was removed", &all, 120, || {
        (text(&look(&laptop), "state") == "removed").then_some(())
    });
    let change = look(&laptop)["change"]
        .as_u64()
        .expect("a change is applied");
    // At a terminal, so that a wait that would not end fails the test in
    // a minute, and does not hold it up.
    let at = laptop.at_terminal(&["change-made", &change.to_string()]);
    let (status, said) = at.ends_with_status_within(std::time::Duration::from_secs(60));
    assert_eq!(status, Some(3), "{said}");
    assert!(
        said.contains(
            "This device is no longer under its recovery phrase (this device was removed"
        ),
        "{said}"
    );
    says_not_that_it_may_be_closed(&said);
}

/// The wait after a change ends with status 3 where the device has since
/// applied another change, and on an error during the wait (decision
/// 2026-10-19 §4, rule 8): the change is made, and is not known to be at
/// every relay. The error is said on standard error, with that the change
/// is made and is not to be made again.
#[test]
fn the_wait_ends_with_3_on_an_error_and_where_another_change_was_applied() {
    let relay = relay_started();
    let mut laptop = device_started("laptop", &relay);
    makes_a_phrase(&laptop, "laptop");
    let out = laptop.command(&["change-made", "7"]);
    let said = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{said}");
    assert!(
        said.contains("This device is on another change now. Run `cordelia devices` to see it."),
        "{said}"
    );
    // A node of another version in this one's place during the wait, and
    // a look of which a relay's reach cannot be read: each ends the wait
    // as an error, with status 3, and not by waiting for ever.
    let other_version = Answers::in_the_place_of(&laptop, |path, answer| {
        if path == "/api/v1/status" {
            answer["version"] = "0.0.1-another".into();
        }
    });
    let unreadable = Answers::in_the_place_of(&laptop, |path, answer| {
        if path == "/api/v1/devices/list" {
            for relay in answer["relays"].as_array_mut().into_iter().flatten() {
                relay.as_object_mut().unwrap().remove("reach");
            }
        }
    });
    for (through, why) in [
        (&other_version, "0.0.1-another"),
        (&unreadable, "what this command cannot read"),
    ] {
        let at = laptop.at_terminal_through(&through.data_dir, &["change-made", "1"]);
        let (status, said) = at.ends_with_status_within(std::time::Duration::from_secs(60));
        assert_eq!(status, Some(3), "{said}");
        assert!(
            said.contains("The change is made (change 1). This command could not continue: "),
            "{said}"
        );
        assert!(said.contains(why), "{said}");
    }
    laptop.stop();
    let out = laptop.command(&["change-made", "1"]);
    let error = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{error}");
    assert!(
        error.contains("The change is made (change 1). This command could not continue: "),
        "{error}"
    );
    assert!(
        error.contains(
            "Do not make the change again. `cordelia devices` shows if each relay has it."
        ),
        "{error}"
    );
}
