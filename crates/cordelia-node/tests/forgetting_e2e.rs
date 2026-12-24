//! What a device says it forgot, it forgets (decision 2026-12-23
//! (forgetting)), with real processes: a node of its own, a relay of the
//! test's own, and what stands in the device's database file.

mod common;

use std::time::Duration;

use common::*;
use cordelia_storage::history::{About, Change, Replacement, Store, Whose, kept};
use rusqlite::Connection;

const DAY: i64 = 24 * 60 * 60;

/// The node's database, opened beside the node.
fn store_of(node: &Node) -> Connection {
    let db = Connection::open(node.data_dir().join("cordelia.db")).unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    db
}

/// How many records of local history `device` keeps.
fn history_of(device: &Node) -> usize {
    let store = Store::new(&device.data_dir(), 30, 1 << 24).unwrap();
    store.list().unwrap().records.len()
}

/// `device`, stopped, kept a text in local history `days` ago.
fn kept_in_history(device: &Node, days: i64) {
    let about = About {
        at: String::new(),
        agent: "lab".into(),
        folder: "/m".into(),
        file: "notes.md".into(),
        change: Change::Pulled,
        kept: Some(kept(Whose::Here { agreed: None }, "old\n")),
        replaced_by: Replacement::Nothing,
        behind: false,
    };
    let store = Store::new(&device.data_dir(), 30, 1 << 24).unwrap();
    let at = chrono::Utc::now() - chrono::Duration::days(days);
    let pending = store.keep(about, Some("old\n"), at).unwrap();
    store.settle(pending).unwrap();
}

/// How many secrets `device` holds that it left.
fn left(device: &Node) -> i64 {
    store_of(device)
        .query_row(
            "SELECT COUNT(*) FROM person_secrets WHERE left_at IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// Whether `what` stands in the device's database file or in its log.
fn on_the_disk(device: &Node, what: &[u8]) -> bool {
    ["cordelia.db", "cordelia.db-wal"].iter().any(|name| {
        std::fs::read(device.data_dir().join(name))
            .is_ok_and(|bytes| bytes.windows(what.len()).any(|at| at == what))
    })
}

/// A device started 91 days after it left a change forgets that change's
/// secret, and leaves nothing of it in its file: as soon as a relay has
/// agreed what time it is, and not before (rules 1 and 2). While no relay
/// is reached, it may be the clock that is wrong, and nothing goes. A
/// secret it left 89 days ago stays, and so does the one it has applied.
/// So it is of local history: a record of 31 days ago goes then, and one of
/// 29 stays. This is the node's own hourly work: nothing here calls it.
#[test]
fn a_secret_left_90_days_ago_goes_once_a_relay_agrees_what_time_it_is() {
    let mut relay = relay_started();
    let mut device = device_started("laptop", &relay);
    makes_a_phrase(&device, "laptop");
    device.stop();
    relay.stop();
    let (old, newer) = ([0xa1u8; 32], [0xb2u8; 32]);
    let now = chrono::Utc::now().timestamp();
    {
        let db = store_of(&device);
        for (secret, days) in [(old, 91), (newer, 89)] {
            db.execute(
                "INSERT INTO person_secrets (number, secret, left_at) VALUES (1, ?1, ?2)",
                rusqlite::params![&secret[..], now - days * DAY],
            )
            .unwrap();
        }
    }

    kept_in_history(&device, 31);
    kept_in_history(&device, 29);

    device.start();
    wait_for("device healthy", &[&device], 30, || healthy(&device));
    // Its loop begins within REPUSH_INTERVAL_SECS, and its first hourly
    // work with it.
    std::thread::sleep(Duration::from_secs(
        cordelia_core::protocol::REPUSH_INTERVAL_SECS + 5,
    ));
    assert_eq!(left(&device), 2, "no relay had agreed what time it is");
    assert_eq!(history_of(&device), 2, "nor to the age of history");

    relay.start();
    wait_for("the old secret goes", &[&device, &relay], 120, || {
        (left(&device) == 1).then_some(())
    });
    wait_for("nothing of it is in the file", &[&device], 30, || {
        (!on_the_disk(&device, &old)).then_some(())
    });
    assert!(on_the_disk(&device, &newer));
    wait_for("the old record goes", &[&device, &relay], 60, || {
        (history_of(&device) == 1).then_some(())
    });
    let applied: i64 = store_of(&device)
        .query_row(
            "SELECT COUNT(*) FROM person_secrets WHERE left_at IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(applied, 1);
}

/// `device`, whose relay it knows by its key, makes a phrase and turns sync
/// on.
fn person(name: &'static str, relay: &Node) -> Node {
    let device = device_started_with_its_relays_key(name, relay);
    makes_a_phrase(&device, name);
    syncs(&device);
    device
}

fn syncs(device: &Node) {
    let claude = device.home().join(".claude").display().to_string();
    device.cli(&["sync", "claude", "--dir", &claude]);
}

/// `cordelia shared new <name>` on `device`, with its yes.
fn makes(device: &Node, name: &str) {
    let mut at = device.at_terminal(&["shared", "new", name]);
    at.says("Type yes to go on").types("yes");
    at.done();
}

/// The names of the shared channels that `device` has.
fn channels_of(device: &Node) -> Vec<String> {
    let listed = device.post("/api/v1/shared/list", serde_json::json!({ "keys": true }));
    let channels = listed["channels"].as_array().cloned().unwrap_or_default();
    let mut names: Vec<String> = channels
        .iter()
        .map(|channel| channel["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

/// `from` shares its channel `name` with `to`, which receives it under the
/// same name: `cordelia share` and `cordelia accept --channel`, each with
/// its yes.
fn hands(all: &[&Node], from: &Node, to: &Node, name: &str) {
    let mut at = from.at_terminal(&["share", name, &key_of(to)]);
    at.says("Type yes to go on").types("yes");
    at.done();
    let mut at = to.at_terminal(&["accept", &key_of(from), "--channel", name]);
    at.says("Type yes to go on").types("yes");
    at.ends();
    wait_for("the channel is received", all, 300, || {
        channels_of(to).contains(&name.to_string()).then_some(())
    });
}

/// A device alone under a phrase of its own moves to another person's
/// devices (rule 4), and each thing the prompts say is so. `add-device`
/// says that it loses its shared channels, and how to keep one: shared
/// first, `plans` is there after the move. `accept` names both before its
/// yes, and says who can bring one back: `review` is gone from the device,
/// and Alice, who is in it, shares it again. The channel that only this
/// device was in is gone. `phrase` and `init --new-key` say the same.
#[test]
fn a_channel_comes_back_after_a_move_as_the_prompts_say() {
    let relay = relay_started();
    let laptop = person("laptop", &relay);
    let desktop = person("desktop", &relay);
    let alice = person("alice", &relay);
    let all = [&relay, &laptop, &desktop, &alice];
    for name in ["alone", "plans", "review"] {
        makes(&desktop, name);
    }
    hands(&all, &desktop, &alice, "review");
    let loses = "This device loses 3 shared channels: \"alone\", \"plans\", \"review\". To have one \
                 again, someone else in it must share it with you. If no other device is in it, \
                 it is gone for good.";
    for command in [&["phrase"][..], &["init", "--new-key"]] {
        let mut at = desktop.at_terminal(command);
        at.says(loses);
        at.says("Type yes to go on").types("no");
        let said = at.done();
        assert!(
            said.contains("That was not a yes. Nothing was done."),
            "{said}"
        );
    }

    // `add-device` says it while the desktop can still share.
    let (laptop_key, desktop_key) = (key_of(&laptop), key_of(&desktop));
    let adding = ["add-device", &desktop_key, "--name", "desktop"];
    let mut at = laptop.at_terminal(&adding);
    at.says("To keep one, answer no here. Then share it with this device first");
    at.says("Type yes to go on").types("no");
    at.done();
    hands(&all, &desktop, &laptop, "plans");
    let mut at = laptop.at_terminal(&adding);
    at.says("Type yes to go on").types("yes");
    at.done();

    desktop.cli(&["sync", "off"]);
    let mut at = desktop.at_terminal(&["accept", &laptop_key]);
    at.says(loses);
    at.says("Type yes to go on").types("yes");
    became_of_the_key(&desktop, &laptop_key, at.done());
    has_applied(&desktop, 1, &all);
    syncs(&desktop);
    wait_for("the channel shared first is there", &all, 300, || {
        channels_of(&desktop)
            .contains(&"plans".into())
            .then_some(())
    });
    assert_eq!(channels_of(&desktop), ["plans"]);

    // Alice shares the other again, with the same key.
    hands(&all, &alice, &desktop, "review");
    assert_eq!(channels_of(&desktop), ["plans", "review"]);
}
