//! Recovery (decision 2026-10-04 §9): real processes, set up with the
//! commands a person types, each at a pseudo-terminal, with relays of
//! the test's own on this machine.
//!
//! A person who has no device left that they trust types their recovery
//! phrase on a new machine: `cordelia recover`. The tests here go through
//! what §9 says of it: both devices lost; one that may be in someone
//! else's hands; one that the person still has; a relay that is stopped
//! while the look is made; a recovery that is cut short, and the one
//! after it; two changes made apart, found at a recovery; and that no
//! word of the phrase reaches the node.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::*;
use serde_json::{Value, json};

fn path(p: &Path) -> String {
    p.to_str().unwrap().to_string()
}

fn read(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

/// A folder `notes` in `n`'s home, with the memory folder that Claude
/// Code keeps for it.
fn notes_of(n: &Node) -> (PathBuf, PathBuf) {
    let notes = n.home().join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    let memory = claude_folder(&n.home(), &notes);
    (notes, memory)
}

/// Turn sync on for `n`, and map its folder `notes` to `lab`.
fn syncs_lab(n: &Node) -> PathBuf {
    let (notes, memory) = notes_of(n);
    let out = n.cli(&["sync", "claude", "--dir", &path(&n.home().join(".claude"))]);
    assert!(out.starts_with("Sync turned on.\n"), "{out}");
    let out = n.cli(&["sync", "map", &path(&notes), "lab"]);
    assert!(out.contains("Mapped ~/notes to lab."), "{out}");
    memory
}

/// What `n` holds under the name `lab`, by key: each key's revision, and
/// its text (`None` for a key that is deleted).
fn held(n: &Node) -> Vec<(String, u64, Option<String>)> {
    let answer = n.post("/api/v1/channels/entries", json!({ "channel": "lab" }));
    let mut held: Vec<(String, u64, Option<String>)> = answer["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            (
                entry["key"].as_str().unwrap_or_default().to_string(),
                entry["rev"].as_u64().unwrap_or(0),
                entry["content"].as_str().map(str::to_string),
            )
        })
        .collect();
    held.sort();
    held
}

/// The text that `n` holds under `file` in `lab`.
fn text_of(n: &Node, file: &str) -> Option<String> {
    let all = held(n);
    let of_it = all.into_iter().find(|(key, _, _)| key == file)?;
    of_it.2
}

/// Whether `n` has sent every name it holds to the relays it reaches,
/// and each of them holds the change it keeps.
fn has_sent_everything(n: &Node) -> Option<()> {
    let seen = person_of(n);
    let relays = seen["relays"].as_array()?;
    let sent = seen["names"]["to_go"].as_array()?.is_empty()
        && seen["waiting"]
            .as_array()?
            .iter()
            .all(|relay| relay["waits"] == 0);
    (!relays.is_empty() && relays.iter().all(|relay| relay["holds_latest"] == true) && sent)
        .then_some(())
}

/// A relay of the test's own, under a name of its own, started.
fn relay_named(name: &'static str) -> Node {
    let mut relay = node(name, "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    relay
}

/// A device that is set up with each of `relays`, started, and connected
/// to each of them.
fn device_at(name: &'static str, relays: &[&Node]) -> Node {
    let at: Vec<(String, Option<String>)> = relays
        .iter()
        .map(|relay| (format!("127.0.0.1:{}", relay.p2p), None))
        .collect();
    let mut device = node_with_relays(name, "personal", &at);
    device.start();
    wait_for("device healthy", &[&device], 30, || healthy(&device));
    wait_for("the device reaches its relays", &[&device], 90, || {
        let set_up = relays_of(&device);
        (set_up.len() == relays.len() && set_up.iter().all(|relay| relay["state"] == "connected"))
            .then_some(())
    });
    device
}

/// A node's database, read beside the node.
fn store_of(node: &Node) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open_with_flags(
        node.data_dir().join("cordelia.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    conn.busy_timeout(Duration::from_secs(10)).unwrap();
    conn
}

/// The names that `node` holds, as its store has them.
fn names_held(node: &Node) -> Vec<String> {
    let names = cordelia_storage::person::names(&store_of(node)).unwrap();
    names.into_iter().map(|held| held.name).collect()
}

/// Whether the store of `relay` holds the change entry numbered `number`
/// of the phrase that `device` follows. The change entry is the one
/// entry of the phrase's channel, and its revision is the statement's
/// number (decision 2026-10-04 §4.6).
fn holds_the_change(relay: &Node, device: &Node, number: u64) -> bool {
    let channel: Option<Vec<u8>> = store_of(device)
        .query_row("SELECT phrase_channel FROM person", [], |row| row.get(0))
        .ok();
    let Some(channel) = channel else {
        return false;
    };
    store_of(relay)
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM entries WHERE channel_id = ?1 AND rev = ?2)",
            rusqlite::params![channel, number as i64],
            |row| row.get(0),
        )
        .unwrap_or(false)
}

/// The first six words of the fingerprint of the key `key`, as a
/// device's key is written: what names a removed key at `--from`.
fn six_words(key: &str) -> String {
    let key = cordelia_crypto::bech32::decode_public_key(key).unwrap();
    cordelia_api::carry::naming_words(&key)
}

/// The copies that a folder keeps beside its files.
fn kept_beside(memory: &Path) -> Vec<String> {
    std::fs::read_dir(memory)
        .unwrap()
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.contains(".conflict-"))
        .collect()
}

/// A person's two devices, each set up with `relays`, which sync `lab`:
/// the laptop wrote `a.md` and the desktop wrote `b.md`, each has the
/// other's, and the relays were sent everything. With the words of their
/// recovery phrase, which was made on the laptop with `words` where
/// those are given.
struct Two {
    laptop: Node,
    desktop: Node,
    words: String,
    laptop_memory: PathBuf,
    desktop_memory: PathBuf,
}

const ON_THE_LAPTOP: &str = "written on the laptop\n";
const ON_THE_DESKTOP: &str = "written on the desktop\n";

fn two_devices(relays: &[&Node], words: Option<String>) -> Two {
    let laptop = device_at("laptop", relays);
    let desktop = device_at("desktop", relays);
    let words = match words {
        None => makes_a_phrase(&laptop, "laptop"),
        // A phrase whose words the test chose: the first statement is
        // made here with it, as the command makes it.
        Some(words) => {
            let phrase = cordelia_crypto::phrase::Phrase::parse(&words).unwrap();
            let key = cordelia_crypto::bech32::decode_public_key(&key_of(&laptop)).unwrap();
            let made = cordelia_api::person::first_entry(&phrase, &key, &kem_of(&laptop), "laptop")
                .unwrap();
            laptop.post(
                "/api/v1/phrase/make",
                json!({
                    "entry": hex::encode(made.entry.to_wire()),
                    "statement_key": hex::encode(made.statement_key),
                    "from": "no_phrase",
                }),
            );
            words
        }
    };
    adds(&laptop, &desktop, "desktop");
    let laptop_memory = syncs_lab(&laptop);
    let desktop_memory = syncs_lab(&desktop);
    std::fs::write(laptop_memory.join("a.md"), ON_THE_LAPTOP).unwrap();
    std::fs::write(desktop_memory.join("b.md"), ON_THE_DESKTOP).unwrap();
    let mut all: Vec<&Node> = relays.to_vec();
    all.extend([&laptop, &desktop]);
    wait_for("each device has the other's file", &all, 180, || {
        let there = read(&desktop_memory.join("a.md"))? == ON_THE_LAPTOP
            && read(&laptop_memory.join("b.md"))? == ON_THE_DESKTOP;
        there.then_some(())
    });
    wait_for("the relays were sent everything", &all, 180, || {
        has_sent_everything(&laptop).and(has_sent_everything(&desktop))
    });
    Two {
        laptop,
        desktop,
        words,
        laptop_memory,
        desktop_memory,
    }
}

/// `cordelia recover` on `new`, at a terminal, asking the stand-in on the
/// data directory `through` where one is given: the phrase `words`; of each device, in the order it is
/// asked about, the answer in `answers`; and the yes. Returns the
/// command, still running, after the yes was typed.
fn recovers(
    new: &Node,
    through: Option<&std::path::Path>,
    words: &str,
    answers: &[&str],
) -> AtTerminal {
    let args = ["recover", "--name", new.name];
    let mut at = match through {
        Some(through) => new.at_terminal_through(through, &args),
        None => new.at_terminal(&args),
    };
    // It says first that a removal is the better way, and whose words
    // these are, and then asks for the phrase.
    at.says("Recovery is for when you have no device left that you trust.")
        .says("On that device, run cordelia remove-device <device ID> for the one that is gone.")
        .says("Never type a wallet's words here.")
        .says("Type your recovery phrase, one word at a time")
        .types(words);
    answers_and_yes(&mut at, answers);
    at
}

fn answers_and_yes(at: &mut AtTerminal, answers: &[&str]) {
    answers_and(at, answers, "yes");
}

/// Answer of each device, in the order it is asked about, and then type
/// `yes` at the command's yes. No answer is suggested: at the first
/// device Enter is pressed first, which answers nothing.
fn answers_and(at: &mut AtTerminal, answers: &[&str], yes: &str) {
    for (n, answer) in answers.iter().enumerate() {
        at.says("Type `have`, `lost` or `hands`: ");
        if n == 0 {
            at.types("")
                .says("That is not one of the answers. No answer is suggested. Type one.")
                .says("Type `have`, `lost` or `hands`: ");
        }
        at.types(answer);
    }
    at.says("The change that the recovery phrase will sign")
        .says("Recover on this machine?")
        .says("Type yes to go on")
        .types(yes);
}

/// A person with two devices loses both, and recovers on a third
/// machine, with the answer "lost or broken" for each (decision
/// 2026-10-04 §9): the new machine has every file that either had sent,
/// at the revision it had. The command says first that a removal is the
/// better way, shows each device with its words and how much it signed,
/// shows the statement that the phrase will sign, and says at the end
/// what the look found and whether anything is still to send.
///
/// **No word of the phrase, and nothing that only the phrase gives,
/// reaches the node, a log or a file**: what the node was sent is passed
/// on by this test and kept, and it, every log and every file of every
/// node are searched. The one thing that the phrase opened and the node
/// is handed is the secret of the generation recovered from, which the
/// machine keeps.
///
/// Afterwards: `recover` is refused on the machine, which follows a
/// phrase now; a folder mapped there has the files; after a restart the
/// machine goes on; and a device that was gone hears, when it comes
/// back, that it was removed.
#[test]
fn a_person_who_lost_both_devices_recovers_what_either_had_sent() {
    use cordelia_crypto::phrase::Phrase;
    let relay = relay_started();
    let words = a_phrase_of_words_that_nothing_else_says();
    let mut two = two_devices(&[&relay], Some(words.clone()));
    let at_the_laptop = held(&two.laptop);
    assert_eq!(at_the_laptop.len(), 2, "{at_the_laptop:?}");
    // The secret of the generation that will be recovered from.
    let first_secret: Vec<u8> = store_of(&two.laptop)
        .query_row("SELECT secret FROM person_secrets", [], |row| row.get(0))
        .unwrap();
    two.laptop.stop();
    two.desktop.stop();

    let mut new = device_started("new", &relay);
    // It asks for the phrase: not without a terminal.
    let no_terminal = new.refused(&["recover"]);
    assert!(no_terminal.contains("terminal"), "{no_terminal}");

    let through = PassesOn::to(&new);
    let mut at = recovers(&new, Some(&through.data_dir), &words, &["lost", "lost"]);
    at.says("The change is made (change 2)")
        .says("Cordelia sends it to every relay, and then copies in what it read...")
        .says("The copy is done. Cordelia read 1 name, and copied in 2 versions in 1 name.");
    let said = at.done();
    println!("{said}");
    // Each device, with whether the statement lists it or who added it.
    assert!(said.contains("Cordelia recovers from change 1."), "{said}");
    assert!(
        said.contains("\"laptop\", a device of change 1.\r\n")
            || said.contains("\"laptop\", a device of change 1.\n"),
        "{said}"
    );
    assert!(
        said.contains("\"desktop\", added since change 1, from ("),
        "{said}"
    );
    // The device that added it is named, by its words and its label.
    let added = said
        .split("\"desktop\", added since change 1, from (")
        .nth(1)
        .unwrap();
    let by = added.split(" at ").next().unwrap();
    assert!(by.ends_with(") \"laptop\""), "{by}: {said}");
    assert!(
        said.contains("For each device, type one of three answers. No answer is suggested."),
        "{said}"
    );
    // The statement, from the bytes that the phrase signs.
    for shown in [
        "(change 2):",
        "devices (1):",
        "\"new\"  (this machine)",
        "removed devices (2):",
        "This recovery brings back:",
        "  1 name: lab",
        "It copies in what these devices wrote, as the relays have it now:",
        "Every other device of yours stops when it learns of this.",
    ] {
        assert!(said.contains(shown), "{shown}: {said}");
    }
    // What is still to send, as it stood when the look ended: the name;
    // or, with the name sent, the machine's personal channel, in which
    // it then writes that it has sent what it carried; or nothing.
    assert!(
        said.contains("keep this machine on: 1 name still to send")
            || said
                .contains("keep this machine on: its list of devices and names is still to send")
            || said.contains("Nothing waits to go to a relay that is connected."),
        "{said}"
    );
    assert!(!said.contains("was cut short"), "{said}");

    // It has every file that either had sent, at the revision it had.
    assert_eq!(held(&new), at_the_laptop);
    let seen = person_of(&new);
    assert_eq!(seen["change"], 2);
    assert_eq!(seen["among"], "alone");
    assert_eq!(seen["devices"].as_array().unwrap().len(), 1);
    let removed: Vec<&str> = seen["removed"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|key| key["label"].as_str())
        .collect();
    assert_eq!(removed.len(), 2);
    assert!(
        removed.contains(&"laptop") && removed.contains(&"desktop"),
        "{removed:?}"
    );
    wait_for(
        "the new machine has sent what it carried",
        &[&relay, &new],
        180,
        || has_sent_everything(&new),
    );

    // The node's log has one line for the recovery that was made on it,
    // and one for the end of its look: numbers alone, with no key and
    // no name.
    let log = std::fs::read_to_string(new.log()).unwrap();
    for says in [
        "a recovery was made on this machine: change 2, 1 name to look through",
        "the look of the recovery (change 2) has ended: 1 name looked through, ",
    ] {
        let lines: Vec<&str> = log.lines().filter(|line| line.contains(says)).collect();
        assert_eq!(lines.len(), 1, "{says}: {lines:?}");
        let said = &lines[0][lines[0].find(says).unwrap()..];
        assert!(
            !said.contains("lab") && !said.contains("cordelia_pk"),
            "{said}"
        );
    }
    assert!(log.contains(" not to their end, 0 names failed"), "{log}");

    // The phrase: no word of it, and nothing that only it gives, in what
    // the node was sent, in what the terminal showed, in a log or a file.
    let sent = through.sent();
    let sent_text = String::from_utf8_lossy(&sent).to_string();
    for asked in [
        "POST /api/v1/recover/look",
        "POST /api/v1/carry/read",
        "POST /api/v1/recover/make",
        "POST /api/v1/recover/progress",
    ] {
        assert!(sent_text.contains(asked), "{asked}: {sent_text}");
    }
    let phrase_words: Vec<&str> = words.split(' ').collect();
    let only_the_phrases: Vec<[u8; 32]> = {
        let phrase = Phrase::parse(&words).unwrap();
        vec![
            *phrase.signing_key().unwrap().seed(),
            *phrase.channel_secret().unwrap(),
            *phrase.seal_key().unwrap(),
        ]
    };
    let mut searched: Vec<(String, Vec<u8>)> = vec![
        ("what the node was sent".into(), sent.clone()),
        ("what the terminal showed".into(), said.clone().into_bytes()),
    ];
    for node in [&relay, &new, &two.laptop, &two.desktop] {
        searched.push((
            format!("the log of {}", node.name),
            std::fs::read(node.log()).unwrap(),
        ));
        for (path, bytes) in files_under(&node.data_dir()) {
            searched.push((format!("{} of {}", path.display(), node.name), bytes));
        }
    }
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
    assert!(bytes_searched > 100_000, "{bytes_searched}");
    // What the machine keeps, and the node was handed for that: the
    // secret of the generation recovered from. It is in the request that
    // made the recovery, and in the machine's database, as a secret that
    // was left.
    assert!(
        sent_text.contains(&hex::encode(&first_secret)),
        "the secret of the generation recovered from is handed to the node"
    );
    let kept: Vec<(i64, Vec<u8>, Option<i64>)> = store_of(&new)
        .prepare("SELECT number, secret, left_at FROM person_secrets ORDER BY number")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(kept.len(), 2, "{kept:?}");
    assert_eq!((kept[0].0, &kept[0].1), (1, &first_secret));
    assert!(kept[0].2.is_some() && kept[1].2.is_none(), "{kept:?}");

    // It has recovered: run again, the command says so, and what that
    // recovery did, and makes nothing.
    let again = new.at_terminal(&["recover"]).done();
    assert!(
        again.contains("This machine has already recovered (change 2). Nothing more is made."),
        "{again}"
    );
    assert!(
        again.contains("Cordelia read 1 name, and copied in 2 versions in 1 name."),
        "{again}"
    );
    assert!(
        !again.contains("Type your recovery phrase, one word at a time"),
        "{again}"
    );
    // A device that did not recover is told what the command is for.
    two.laptop.start();
    wait_for("the laptop is up", &[&two.laptop], 30, || {
        healthy(&two.laptop)
    });
    let laptop = two.laptop.at_terminal(&["recover"]).refused();
    two.laptop.stop();
    assert!(
        laptop.contains("this device is already under a recovery phrase"),
        "{laptop}"
    );

    // A folder that is mapped to the name there has the files.
    let memory = syncs_lab(&new);
    wait_for("the folder has both files", &[&relay, &new], 120, || {
        let there = read(&memory.join("a.md"))? == ON_THE_LAPTOP
            && read(&memory.join("b.md"))? == ON_THE_DESKTOP;
        there.then_some(())
    });
    assert!(kept_beside(&memory).is_empty());

    // After a restart it goes on, with what it held.
    new.stop();
    new.start();
    let all = [&relay, &new];
    wait_for("the new machine is up again", &all, 30, || healthy(&new));
    assert_eq!(held(&new), at_the_laptop);
    wait_for("it has sent everything", &all, 180, || {
        has_sent_everything(&new)
    });
    // The look is not taken up again by itself. The command, run again,
    // says that this machine has recovered, and how what is missing is
    // brought in: a person meets this after a power cut.
    assert!(new.post("/api/v1/recover/progress", json!({}))["look"].is_null());
    let again = new.at_terminal(&["recover"]).done();
    assert!(
        again.contains("This machine has already recovered (change 2). Nothing more is made."),
        "{again}"
    );
    assert!(
        again.contains("The copy ended.")
            && again.contains("If something is missing, run `cordelia devices`")
            && again.contains("`cordelia sync carry --from <device>` to list the names"),
        "{again}"
    );
    // What the command had gone on to says so, and ends, where it finds
    // that the node was started again before the look had ended.
    let (ended, waited) = new
        .at_terminal(&["recover-made", "2"])
        .ends_within(Duration::from_secs(60));
    assert!(ended, "{waited}");
    assert!(
        waited.contains("The copy was interrupted")
            && waited.contains("The copy does not start again by itself."),
        "{waited}"
    );

    // A device that was gone comes back: it is answered with the change,
    // and says that it was removed.
    two.laptop.start();
    let with_it = [&relay, &new, &two.laptop];
    wait_for("the laptop is up again", &with_it, 30, || {
        healthy(&two.laptop)
    });
    wait_for(
        "the laptop hears that it was removed",
        &with_it,
        120,
        || (person_of(&two.laptop)["state"] == "removed").then_some(()),
    );
    let says = person_of(&two.laptop)["cannot_go_on"].to_string();
    assert!(says.contains("this device was removed"), "{says}");
    let _ = (&two.laptop_memory, &two.desktop_memory);
}

/// One of the two devices may be in someone else's hands (decision
/// 2026-10-04 §9, step 3): the look takes nothing that it signed. The
/// command says so before its yes, and at the end says how much that key
/// signed that the new channels lack, and names the command that brings
/// it. What is carried of a file that it had written over is the other
/// device's version. `cordelia sync carry lab --from`, with the phrase,
/// then brings in what it wrote only into the slot where the new channel
/// holds nothing: the version that stands above another stays where it
/// is, since the name has no folder on the new machine.
#[test]
fn nothing_of_a_device_in_someone_elses_hands_comes_in_but_by_from() {
    let relay = relay_started();
    let mut two = two_devices(&[&relay], None);
    // The desktop also writes over the laptop's file.
    std::fs::write(
        two.desktop_memory.join("a.md"),
        "written over it on the desktop\n",
    )
    .unwrap();
    wait_for(
        "the desktop has sent its edit",
        &[&relay, &two.desktop],
        120,
        || {
            let edited = held(&two.desktop)
                .iter()
                .any(|(key, rev, _)| key == "a.md" && *rev == 2);
            (edited && has_sent_everything(&two.desktop).is_some()).then_some(())
        },
    );
    let desktop_words = six_words(&key_of(&two.desktop));
    two.laptop.stop();
    two.desktop.stop();

    let new = device_started("new", &relay);
    // Anything but a yes makes nothing: the machine follows no phrase.
    let mut at = new.at_terminal(&["recover", "--name", "new"]);
    at.says("Type your recovery phrase, one word at a time")
        .types(&two.words);
    answers_and(&mut at, &["lost", "hands"], "y");
    let said = at.done();
    assert!(
        said.contains("That was not a yes. Nothing was done."),
        "{said}"
    );
    assert_eq!(person_of(&new)["state"], "no_phrase");

    let mut at = recovers(&new, None, &two.words, &["lost", "hands"]);
    at.says("The change is made (change 2)")
        .says("The copy is done. Cordelia read 1 name, and copied in 1 version in 1 name.");
    let said = at.done();
    println!("{said}");
    // Said before the yes: from whom nothing is taken, and how what it
    // wrote comes in.
    assert!(said.contains("It copies in nothing from: "), "{said}");
    assert!(
        said.contains(
            "Where one of them wrote over a version of another device, you get that older version."
        ),
        "{said}"
    );
    assert!(said.contains("removed devices (2):"), "{said}");
    // Said at the end: how much that key signed that the new channels
    // lack, and the command that brings it.
    assert!(
        said.contains(&format!(
            "({desktop_words}) \"desktop\" wrote 2 versions that are not copied in, in: lab."
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "cordelia sync carry lab --from \"{desktop_words}\""
        )),
        "{said}"
    );
    // Nothing of the desktop's came in: the laptop's version of the file
    // that the desktop had written over is what was carried.
    assert_eq!(
        held(&new),
        [("a.md".to_string(), 1, Some(ON_THE_LAPTOP.to_string()))]
    );

    // The command that names the key, with the phrase: what it found.
    // The desktop's `a.md` is written over what the laptop wrote, a removed
    // key the person did not name here, so the cut leaves it out (decision
    // 2026-10-24 (removal), the third read of slice 8, its first low
    // finding): naming the laptop too brings it.
    let mut at = new.at_terminal(&["sync", "carry", "lab", "--from", "desktop"]);
    at.says("1 version can go where the new channel has nothing.")
        .says(
            "1 version is left out. Another removed device wrote it, or what it was written over. \
             Name that device too to copy it in.",
        )
        .says("Say no unless you know that it was not in someone else's hands.")
        .says("Copy in 1 version where the new channel has nothing?")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&two.words);
    let said = at.done();
    assert!(said.contains("lab: 1 version copied in"), "{said}");
    assert!(!said.contains("Also copy in"), "{said}");
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
}

/// A device that the person still has (decision 2026-10-04 §9, steps 3,
/// 4 and 6), with two relays. The desktop is off, with an edit that it
/// has not sent. The recovery's statement lists it in neither list, and
/// the look takes what it had sent.
///
/// **The change entry reaches every relay before anything is carried:**
/// one relay is stopped as soon as the change is made, while the command
/// still waits for the look, and that relay's store holds the change.
/// The desktop then comes back with only that relay in reach: it is
/// answered with the change, stops, and says that it is not in a change
/// made on the new machine and is to be added again from there. The new
/// machine shows it as not in the last change. Added again by the two
/// commands, it carries what it holds, and its unsent edit arrives.
#[test]
fn a_device_that_the_person_still_has_stops_and_is_added_again() {
    let mut first = relay_named("relay-one");
    let mut second = relay_named("relay-two");
    let mut two = two_devices(&[&first, &second], None);
    two.laptop.stop();
    two.desktop.stop();
    std::fs::write(two.desktop_memory.join("late.md"), "not sent yet\n").unwrap();

    let new = device_at("new", &[&first, &second]);
    let mut at = recovers(&new, None, &two.words, &["lost", "have"]);
    at.says("The change is made (change 2)");
    // The second relay is stopped while the command waits for the look.
    wait_for(
        "the second relay holds the change",
        &[&second, &new],
        60,
        || holds_the_change(&second, &new, 2).then_some(()),
    );
    second.stop();
    at.says("The copy is done. Cordelia read 1 name, and copied in 2 versions in 1 name.");
    // Where the node has seen the second relay's connection close, it
    // is not known to hold the change, and the command waits for it there
    // (decision 2026-10-19 §4, rule 9); where not yet, it still holds it.
    // It comes back, is shown the change again, and the wait ends.
    let waits = at.says_one_of(&[
        "Every relay has the change.",
        "This command stays until every relay has the change.",
    ]);
    second.start();
    wait_for("the second relay is up again", &[&second], 30, || {
        healthy(&second)
    });
    if waits == 1 {
        at.says("Every relay has the change.");
    }
    let said = at.done();
    println!("{said}");
    assert!(said.contains("removed devices (1):"), "{said}");
    assert!(
        said.contains("- Add each device that you still have again."),
        "{said}"
    );
    assert!(
        said.contains(&format!("cordelia accept {}", key_of(&new))),
        "{said}"
    );
    assert!(holds_the_change(&first, &new, 2));
    assert!(holds_the_change(&second, &new, 2));
    assert_eq!(held(&new).len(), 2);

    // `cordelia devices` on the new machine: the device that the person
    // still has is not in the last change, by its label.
    let listed = new.cli(&["devices"]);
    assert!(
        listed.contains("Not in the last change (each has what your devices had before it):"),
        "{listed}"
    );
    assert!(
        listed.contains("\"desktop\": if you did not mean to remove it, add it again."),
        "{listed}"
    );
    let seen = person_of(&new);
    assert_eq!(seen["left_out"][0]["label"], "desktop");
    assert_eq!(seen["removed"].as_array().unwrap().len(), 1);
    assert_eq!(seen["removed"][0]["label"], "laptop");

    // The desktop comes back, with only the relay in reach that was
    // stopped during the look: it is answered with the change.
    first.stop();
    two.desktop.start();
    let with_it = [&second, &two.desktop];
    wait_for("the desktop is up again", &with_it, 30, || {
        healthy(&two.desktop)
    });
    wait_for(
        "the desktop hears that it is in no list",
        &with_it,
        120,
        || (person_of(&two.desktop)["state"] == "not_listed").then_some(()),
    );
    let seen = person_of(&two.desktop);
    let says = seen["cannot_go_on"].as_str().unwrap_or_default();
    assert!(
        says.contains("this device is not in a change made on ("),
        "{says}"
    );
    assert!(says.contains("\"new\". If it is yours"), "{says}");
    assert!(
        says.contains("add it again from a device that is"),
        "{says}"
    );
    // It has stopped: its edit is not sent.
    assert_eq!(
        read(&two.desktop_memory.join("late.md")).as_deref(),
        Some("not sent yet\n")
    );

    // Added again by the two commands, it carries what it holds.
    first.start();
    wait_for("the first relay is up again", &[&first], 30, || {
        healthy(&first)
    });
    let all = [&first, &second, &new, &two.desktop];
    adds(&new, &two.desktop, "desktop");
    wait_for("the desktop has applied the change", &all, 120, || {
        let seen = person_of(&two.desktop);
        (seen["state"] == "applied" && seen["change"] == 2).then_some(())
    });
    wait_for(
        "the desktop's unsent edit reaches the new machine",
        &all,
        180,
        || (text_of(&new, "late.md")? == "not sent yet\n").then_some(()),
    );
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
}

/// Put in the store of `device`, which is stopped, `count` records of
/// additions that it signed under the statement it has applied, each of
/// a key that is nobody's: when it is started it sends them to its
/// relays, as it sends anything it wrote in its personal channel.
/// Returns the device's key.
fn signs_records(device: &Node, count: u16) -> [u8; 32] {
    let identity =
        cordelia_crypto::identity::NodeIdentity::from_file(&device.data_dir().join("identity.key"))
            .unwrap();
    signs_records_as(device, &identity, 0..count)
}

/// The key of the record numbered `n` that [`signs_records_as`] signs:
/// a key that is nobody's.
fn nobodys(n: u16) -> cordelia_crypto::identity::NodeIdentity {
    let mut seed = [0x5a; 32];
    seed[..2].copy_from_slice(&n.to_be_bytes());
    cordelia_crypto::identity::NodeIdentity::from_seed(seed).unwrap()
}

/// [`signs_records`], with the records signed by `identity`, which may be
/// another key than the device's, each of the key [`nobodys`] gives for
/// a number of `numbers`. The device sends them as it sends anything in
/// its store of its personal channel. Returns the key that signed them.
fn signs_records_as(
    device: &Node,
    identity: &cordelia_crypto::identity::NodeIdentity,
    numbers: impl IntoIterator<Item = u16>,
) -> [u8; 32] {
    use cordelia_crypto::addition::Addition;
    use cordelia_crypto::entry::{Entry, Inside, Value};
    use cordelia_crypto::statement::{Device, SignedStatement};
    let conn = rusqlite::Connection::open(device.data_dir().join("cordelia.db")).unwrap();
    conn.busy_timeout(Duration::from_secs(10)).unwrap();
    let statement: Vec<u8> = conn
        .query_row("SELECT statement FROM person", [], |row| row.get(0))
        .unwrap();
    let statement = SignedStatement::from_bytes(&statement).unwrap().statement;
    let secret: Vec<u8> = conn
        .query_row(
            "SELECT secret FROM person_secrets WHERE left_at IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let secret: [u8; 32] = secret.try_into().unwrap();
    let personal = cordelia_crypto::derive::personal_secret(&secret).unwrap();
    let rev = (statement.number << cordelia_core::protocol::REV_COUNT_BITS) + 1;
    let now = chrono::Utc::now().timestamp();
    for n in numbers {
        let key = nobodys(n).public_key();
        let added = Device::new(key, &format!("added {n}")).unwrap();
        let record = Addition::under(&statement, added, identity.public_key(), now as u64)
            .unwrap()
            .sign(identity)
            .unwrap();
        let inside = Inside {
            name: cordelia_api::person::added_name(&key).unwrap(),
            value: Value::Other(record.to_bytes().unwrap()),
            chain: Some(Vec::new()),
        };
        let entry = Entry::seal(&personal, identity, rev, &inside)
            .unwrap()
            .check()
            .unwrap();
        cordelia_storage::entries::store(&conn, &entry, now).unwrap();
    }
    identity.public_key()
}

/// **One device that counts cannot push the person's other devices out
/// of a recovery by what it signs** (decision 2026-10-04 §9, step 3). A
/// change lists the laptop and the desktop. The laptop, which is first in
/// its list, then signs 300 records of additions: 30 of them count, and
/// the others do not, of which a reader keeps 256. The desktop is shown all the same, straight after
/// the laptop, and asked about: what it wrote comes back.
///
/// A record that does not count is shown as that, and nothing is asked
/// of it: its key is not made a removed key. What could not be shown
/// beyond the 256 rows is kept as left out on the new machine, and
/// `cordelia devices` shows each with its key.
#[test]
fn a_device_that_signs_hundreds_of_records_pushes_no_device_out_of_a_recovery() {
    let relay = relay_started();
    let mut two = two_devices(&[&relay], None);
    // A change that lists both, the laptop first.
    let mut at = renews(&two.laptop, &["stays"], &two.words);
    at.says("The change is made (change 2).");
    drop(at);
    let all = [&relay, &two.laptop, &two.desktop];
    wait_for("the desktop applies change 2", &all, 120, || {
        (person_of(&two.desktop)["change"] == 2).then_some(())
    });
    // The desktop writes a file under that change.
    const SINCE: &str = "written on the desktop since\n";
    std::fs::write(two.desktop_memory.join("c.md"), SINCE).unwrap();
    wait_for("the relay was sent everything", &all, 180, || {
        let there = text_of(&two.desktop, "c.md")? == SINCE;
        there
            .then_some(())
            .and(has_sent_everything(&two.laptop))
            .and(has_sent_everything(&two.desktop))
    });
    two.desktop.stop();

    // The laptop signs 300 records, and the relay is sent each.
    two.laptop.stop();
    let laptop_key = signs_records(&two.laptop, 300);
    two.laptop.start();
    wait_for("the laptop is up again", &[&relay, &two.laptop], 30, || {
        healthy(&two.laptop)
    });
    wait_for(
        "the relay holds the records",
        &[&relay, &two.laptop],
        180,
        || {
            let held: i64 = store_of(&relay)
                .query_row(
                    "SELECT COUNT(*) FROM entries WHERE author = ?1",
                    rusqlite::params![laptop_key.as_slice()],
                    |row| row.get(0),
                )
                .ok()?;
            (held >= 300).then_some(())
        },
    );
    two.laptop.stop();

    // The laptop may be in someone else's hands, and so may each key
    // that it added and that counts: 30 of them. The desktop is lost.
    let new = device_started("new", &relay);
    let mut answers = vec!["hands", "lost"];
    answers.extend(std::iter::repeat_n("hands", 30));
    let mut at = recovers(&new, None, &two.words, &answers);
    at.says("The change is made (change 3)")
        .says("The copy is done. Cordelia read 1 name, and copied in ");
    let said = at.done();
    println!("{said}");
    assert!(said.contains("Cordelia recovers from change 2."), "{said}");
    assert!(
        said.contains("\"desktop\", a device of change 2."),
        "{said}"
    );
    // Each record that does not count is shown as that, and is asked
    // nothing: 256 rows in all, of which 32 count (decision 2026-12-16
    // (post-quantum seals), rule 15). Of the 270 that do not, a reader
    // keeps 256: 32 of them are not shown.
    assert_eq!(
        said.matches("by an addition that does not count").count(),
        224,
        "{said}"
    );
    assert_eq!(
        said.matches("It does not count as a device. Cordelia asks nothing of it")
            .count(),
        224,
        "{said}"
    );
    assert!(
        said.contains(
            "Cordelia does not show 32 more added devices, beyond the 256 that it \
                       shows. It asks nothing of them."
        ),
        "{said}"
    );
    assert!(
        said.contains(
            "This machine keeps each one as left out. Run `cordelia devices` to see each with its \
             device ID."
        ),
        "{said}"
    );
    // The devices that count are removed, and no other key.
    assert!(said.contains("removed devices (32):"), "{said}");
    assert!(
        !said.contains("some answers do not fit in the change"),
        "{said}"
    );

    // What the desktop wrote comes back.
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
    assert_eq!(text_of(&new, "c.md").as_deref(), Some(SINCE));
    let seen = person_of(&new);
    assert_eq!(seen["change"], 3);
    assert_eq!(seen["removed"].as_array().unwrap().len(), 32);
    let left_out = seen["left_out"].as_array().unwrap();
    assert_eq!(left_out.len(), 32, "{left_out:?}");
    assert!(
        left_out.iter().all(|kept| kept["key"].is_string()),
        "{left_out:?}"
    );
    let listed = new.cli(&["devices"]);
    let first = left_out[0]["key"].as_str().unwrap();
    assert!(
        listed.contains(&format!(
            "{first}: the recovery could not show it, and asked nothing of it."
        )),
        "{listed}"
    );
}

/// A person's devices where the bound of the counted keeps one out (64
/// in the name, 32 since decision 2026-12-16 (post-quantum seals), rule
/// 15): a relay, the two devices of a change, and a phone that the
/// desktop added since.
struct KeptOut {
    relay: Node,
    two: Two,
    phone: Node,
}

const ON_THE_PHONE: &str = "written on the phone\n";

/// A device whose one relay is `relay`, started, and connected to it,
/// with a key whose first byte is the highest: written before its first
/// start, so that it is the device's key from the first. A test signs
/// records of keys below it ([`signs_records_as`]): where rows went by
/// key, its row would be the last of them.
fn device_with_a_high_key(name: &'static str, relay: &Node) -> Node {
    let mut device = node(name, "personal", Some(relay.p2p));
    let identity = (0..=u16::MAX)
        .map(|n| {
            let mut seed = [0xa7; 32];
            seed[..2].copy_from_slice(&n.to_be_bytes());
            cordelia_crypto::identity::NodeIdentity::from_seed(seed).unwrap()
        })
        .find(|identity| identity.public_key()[0] == u8::MAX)
        .unwrap();
    std::fs::write(device.data_dir().join("identity.key"), identity.seed()).unwrap();
    device.cli(&["init", "--non-interactive", "--name", name]);
    device.start();
    wait_for("device healthy", &[&device], 30, || healthy(&device));
    wait_for("device reaches its relay", &[&device, relay], 60, || {
        has_hot_peer(&device)
    });
    assert_eq!(key_of(&device), key_written(&identity.public_key()));
    device
}

/// A key as `cordelia id` writes it.
fn key_written(key: &[u8; 32]) -> String {
    cordelia_crypto::bech32::encode_public_key(key).unwrap()
}

/// A change lists the laptop and the desktop. The desktop then adds a
/// phone, which syncs `lab` and writes a file there. The phone's key is
/// above every key of the records that a test signs ([`device_with_a_high_key`]). The laptop signs 30
/// records of additions, which a recovery reads first: with them 32
/// devices count, and the phone's record finds no room. Every device is
/// stopped, and the relay holds what each had sent.
fn a_phone_that_the_64_keep_out() -> KeptOut {
    let relay = relay_started();
    let mut two = two_devices(&[&relay], None);
    // A change that lists both, the laptop first.
    let mut at = renews(&two.laptop, &["stays"], &two.words);
    at.says("The change is made (change 2).");
    drop(at);
    let all = [&relay, &two.laptop, &two.desktop];
    wait_for("the desktop applies change 2", &all, 120, || {
        (person_of(&two.desktop)["change"] == 2).then_some(())
    });
    wait_for("the relay was sent everything", &all, 180, || {
        has_sent_everything(&two.laptop).and(has_sent_everything(&two.desktop))
    });
    // The desktop adds a phone, which syncs `lab` and writes a file.
    let mut phone = device_with_a_high_key("phone", &relay);
    adds(&two.desktop, &phone, "phone");
    let phone_memory = syncs_lab(&phone);
    std::fs::write(phone_memory.join("p.md"), ON_THE_PHONE).unwrap();
    let all = [&relay, &two.laptop, &two.desktop, &phone];
    wait_for("the relay was sent the phone's file", &all, 180, || {
        let there = text_of(&phone, "p.md")? == ON_THE_PHONE;
        there
            .then_some(())
            .and(has_sent_everything(&phone))
            .and(has_sent_everything(&two.desktop))
    });
    phone.stop();
    two.desktop.stop();

    // The laptop signs 30 records, and the relay is sent each.
    let laptop_key = cordelia_crypto::bech32::decode_public_key(&key_of(&two.laptop)).unwrap();
    two.laptop.stop();
    let held_of_the_laptop = || -> Option<i64> {
        store_of(&relay)
            .query_row(
                "SELECT COUNT(*) FROM entries WHERE author = ?1",
                rusqlite::params![laptop_key.as_slice()],
                |row| row.get(0),
            )
            .ok()
    };
    let before = held_of_the_laptop().unwrap();
    assert_eq!(signs_records(&two.laptop, 30), laptop_key);
    two.laptop.start();
    wait_for("the laptop is up again", &[&relay, &two.laptop], 30, || {
        healthy(&two.laptop)
    });
    wait_for(
        "the relay holds the records",
        &[&relay, &two.laptop],
        180,
        || {
            let held = held_of_the_laptop()? >= before + 30;
            held.then_some(()).and(has_sent_everything(&two.laptop))
        },
    );
    two.laptop.stop();
    KeptOut { relay, two, phone }
}

/// **No device pushes another out of a recovery by filling the 64**
/// (decision 2026-10-04 §9, step 3), where the 64 keep a phone out
/// ([`a_phone_that_the_64_keep_out`]).
///
/// The laptop may be in someone else's hands, and the desktop is lost.
/// The phone is shown with the reason that it does not count, and is
/// asked about all the same, since the desktop added it. Said to be
/// lost, its key is removed, and the look takes nothing from it: what it
/// wrote comes in by `cordelia sync carry lab --from`, with the phrase.
#[test]
fn a_device_added_since_is_asked_about_where_only_the_bound_of_64_kept_it_out() {
    let KeptOut { relay, two, .. } = a_phone_that_the_64_keep_out();
    // The laptop may be in someone else's hands, and so may each of the
    // 30 keys that it added, which count. The desktop is lost, and so is
    // the phone, which is asked about last.
    let new = device_started("new", &relay);
    let mut answers = vec!["hands", "lost"];
    answers.extend(std::iter::repeat_n("hands", 30));
    answers.push("lost");
    let mut at = recovers(&new, None, &two.words, &answers);
    at.says("The change is made (change 3)")
        .says("The copy is done. Cordelia read 1 name, and copied in ");
    let said = at.done();
    println!("{said}");
    assert!(said.contains("Cordelia recovers from change 2."), "{said}");
    // The phone, with the device that added it and the reason that it
    // does not count: and what each answer does for it.
    let of_the_phone = said
        .split("\"phone\", added since change 2, from (")
        .nth(1)
        .unwrap_or_else(|| panic!("{said}"));
    let by = of_the_phone.split(" at ").next().unwrap();
    assert!(by.ends_with(") \"desktop\""), "{by}: {said}");
    assert!(
        of_the_phone
            .contains(", by an addition that does not count, because 32 devices count already."),
        "{said}"
    );
    assert!(
        of_the_phone.contains(
            "That is the only fault of its addition, so Cordelia asks about it all the same."
        ),
        "{said}"
    );
    assert!(
        !said.contains("It does not count as a device. Cordelia asks nothing of it"),
        "{said}"
    );
    // The room for removed keys was worked out with it: nothing is said,
    // since each answer could be kept.
    assert!(
        !said.contains("some answers do not fit in the change"),
        "{said}"
    );
    // It is removed, with the 32 that count.
    assert!(said.contains("removed devices (33):"), "{said}");
    let nothing = said
        .split("It copies in nothing from: ")
        .nth(1)
        .unwrap_or_else(|| panic!("{said}"));
    let nothing = nothing.split(". Where one of them").next().unwrap();
    assert!(nothing.contains("\"phone\""), "{said}");

    // The look took what the desktop wrote, and nothing of the phone: it
    // says how much the phone signed that the new channels lack.
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
    assert_eq!(text_of(&new, "p.md"), None);
    assert!(
        said.contains("\"phone\" wrote 1 version that is not copied in, in: lab."),
        "{said}"
    );
    assert_eq!(person_of(&new)["removed"].as_array().unwrap().len(), 33);

    // Its key is a removed key: what it wrote comes in by the command
    // that names it, with the phrase.
    let mut at = new.at_terminal(&["sync", "carry", "lab", "--from", "phone"]);
    at.says("What this removed device wrote in lab:")
        .says("1 version can go where the new channel has nothing.")
        .says("Copy in 1 version where the new channel has nothing?")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&two.words);
    let said = at.done();
    assert!(said.contains("lab: 1 version copied in"), "{said}");
    assert_eq!(text_of(&new, "p.md").as_deref(), Some(ON_THE_PHONE));
}

/// **A device that the 64 kept out, and that was not asked about, is
/// removed afterwards by its key** (decision 2026-10-04 §9, step 3),
/// where the 64 keep a phone out ([`a_phone_that_the_64_keep_out`]).
///
/// The laptop may be in someone else's hands, and so may the desktop,
/// which added the phone: nothing is asked of the phone, and its row
/// shows it by its words alone, without the desktop's label. Its row says
/// how its key is removed afterwards, if it is a device of the person's,
/// with the key written whole. On the machine that has recovered,
/// `cordelia remove-device` takes that key, which is in no list of the
/// new change, and `cordelia sync carry lab --from`, with the same key
/// and the phrase, then brings in what the phone wrote.
#[test]
fn a_device_that_the_64_kept_out_and_was_not_asked_about_is_removed_by_its_key() {
    let KeptOut { relay, two, phone } = a_phone_that_the_64_keep_out();
    let phone_key = key_of(&phone);
    let new = device_started("new", &relay);
    let answers = vec!["hands"; 32];
    let mut at = recovers(&new, None, &two.words, &answers);
    at.says("The change is made (change 3)")
        .says("The copy is done.");
    let said = at.done();
    println!("{said}");
    // The phone is shown, with why it does not count, and nothing is
    // asked of it: the row says how its key is removed afterwards. The
    // desktop, its one adder, may be in someone else's hands: it is
    // counted and not shown, nor is its label, and the phone is shown by
    // its words alone (decision 2026-10-17 §2.4).
    let of_the_phone = said
        .split(
            "), added since change 2 by 1 device that is possibly in someone else's hands, by an \
             addition that does not count, because 32 devices count already.",
        )
        .nth(1)
        .unwrap_or_else(|| panic!("{said}"));
    assert!(!said.contains("\"phone\", added since change 2"), "{said}");
    let afterwards = format!(
        "It does not count as a device. Cordelia asks nothing of it, and brings back nothing \
         that it wrote. It is not removed. If it is a device of yours that is gone, run \
         `cordelia remove-device {phone_key}` later on this machine. Then run `cordelia sync \
         carry <name> --from {phone_key}` with the recovery phrase, to copy in what it wrote. If \
         you still have it, add it again by hand."
    );
    assert!(of_the_phone.contains(&afterwards), "{said}");
    assert!(
        !said.contains("That is the only fault of its addition"),
        "{said}"
    );
    // The 32 that count are removed, and the phone's key is not.
    assert!(said.contains("removed devices (32):"), "{said}");
    assert!(
        said.contains("This recovery brings back nothing that those devices wrote."),
        "{said}"
    );
    let removed = |n: &Node| person_of(n)["removed"].as_array().unwrap().clone();
    assert_eq!(removed(&new).len(), 32);
    assert!(
        !removed(&new)
            .iter()
            .any(|one| one["key"] == phone_key.as_str())
    );

    // On the machine that has recovered: the key, as the row wrote it.
    // It is in no list of the change, and is removed all the same, after
    // the typed word.
    let mut at = new.at_terminal(&["remove-device", &phone_key]);
    at.says("is not a device of yours that this device knows")
        .says("Type refuse to refuse this device for good, or type anything else to stop")
        .types("refuse");
    at.says("The change that the recovery phrase will sign (change 4):")
        .says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&two.words);
    at.says("The change is made (change 4).");
    let said = at.done();
    assert!(
        said.contains("has sent all that it has to send. You can close this machine"),
        "{said}"
    );
    assert_eq!(person_of(&new)["change"], 4);
    assert_eq!(removed(&new).len(), 33);
    assert!(
        removed(&new)
            .iter()
            .any(|one| one["key"] == phone_key.as_str())
    );

    // Its key is a removed key now: what it wrote comes in by the
    // command that names it by that same key, with the phrase.
    let mut at = new.at_terminal(&["sync", "carry", "lab", "--from", &phone_key]);
    at.says("What this removed device wrote in lab:")
        .says("1 version can go where the new channel has nothing.")
        .says("Copy in 1 version where the new channel has nothing?")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&two.words);
    let said = at.done();
    assert!(said.contains("lab: 1 version copied in"), "{said}");
    assert_eq!(text_of(&new, "p.md").as_deref(), Some(ON_THE_PHONE));
}

/// **A device that signs hundreds of records leaves a phone its row**
/// (decision 2026-10-17 §1, property 1, §2.2), where the 32 that count
/// (decision 2026-12-16 (post-quantum seals), rule 15) keep a phone out
/// ([`a_phone_that_the_64_keep_out`]). The laptop has signed records
/// of 30 keys, which count; with the key of one of those, which is in no
/// list, the test signs 300 more records of 300 keys, and the laptop
/// hands them to the relay: `cordelia add` signs no record once 32
/// count. A recovery reads the laptop's records first, so the 32 count
/// without the phone, and the phone's record fails only for the 32. The
/// flood is read last, its signer being in no list. Each key of the flood
/// is below the phone's, so that rows in order of key would leave the
/// phone out every time.
///
/// A recovery keeps the records that do not count, and shows their rows,
/// in the order of keeping: the desktop's first key, the phone, is in the
/// first turn, and keeps its row however many records another key signs.
/// The phone is shown and asked about. What is left out is said: the
/// rows beyond the 256, and the keys of the flood whose record was not
/// kept, with the floor of seven that each device that may add keeps.
#[test]
fn a_device_that_signs_hundreds_of_records_leaves_a_phone_its_row() {
    let KeptOut {
        relay,
        mut two,
        phone,
    } = a_phone_that_the_64_keep_out();
    // One of the laptop's 30 signs 300 records, and the relay is sent
    // each. Each is of a key below the phone's: where rows went by key,
    // the phone's would be the last of the 256 kept, and not shown.
    let phone_key = cordelia_crypto::bech32::decode_public_key(&key_of(&phone)).unwrap();
    let below: Vec<u16> = (1_000..)
        .filter(|n| nobodys(*n).public_key() < phone_key)
        .take(300)
        .collect();
    assert_eq!(below.len(), 300);
    let flooder = nobodys(0);
    assert_eq!(
        signs_records_as(&two.laptop, &flooder, below),
        flooder.public_key()
    );
    two.laptop.start();
    wait_for("the laptop is up again", &[&relay, &two.laptop], 30, || {
        healthy(&two.laptop)
    });
    wait_for(
        "the relay holds the flood",
        &[&relay, &two.laptop],
        180,
        || {
            let held: i64 = store_of(&relay)
                .query_row(
                    "SELECT COUNT(*) FROM entries WHERE author = ?1",
                    rusqlite::params![flooder.public_key().as_slice()],
                    |row| row.get(0),
                )
                .ok()?;
            (held >= 300)
                .then_some(())
                .and(has_sent_everything(&two.laptop))
        },
    );
    two.laptop.stop();

    // The laptop may be in someone else's hands, and so may each of the
    // 30 keys that it added, the one that flooded among them. The
    // desktop is lost, and so is the phone, which is asked about.
    let new = device_started("new", &relay);
    let mut answers = vec!["hands", "lost"];
    answers.extend(std::iter::repeat_n("hands", 30));
    answers.push("lost");
    let mut at = recovers(&new, None, &two.words, &answers);
    at.says("The change is made (change 3)")
        .says("The copy is done.");
    let said = at.done();
    println!("{said}");
    // The phone, under the desktop, with the reason that it does not
    // count: and asked about.
    let of_the_phone = said
        .split("\"phone\", added since change 2, from (")
        .nth(1)
        .unwrap_or_else(|| panic!("{said}"));
    let by = of_the_phone.split(" at ").next().unwrap();
    assert!(by.ends_with(") \"desktop\""), "{by}: {said}");
    let asked = of_the_phone.split("Type `have`").next().unwrap();
    assert!(
        asked.contains(
            "That is the only fault of its addition, so Cordelia asks about it all the same."
        ),
        "{said}"
    );
    // It is removed, with the 32 that count; no key of the flood is
    // asked about, its signer being in someone else's hands.
    assert!(said.contains("removed devices (33):"), "{said}");
    assert_eq!(person_of(&new)["removed"].as_array().unwrap().len(), 33);
    // The phone and 223 of the flood's keys are shown; the other 32 kept
    // are beyond the 256 rows, and the 45 of the flood that went have no
    // row.
    assert_eq!(
        said.matches("by an addition that does not count").count(),
        224,
        "{said}"
    );
    assert!(
        said.contains(
            "Cordelia does not show 32 more added devices, beyond the 256 that it \
                       shows. It asks nothing of them."
        ),
        "{said}"
    );
    assert!(
        said.contains(
            "Cordelia read additions of 45 devices that it does not show here. This is because \
             your devices wrote more additions than a recovery keeps. Cordelia keeps at least 7 \
             of them for each device that can add devices. They are the first 7 devices that it \
             added since change 2, past the limit of 32 devices that count. A device that added \
             more than 7 possibly has one that is not shown here."
        ),
        "{said}"
    );
}

/// What `n` holds under the name `name`, by key, with its text.
fn held_under(n: &Node, name: &str) -> Vec<(String, Option<String>)> {
    let answer = n.post("/api/v1/channels/entries", json!({ "channel": name }));
    let mut held: Vec<(String, Option<String>)> = answer["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            (
                entry["key"].as_str().unwrap_or_default().to_string(),
                entry["content"].as_str().map(str::to_string),
            )
        })
        .collect();
    held.sort();
    held
}

/// **A recovery reads more channels than one connection has places for**
/// (decision 2026-10-04 §16). The relay here remembers the proofs of 16
/// channels for one connection, and the new machine goes by the same
/// number. The person has five names, in two generations: the look reads
/// ten channels of generations that were left, after the command has
/// read three, while the machine comes to hold six channels of its own.
///
/// The read counts each proof that it sends, and keeps a place back for
/// each channel of the machine's own. Where a connection has no room
/// left, it is made again, and the look goes on from the name it was at:
/// every name is read, and every file comes back. And the machine's own
/// channels have their places: what it carried is sent.
#[test]
fn a_recovery_reads_more_names_than_one_connection_has_places_for() {
    const NAMES: [&str; 5] = ["five", "four", "one", "three", "two"];
    let mut relay = node("relay", "relay", None);
    relay.proofs_on_a_connection(16);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut laptop = device_started("laptop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    let out = laptop.cli(&[
        "sync",
        "claude",
        "--dir",
        &path(&laptop.home().join(".claude")),
    ]);
    assert!(out.starts_with("Sync turned on.\n"), "{out}");
    for name in NAMES {
        let folder = laptop.home().join(format!("notes-{name}"));
        std::fs::create_dir_all(&folder).unwrap();
        let memory = claude_folder(&laptop.home(), &folder);
        std::fs::write(memory.join("a.md"), format!("written under {name}\n")).unwrap();
        let out = laptop.cli(&["sync", "map", &path(&folder), name]);
        assert!(out.contains(&format!("to {name}.")), "{out}");
    }
    let all = [&relay, &laptop];
    let each_is_held = |n: &Node| {
        NAMES.iter().try_for_each(|name| {
            let said = format!("written under {name}\n");
            (held_under(n, name) == [("a.md".to_string(), Some(said))]).then_some(())
        })
    };
    wait_for("the relay was sent each name", &all, 180, || {
        each_is_held(&laptop).and(has_sent_everything(&laptop))
    });
    // A change: each name is in two generations at the relay.
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 2).");
    drop(at);
    wait_for("the relay was sent what was carried", &all, 180, || {
        let applied = person_of(&laptop)["change"] == 2;
        (applied && person_of(&laptop)["devices"][0]["sent"] == true)
            .then_some(())
            .and(has_sent_everything(&laptop))
    });
    laptop.stop();

    let mut new = node("new", "personal", Some(relay.p2p));
    new.proofs_on_a_connection(16);
    new.start();
    wait_for("new machine healthy", &[&new], 30, || healthy(&new));
    wait_for("it reaches its relay", &[&new, &relay], 60, || {
        has_hot_peer(&new)
    });
    let mut at = recovers(&new, None, &words, &["lost"]);
    at.says("The change is made (change 3)")
        .says("The copy is done. Cordelia read 5 names, and copied in 5 versions in 5 names.");
    let said = at.done();
    println!("{said}");
    assert!(!said.contains("Could not read"), "{said}");
    // Every file came back, under each name.
    assert_eq!(each_is_held(&new), Some(()));
    // The connection had no room left, and was made again.
    let log = std::fs::read_to_string(new.log()).unwrap();
    assert!(
        log.contains("the connection to a relay is made again"),
        "{}",
        new.log_tail()
    );
    // And the machine's own channels have their places on the
    // connection there is now: what it carried is sent.
    wait_for(
        "the new machine has sent what it carried",
        &[&relay, &new],
        180,
        || has_sent_everything(&new),
    );
}

/// **A proof goes with the session it was made over** (decision
/// 2026-10-04 §16). The command is told the session of each relay's
/// connection before it asks for the phrase. Here the relay is stopped
/// and started while the command waits for the phrase, so the connection
/// that the machine has when the words are typed is another one.
///
/// The node does not send a proof on a connection that it was not made
/// for: it says that the connection changed. The command asks for the
/// sessions again, makes its proofs again, and reads: the recovery goes
/// on, and every file comes back. A relay is never said to hold nothing
/// of the phrase for this.
#[test]
fn a_recovery_reads_at_a_connection_that_changed_after_its_session_was_said() {
    let mut relay = relay_started();
    let mut laptop = device_started("laptop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    let memory = syncs_lab(&laptop);
    std::fs::write(memory.join("a.md"), ON_THE_LAPTOP).unwrap();
    wait_for(
        "the relay was sent the file",
        &[&relay, &laptop],
        180,
        || {
            (text_of(&laptop, "a.md")? == ON_THE_LAPTOP)
                .then_some(())
                .and(has_sent_everything(&laptop))
        },
    );
    laptop.stop();

    let new = device_started("new", &relay);
    let session_now = |n: &Node| -> Option<String> {
        let said = n.post("/api/v1/carry/sessions", json!({}));
        assert_eq!(said["sessions"].as_array().unwrap().len(), 1, "{said}");
        said["sessions"][0]["session"].as_str().map(str::to_string)
    };
    let through = PassesOn::to(&new);
    let mut at = new.at_terminal_through(&through.data_dir, &["recover", "--name", "new"]);
    at.says("Type your recovery phrase, one word at a time");
    // The command was told the session of the connection there is now.
    let before = session_now(&new).expect("the relay is connected");

    // The relay goes and comes back: the machine has another connection
    // to it, with a session of its own.
    relay.stop();
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    let after = wait_for("the connection is another", &[&new, &relay], 90, || {
        session_now(&new).filter(|session| *session != before)
    });

    at.types(&words);
    answers_and_yes(&mut at, &["lost"]);
    at.says("The change is made (change 2)")
        .says("The copy is done. Cordelia read 1 name, and copied in 1 version in 1 name.");
    let said = at.done();
    println!("{said}");
    assert!(!said.contains("Could not read"), "{said}");
    assert!(!said.contains("has a change"), "{said}");
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));

    // What crossed to the node: the first proof was made over the
    // session from before, and said so; the sessions were asked for
    // again; and the proofs after that were made over the new one.
    let made_over: Vec<String> = through
        .bodies("/api/v1/carry/read")
        .iter()
        .map(|body| {
            let proofs = body["channels"][0]["proofs"].as_array().unwrap();
            assert_eq!(proofs.len(), 1, "{body}");
            proofs[0]["session"].as_str().unwrap().to_string()
        })
        .collect();
    assert!(made_over.len() >= 2, "{made_over:?}");
    assert_eq!(made_over[0], before);
    assert!(
        made_over[1..].iter().all(|session| *session == after),
        "{made_over:?} {after}"
    );
    assert_eq!(through.bodies("/api/v1/carry/sessions").len(), 1);
}

/// A recovery that is cut short, and the one after it (decision
/// 2026-10-04 §9). The relay has no room for a new channel: it takes the
/// first machine's change entry, which needs none, and nothing that the
/// machine carried. The machine is then lost.
///
/// The next recovery starts from the first machine's statement, under
/// which that machine alone counts. Its personal channel is at no relay,
/// so the names are read in the generation before, where the keys that
/// the statement removed had listed them. It says that the earlier
/// recovery was cut short, and, for each removed key, how much that key
/// signed that the new channels lack. What the two devices wrote comes
/// in by `cordelia sync carry lab --from`, with both keys named in one
/// run, each by the first six words of its fingerprint: the second
/// machine never knew either by a label.
///
/// **The command never ends its look saying less than "keep this machine
/// on" while what it carried is unsent.** What is still to send is asked
/// of the relays that the node is connected to, and the node says which
/// those are from the moment a relay is reached: the first machine here
/// would otherwise be told, for as long as its governor has not ticked,
/// that no relay is connected and so that nothing waits.
#[test]
fn a_recovery_that_was_cut_short_is_recovered_from_and_the_rest_comes_by_from() {
    let mut relay = relay_started();
    let mut two = two_devices(&[&relay], None);
    let (laptop_words, desktop_words) = (
        six_words(&key_of(&two.laptop)),
        six_words(&key_of(&two.desktop)),
    );
    two.laptop.stop();
    two.desktop.stop();

    // The relay may hold what it holds now, and no more: a new channel
    // is refused, and a newer change entry is taken.
    relay.stop();
    let used = cordelia_storage::relay::used_bytes(&store_of(&relay)).unwrap();
    relay.max_storage_bytes(used);
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));

    // The first machine's governor ticks only every half minute: what
    // the command says at its end is what the node knows from when its
    // relay was reached, and not from a tick that came before that.
    let mut first = node("first", "personal", Some(relay.p2p));
    first.governor_tick_secs(30);
    first.start();
    wait_for("device healthy", &[&first], 30, || healthy(&first));
    wait_for("device reaches its relay", &[&first, &relay], 60, || {
        has_hot_peer(&first)
    });
    let mut at = recovers(&first, None, &two.words, &["lost", "lost"]);
    at.says("The change is made (change 2)")
        .says("The copy is done. Cordelia read 1 name, and copied in 2 versions in 1 name.");
    let said = at.done();
    // What it carried cannot be sent: the relay has no room for a new
    // channel.
    assert!(
        said.contains("keep this machine on: 1 name still to send"),
        "{said}"
    );
    wait_for(
        "the relay holds the first machine's change",
        &[&relay, &first],
        60,
        || holds_the_change(&relay, &first, 2).then_some(()),
    );
    assert_eq!(held(&first).len(), 2);
    // What a status goes by for that: the name is held by the recovery,
    // with no folder mapped to it, and waits whatever sync says. The
    // machine maps nothing, and sync is off on it.
    let names = person_of(&first)["names"].clone();
    assert_eq!(names["to_go"], json!(["lab"]), "{names}");
    assert_eq!(names["carried_to_go"], json!(["lab"]), "{names}");
    assert!(names["carried_to_go_since"].is_i64(), "{names}");
    first.stop();

    // The second machine.
    let second = device_started("second", &relay);
    let mut at = recovers(&second, None, &two.words, &["lost"]);
    at.says("The change is made (change 3)")
        .says("The copy is done. Cordelia read 1 name, and copied in 0 versions in 0 names.");
    let said = at.done();
    println!("{said}");
    assert!(said.contains("Cordelia recovers from change 2."), "{said}");
    assert!(said.contains("\"first\", a device of change 2."), "{said}");
    // Only the change before lists it, and what is in it does not come in
    // here: the machine does not hold it yet, and says so (decision
    // 2026-10-17 (recovery), rule 14.14).
    assert!(
        said.contains(
            "  1 name from earlier changes. This machine keeps it if something comes back in it: \
             lab"
        ),
        "{said}"
    );
    assert!(said.contains("  1 name is not on this machine."), "{said}");
    assert!(said.contains("removed devices (3):"), "{said}");
    for words in [&laptop_words, &desktop_words] {
        assert!(
            said.contains(&format!(
                "the device ({words}) wrote 1 version that is not copied in, in: lab."
            )),
            "{words}: {said}"
        );
    }
    // The relay had no room for the first machine's personal channel,
    // and holds none of it: the word that the first machine had sent
    // what it carried was not found for that. It is not said that the
    // machine never wrote it. A device that wrote nothing there, and a
    // relay that has dropped the channel, both give this.
    assert!(
        said.contains(
            "Cordelia did not find where that device wrote that it sent what it copied over. No \
             relay that answered has the list of devices and names of that device. A device that \
             wrote nothing there gives this. So does a relay that dropped the list. Possibly a \
             recovery or a change made on it stopped before its end."
        ),
        "{said}"
    );
    assert!(!said.contains("never wrote"), "{said}");
    assert!(
        said.contains("No relay that answered has the list of devices and names of change 2"),
        "{said}"
    );
    assert_eq!(names_held(&second), Vec::<String>::new());

    // It never knew either device by a label: a label names none.
    let by_label = second
        .at_terminal(&["sync", "carry", "lab", "--from", "laptop"])
        .refused();
    assert!(by_label.contains("names no removed device"), "{by_label}");
    // With no key, each removed key that signed there is listed.
    let listed = second.cli(&["sync", "carry", "lab", "--from"]);
    assert!(
        listed.contains(&format!("the device ({laptop_words}): 1 entry")),
        "{listed}"
    );
    assert!(
        listed.contains(&format!("the device ({desktop_words}): 1 entry")),
        "{listed}"
    );

    // Both keys in one run.
    let mut at = second.at_terminal(&[
        "sync",
        "carry",
        "lab",
        "--from",
        &laptop_words,
        "--from",
        &desktop_words,
    ]);
    at.says("What these removed devices wrote in lab (the newest version of each file):")
        .says("2 versions can go where the new channel has nothing.")
        .says("If someone else had one of them, they may have changed it since")
        .says("Copy in 2 versions where the new channel has nothing?")
        .types("yes");
    at.says("Type your recovery phrase, one word at a time")
        .types(&two.words);
    let said = at.done();
    assert!(said.contains("lab: 2 versions copied in"), "{said}");
    assert_eq!(text_of(&second, "a.md").as_deref(), Some(ON_THE_LAPTOP));
    assert_eq!(text_of(&second, "b.md").as_deref(), Some(ON_THE_DESKTOP));
}

/// **A recovery says at which relay the personal channel was not read**
/// (decision 2026-10-04 §9, step 3; §16). A person's two devices are set
/// up with two relays, make a second change, and are both lost. One
/// relay is down when the new machine recovers: the personal channel of
/// the change recovered from is read to its end at the other, and the
/// command goes on. Before its yes it says at which relay the channel
/// could not be read, and that devices added since and names may be
/// missing. **It says the same of the personal channel of the generation
/// before, which is read for names,** by that change's number, **and of
/// the phrase's own channel** (decision 2026-10-17 §3.2; §1, property
/// 11).
#[test]
fn a_recovery_says_at_which_relay_the_personal_channel_was_not_read() {
    let first = relay_named("relay-one");
    let mut second = relay_named("relay-two");
    let mut two = two_devices(&[&first, &second], None);
    // A second change, which lists both: the first is a generation
    // before, whose personal channel a recovery reads for names.
    let mut at = renews(&two.laptop, &["stays"], &two.words);
    at.says("The change is made (change 2).");
    drop(at);
    let all = [&first, &second, &two.laptop, &two.desktop];
    wait_for("the desktop applies change 2", &all, 120, || {
        (person_of(&two.desktop)["change"] == 2).then_some(())
    });
    wait_for("the relays were sent everything", &all, 180, || {
        has_sent_everything(&two.laptop).and(has_sent_everything(&two.desktop))
    });
    two.laptop.stop();
    two.desktop.stop();
    let new = device_at("new", &[&first, &second]);
    let down = format!("127.0.0.1:{}", second.p2p);
    second.stop();
    wait_for(
        "the new machine has lost the second relay",
        &[&first, &new],
        120,
        || {
            let lost = |relay: &Value| relay["state"] != "connected";
            relays_of(&new).iter().any(lost).then_some(())
        },
    );

    let mut at = recovers(&new, None, &two.words, &["lost", "lost"]);
    at.says("The change is made (change 3)")
        .says("The copy is done.");
    // The second relay is not reached: the command waits for the change
    // there (decision 2026-10-19 §4, rule 9), until it comes back.
    at.says("This command stays until every relay has the change.");
    second.start();
    wait_for("the second relay is up again", &[&second], 30, || {
        healthy(&second)
    });
    at.says("Every relay has the change.");
    let said = at.done();
    println!("{said}");
    assert!(said.contains("Cordelia recovers from change 2."), "{said}");
    assert!(
        said.contains(&format!(
            "Could not read the list of devices and names at {down} to its end (not reached)."
        )),
        "{said}"
    );
    let missing = format!(
        "Cordelia could not read the list of devices and names of change 2 to its end at {down}. \
         Devices added since that change, and names, are possibly not shown here."
    );
    let warned = said.find(&missing).unwrap_or_else(|| panic!("{said}"));
    let asked = said.find("Recover on this machine?").unwrap();
    assert!(warned < asked, "{said}");
    // The generation before, by its change's number.
    let before = format!(
        "Cordelia could not read the list of devices and names of change 1 to its end at {down}. \
         Names that only that list has are possibly not shown."
    );
    let warned = said.find(&before).unwrap_or_else(|| panic!("{said}"));
    assert!(warned < asked, "{said}");
    // The phrase's own channel could not be read at that relay either:
    // that is said again before the yes, since it may hold a later
    // change (decision 2026-10-17 §3.2).
    let phrase = format!(
        "Cordelia could not read the recovery phrase's own channel to its end at {down}. A later \
         change is possibly there. Cordelia makes this recovery from change 2, the latest change \
         in what Cordelia read. Only the recovery phrase writes in that channel."
    );
    let warned = said.find(&phrase).unwrap_or_else(|| panic!("{said}"));
    assert!(warned < asked, "{said}");
    // It was read to its end at one relay: what a read in part costs is
    // not said.
    assert!(
        !said.contains("Cordelia does not ask about a device that is not in what it read"),
        "{said}"
    );
    // What was read is carried.
    assert!(said.contains("  1 name: lab"), "{said}");
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
}

/// Two changes that were made apart are found at a recovery (decision
/// 2026-10-04 §9, step 2). The laptop makes a change that only the first
/// relay is shown, and the desktop one that only the second is shown:
/// each relay holds an entry that is not on the other's chain. The
/// command shows both lists and asks which to recover from, and the
/// statement it makes settles the two: each device, on either branch, is
/// answered with it and says that it was removed, and neither says that
/// two changes were made apart. Each device wrote a file under its own
/// change, and both come back, whichever change is picked.
#[test]
fn two_changes_made_apart_are_found_and_settled_at_a_recovery() {
    let mut first = relay_named("relay-one");
    let mut second = relay_named("relay-two");
    let mut laptop = device_at("laptop", &[&first, &second]);
    let mut desktop = device_at("desktop", &[&first, &second]);
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    let laptop_memory = syncs_lab(&laptop);
    let desktop_memory = syncs_lab(&desktop);
    // A change that lists both, which both apply.
    let mut at = renews(&laptop, &["stays"], &words);
    at.says("The change is made (change 2).");
    drop(at);
    let all = [&first, &second, &laptop, &desktop];
    wait_for("the desktop applies change 2", &all, 120, || {
        (person_of(&desktop)["change"] == 2).then_some(())
    });
    wait_for("both relays hold change 2", &all, 120, || {
        (holds_the_change(&first, &laptop, 2) && holds_the_change(&second, &laptop, 2))
            .then_some(())
    });

    // The laptop makes a change that only the first relay is shown.
    desktop.stop();
    second.stop();
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    wait_for(
        "the first relay holds the laptop's change",
        &[&first, &laptop],
        120,
        || holds_the_change(&first, &laptop, 3).then_some(()),
    );
    // Each writes a file under its own change, which only the relay that
    // it reaches is sent.
    let sent = |relay: &Node, device: &Node| {
        let (_, lab) = channel_of(device, "lab");
        (held_by(relay, &lab, &raw_key(device)) >= 1).then_some(())
    };
    std::fs::write(laptop_memory.join("since.md"), ON_THE_LAPTOP).unwrap();
    wait_for("the first relay has it", &[&first, &laptop], 180, || {
        sent(&first, &laptop)
    });
    laptop.stop();

    // The desktop makes one that only the second relay is shown.
    first.stop();
    second.start();
    wait_for("the second relay is up again", &[&second], 30, || {
        healthy(&second)
    });
    desktop.start();
    wait_for("the desktop is up again", &[&second, &desktop], 30, || {
        healthy(&desktop)
    });
    wait_for(
        "the desktop reaches the second relay",
        &[&second, &desktop],
        90,
        || {
            relays_of(&desktop)
                .iter()
                .any(|relay| relay["state"] == "connected")
                .then_some(())
        },
    );
    let mut at = renews(&desktop, &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    wait_for(
        "the second relay holds the desktop's change",
        &[&second, &desktop],
        120,
        || holds_the_change(&second, &desktop, 3).then_some(()),
    );
    std::fs::write(desktop_memory.join("too.md"), ON_THE_DESKTOP).unwrap();
    wait_for("the second relay has it", &[&second, &desktop], 180, || {
        sent(&second, &desktop)
    });
    desktop.stop();
    first.start();
    wait_for("the first relay is up again", &[&first], 30, || {
        healthy(&first)
    });

    // The new machine reaches both relays, and finds both changes.
    let new = device_at("new", &[&first, &second]);

    // **Where no relay handed an entry of the personal channel of the
    // change recovered from, and none said that it holds none of it, the
    // recovery is refused before anything is asked** (§9, step 3; §16).
    // The phrase's channel is read; then, while the command asks which
    // change to recover from, both relays go down. It names each relay
    // at which nothing was read, says to run the command again, and
    // makes nothing.
    let mut at = new.at_terminal(&["recover", "--name", "new"]);
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The relays have two changes that were made separately.")
        .says("Type `1` or `2` to choose the change to recover from: ");
    first.stop();
    second.stop();
    at.types("1");
    let refused = at.refused();
    assert!(
        refused.contains("could not read the list of devices and names of change 3 at any relay: "),
        "{refused}"
    );
    for relay in [&first, &second] {
        assert!(
            refused.contains(&format!("127.0.0.1:{}", relay.p2p)),
            "{refused}"
        );
    }
    assert!(
        refused.contains(
            "No relay sent any of it, and no relay said that it has none. So Cordelia does not \
             know which devices were added since that change, or which names they sync."
        ),
        "{refused}"
    );
    assert!(
        refused.contains("Run `cordelia recover` again. Nothing was done."),
        "{refused}"
    );
    assert!(
        !refused.contains("Type `have`, `lost` or `hands`"),
        "{refused}"
    );
    assert_eq!(person_of(&new)["state"], "no_phrase", "{}", person_of(&new));
    first.start();
    second.start();
    let relays = [&first, &second, &new];
    for relay in [&first, &second] {
        wait_for("the relay is up again", &relays, 30, || healthy(relay));
    }
    wait_for(
        "the new machine reaches both relays again",
        &relays,
        120,
        || {
            // As the command is told: each relay with the session of
            // its connection.
            let told = new.post("/api/v1/recover/look", json!({}));
            let sessions = told["sessions"].as_array()?;
            let reached = |relay: &Value| relay["session"].is_string();
            (sessions.len() == 2 && sessions.iter().all(reached)).then_some(())
        },
    );

    let mut at = new.at_terminal(&["recover", "--name", "new"]);
    at.says("Type your recovery phrase, one word at a time")
        .types(&words);
    at.says("The relays have two changes that were made separately.")
        .says("1. Change 3:")
        .says("2. Change 3:")
        .says("The change that the recovery makes settles the two.")
        .says("comes back only when you add them again.")
        .says("Type `1` or `2` to choose the change to recover from: ")
        .types("3");
    at.says("That is neither.")
        .says("Type `1` or `2` to choose the change to recover from: ")
        .types("1");
    answers_and_yes(&mut at, &["lost", "lost"]);
    at.says("The change is made (change 4)")
        .says("The copy is done.");
    let said = at.done();
    println!("{said}");
    assert!(said.contains("Cordelia recovers from change 3."), "{said}");
    assert!(said.contains("(change 4):"), "{said}");
    assert_eq!(person_of(&new)["change"], 4);
    assert_eq!(person_of(&new)["state"], "applied");
    // **What was sent under the change that was not picked comes back
    // too** (decision 2026-10-17 (recovery), rule 14.10).
    assert_eq!(text_of(&new, "since.md").as_deref(), Some(ON_THE_LAPTOP));
    assert_eq!(text_of(&new, "too.md").as_deref(), Some(ON_THE_DESKTOP));

    // Each device, on either branch, is answered with the statement that
    // settles them, and says that it was removed.
    laptop.start();
    desktop.start();
    let all = [&first, &second, &new, &laptop, &desktop];
    for device in [&laptop, &desktop] {
        wait_for("the device is up again", &all, 30, || healthy(device));
        wait_for("the device hears that it was removed", &all, 180, || {
            (person_of(device)["state"] == "removed").then_some(())
        });
    }
    let _: Value = person_of(&new);
}

/// What `device`, which is stopped, signs in the personal channel of the
/// change it has applied with: its key, that statement, the channel's
/// secret, and the first revision of the statement's band.
fn signs_in_the_personal_channel(
    device: &Node,
) -> (
    cordelia_crypto::identity::NodeIdentity,
    cordelia_crypto::statement::Statement,
    [u8; 32],
    u64,
) {
    use cordelia_crypto::identity::NodeIdentity;
    use cordelia_crypto::statement::SignedStatement;
    let identity = NodeIdentity::from_file(&device.data_dir().join("identity.key")).unwrap();
    let conn = store_of(device);
    let statement: Vec<u8> = conn
        .query_row("SELECT statement FROM person", [], |row| row.get(0))
        .unwrap();
    let statement = SignedStatement::from_bytes(&statement).unwrap().statement;
    let secret: Vec<u8> = conn
        .query_row(
            "SELECT secret FROM person_secrets WHERE left_at IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let secret: [u8; 32] = secret.try_into().unwrap();
    let personal = cordelia_crypto::derive::personal_secret(&secret).unwrap();
    let rev = (statement.number << cordelia_core::protocol::REV_COUNT_BITS) + 1;
    (identity, statement, personal, rev)
}

/// The words by which the device of which `signs` are what it signs with
/// ([`signs_in_the_personal_channel`]) lists each of `names`.
fn words_that_list(
    signs: &(
        cordelia_crypto::identity::NodeIdentity,
        cordelia_crypto::statement::Statement,
        [u8; 32],
        u64,
    ),
    names: &[String],
) -> Vec<cordelia_crypto::entry::CheckedEntry> {
    use cordelia_crypto::entry::{Entry, Inside, Value};
    let (signer, _, personal, rev) = signs;
    let word = |name: &String| {
        let inside = Inside {
            name: cordelia_api::names::word_name(name),
            value: Value::Text("on".into()),
            chain: Some(Vec::new()),
        };
        let entry = Entry::seal(personal, signer, *rev, &inside).unwrap();
        entry.check().unwrap()
    };
    names.iter().map(word).collect()
}

/// More names than a recovery copies over, or a line says: they stand before
/// every other.
fn more_names_than_there_is_room_for() -> Vec<String> {
    (0..1_100).map(|n| format!("a-{n:04}")).collect()
}

/// Put `entries` in the store of `relay`, which is stopped, after
/// everything it holds and in their order: a page hands them so.
fn relay_takes(relay: &Node, entries: &[cordelia_crypto::entry::CheckedEntry]) {
    use cordelia_storage::relay::{self, Asker, Room, Taken};
    let conn = rusqlite::Connection::open(relay.data_dir().join("cordelia.db")).unwrap();
    conn.busy_timeout(Duration::from_secs(10)).unwrap();
    let mut room = Room::new(1 << 40);
    let asker = Asker::ListedRelay {
        held_since: None,
        used_at: None,
    };
    let now = chrono::Utc::now().timestamp();
    for entry in entries {
        let taken = relay::take(&conn, &mut room, entry, &asker, now).unwrap();
        assert_eq!(taken, Taken::Stored);
    }
}

/// How many entries of about 64 KB fill the personal channel to some 7
/// MiB, as a relay counts it: more than one read of CARRY_READ_MAX_SECS
/// takes at what a device takes from a relay in a minute, by half again.
const FILLING: u16 = 110;

/// Put in the store of `relay`, which is stopped, FILLING entries that
/// `device` signed in the personal channel of the change it has applied,
/// each of about 64 KB: words under names that hold nothing a reader
/// keeps, which fill the channel as a relay counts it. `device` is
/// stopped.
fn fills_the_personal_channel(relay: &Node, device: &Node) {
    let words = words_of_no_name(device, FILLING, 50_000);
    assert_eq!(words[0].content.len(), 64 * 1024);
    relay_takes(relay, &words);
}

/// `count` entries that `device`, which is stopped, signs in the personal
/// channel of the change it has applied, each of `bytes` before it is
/// padded: words under names that hold nothing a reader keeps.
fn words_of_no_name(
    device: &Node,
    count: u16,
    bytes: usize,
) -> Vec<cordelia_crypto::entry::CheckedEntry> {
    use cordelia_crypto::entry::{Entry, Inside, Value};
    let (identity, _, personal, rev) = signs_in_the_personal_channel(device);
    let word = |n| {
        let inside = Inside {
            name: format!("words/{n}"),
            value: Value::Other(vec![0x5a; bytes]),
            chain: Some(Vec::new()),
        };
        let entry = Entry::seal(&personal, &identity, rev, &inside).unwrap();
        entry.check().unwrap()
    };
    (0..count).map(word).collect()
}

/// A person's two devices, which a relay of the test's own was sent
/// everything of, all stopped; and the relay, stopped, holding besides
/// some 7 MiB of words that the laptop signed in the personal channel:
/// more than one read takes.
fn a_personal_channel_larger_than_one_read() -> (Node, Two) {
    let mut relay = relay_named("relay-one");
    let mut two = two_devices(&[&relay], None);
    two.laptop.stop();
    two.desktop.stop();
    relay.stop();
    fills_the_personal_channel(&relay, &two.laptop);
    (relay, two)
}

/// `cordelia recover` on `new`, at a terminal: the phrase `words`, and
/// then what it says until it has said that it reads the personal
/// channel on at `relay`, with how far the first round read.
fn recovers_and_reads_on(new: &Node, words: &str, relay: &str) -> AtTerminal {
    let mut at = new.at_terminal(&["recover", "--name", new.name]);
    at.says("Type your recovery phrase, one word at a time")
        .types(words);
    at.says(
        "Cordelia recovers from change 1. It asks each relay for the list of your devices and \
         names...",
    )
    .says(
        "The list of devices and names of change 1 is larger than one read. Cordelia reads \
               on at ",
    )
    .says(relay)
    .says(
        ". A relay can have up to 16 MiB of it, which takes up to 5 reads. Cordelia makes up \
             to 4 more reads. Each read takes up to 2 minutes, and some time beyond that.",
    )
    .says("Press Ctrl-C to stop here. Then nothing is made.")
    .says(&format!("  {relay}: "))
    .says(" MiB read so far.");
    at
}

/// **A recovery reads a personal channel larger than one read to its
/// end** (decision 2026-10-17 §3.2, §3.3; §1, property 10). The laptop
/// fills the personal channel with some 7 MiB of words, and the desktop's
/// record of a phone is the last entry the relay holds. The first round
/// reads part of the channel; the recovery says that it reads on, says
/// how far each round read, and that the channel was read to its end;
/// and it asks about the phone, which the desktop added. Read once, as a
/// recovery read before, the phone has no row.
#[test]
fn a_recovery_reads_a_personal_channel_larger_than_one_read_to_its_end() {
    use cordelia_crypto::addition::Addition;
    use cordelia_crypto::entry::{Entry, Inside, Value as Held};
    use cordelia_crypto::identity::NodeIdentity;
    use cordelia_crypto::statement::Device;
    let (mut relay, two) = a_personal_channel_larger_than_one_read();
    // The desktop adds a phone: its record comes after the words.
    let (desktop, statement, personal, rev) = signs_in_the_personal_channel(&two.desktop);
    let phone = NodeIdentity::from_seed([0x7c; 32]).unwrap().public_key();
    let now = chrono::Utc::now().timestamp();
    let record = Addition::under(
        &statement,
        Device::new(phone, "phone").unwrap(),
        desktop.public_key(),
        now as u64,
    )
    .unwrap()
    .sign(&desktop)
    .unwrap();
    let inside = Inside {
        name: cordelia_api::person::added_name(&phone).unwrap(),
        value: Held::Other(record.to_bytes().unwrap()),
        chain: Some(Vec::new()),
    };
    let added = Entry::seal(&personal, &desktop, rev, &inside)
        .unwrap()
        .check()
        .unwrap();
    relay_takes(&relay, &[added]);
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));

    let new = device_at("new", &[&relay]);
    let named = format!("127.0.0.1:{}", relay.p2p);
    let mut at = recovers_and_reads_on(&new, &two.words, &named);
    at.says(&format!("  {named}: read to its end, "));
    // The phone is asked about, with the laptop and the desktop.
    answers_and_yes(&mut at, &["lost", "lost", "lost"]);
    at.says("The change is made (change 2)")
        .says("The copy is done.");
    let said = at.done();
    println!("{said}");
    // Three were asked about: the phone is the third.
    assert!(
        said.contains("\"phone\", added since change 1, from "),
        "{said}"
    );
    assert!(said.contains("removed devices (3):"), "{said}");
    // It was read to its end: nothing is said of a read in part.
    assert!(!said.contains("read in part"), "{said}");
    assert!(!said.contains("to its end at"), "{said}");
    assert!(said.contains("  1 name: lab"), "{said}");
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
}

/// A page of a channel, as a stand-in for a relay hands it.
type Page = Vec<cordelia_crypto::entry::Entry>;

/// **A recovery whose relay goes away while it reads on says that it was not
/// reached, and goes on to its yes and to the look** (decision 2026-10-17
/// §3.2, §3.3; §1, properties 10 and 11; rule 14.6). The first round reads
/// the personal channel in part. In the second the relay hands `then`, a
/// page each, and goes away: what it handed fixes where it stops, and no
/// clock. It is waited for until that round ends, and is not asked again.
/// The command says that it read the channel in part there, and why; says
/// before its yes what a read in part costs; and, the relay back again,
/// takes the yes, and the look carries what was read.
///
/// `parts` is given what is in the channel, and an entry that no reader
/// keeps. It gives the page of the first round, and `then`.
fn a_recovery_whose_relay_goes_away_goes_on_to_the_look(
    parts: impl FnOnce(Page, Page) -> (Page, Vec<Page>),
) {
    use cordelia_crypto::entry::Entry;
    let rt = tokio::runtime::Runtime::new().unwrap();
    let goes = rt.block_on(async { stand_in_relay() });
    let relay = relay_started();
    let mut two = two_devices(&[&relay], None);
    let kept = two
        .laptop
        .post("/api/v1/carry/phrase/look", json!({ "name": "lab" }));
    let change = hex::decode(kept["entry"].as_str().unwrap()).unwrap();
    let change = Entry::from_wire(&change).unwrap();
    two.laptop.stop();
    two.desktop.stop();
    let (_, lab) = channel_of(&two.laptop, "lab");
    let (_, _, personal, _) = signs_in_the_personal_channel(&two.laptop);
    let personal = cordelia_crypto::derive::channel_id(&personal).unwrap();
    let in_it = entries_of(&two.laptop, &personal);
    goes.serves(lab, &entries_of(&two.laptop, &lab));
    goes.serves(personal, &in_it);
    goes.serves(change.channel, std::slice::from_ref(&change));
    let word = words_of_no_name(&two.laptop, 1, 50).remove(0);
    let (first, then) = parts(in_it, vec![word.into_entry()]);
    // A page of another channel's entry ends a turn, at the place before it.
    // It is asked for twice: in the turn of the first page, which is less
    // than a turn's, and in the next, where the place has not moved. That
    // ends the round before its time, in part.
    let mut pages = vec![first, vec![change.clone()], vec![change]];
    pages.extend(then);
    goes.hands_and_goes(personal, pages);

    let named = format!("127.0.0.1:{}", goes.port);
    let mut new = node_with_relays(
        "new",
        "personal",
        &[(named.clone(), Some(goes.key.clone()))],
    );
    new.start();
    wait_for("new healthy", &[&new], 30, || healthy(&new));
    let connected = || {
        let set_up = relays_of(&new);
        (set_up.len() == 1 && set_up[0]["state"] == "connected").then_some(())
    };
    wait_for("the new machine reaches the relay", &[&new], 90, connected);
    let mut at = recovers_and_reads_on(&new, &two.words, &named);
    let began = std::time::Instant::now();
    // Whoever waits is told that the relay is gone, and not slow.
    at.says("  Cordelia waits for ").says("not reached now): ");
    at.says(&format!("  {named}: "))
        .says(", because it was not reached.");
    // It was not asked in another round.
    let took = began.elapsed();
    let round = Duration::from_secs(cordelia_core::protocol::CARRY_READ_MAX_SECS);
    assert!(took < round + Duration::from_secs(60), "{took:?}");
    goes.comes_back();
    // The look reads over the connections that the node has: one with a
    // session, as the node says it of the relay.
    wait_for("the new machine reaches it again", &[&new], 120, || {
        let said = new.post("/api/v1/carry/sessions", json!({}));
        let sessions = said["sessions"].as_array()?;
        let reached = |at: &Value| at["relay"] == named && at["session"].is_string();
        sessions.iter().any(reached).then(connected)?
    });
    answers_and_yes(&mut at, &["lost", "lost"]);
    at.says("The change is made (change 2)")
        .says("The copy is done.");
    let said = at.done();
    println!("{said}");
    let warned = said
        .find(&format!(
            "Cordelia read the list of devices and names of change 1 to its end at no relay. It \
             read it in part at {named} (it was not reached). Devices added since that change, \
             and names, are possibly not in what Cordelia read. A relay that sends it too slowly \
             for a full list, or stops, leaves it in part."
        ))
        .unwrap_or_else(|| panic!("{said}"));
    let yes = said.find("Recover on this machine?").unwrap();
    assert!(warned < yes, "{said}");
    assert!(!said.contains("it sends too little"), "{said}");
    assert!(said.contains("  1 name: lab"), "{said}");
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
}

/// [`a_recovery_whose_relay_goes_away_goes_on_to_the_look`], where the relay
/// goes away before it hands a page in the second round.
#[test]
fn a_recovery_whose_relay_stops_before_a_page_says_that_it_was_not_reached() {
    a_recovery_whose_relay_goes_away_goes_on_to_the_look(|in_it, _| (in_it, Vec::new()));
}

/// [`a_recovery_whose_relay_goes_away_goes_on_to_the_look`], where the relay
/// goes away after one page of the second round, long before the time is
/// over: that page holds everything that a reader keeps, and what it brought
/// is kept. It is little, and the relay is not one that is slow.
#[test]
fn a_recovery_whose_relay_stops_after_a_page_says_that_it_was_not_reached() {
    a_recovery_whose_relay_goes_away_goes_on_to_the_look(|in_it, word| (word, vec![in_it]));
}

/// How long a test waits for a recovery's wait that waits out a relay's
/// five minutes out of reach to end.
const OUT_OF_REACH_WAITED: Duration = Duration::from_secs(600);

/// What no line of a recovery's wait says: that the machine may be
/// closed (decision 2026-10-19 §4, rule 9).
fn says_not_that_it_may_be_closed(said: &str) {
    assert!(!said.contains("may be closed"), "{said}");
    assert!(!said.contains("You can close this machine"), "{said}");
}

/// **A recovery ends not done where a relay lacks the change** (decision
/// 2026-10-19 §4, rule 9). The new machine is set up with a relay that
/// answers and with one whose name does not resolve. After the look it
/// says R0, waits, says S2, then S8, S9 and S10, and ends with status 3,
/// some five minutes after the change. It never says that the machine
/// may be closed. Set up with the relay alone, a recovery ends at R1, with
/// status 0.
#[test]
#[ignore = "it waits out a relay's five minutes out of reach: about seven minutes"]
fn a_recovery_ends_not_done_where_a_relay_lacks_the_change() {
    use std::time::Instant;
    let relay = relay_started();
    let mut two = two_devices(&[&relay], None);
    two.laptop.stop();
    two.desktop.stop();
    let reached = format!("127.0.0.1:{}", relay.p2p);
    let mut new = node_with_relays(
        "new",
        "personal",
        &[(reached.clone(), None), (NO_SUCH_NAME.to_string(), None)],
    );
    new.start();
    wait_for("device healthy", &[&new], 30, || healthy(&new));
    wait_for(
        "the new machine reaches the relay",
        &[&relay, &new],
        90,
        || {
            let connected = |at: &Value| at["state"] == "connected";
            relays_of(&new).iter().any(connected).then_some(())
        },
    );
    let mut at = recovers(&new, None, &two.words, &["lost", "lost"]);
    at.says("The change is made (change 2)")
        .says("The copy is done.");
    let made = Instant::now();
    at.says(
        "This command stays until every relay has the change. It ends sooner, with status 3, in \
         one case. That is when each relay that possibly does not have it cannot be reached, or \
         refuses it, for five minutes. If you stop this command, nothing else stops. The node \
         continues, and the recovery stays made. Until the wait ends, each line below starts \
         with its time, in UTC.",
    );
    let (status, said) = at.ends_with_status_within(OUT_OF_REACH_WAITED);
    println!("{said}");
    assert!(
        made.elapsed() >= Duration::from_secs(240),
        "it ended after {:?}:\n{said}",
        made.elapsed()
    );
    assert_eq!(status, Some(3), "{said}");
    for line in [
        format!(
            "keep this machine on, because {NO_SUCH_NAME} cannot be reached from here. It \
             possibly does not have the change yet. It has not answered since"
        ),
        format!(
            "  {NO_SUCH_NAME} cannot be reached from here. It possibly does not have the change. It \
             has not answered since"
        ),
        format!(
            "A device of yours that reaches only {NO_SUCH_NAME} possibly does not know of the \
             change."
        ),
        "It looks its name up every 30 seconds.".to_string(),
        format!(
            "The change is not known to be at {NO_SUCH_NAME}. This command ends here, with status \
             3. It does not say that you can close this machine."
        ),
    ] {
        assert!(said.contains(&line), "{line}\n{said}");
    }
    // The relay that holds the change has no line of S8.
    assert!(
        !said.contains(&format!("  {reached} has the change")),
        "{said}"
    );
    says_not_that_it_may_be_closed(&said);
    new.stop();

    // Set up with the relay alone: every relay holds the change, R1, and
    // status 0, with no wait.
    let alone = device_at("alone", &[&relay]);
    let mut at = recovers(&alone, None, &two.words, &["lost"]);
    at.says("The change is made (change 3)")
        .says("The copy is done.");
    let (status, said) = at.ends_with_status_within(Duration::from_secs(180));
    println!("{said}");
    assert_eq!(status, Some(0), "{said}");
    assert!(said.contains("Every relay has the change."), "{said}");
    assert!(
        !said.contains("This command stays until every relay has the change."),
        "{said}"
    );
    says_not_that_it_may_be_closed(&said);
}

/// How many entries the store of `relay` holds, of channels from their
/// secrets.
fn entries_at(relay: &Node) -> i64 {
    store_of(relay)
        .query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
        .unwrap_or(0)
}

/// Whether the store of `relay` holds each entry that `device` signed
/// (`signer` is its key), at the revision at which the store of `device`
/// holds it or a later one: what the device wrote has been sent to the
/// relay, and is not only in its own store. `false` where the device holds
/// nothing that it signed.
fn holds_what_it_signed(relay: &Node, device: &Node, signer: &[u8; 32]) -> bool {
    let signed: Vec<(Vec<u8>, Vec<u8>, i64)> = {
        let held = store_of(device);
        let Ok(mut rows) =
            held.prepare("SELECT channel_id, slot, rev FROM entries WHERE author = ?1")
        else {
            return false;
        };
        let read = rows.query_map(rusqlite::params![signer.as_slice()], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        });
        match read.and_then(|read| read.collect()) {
            Ok(signed) => signed,
            Err(_) => return false,
        }
    };
    let at = store_of(relay);
    !signed.is_empty()
        && signed.iter().all(|(channel, slot, rev)| {
            at.query_row(
                "SELECT EXISTS(SELECT 1 FROM entries WHERE channel_id = ?1 AND slot = ?2 \
                 AND author = ?3 AND rev >= ?4)",
                rusqlite::params![channel, slot, signer.as_slice(), rev],
                |row| row.get(0),
            )
            .unwrap_or(false)
        })
}

/// **A recovery says before its yes where what was carried is at a relay
/// that it did not read** (decision 2026-10-19 §4, rule 10, case 3). A
/// laptop with relays A and B, which their operator lists together,
/// removes the desktop while B is down: once B is out of reach, it writes
/// the carried word, naming A. It is lost, and B, started again, pulls
/// what A holds. A new machine set up with B alone reads the laptop's
/// personal channel there, and says R2 with its second ending before its
/// yes: it is not set up with A. Set up with A and B where A is down, it
/// says R2 with its first ending: reach A. Each answers no, and nothing
/// is made.
#[test]
#[ignore = "it waits out a relay's five minutes out of reach: about nine minutes"]
fn a_recovery_says_before_its_yes_where_what_was_carried_is_at_a_relay_it_did_not_reach() {
    let id_of = |n: &Node| n.cli(&["id"]).trim().to_string();
    let mut a = node("relay-a", "relay", None);
    let mut b = node_with_relays(
        "relay-b",
        "relay",
        &[(format!("localhost:{}", a.p2p), Some(id_of(&a)))],
    );
    a.add_relay(&format!("localhost:{}", b.p2p), Some(&id_of(&b)));
    a.start();
    b.start();
    wait_for("both relays healthy", &[&a, &b], 30, || {
        healthy(&a).and(healthy(&b))
    });
    let (a_key, a_named) = (id_of(&a), format!("127.0.0.1:{}", a.p2p));
    let mut two = two_devices(&[&a, &b], None);
    two.desktop.stop();
    b.stop();

    // The laptop removes the desktop while B is down. Its wait ends not
    // done once B is out of reach, and it writes that what it carried is
    // at A.
    let mut at = renews(&two.laptop, &["removed"], &two.words);
    at.says("The change is made (change 2).");
    let (status, said) = at.ends_with_status_within(OUT_OF_REACH_WAITED);
    assert_eq!(status, Some(3), "{said}");
    let own = key_of(&two.laptop);
    let word = wait_for(
        "the laptop writes its carried word",
        &[&a, &two.laptop],
        180,
        || {
            let seen = person_of(&two.laptop);
            let row = seen["devices"]
                .as_array()?
                .iter()
                .find(|d| d["key"] == own)?;
            row["carried_word"]
                .is_object()
                .then(|| row["carried_word"].clone())
        },
    );
    assert_eq!(word["keys"], json!([a_key]), "{word}");
    assert_eq!(word["not_yet"], 1, "{word}");
    // The laptop's own view shows the word once its store holds it, and
    // the word is sent to A after that; `renew` may have ended before the
    // word was written, as end 3 asks nothing of it. So the laptop stops
    // only once A holds the word, and all else that it signed: what B is
    // to pull from A.
    let signer = cordelia_crypto::bech32::decode_public_key(&own).unwrap();
    wait_for(
        "A holds what the laptop signed, its carried word among it",
        &[&a, &two.laptop],
        60,
        || holds_what_it_signed(&a, &two.laptop, &signer).then_some(()),
    );
    two.laptop.stop();

    // B, started again, pulls what A holds.
    b.start();
    wait_for("relay B healthy again", &[&b], 30, || healthy(&b));
    wait_for("B holds what A holds", &[&a, &b], 180, || {
        let (at_a, at_b) = (entries_at(&a), entries_at(&b));
        (at_a > 0 && at_a == at_b && holds_the_change(&b, &two.laptop, 2)).then_some(())
    });

    let refused_by_no = |new: &Node| -> String {
        let mut at = new.at_terminal(&["recover", "--name", new.name]);
        at.says("Type your recovery phrase, one word at a time")
            .types(&two.words);
        answers_and(&mut at, &["lost"], "no");
        let (status, said) = at.ends_with_status_within(Duration::from_secs(120));
        assert_eq!(status, Some(0), "{said}");
        // Nothing was made.
        assert!(!said.contains("The change is made"), "{said}");
        said
    };
    let carried = |said: &str, to: &str| {
        let first = format!(
            "wrote that it sent what it copied over to {to}. It had not yet sent it to 1 other \
             relay that it was set up with. This machine has read none of it. This recovery \
             copies in only once, so what that device copied over is possibly only there."
        );
        let at = said
            .find(&first)
            .unwrap_or_else(|| panic!("{first}\n{said}"));
        let yes = said.find("Recover on this machine?").unwrap();
        assert!(at < yes, "{said}");
    };

    // Set up with B alone: not set up with A, which the word names by its
    // key.
    let new = device_at("new", &[&b]);
    let said = refused_by_no(&new);
    println!("{said}");
    carried(&said, &format!("the relay with key {a_key}"));
    assert!(
        said.contains(&format!(
            "To bring it in with this recovery, answer no. On this machine, set up the relay \
             with key {a_key}. The configuration of that device names it, in its \
             `[[network.bootnodes]]`. Then run `cordelia recover` again. If you answer yes, it \
             comes in later only with `cordelia sync carry <name> --from <device>` and the \
             recovery phrase. That works once this machine reaches that relay."
        )),
        "{said}"
    );
    drop(new);

    // Set up with A, by its key, and B, where A is down: reach A.
    a.stop();
    let mut again = node_with_relays(
        "again",
        "personal",
        &[
            (a_named.clone(), Some(a_key.clone())),
            (format!("127.0.0.1:{}", b.p2p), None),
        ],
    );
    again.start();
    wait_for("device healthy", &[&again], 30, || healthy(&again));
    wait_for("the machine reaches B", &[&b, &again], 90, || {
        let connected = |at: &Value| at["state"] == "connected";
        relays_of(&again).iter().any(connected).then_some(())
    });
    let said = refused_by_no(&again);
    println!("{said}");
    carried(&said, &a_named);
    assert!(
        said.contains(&format!(
            "To bring it in with this recovery, answer no. Make sure that this machine can reach \
             {a_named}. Then run `cordelia recover` again. If you answer yes, it comes in later \
             only with `cordelia sync carry <name> --from <device>` and the recovery phrase. \
             That works once this machine reaches {a_named}."
        )),
        "{said}"
    );
    again.stop();
}

/// **A recovery ends with status 3 where its look cannot be waited for,
/// where the device has since applied another change, and on an error
/// during the wait** (decision 2026-10-19 §4, rule 9): the recovery is
/// made, and is not known to be at every relay. The program is taken away
/// before the change is made, so that it cannot be run again for the
/// wait: the command says where to look, and that the machine is to be
/// kept on. The error is said on standard error, with that the change is
/// made and is not to be made again. So it ends where a node of another
/// version is in this one's place during the wait, and where the look
/// says of a relay what the command cannot read.
#[test]
fn a_recovery_ends_with_3_where_its_look_cannot_be_waited_for_or_on_an_error() {
    let relay = relay_started();
    let mut laptop = device_started("laptop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    wait_for("the relay holds the change", &[&relay, &laptop], 60, || {
        holds_the_change(&relay, &laptop, 1).then_some(())
    });
    laptop.stop();

    let mut new = device_started("new", &relay);
    let away = new.home().join("taken-away");
    std::fs::create_dir_all(&away).unwrap();
    let program = away.join("cordelia");
    std::fs::copy(common::BIN, &program).unwrap();
    new.bin = Some(program.clone());
    let mut at = new.at_terminal(&["recover", "--name", "new"]);
    new.bin = None;
    at.says("Type your recovery phrase, one word at a time");
    std::fs::remove_file(&program).unwrap();
    at.types(&words);
    answers_and_yes(&mut at, &["lost"]);
    at.says("The change is made (change 2)");
    let (status, said) = at.ends_with_status_within(Duration::from_secs(60));
    assert_eq!(status, Some(3), "{said}");
    assert!(
        said.contains("This command could not continue to say what Cordelia copied in"),
        "{said}"
    );
    assert!(
        said.contains("Keep this machine on until nothing is left to send."),
        "{said}"
    );
    assert_eq!(person_of(&new)["change"], 2);

    // The device has since applied another change than the one waited for.
    let out = new.command(&["recover-made", "7"]);
    let said = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{said}");
    assert!(
        said.contains("This device is on another change now. Run `cordelia devices` to see it."),
        "{said}"
    );
    // A node of another version in this one's place during the wait, and
    // a look of which a relay's reach cannot be read: each ends the wait
    // as an error, with status 3, and not by waiting for ever (decision
    // 2026-10-19 §4, rule 9).
    let other_version = Answers::in_the_place_of(&new, |path, answer| {
        if path == "/api/v1/status" {
            answer["version"] = "0.0.1-another".into();
        }
    });
    let unreadable = Answers::in_the_place_of(&new, |path, answer| {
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
        let at = new.at_terminal_through(&through.data_dir, &["recover-made", "2"]);
        let (status, said) = at.ends_with_status_within(Duration::from_secs(60));
        assert_eq!(status, Some(3), "{said}");
        assert!(
            said.contains("The change is made (change 2). This command could not continue: "),
            "{said}"
        );
        assert!(said.contains(why), "{said}");
        assert!(!said.contains("Every relay has the change."), "{said}");
    }
    // The node cannot be asked.
    new.stop();
    let out = new.command(&["recover-made", "2"]);
    let error = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{error}");
    assert!(
        error.contains("The change is made (change 2). This command could not continue: "),
        "{error}"
    );
    assert!(
        error.contains(
            "Do not make the change again. `cordelia devices` shows if each relay has it."
        ),
        "{error}"
    );
}

// ── A thief, and one relay that does its worst (decision 2026-10-17
//    (recovery), section 14) ─────────────────────────────────────────

/// The secret of the change that `n` follows.
fn secret_of(n: &Node) -> [u8; 32] {
    let secret: Vec<u8> = store_of(n)
        .query_row(
            "SELECT secret FROM person_secrets WHERE left_at IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    secret.try_into().unwrap()
}

/// The channel of `name` under the change that `n` follows: its secret and
/// its ID.
fn channel_of(n: &Node, name: &str) -> ([u8; 32], [u8; 32]) {
    let own = cordelia_crypto::derive::own_secret(&secret_of(n), name).unwrap();
    (own, cordelia_crypto::derive::channel_id(&own).unwrap())
}

/// The key of `n`.
fn raw_key(n: &Node) -> [u8; 32] {
    cordelia_crypto::bech32::decode_public_key(&key_of(n)).unwrap()
}

/// How many entries of `channel` that `author` signed `relay` holds.
fn held_by(relay: &Node, channel: &[u8; 32], author: &[u8; 32]) -> i64 {
    store_of(relay)
        .query_row(
            "SELECT COUNT(*) FROM entries WHERE channel_id = ?1 AND author = ?2",
            rusqlite::params![channel.as_slice(), author.as_slice()],
            |row| row.get(0),
        )
        .unwrap_or(0)
}

/// A folder of its own of `n` is mapped to `name`: the memory folder.
fn syncs_name(n: &Node, name: &str) -> PathBuf {
    let folder = n.home().join(format!("folder-{name}"));
    std::fs::create_dir_all(&folder).unwrap();
    let memory = claude_folder(&n.home(), &folder);
    let out = n.cli(&["sync", "map", &path(&folder), name]);
    assert!(out.contains(&format!("to {name}.")), "{out}");
    memory
}

/// [`two_devices`] at `relay`, with a change since that lists both, so that
/// the desktop is no device that the laptop added since: what is said of
/// the laptop is not said of it.
fn two_devices_in_a_change(relay: &Node) -> Two {
    let two = two_devices(&[relay], None);
    let mut at = renews(&two.laptop, &["stays"], &two.words);
    at.says("The change is made (change 2).");
    drop(at);
    let all = [relay, &two.laptop, &two.desktop];
    wait_for("the desktop applies change 2", &all, 120, || {
        (person_of(&two.desktop)["change"] == 2).then_some(())
    });
    wait_for("the relay was sent what each carried", &all, 180, || {
        has_sent_everything(&two.laptop).and(has_sent_everything(&two.desktop))
    });
    two
}

/// The laptop also syncs `aaa`, whose one file it wrote, and the relay was
/// sent it: a name that comes before `lab`.
fn and_a_name_before_it(relay: &Node, two: &Two) -> [u8; 32] {
    let memory = syncs_name(&two.laptop, "aaa");
    std::fs::write(memory.join("f.md"), "in aaa\n").unwrap();
    let (_, aaa) = channel_of(&two.laptop, "aaa");
    let laptop = raw_key(&two.laptop);
    wait_for("the relay holds aaa", &[relay, &two.laptop], 180, || {
        (held_by(relay, &aaa, &laptop) >= 1 && has_sent_everything(&two.laptop).is_some())
            .then_some(())
    });
    aaa
}

/// The entries of `channel` that `n` holds.
fn entries_of(n: &Node, channel: &[u8; 32]) -> Vec<cordelia_crypto::entry::Entry> {
    cordelia_storage::entries::channel_entries_after(&store_of(n), channel, 0, 100)
        .unwrap()
        .into_iter()
        .map(|held| held.entry)
        .collect()
}

/// A new machine that is set up with `relay` and with the stand-in
/// `other`, and is connected to both.
fn new_at_both(relay: &Node, other: &StandIn) -> Node {
    let at = [
        (format!("127.0.0.1:{}", relay.p2p), None),
        (format!("127.0.0.1:{}", other.port), Some(other.key.clone())),
    ];
    let mut new = node_with_relays("new", "personal", &at);
    new.start();
    wait_for("new healthy", &[&new], 30, || healthy(&new));
    wait_for("new reaches both", &[&new], 120, || {
        let set_up = relays_of(&new);
        (set_up.len() == 2 && set_up.iter().all(|relay| relay["state"] == "connected"))
            .then_some(())
    });
    new
}

/// A list of shared channels of the largest form, whose acts are signed by
/// nobody: a device that counts can write it.
fn a_largest_list(maker: [u8; 32], salt: u8) -> Vec<u8> {
    use cordelia_core::protocol::*;
    use cordelia_crypto::acts::*;
    use cordelia_crypto::share::{Card, Relays};
    fn act<T>(item: T, maker: [u8; 32]) -> Act<T> {
        Act {
            item,
            time: 1_760_000_000,
            count: 0,
            maker,
            signature: [7; 64],
        }
    }
    let filler = |n: usize| {
        let mut id = [salt; 32];
        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
        id
    };
    let long = "n".repeat(AGENT_MESSAGE_NAME_MAX_BYTES);
    let relays = || {
        let key = |n: u8| {
            let one = cordelia_crypto::identity::NodeIdentity::from_seed([n; 32]).unwrap();
            one.public_key()
        };
        Relays::new(&[key(1), key(2)]).unwrap()
    };
    let filing = |n: usize| {
        let card = Card::make(relays()).unwrap();
        let filing = Filing {
            channel: card.channel_id().unwrap(),
            card,
            name: long.clone(),
            came: Came::Taken(filler(1000 + n)),
        };
        act(filing, maker)
    };
    let dropped = |n: usize| {
        let channel = filler(2000 + n);
        act(Dropped { channel }, maker)
    };
    let subscription = |n: usize| {
        let subscription = Subscription {
            channel: filler(3000 + n),
            agent: long.clone(),
            subscribed: true,
        };
        act(subscription, maker)
    };
    let label = |n: usize| {
        let label = Label {
            key: filler(4000 + n),
            label: Some("l".repeat(SHARED_LABEL_MAX_BYTES)),
        };
        act(label, maker)
    };
    let list = SharedList {
        filings: (0..SHARED_MAX_CHANNELS).map(filing).collect(),
        drops: (0..SHARED_MAX_DROPPED).map(dropped).collect(),
        subscriptions: (0..SHARED_MAX_SUBSCRIPTIONS).map(subscription).collect(),
        labels: (0..SHARED_MAX_LABELS).map(label).collect(),
    };
    list.to_value(cordelia_api::names::is_a_name).unwrap()
}

/// **What a stolen device writes cannot make a recovery too large to be
/// made** (decision 2026-10-17 (recovery), rule 14.5). The laptop signs
/// records of 40 keys, and under each key a list of shared channels of the
/// largest size. The recovery hands its node one list, of what it takes,
/// and is made.
#[test]
fn lists_that_a_stolen_device_plants_do_not_stop_a_recovery() {
    use cordelia_crypto::entry::{Entry, Inside, Value as Held};
    const PLANTED: u16 = 40;
    let mut relay = relay_named("relay-one");
    let mut two = two_devices_in_a_change(&relay);
    two.laptop.stop();
    two.desktop.stop();
    relay.stop();
    let (laptop, _, personal, rev) = signs_in_the_personal_channel(&two.laptop);
    signs_records(&two.laptop, PLANTED);
    let channel = cordelia_crypto::derive::channel_id(&personal).unwrap();
    // The records, as the laptop's store holds them now, and the lists.
    let added: BTreeSet<[u8; 32]> = {
        let slot_key = cordelia_crypto::derive::slot_key(&personal).unwrap();
        (0..PLANTED)
            .map(|n| cordelia_api::person::added_name(&nobodys(n).public_key()).unwrap())
            .map(|name| cordelia_crypto::slots::slot_id(&slot_key, &name))
            .collect()
    };
    let mut planted: Vec<_> = entries_of(&two.laptop, &channel)
        .into_iter()
        .filter(|entry| added.contains(&entry.slot) && entry.author == laptop.public_key())
        .map(|entry| entry.check().unwrap())
        .collect();
    assert_eq!(planted.len(), PLANTED as usize);
    for n in 0..PLANTED {
        let key = nobodys(n);
        let inside = Inside {
            name: cordelia_crypto::acts::list_name(&key.public_key()).unwrap(),
            value: Held::Other(a_largest_list(key.public_key(), n as u8)),
            chain: Some(Vec::new()),
        };
        let entry = Entry::seal(&personal, &key, rev, &inside).unwrap();
        planted.push(entry.check().unwrap());
    }
    relay_takes(&relay, &planted);
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));

    let new = device_at("new", &[&relay]);
    // Of those it added, as many count as a person may have devices, and
    // each is asked about.
    let mut answers = vec!["hands", "lost"];
    let counted = cordelia_core::protocol::MAX_COUNTED_DEVICES - answers.len();
    answers.extend(std::iter::repeat_n("hands", counted));
    let mut at = recovers(&new, None, &two.words, &answers);
    let made = [
        "The change is made (change 3)",
        "Nothing was made",
        "The node's answer was lost",
        "does not say that it made",
    ];
    assert_eq!(at.says_one_of(&made), 0, "{}", at.said);
    at.says("The copy is done.");
    let said = at.done();
    println!("{said}");
    assert_eq!(person_of(&new)["change"], 3);
    stands_directly_above_the_yes(&said, &new, &two);
    // What the desktop wrote is back, and nothing of the laptop's.
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
    assert_eq!(text_of(&new, "a.md"), None);
}

/// **The change that the phrase will sign stands directly above the yes**
/// (decision 2026-10-17 (recovery), rule 14.7): between its heading and the
/// question there is that change and nothing else. It is a change of the
/// machine `new` alone, which removes the two devices and every other that
/// was said to be gone.
fn stands_directly_above_the_yes(said: &str, new: &Node, two: &Two) {
    let lines: Vec<&str> = said.lines().map(str::trim_end).collect();
    let heading = "The change that the recovery phrase will sign (change 3):";
    let from = lines.iter().rposition(|line| *line == heading).unwrap();
    let asks = "After a yes, Ctrl-C stops this command, but not the recovery.";
    let to = lines.iter().rposition(|line| *line == asks).unwrap();
    assert_eq!(lines[to + 1], "Recover on this machine?");
    let between = &lines[from + 1..to];
    let shown = |of: &Node| cordelia_crypto::fingerprint::shown(&raw_key(of));
    assert_eq!(
        between[..3],
        [
            format!("  made on ({}) \"new\"", shown(new)),
            "  devices (1):".to_string(),
            format!("    ({}) \"new\"  (this machine)", shown(new)),
        ]
    );
    assert_eq!(between[to - from - 2], "", "a line of space");
    let removed = &between[3..between.len() - 1];
    assert_eq!(
        removed[0],
        format!("  removed devices ({}):", removed.len() - 1)
    );
    // Each by its words, and the name that its row was shown by, if any.
    for (gone, name) in [(&two.laptop, "laptop"), (&two.desktop, "desktop")] {
        let by_name = format!("    ({}), \"{name}\"", shown(gone));
        assert!(removed.contains(&by_name.as_str()), "{between:#?}");
    }
    for line in &removed[1..] {
        let words = line
            .strip_prefix("    (")
            .and_then(|line| line.split(')').next());
        let words = words.unwrap_or_else(|| panic!("{line:?}: {between:#?}"));
        assert_eq!(words.split(' ').count(), 4, "{line:?}");
    }
}

/// How long each part of a recovery took, as a person waited for it.
struct Waited {
    /// From the phrase to the first question.
    to_the_first_question: Duration,
    /// From the yes to the change.
    to_the_change: Duration,
    /// From the change to the end of the copy.
    to_the_copy: Duration,
}

/// **One relay that does its worst costs a recovery time, within a bound,
/// and nothing else** (decision 2026-10-17 (recovery), rules 14.1 to
/// 14.8). It hands the phrase's channel, the list of devices and names,
/// and each name, an entry every eight seconds, and always says that there
/// is more; and it gives the new machine no leave. The other relay hands
/// everything at once.
///
/// Each name comes back. While it waits the command says for which relay;
/// it says before the yes, and after the copy, at which relay it could not
/// read, what brings in the rest, and how the relay is taken out.
#[test]
#[ignore = "it waits out the reads at a relay that stalls: five minutes"]
fn a_relay_that_stalls_costs_a_recovery_time_and_nothing_else() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let hostile = rt.block_on(async { stand_in_relay() });
    let relay = relay_started();
    let mut two = two_devices(&[&relay], None);
    let aaa = and_a_name_before_it(&relay, &two);
    // The change entry that the laptop keeps, as the phrase's channel holds
    // it at a relay.
    let kept = two
        .laptop
        .post("/api/v1/carry/phrase/look", json!({ "name": "lab" }));
    let change = hex::decode(kept["entry"].as_str().unwrap()).unwrap();
    let change = cordelia_crypto::entry::Entry::from_wire(&change).unwrap();
    two.laptop.stop();
    two.desktop.stop();
    let (_, lab) = channel_of(&two.laptop, "lab");
    let (_, _, personal, _) = signs_in_the_personal_channel(&two.laptop);
    let personal = cordelia_crypto::derive::channel_id(&personal).unwrap();
    for channel in [aaa, lab, personal] {
        hostile.serves(channel, &entries_of(&two.laptop, &channel));
    }
    hostile.serves(change.channel, &[change]);
    {
        let mut script = hostile.script.lock().unwrap();
        script.no_leave = true;
        script.stalls = Some(Duration::from_secs(8));
    }
    let new = new_at_both(&relay, &hostile);
    let named = format!("127.0.0.1:{}", hostile.port);

    let mut at = new.at_terminal(&["recover", "--name", "new"]);
    at.says("Type your recovery phrase, one word at a time")
        .types(&two.words);
    let began = std::time::Instant::now();
    let waits = format!("Cordelia waits for {named} (");
    at.says(&waits)
        .says(" seconds so far, 30 at most.")
        .says("Cordelia recovers from change 1.")
        .says(&waits)
        .says(" seconds so far, 120 at most.")
        .says("Type `have`, `lost` or `hands`: ");
    let to_the_first_question = began.elapsed();
    answers_and_yes_from_the_first(&mut at, &["lost", "lost"]);
    let began = std::time::Instant::now();
    // It counts the channels that it waits for: the two names, and the names of
    // secrets, which every recovery asks for (decision 2026-12-22 (secrets), rule 8).
    at.says(&waits)
        .says(" KB sent, 0 of 3 read): ")
        .says(" seconds so far, 120 at most.")
        .says("The change is made (change 2)");
    let to_the_change = began.elapsed();
    let began = std::time::Instant::now();
    at.says(
        "The copy is done. Cordelia read 0 of 2 names to the end at every relay, and copied in 3 \
         versions in 2 names.",
    );
    let waited = Waited {
        to_the_first_question,
        to_the_change,
        to_the_copy: began.elapsed(),
    };
    at.hears_for(Duration::from_secs(3));
    let said = at.said.clone();
    drop(at);
    println!("{said}");
    println!(
        "waited {:?} to the first question, {:?} from the yes to the change, {:?} for the copy",
        waited.to_the_first_question, waited.to_the_change, waited.to_the_copy
    );
    // At most: 30 seconds for the phrase's channel and 120 for the list,
    // and 120 for the names, each with one page in flight at its end.
    let page = Duration::from_secs(20);
    assert!(waited.to_the_first_question < Duration::from_secs(150) + 2 * page);
    assert!(waited.to_the_change < Duration::from_secs(120) + page);
    assert!(waited.to_the_copy < Duration::from_secs(10));

    // Before the yes: at which relay, and what to do about it.
    let before = &said[..said.find("Recover on this machine?").unwrap()];
    assert!(
        before.contains(&format!(
            "Cordelia could not read the list of devices and names of change 1 to its end at \
             {named} (it sends too little)."
        )),
        "{before}"
    );
    let taken_out = format!(
        "{named} did not answer, or sent too little. If {named} stays so, take it out of \
         `[[network.bootnodes]]` in the configuration of this machine. Then restart the node."
    );
    assert!(before.contains(&taken_out), "{before}");
    // After the copy: the same relay, that something is possibly missing
    // whatever the other says, and the command for each name.
    let after = &said[said.find("The copy is done.").unwrap()..];
    assert!(
        after.contains(&format!(
            "Cordelia could not read 2 names to the end at {named}: aaa, lab. Another relay says \
             that it sent all that it has of them."
        )),
        "{after}"
    );
    assert!(after.contains(&taken_out), "{after}");
    assert!(
        after.contains("Something of those names is possibly missing here."),
        "{after}"
    );
    for name in ["aaa", "lab"] {
        let command = format!("    cordelia sync carry {name} --from \"");
        assert!(after.contains(&command), "{after}");
    }

    // Both names are back, whole.
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
    assert_eq!(
        held_under(&new, "aaa"),
        [("f.md".to_string(), Some("in aaa\n".to_string()))]
    );
}

/// [`answers_and_yes`], where the first question was waited for already.
fn answers_and_yes_from_the_first(at: &mut AtTerminal, answers: &[&str]) {
    at.types(answers[0]);
    for answer in &answers[1..] {
        at.says("Type `have`, `lost` or `hands`: ").types(answer);
    }
    at.says("The change that the recovery phrase will sign")
        .says("Recover on this machine?")
        .says("Type yes to go on")
        .types("yes");
}

/// **A relay that is connected and gives no leave keeps nothing from a
/// recovery, nor from the carry after it** (decision 2026-10-17
/// (recovery), rules 14.3 and 14.4). The look asks no relay for the new
/// channels. And `cordelia sync carry lab --from laptop` goes by the other
/// relay, and names this one, with how it is taken out.
#[test]
fn a_relay_that_gives_no_leave_keeps_nothing_from_a_recovery() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let hostile = rt.block_on(async { stand_in_relay() });
    hostile.script.lock().unwrap().no_leave = true;
    let relay = relay_started();
    let mut two = two_devices_in_a_change(&relay);
    two.laptop.stop();
    two.desktop.stop();
    let new = new_at_both(&relay, &hostile);
    let named = format!("127.0.0.1:{}", hostile.port);

    let mut at = recovers(&new, None, &two.words, &["hands", "lost"]);
    at.says("The change is made (change 3)");
    let copied = at.says_one_of(&["The copy is done.", "Cordelia copied in nothing."]);
    at.hears_for(Duration::from_secs(3));
    println!("{}", at.said);
    assert_eq!(copied, 0, "{}", at.said);
    drop(at);
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
    assert_eq!(text_of(&new, "a.md"), None);

    // What the laptop wrote comes in by its own command.
    let mut at = new.at_terminal(&["sync", "carry", "lab", "--from", "laptop"]);
    let judged = at.says_one_of(&[
        "Type yes to go on",
        "Cordelia could not read the new channel of lab",
    ]);
    println!("{}", at.said);
    assert_eq!(judged, 0, "{}", at.said);
    at.types("yes")
        .says("Type your recovery phrase, one word at a time")
        .types(&two.words);
    let (ok, said) = at.ends();
    println!("{said}");
    assert!(ok, "{said}");
    assert!(said.contains("lab: 1 version copied in."), "{said}");
    assert!(
        said.contains(&format!(
            "Cordelia could not read the new channel to its end at {named}. It goes by the other \
             relays."
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!("If {named} stays so, take it out of")),
        "{said}"
    );
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
}

/// **What fills one name keeps a recovery from no other** (decision
/// 2026-10-17 (recovery), rule 14.2). The laptop filled `aaa` with more
/// than a relay hands in the time of the look. What the desktop wrote
/// there, and in `lab`, comes back all the same, since each name has its
/// turn.
#[test]
#[ignore = "it reads for the whole time of a look: four minutes"]
fn a_name_that_a_stolen_device_fills_keeps_a_recovery_from_no_other() {
    use cordelia_crypto::entry::{Entry, Inside, Value as Held};
    let mut relay = relay_named("relay-one");
    let mut two = two_devices_in_a_change(&relay);
    let memory = syncs_name(&two.desktop, "aaa");
    std::fs::write(memory.join("f.md"), "in aaa\n").unwrap();
    let (own, aaa) = channel_of(&two.desktop, "aaa");
    let desktop = raw_key(&two.desktop);
    wait_for("the relay holds aaa", &[&relay, &two.desktop], 180, || {
        (held_by(&relay, &aaa, &desktop) >= 1 && has_sent_everything(&two.desktop).is_some())
            .then_some(())
    });
    two.laptop.stop();
    two.desktop.stop();
    relay.stop();
    let (laptop, _, _, rev) = signs_in_the_personal_channel(&two.laptop);
    let filler: Vec<_> = (0..90)
        .map(|n| {
            let inside = Inside {
                name: format!("filler-{n}.md"),
                value: Held::Text("x".repeat(50_000)),
                chain: Some(Vec::new()),
            };
            let entry = Entry::seal(&own, &laptop, rev, &inside).unwrap();
            entry.check().unwrap()
        })
        .collect();
    relay_takes(&relay, &filler);
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    let new = device_at("new", &[&relay]);
    let mut at = recovers(&new, None, &two.words, &["hands", "lost"]);
    at.says("The change is made (change 3)")
        .says("The copy is done.");
    at.hears_for(Duration::from_secs(3));
    let said = at.said.clone();
    println!("{said}");
    drop(at);
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
    assert_eq!(
        held_under(&new, "aaa"),
        [("f.md".to_string(), Some("in aaa\n".to_string()))]
    );
    assert!(
        said.contains(&format!(
            "Cordelia could not read 1 name to the end at 127.0.0.1:{}: aaa.",
            relay.p2p
        )),
        "{said}"
    );
    assert!(
        said.contains("Something of that name is possibly missing here."),
        "{said}"
    );
    // The one relay was sending as it should: it is not one to take out.
    assert!(!said.contains("take it out of"), "{said}");
}

/// The stolen laptop filled `lab` with more than a relay hands in one read,
/// and the desktop wrote `late.md` after that. With `beside_a_bad_relay`,
/// another relay says that it holds `lab` and hands nothing of it.
///
/// The recovery says that something of `lab` is possibly missing, and the
/// very command that copies it in; and that command does.
fn what_stands_behind_a_filled_name_comes_in(beside_a_bad_relay: bool) {
    use cordelia_crypto::entry::{Entry, Inside, Value as Held};
    use cordelia_crypto::identity::NodeIdentity;
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut relay = relay_named("relay-one");
    let mut two = two_devices_in_a_change(&relay);
    two.laptop.stop();
    two.desktop.stop();
    relay.stop();
    let (own, lab) = channel_of(&two.desktop, "lab");
    let (laptop, _, _, rev) = signs_in_the_personal_channel(&two.laptop);
    let desktop = NodeIdentity::from_file(&two.desktop.data_dir().join("identity.key")).unwrap();
    let sealed = |by: &NodeIdentity, file: &str, text: String| {
        let inside = Inside {
            name: file.into(),
            value: Held::Text(text),
            chain: Some(Vec::new()),
        };
        let entry = Entry::seal(&own, by, rev, &inside).unwrap();
        entry.check().unwrap()
    };
    let mut planted: Vec<_> = (0..120)
        .map(|n| sealed(&laptop, &format!("filler-{n}.md"), "x".repeat(50_000)))
        .collect();
    const LATE: &str = "the desktop's last words\n";
    planted.push(sealed(&desktop, "late.md", LATE.into()));
    relay_takes(&relay, &planted);
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    let hostile = beside_a_bad_relay.then(|| {
        let hostile = rt.block_on(async { stand_in_relay() });
        hostile.serves(lab, &[]);
        hostile
    });
    let new = match &hostile {
        Some(hostile) => new_at_both(&relay, hostile),
        None => device_at("new", &[&relay]),
    };
    let mut at = recovers(&new, None, &two.words, &["hands", "lost"]);
    at.says("The change is made (change 3)")
        .says("The copy is done.");
    at.hears_for(Duration::from_secs(3));
    let said = at.said.clone();
    println!("{said}");
    drop(at);
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
    assert_eq!(text_of(&new, "late.md"), None);
    assert!(
        said.contains(&format!(
            "Cordelia could not read 1 name to the end at 127.0.0.1:{}: lab.",
            relay.p2p
        )),
        "{said}"
    );
    assert!(
        said.contains("Something of that name is possibly missing here."),
        "{said}"
    );
    assert!(!said.contains("take it out of"), "{said}");
    // The command, as it stands there.
    let command = said
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("cordelia sync carry lab --from \"")
        })
        .unwrap_or_else(|| panic!("no command: {said}"));
    let words = command.trim_end_matches('"');
    assert_eq!(words, six_words(&key_of(&two.desktop)));

    let mut at = new.at_terminal(&["sync", "carry", "lab", "--from", words]);
    at.says("This is more than one read. Cordelia reads on from where it is.")
        .says(&format!(
            "127.0.0.1:{}: Cordelia read all that it has, ",
            relay.p2p
        ))
        .says("Copy in 1 version where the new channel has nothing?")
        .says("Type yes to go on")
        .types("yes")
        .says("Type your recovery phrase, one word at a time")
        .types(&two.words);
    let (ok, said) = at.ends();
    println!("{said}");
    assert!(ok, "{said}");
    assert!(said.contains("lab: 1 version copied in."), "{said}");
    assert!(!said.contains("take it out of"), "{said}");
    assert_eq!(text_of(&new, "late.md").as_deref(), Some(LATE));
    assert_eq!(text_of(&new, "filler-0.md"), None);
}

/// **What stands behind what a thief wrote is reached** (decision
/// 2026-10-17 (recovery), rule 14.13), where the honest relay is the only
/// one.
#[test]
#[ignore = "it reads for as long as a filled name takes: six minutes"]
fn what_stands_behind_a_filled_name_comes_in_from_the_only_relay() {
    what_stands_behind_a_filled_name_comes_in(false);
}

/// The same, beside a relay that says it sent all that it has of the name,
/// and sent nothing.
#[test]
#[ignore = "it reads for as long as a filled name takes: six minutes"]
fn what_stands_behind_a_filled_name_comes_in_beside_a_relay_that_hides_it() {
    what_stands_behind_a_filled_name_comes_in(true);
}

/// **A relay that sends a little at a time holds nobody** (decision
/// 2026-10-17 (recovery), rule 14.13): after one reading the person says
/// whether `--from` reads on there. They do not, and what the other relay
/// sent comes in.
#[test]
#[ignore = "it waits out a read at a relay that stalls: three minutes"]
fn a_relay_that_sends_a_little_at_a_time_holds_no_carry_up() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let hostile = rt.block_on(async { stand_in_relay() });
    let relay = relay_started();
    let mut two = two_devices_in_a_change(&relay);
    two.laptop.stop();
    two.desktop.stop();
    let new = new_at_both(&relay, &hostile);
    let mut at = recovers(&new, None, &two.words, &["hands", "lost"]);
    at.says("The copy is done.");
    at.hears_for(Duration::from_secs(1));
    drop(at);
    let (_, lab) = channel_of(&two.laptop, "lab");
    hostile.serves(lab, &entries_of(&two.laptop, &lab));
    hostile.script.lock().unwrap().stalls = Some(Duration::from_secs(8));
    let named = format!("127.0.0.1:{}", hostile.port);

    let mut at = new.at_terminal(&["sync", "carry", "lab", "--from", "laptop"]);
    at.says(&format!(
        "{named} still has more. Cordelia can read on there for up to 2 minutes."
    ))
    .says("Type yes to read on, or anything else to go on without the rest: ")
    .types("no")
    .says("Copy in 1 version where the new channel has nothing?")
    .says("Type yes to go on")
    .types("yes")
    .says("Type your recovery phrase, one word at a time")
    .types(&two.words);
    let (ok, said) = at.ends();
    println!("{said}");
    assert!(ok, "{said}");
    assert!(said.contains("lab: 1 version copied in."), "{said}");
    assert!(
        said.contains(&format!("If {named} stays so, take it out of")),
        "{said}"
    );
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
}

/// **Every name that a stolen device listed is said, before the yes and
/// afterwards** (decision 2026-10-17 (recovery), rules 14.7 and 14.13).
/// The laptop listed 30 names that stand before every other, and `letters`,
/// which no other device lists. `cordelia sync carry --from laptop`, with no
/// name, lists them all, and asks for no phrase.
#[test]
fn every_name_that_a_stolen_device_listed_can_be_seen() {
    use cordelia_crypto::entry::{Entry, Inside, Value as Held};
    let mut relay = relay_named("relay-one");
    let mut two = two_devices_in_a_change(&relay);
    two.laptop.stop();
    two.desktop.stop();
    relay.stop();
    let (laptop, _, personal, rev) = signs_in_the_personal_channel(&two.laptop);
    let mut names: Vec<String> = (0..30).map(|n| format!("a-{n:02}")).collect();
    names.push("letters".into());
    let words: Vec<_> = names
        .iter()
        .map(|name| {
            let inside = Inside {
                name: cordelia_api::names::word_name(name),
                value: Held::Text("on".into()),
                chain: Some(Vec::new()),
            };
            let entry = Entry::seal(&personal, &laptop, rev, &inside).unwrap();
            entry.check().unwrap()
        })
        .collect();
    relay_takes(&relay, &words);
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    let new = device_at("new", &[&relay]);
    let mut at = recovers(&new, None, &two.words, &["hands", "lost"]);
    at.says("The change is made (change 3)")
        .says("The copy is done.");
    at.hears_for(Duration::from_secs(1));
    let said = at.said.clone();
    println!("{said}");
    drop(at);
    let left_out = format!("list them: {}.", names.join(", "));
    assert!(said.contains(&left_out), "{said}");

    // With no device named it lists each one's: here the desktop's too.
    let of_laptop = new
        .at_terminal(&["sync", "carry", "--from", "laptop"])
        .done();
    println!("{of_laptop}");
    assert!(
        of_laptop.contains("\"laptop\" listed 31 names that this device does not have:"),
        "{of_laptop}"
    );
    let lines: Vec<&str> = of_laptop.lines().map(str::trim_end).collect();
    for name in &names {
        assert!(lines.contains(&format!("  {name}").as_str()), "{of_laptop}");
    }
    assert!(
        of_laptop.contains(
            "\"laptop\" listed 1 name that this device lists too. Some of its files can still be \
             missing:"
        ),
        "{of_laptop}"
    );
    assert!(!of_laptop.contains("\"desktop\""), "{of_laptop}");
    let of_all = new.cli(&["sync", "carry", "--from"]);
    assert!(
        of_all.contains("\"desktop\" listed 1 name that this device lists too.")
            && of_all.contains("\"laptop\" listed 31 names"),
        "{of_all}"
    );
}

/// **What a removed device lists in an earlier change takes no place on a new
/// machine** (decision 2026-10-17 (recovery), rule 14.14). The desktop wrote
/// `letters`, which the laptop does not sync, and was removed. Since then it
/// lists 30 names more in the change it was in, where nothing is. The laptop
/// is lost too. The relay and the new machine know few channels on a
/// connection, so that a few names tell.
///
/// The person sees each name before the yes, and how many are not on the
/// machine after it. The machine holds `lab` alone, sends what it carried,
/// adds a device, and copies in what the desktop wrote in `letters`.
#[test]
fn names_that_a_removed_device_lists_take_no_place_on_a_new_machine() {
    let mut relay = node("relay", "relay", None);
    relay.proofs_on_a_connection(16);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut two = two_devices(&[&relay], None);
    let letters = syncs_name(&two.desktop, "letters");
    std::fs::write(letters.join("l.md"), "a letter\n").unwrap();
    let (_, channel) = channel_of(&two.desktop, "letters");
    let desktop = raw_key(&two.desktop);
    wait_for(
        "the relay holds letters",
        &[&relay, &two.desktop],
        180,
        || (held_by(&relay, &channel, &desktop) == 1).then_some(()),
    );
    let signs = signs_in_the_personal_channel(&two.desktop);
    two.desktop.stop();
    let mut at = removes(&two.laptop, &key_of(&two.desktop), &[], &two.words);
    at.says("The change is made (change 2).");
    drop(at);
    wait_for("the laptop sent all", &[&relay, &two.laptop], 180, || {
        (person_of(&two.laptop)["change"] == 2)
            .then_some(())
            .and(has_sent_everything(&two.laptop))
    });
    two.laptop.stop();
    relay.stop();
    let mut names: Vec<String> = (0..30).map(|n| format!("a-{n:02}")).collect();
    relay_takes(&relay, &words_that_list(&signs, &names));
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));

    let mut new = node("new", "personal", Some(relay.p2p));
    new.proofs_on_a_connection(16);
    new.start();
    wait_for("new machine healthy", &[&new], 30, || healthy(&new));
    wait_for("it reaches its relay", &[&new, &relay], 60, || {
        has_hot_peer(&new)
    });
    let mut at = recovers(&new, None, &two.words, &["lost"]);
    at.says("The change is made (change 3)")
        .says("The copy is done.");
    let said = at.done();
    println!("{said}");
    names.push("letters".into());
    let before_the_yes = format!(
        "  31 names from earlier changes. This machine keeps those in which something comes back: \
         {}",
        names.join(", ")
    );
    let lines: Vec<&str> = said.lines().map(str::trim_end).collect();
    assert!(lines.contains(&"  1 name: lab"), "{said}");
    assert!(lines.contains(&before_the_yes.as_str()), "{said}");
    assert!(
        lines.contains(
            &"  31 names are not on this machine. Only earlier changes list them, and nothing came \
              back in them."
        ),
        "{said}"
    );
    // What the desktop wrote is said, in both names.
    assert!(
        said.contains("wrote 2 versions that are not copied in, in: lab, letters."),
        "{said}"
    );
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
    assert_eq!(names_held(&new), ["lab"]);

    // Its passes are whole: it sends all, and adds a device.
    wait_for("the machine sent all", &[&relay, &new], 180, || {
        has_sent_everything(&new)
    });
    let phone = device_at("phone", &[&relay]);
    adds(&new, &phone, "phone");

    // What the desktop wrote is still to be had, and the name is held then.
    let mut at = new.at_terminal(&["sync", "carry", "letters", "--from", &key_of(&two.desktop)]);
    at.says("Copy in 1 version where the new channel has nothing?")
        .says("Type yes to go on")
        .types("yes")
        .says("Type your recovery phrase, one word at a time")
        .types(&two.words);
    let (ok, said) = at.ends();
    println!("{said}");
    assert!(ok, "{said}");
    assert!(said.contains("letters: 1 version copied in."), "{said}");
    assert_eq!(names_held(&new), ["lab", "letters"]);
}

/// **However many names a stolen device lists, what the others list comes
/// back** (decision 2026-10-17 (recovery), rule 14.15). The laptop is said to
/// be lost, and lists 1,100 names in the change that is recovered from. `lab`
/// stands after them all, and the desktop lists it too. It comes back, with
/// what each wrote. The person is told after the copy how many names were
/// left out. And the machine has room on a connection: it sends what it
/// carried, and adds a device.
#[test]
#[ignore = "the first pass of a machine with 512 names takes minutes: about three"]
fn a_lost_device_that_lists_many_names_takes_no_place_of_another() {
    let mut relay = relay_named("relay-one");
    let mut two = two_devices(&[&relay], None);
    two.laptop.stop();
    two.desktop.stop();
    relay.stop();
    let signs = signs_in_the_personal_channel(&two.laptop);
    let many = more_names_than_there_is_room_for();
    relay_takes(&relay, &words_that_list(&signs, &many));
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    let new = device_at("new", &[&relay]);
    let mut at = recovers(&new, None, &two.words, &["lost", "lost"]);
    at.says("The copy is done.");
    let said = at.done();
    println!("{said}");
    let (held, most) = (
        names_held(&new),
        cordelia_core::protocol::RECOVERY_MAX_NAMES,
    );
    assert!(held.contains(&"lab".to_string()), "{said}");
    assert_eq!(held.len(), most);
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
    let left_out = format!(
        "  {} names were left out of this copy. To see the names of a removed device, run \
         `cordelia sync carry --from <device>`.",
        many.len() + 1 - most
    );
    let lines: Vec<&str> = said.lines().map(str::trim_end).collect();
    assert!(lines.contains(&left_out.as_str()), "{said}");
    // Its first pass proves and reads the channel of every name.
    let ((_, lab), own) = (channel_of(&new, "lab"), raw_key(&new));
    wait_for(
        "the relay holds what it carried",
        &[&relay, &new],
        600,
        || (held_by(&relay, &lab, &own) == 2).then_some(()),
    );
    let phone = device_at("phone", &[&relay]);
    adds(&new, &phone, "phone");
}

/// **In earlier changes too** (decision 2026-10-17 (recovery), rule 14.15).
/// The phone was removed by change 2, of which the desktop never heard. Since
/// then the phone lists 1,100 names in change 1, the only one that lists the
/// desktop's `zz-letters`. The laptop and the desktop are lost: what the
/// desktop wrote there comes back, and the machine holds nothing of the
/// phone's names.
#[test]
fn a_name_of_before_comes_back_beside_many_that_a_removed_device_lists() {
    let mut relay = relay_named("relay-one");
    let mut two = two_devices(&[&relay], None);
    let mut phone = device_at("phone", &[&relay]);
    adds(&two.laptop, &phone, "phone");
    wait_for("the phone is a device", &[&relay, &phone], 120, || {
        (person_of(&phone)["state"] == "applied").then_some(())
    });
    writes_letters(&relay, &two.desktop, "zz-letters");
    two.desktop.stop();
    phone.stop();
    let signs = signs_in_the_personal_channel(&phone);
    let mut at = removes(&two.laptop, &key_of(&phone), &["stays"], &two.words);
    at.says("The change is made (change 2).");
    drop(at);
    wait_for("the laptop sent all", &[&relay, &two.laptop], 180, || {
        (person_of(&two.laptop)["change"] == 2)
            .then_some(())
            .and(has_sent_everything(&two.laptop))
    });
    two.laptop.stop();
    relay.stop();
    let many = more_names_than_there_is_room_for();
    relay_takes(&relay, &words_that_list(&signs, &many));
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    let new = device_at("new", &[&relay]);
    let mut at = recovers(&new, None, &two.words, &["lost", "lost"]);
    at.says("The copy is done.");
    let said = at.done();
    println!("{said}");
    assert_eq!(names_held(&new), ["lab", "zz-letters"]);
    assert_eq!(
        held_under(&new, "zz-letters"),
        [("l.md".to_string(), Some("a letter\n".to_string()))]
    );
}

/// `device` syncs `name`, which no other device does, and `relay` was sent
/// the one file that it wrote there.
fn writes_letters(relay: &Node, device: &Node, name: &str) {
    let memory = syncs_name(device, name);
    std::fs::write(memory.join("l.md"), "a letter\n").unwrap();
    let (_, channel) = channel_of(device, name);
    let own = raw_key(device);
    wait_for("the relay holds the letter", &[relay, device], 180, || {
        (held_by(relay, &channel, &own) == 1 && has_sent_everything(device).is_some()).then_some(())
    });
}

/// **A name that only a device in someone else's hands lists is said**
/// (decision 2026-10-17 (recovery), rule 14.15), also where it lists it in an
/// earlier change alone. The desktop never heard of change 2, and alone lists
/// `letters`, in change 1. The person sees it before the yes among the names
/// that are left out, and after the copy how many those are. The command that
/// is named lists it.
#[test]
fn a_name_that_only_a_device_in_other_hands_lists_is_said() {
    let relay = relay_named("relay-one");
    let mut two = two_devices(&[&relay], None);
    writes_letters(&relay, &two.desktop, "letters");
    two.desktop.stop();
    let mut at = renews(&two.laptop, &["stays"], &two.words);
    at.says("The change is made (change 2).");
    drop(at);
    wait_for("the laptop sent all", &[&relay, &two.laptop], 180, || {
        (person_of(&two.laptop)["change"] == 2)
            .then_some(())
            .and(has_sent_everything(&two.laptop))
    });
    two.laptop.stop();
    let new = device_at("new", &[&relay]);
    let mut at = recovers(&new, None, &two.words, &["lost", "hands"]);
    at.says("The copy is done.");
    let said = at.done();
    println!("{said}");
    assert!(
        said.contains(
            "1 name is left out. Only devices that Cordelia copies in nothing from, or that do \
             not count, list it: letters."
        ),
        "{said}"
    );
    assert!(
        said.contains("  1 name was left out of this copy. To see the names of a removed device,"),
        "{said}"
    );
    let listed = new.cli(&["sync", "carry", "--from"]);
    assert!(
        listed.lines().any(|line| line.trim_end() == "  letters"),
        "{listed}"
    );
}

/// **A relay that is away for a moment is not lost for the copy, and a
/// command that is stopped does not stop a recovery** (decision 2026-10-17
/// (recovery), rules 14.2 and 14.5). The one relay goes away as the person
/// says yes, and the person presses Ctrl-C. Run again, the command waits for
/// the recovery that is being made. The relay comes back, and so does
/// everything.
#[test]
fn a_relay_that_is_away_and_a_command_that_is_stopped_cost_a_recovery_nothing() {
    let mut relay = relay_named("relay-one");
    let mut two = two_devices_in_a_change(&relay);
    two.laptop.stop();
    two.desktop.stop();
    let mut new = device_at("new", &[&relay]);
    let mut at = new.at_terminal(&["recover", "--name", "new"]);
    at.says("Type your recovery phrase, one word at a time")
        .types(&two.words);
    for _ in 0..2 {
        at.says("Type `have`, `lost` or `hands`: ").types("lost");
    }
    at.says("After a yes, Ctrl-C stops this command, but not the recovery.")
        .says("Type yes to go on");
    relay.stop();
    at.types("yes")
        .says("Cordelia reads what your devices wrote, at every relay. This takes up to 2 minutes");
    let looks = |new: &Node| new.post("/api/v1/recover/look", json!({}));
    wait_for("the node makes it", &[&new], 30, || {
        (looks(&new)["making"] == true).then_some(())
    });
    // It ends as Ctrl-C ends it at a person's terminal. This one is not the
    // command's own, so the command is sent a signal: the one that a test
    // run in the background does not have it ignore.
    let pid = at.pid().to_string();
    let sent = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status();
    assert!(sent.unwrap().success());
    let (ok, stopped) = at.ends();
    assert!(!ok, "{stopped}");
    let mut again = new.at_terminal(&["recover"]);
    again.says("This machine makes a recovery now. An earlier `cordelia recover` began it");
    relay.start();
    again
        .says("This machine has already recovered (change 3). Nothing more is made.")
        .says("The copy is done. Cordelia read 1 name, and copied in 2 versions in 1 name.");
    println!("{}", again.said);
    drop(again);
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
    let of_it = looks(&new);
    assert_eq!(
        (&of_it["recovered"], &of_it["cut_off"], &of_it["making"]),
        (&json!(3), &json!(false), &json!(false)),
        "{of_it}"
    );
    // Where the node went down before the copy had ended, that is said.
    new.stop();
    {
        let conn = rusqlite::Connection::open(new.data_dir().join("cordelia.db")).unwrap();
        cordelia_storage::meta::set(&conn, "person.look_pending", "1").unwrap();
    }
    new.start();
    wait_for("the new machine is up again", &[&new], 30, || healthy(&new));
    let after = new.at_terminal(&["recover"]).done();
    assert!(
        after.contains("The node stopped before it had copied in everything."),
        "{after}"
    );
}

/// **Where no relay answers in the two minutes after the yes, nothing is
/// made** (decision 2026-10-17 (recovery), rule 14.5): the command names the
/// relay that did not, and the machine follows no phrase. Once the relay is
/// back the recovery is made.
#[test]
#[ignore = "it waits out the reads at a relay that is down: three minutes"]
fn a_recovery_that_no_relay_answers_makes_nothing() {
    let mut relay = relay_named("relay-one");
    let mut two = two_devices_in_a_change(&relay);
    two.laptop.stop();
    two.desktop.stop();
    let new = device_at("new", &[&relay]);
    let mut at = new.at_terminal(&["recover", "--name", "new"]);
    at.says("Type your recovery phrase, one word at a time")
        .types(&two.words);
    for _ in 0..2 {
        at.says("Type `have`, `lost` or `hands`: ").types("lost");
    }
    at.says("Type yes to go on");
    relay.stop();
    at.types("yes");
    let said = at.refused();
    println!("{said}");
    let refused = format!(
        "no relay answered after your yes. This one did not: 127.0.0.1:{}.",
        relay.p2p
    );
    assert!(said.contains(&refused), "{said}");
    assert!(said.trim_end().ends_with("Nothing was made."), "{said}");
    assert!(!said.contains("The change is made"), "{said}");
    let looks = new.post("/api/v1/recover/look", json!({}));
    assert_eq!(
        (&looks["follows_a_phrase"], &looks["recovered"]),
        (&json!(false), &json!(null)),
        "{looks}"
    );
    relay.start();
    wait_for("the machine reaches it again", &[&new], 120, || {
        (relays_of(&new)[0]["state"] == "connected").then_some(())
    });
    let mut at = recovers(&new, None, &two.words, &["lost", "lost"]);
    at.says("The change is made (change 3)")
        .says("The copy is done.");
    drop(at);
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
    assert_eq!(text_of(&new, "b.md").as_deref(), Some(ON_THE_DESKTOP));
}

/// **What `--from` read is not lost where no relay is there after the
/// phrase** (decision 2026-10-17 (recovery), rule 14.13): the command says so
/// and asks, and takes it once a relay is back. The phrase is not typed
/// again, and nothing that was left is read again.
#[test]
fn what_was_read_is_kept_where_no_relay_is_there_after_the_phrase() {
    let mut relay = relay_named("relay-one");
    let mut two = two_devices_in_a_change(&relay);
    two.laptop.stop();
    two.desktop.stop();
    let new = device_at("new", &[&relay]);
    let mut at = recovers(&new, None, &two.words, &["hands", "lost"]);
    at.says("The copy is done.");
    drop(at);
    let connected = |is: bool| {
        wait_for("the relay is there, or is not", &[&new], 120, || {
            ((relays_of(&new)[0]["state"] == "connected") == is).then_some(())
        });
    };
    let mut at = new.at_terminal(&["sync", "carry", "lab", "--from", "laptop"]);
    at.says("Copy in 1 version where the new channel has nothing?")
        .says("Type yes to go on")
        .types("yes")
        .says("Type your recovery phrase, one word at a time");
    relay.stop();
    connected(false);
    at.types(&two.words)
        .says("lab: nothing was copied in. Cordelia could not read the new channel at any relay.")
        .says("Cordelia keeps what it showed you for an hour.")
        .says("Type yes to go on");
    assert_eq!(text_of(&new, "a.md"), None);
    relay.start();
    connected(true);
    let (ok, said) = {
        at.types("yes");
        at.ends()
    };
    println!("{said}");
    assert!(ok, "{said}");
    assert!(said.contains("lab: 1 version copied in."), "{said}");
    assert_eq!(
        said.matches("Type your recovery phrase").count(),
        1,
        "{said}"
    );
    assert_eq!(text_of(&new, "a.md").as_deref(), Some(ON_THE_LAPTOP));
}

/// **A name of many files is copied in, and the command says so** (decision
/// 2026-10-17 (recovery), rule 14.5): the node signs a version for each, and
/// answers meanwhile. Nothing after the change says that nothing was made.
#[test]
fn a_name_of_many_files_comes_back_and_the_command_says_so() {
    use cordelia_crypto::entry::{Entry, Inside, Value as Held};
    use cordelia_crypto::identity::NodeIdentity;
    // More than are signed in the time that a request waits to be read. On
    // four cores the command soon asks the one thread that would be busy.
    const FILES: usize = 1_000;
    let mut relay = relay_named("relay-one");
    let mut two = two_devices_in_a_change(&relay);
    two.laptop.stop();
    two.desktop.stop();
    relay.stop();
    let (own, _) = channel_of(&two.desktop, "lab");
    let (_, _, _, rev) = signs_in_the_personal_channel(&two.desktop);
    let desktop = NodeIdentity::from_file(&two.desktop.data_dir().join("identity.key")).unwrap();
    let files: Vec<_> = (0..FILES)
        .map(|n| {
            let inside = Inside {
                name: format!("note-{n}.md"),
                value: Held::Text(format!("note {n}\n")),
                chain: Some(Vec::new()),
            };
            let entry = Entry::seal(&own, &desktop, rev, &inside).unwrap();
            entry.check().unwrap()
        })
        .collect();
    relay_takes(&relay, &files);
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    let new = device_at("new", &[&relay]);
    let mut at = recovers(&new, None, &two.words, &["lost", "lost"]);
    at.says("The change is made (change 3)");
    let began = std::time::Instant::now();
    let ended = at.says_one_of(&["The copy is done.", "could not continue"]);
    println!("the copy took {:?}\n{}", began.elapsed(), at.said);
    assert_eq!(ended, 0, "{}", at.said);
    assert!(!at.said.contains("Nothing was made"), "{}", at.said);
    drop(at);
    assert_eq!(
        text_of(&new, &format!("note-{}.md", FILES - 1)),
        Some(format!("note {}\n", FILES - 1))
    );
}

/// **A stolen device takes no other out of a recovery by adding it again
/// itself** (decision 2026-10-17 (recovery), rule 14.9). The desktop added
/// the phone, and the laptop, which stands first in the change, signs a
/// record of it too. The laptop is in someone else's hands: what the phone
/// wrote comes back all the same, on the desktop's word, and the row of
/// the phone names both.
#[test]
fn a_phone_that_a_stolen_device_added_too_comes_back() {
    use cordelia_crypto::addition::Addition;
    use cordelia_crypto::entry::{Entry, Inside, Value as Held};
    use cordelia_crypto::statement::Device;
    let mut relay = relay_named("relay-one");
    let mut two = two_devices_in_a_change(&relay);
    let mut phone = device_at("phone", &[&relay]);
    adds(&two.desktop, &phone, "phone");
    let memory = syncs_lab(&phone);
    std::fs::write(memory.join("c.md"), "written on the phone\n").unwrap();
    let phone_key = raw_key(&phone);
    let (_, lab) = channel_of(&two.laptop, "lab");
    let there = [&relay, &phone, &two.desktop];
    wait_for("the relay has the phone's file", &there, 240, || {
        (held_by(&relay, &lab, &phone_key) >= 1 && has_sent_everything(&phone).is_some())
            .then_some(())
    });
    phone.stop();
    two.desktop.stop();
    two.laptop.stop();
    relay.stop();
    let (laptop, statement, personal, rev) = signs_in_the_personal_channel(&two.laptop);
    let added = Device::new(phone_key, "phone").unwrap();
    let now = chrono::Utc::now().timestamp() as u64;
    let record = Addition::under(&statement, added, laptop.public_key(), now)
        .unwrap()
        .sign(&laptop)
        .unwrap();
    let inside = Inside {
        name: cordelia_api::person::added_name(&phone_key).unwrap(),
        value: Held::Other(record.to_bytes().unwrap()),
        chain: Some(Vec::new()),
    };
    let entry = Entry::seal(&personal, &laptop, rev, &inside).unwrap();
    relay_takes(&relay, &[entry.check().unwrap()]);
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));

    let new = device_at("new", &[&relay]);
    let mut at = recovers(&new, None, &two.words, &["hands", "lost", "lost"]);
    at.says("The change is made (change 3)")
        .says("The copy is done.");
    at.hears_for(Duration::from_secs(3));
    let said = at.said.clone();
    println!("{said}");
    drop(at);
    assert_eq!(
        text_of(&new, "c.md").as_deref(),
        Some("written on the phone\n")
    );
    assert_eq!(text_of(&new, "a.md"), None);
    assert!(said.contains("added it too, at "), "{said}");
    assert!(
        !said.contains("A device that is possibly in someone else's hands added it."),
        "{said}"
    );
}

/// **What a laptop wrote that was replaced long ago comes back at a recovery** (decision
/// 2026-10-24 (removal), rule 6). The person removed it on the desktop, which has all
/// that it wrote. The desktop is lost later, and they recover on a new machine. It has
/// the laptop's file, one that the desktop edited since, as it is now, and the index, with
/// no other command.
#[test]
fn a_recovery_brings_back_what_a_laptop_that_was_replaced_wrote() {
    let relay = relay_started();
    let mut two = two_devices(&[&relay], None);
    let all = [&relay, &two.laptop, &two.desktop];
    let writes = |from: &Path, to: &Path, file: &str, said: &str| {
        std::fs::write(from.join(file), said).unwrap();
        wait_for(&format!("the other has {file}"), &all, 180, || {
            let there = std::fs::read_to_string(to.join(file)).ok()?;
            (there == said).then_some(())
        });
    };
    let (laptop, desktop) = (&two.laptop_memory, &two.desktop_memory);
    writes(laptop, desktop, "c.md", "its first text, on the laptop\n");
    writes(desktop, laptop, "c.md", "edited since, on the desktop\n");
    writes(laptop, desktop, "MEMORY.md", "- [A](a.md): of the laptop\n");
    let index = "- [A](a.md): of the laptop\n- [B](b.md): of the desktop\n";
    writes(desktop, laptop, "MEMORY.md", index);
    two.laptop.stop();
    two.desktop.stop();
    // The desktop has had the laptop's file for an hour: the removal cuts what came in
    // its last ten minutes.
    let db = rusqlite::Connection::open(two.desktop.data_dir().join("cordelia.db")).unwrap();
    let an_hour_ago = "UPDATE file_arrivals_stored SET stored_at = stored_at - 3600";
    assert!(db.execute(an_hour_ago, []).unwrap() > 0);
    drop(db);
    two.desktop.start();
    wait_for("healthy", &[&two.desktop], 60, || healthy(&two.desktop));
    let sent = || has_sent_everything(&two.desktop);
    wait_for(
        "the desktop has sent all",
        &[&relay, &two.desktop],
        120,
        sent,
    );
    let mut at = two
        .desktop
        .at_terminal(&["remove-device", &key_of(&two.laptop)]);
    at.says("Type list to list this machine").types("list");
    at.says("Type yes to go on").types("yes");
    at.says(ASKS_THE_PHRASE).types(&two.words);
    at.says("The change is made");
    drop(at);
    has_applied(&two.desktop, 2, &[&relay, &two.desktop]);
    wait_for(
        "the desktop has sent all",
        &[&relay, &two.desktop],
        180,
        sent,
    );
    let all_of = |n: &Node| ["a.md", "b.md", "c.md", "MEMORY.md"].map(|file| text_of(n, file));
    let there = all_of(&two.desktop);
    assert!(there.iter().all(Option::is_some), "{there:?}");
    two.desktop.stop();

    let new = device_started("new", &relay);
    let mut at = recovers(&new, None, &two.words, &["lost"]);
    at.says("The change is made (change 3)")
        .says("The copy is done.");
    let said = at.done();
    // Nothing was left out, so no command is shown for the rest.
    let (_, after) = said.split_once("The copy is done.").unwrap();
    assert!(!after.contains("--from"), "{said}");
    assert_eq!(all_of(&new), there, "{said}");
}
