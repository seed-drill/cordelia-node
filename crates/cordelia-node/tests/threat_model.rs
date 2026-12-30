//! The threat model, as tests.
//!
//! `docs/security/threat-model.md` lists what Cordelia defends against and
//! names the tests that prove each claim. The first test here keeps that
//! file and the tests in step: a claim marked as tested must name tests
//! that exist and run. The others are the claims that need real processes.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cordelia_crypto::entry::Entry;
use cordelia_crypto::identity::NodeIdentity;
use cordelia_network::messages::{Protocol, WireMessage};

use common::*;

// ── The table and the tests agree ────────────────────────────────────

const THREAT_MODEL: &str = "docs/security/threat-model.md";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

#[derive(Debug, PartialEq)]
enum State {
    /// Every part of the claim has a test.
    Tested,
    /// Some of it is tested; the issue builds the rest.
    PartlyTested(u32),
    /// Not built yet; the issue builds it.
    Planned(u32),
    /// Not built yet; that slice of the record the row cites builds it.
    PlannedInSlice(u32),
    /// We do not defend against this, and say so.
    NotDefended,
}

fn parse_state(cell: &str) -> Option<State> {
    let issue = |rest: &str| -> Option<u32> {
        rest.trim()
            .strip_prefix("(#")?
            .strip_suffix(')')?
            .parse()
            .ok()
    };
    match cell.trim() {
        "tested" => Some(State::Tested),
        "not defended" => Some(State::NotDefended),
        other => {
            if let Some(rest) = other.strip_prefix("partly tested") {
                issue(rest).map(State::PartlyTested)
            } else if let Some(rest) = other.strip_prefix("planned") {
                issue(rest).map(State::Planned).or_else(|| {
                    let slice = rest.trim().strip_prefix("(slice ")?.strip_suffix(')')?;
                    slice.parse().ok().map(State::PlannedInSlice)
                })
            } else {
                None
            }
        }
    }
}

/// The rows of the table (`| T3 | ... | state |`) and the tests listed for
/// each threat (`### T3`, then `` - `path`: `test_name` `` lines).
type Rows = BTreeMap<String, State>;
type Tests = BTreeMap<String, Vec<(String, String)>>;

fn parse(text: &str) -> Result<(Rows, Tests), String> {
    let mut rows = Rows::new();
    let mut tests = Tests::new();
    let mut section: Option<String> = None;
    for (n, line) in text.lines().enumerate() {
        let n = n + 1;
        if let Some(rest) = line.strip_prefix("| T") {
            let cells: Vec<&str> = rest.trim_end_matches('|').split('|').collect();
            let id = format!("T{}", cells[0].trim());
            if !id[1..].chars().all(|c| c.is_ascii_digit()) || id.len() < 2 {
                return Err(format!("line {n}: {id:?} is not a threat number"));
            }
            let state = parse_state(cells[cells.len() - 1]).ok_or_else(|| {
                format!(
                    "line {n}: {id} has no state. Use `tested`, `partly tested (#issue)`, \
                     `planned (#issue)`, `planned (slice N)` or `not defended`"
                )
            })?;
            if rows.insert(id.clone(), state).is_some() {
                return Err(format!("line {n}: {id} appears twice"));
            }
        } else if let Some(rest) = line.strip_prefix("### ") {
            let id = rest.trim().to_string();
            section = id.starts_with('T').then_some(id);
        } else if line.starts_with("## ") {
            section = None;
        } else if let (Some(id), Some(rest)) = (&section, line.strip_prefix("- `")) {
            let (path, rest) = rest
                .split_once("`: `")
                .ok_or_else(|| format!("line {n}: expected - `path`: `test_name`"))?;
            let name = rest
                .strip_suffix('`')
                .ok_or_else(|| format!("line {n}: expected - `path`: `test_name`"))?;
            tests
                .entry(id.clone())
                .or_default()
                .push((path.to_string(), name.to_string()));
        }
    }
    Ok((rows, tests))
}

/// Whether `source` has a test function `name` that runs: declared with a
/// test attribute and not ignored.
fn runs_as_a_test(source: &str, name: &str) -> Result<(), String> {
    let lines: Vec<&str> = source.lines().collect();
    let decl = lines
        .iter()
        .position(|l| {
            let l = l.trim_start();
            ["fn ", "async fn ", "pub fn ", "pub async fn "]
                .iter()
                .any(|p| {
                    l.strip_prefix(p)
                        .is_some_and(|r| r.strip_prefix(name).is_some_and(|r| r.starts_with('(')))
                })
        })
        .ok_or("no such function")?;
    // The attributes directly above the declaration.
    let attrs: Vec<&str> = lines[..decl]
        .iter()
        .rev()
        .map(|l| l.trim())
        .take_while(|l| l.starts_with("#[") || l.starts_with("///") || l.starts_with("//"))
        .collect();
    if !attrs
        .iter()
        .any(|a| a.starts_with("#[test]") || a.contains("::test]") || a.contains("::test("))
    {
        return Err("it is not a test".into());
    }
    if attrs.iter().any(|a| a.starts_with("#[ignore")) {
        return Err("it is ignored, so CI does not run it".into());
    }
    Ok(())
}

/// Everything wrong with the threat model as written, given a way to read
/// a source file. Empty when the table and the tests agree.
fn problems(text: &str, read: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let (rows, tests) = match parse(text) {
        Ok(parsed) => parsed,
        Err(e) => return vec![e],
    };
    let mut out = Vec::new();
    if rows.is_empty() {
        out.push("the table has no rows".into());
    }
    for (id, state) in &rows {
        let listed = tests.get(id).map_or(0, Vec::len);
        match state {
            State::Tested | State::PartlyTested(_) if listed == 0 => {
                out.push(format!("{id} is marked as tested and lists no test"))
            }
            State::NotDefended if listed > 0 => out.push(format!(
                "{id} is marked as not defended and lists tests; say what they prove in a row of its own"
            )),
            _ => {}
        }
    }
    for (id, listed) in &tests {
        if !rows.contains_key(id) {
            out.push(format!(
                "tests are listed for {id}, which is not in the table"
            ));
        }
        let mut seen = BTreeSet::new();
        for (path, name) in listed {
            if !seen.insert((path, name)) {
                out.push(format!("{id}: `{name}` is listed twice"));
            }
            match read(path) {
                None => out.push(format!("{id}: {path} does not exist")),
                Some(source) => {
                    if let Err(why) = runs_as_a_test(&source, name) {
                        out.push(format!("{id}: `{name}` in {path}: {why}"));
                    }
                }
            }
        }
    }
    out
}

/// The threat model names, for every claim it marks as tested, tests that
/// exist and that CI runs. A defence cannot lose its test unnoticed, and a
/// threat cannot be added without a decision about it.
#[test]
fn the_threat_model_names_tests_that_exist() {
    let root = workspace_root();
    let text = std::fs::read_to_string(root.join(THREAT_MODEL))
        .unwrap_or_else(|e| panic!("{THREAT_MODEL}: {e}"));
    let found = problems(&text, |path| std::fs::read_to_string(root.join(path)).ok());
    assert!(
        found.is_empty(),
        "{THREAT_MODEL} and the tests disagree:\n  {}",
        found.join("\n  ")
    );
}

/// The check itself catches what it is there to catch.
#[test]
fn the_check_catches_a_missing_ignored_or_unlisted_test() {
    let source = "\
#[test]
fn it_holds() {}

#[test]
#[ignore = \"slow\"]
fn it_is_skipped() {}

fn a_helper() {}

#[tokio::test]
async fn it_holds_async() {}
";
    let read = |path: &str| (path == "tests/x.rs").then(|| source.to_string());
    let check = |doc: &str| problems(doc, read);
    let doc = |state: &str, tests: &str| {
        format!("| # | Who | State |\n|---|---|---|\n| T1 | someone | {state} |\n\n### T1\n{tests}")
    };

    assert!(check(&doc("tested", "- `tests/x.rs`: `it_holds`\n")).is_empty());
    assert!(check(&doc("tested", "- `tests/x.rs`: `it_holds_async`\n")).is_empty());
    assert!(check(&doc("planned (#12)", "")).is_empty());
    assert!(check(&doc("planned (slice 2)", "")).is_empty());
    assert!(check(&doc("partly tested (#12)", "- `tests/x.rs`: `it_holds`\n")).is_empty());
    assert!(check(&doc("not defended", "")).is_empty());

    let one = |doc: String, expected: &str| {
        let found = check(&doc);
        assert!(
            found.len() == 1 && found[0].contains(expected),
            "expected one problem containing {expected:?}, got {found:?}"
        );
    };
    one(doc("tested", ""), "lists no test");
    one(doc("partly tested (#12)", ""), "lists no test");
    one(
        doc("tested", "- `tests/x.rs`: `it_is_gone`\n"),
        "no such function",
    );
    one(
        doc("tested", "- `tests/x.rs`: `it_is_skipped`\n"),
        "ignored",
    );
    one(doc("tested", "- `tests/x.rs`: `a_helper`\n"), "not a test");
    one(
        doc("tested", "- `tests/y.rs`: `it_holds`\n"),
        "does not exist",
    );
    one(doc("done", "- `tests/x.rs`: `it_holds`\n"), "has no state");
    one(doc("planned", ""), "has no state");
    one(doc("planned (slice)", ""), "has no state");
    one(doc("partly tested (slice 2)", ""), "has no state");
    one(
        doc("not defended", "- `tests/x.rs`: `it_holds`\n"),
        "not defended and lists tests",
    );
    one(
        doc(
            "tested",
            "- `tests/x.rs`: `it_holds`\n- `tests/x.rs`: `it_holds`\n",
        ),
        "listed twice",
    );
    one(
        format!(
            "{}\n### T9\n- `tests/x.rs`: `it_holds`\n",
            doc("tested", "- `tests/x.rs`: `it_holds`\n")
        ),
        "T9, which is not in the table",
    );
    one(
        "| T1 | a | tested |\n| T1 | b | tested |\n".to_string(),
        "appears twice",
    );
}

// ── Claims that need real processes ──────────────────────────────────

/// A node's database, opened for reading: while the node runs, or once
/// it has stopped.
fn store_of(n: &Node) -> rusqlite::Connection {
    let db = rusqlite::Connection::open_with_flags(
        n.data_dir().join("cordelia.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    db
}

/// The person secret of the statement that the device `n` has applied,
/// read from its database: every channel of its own comes from it
/// (decision 2026-10-04 §2.2).
fn person_secret_of(n: &Node) -> [u8; 32] {
    cordelia_storage::person::applied_secret(&store_of(n))
        .unwrap()
        .unwrap_or_else(|| panic!("{} has applied no statement", n.name))
        .secret
}

/// The secret of the channel in which the device `n` syncs the name
/// `name`, under the statement it has applied.
fn name_secret_of(n: &Node, name: &str) -> [u8; 32] {
    cordelia_crypto::derive::own_secret(&person_secret_of(n), name).unwrap()
}

/// The ID of the channel whose secret is `secret`.
fn channel_of(secret: &[u8; 32]) -> [u8; 32] {
    cordelia_crypto::derive::channel_id(secret).unwrap()
}

/// The ID of the personal channel of the device `n`, under the statement
/// it has applied.
fn personal_channel_of(n: &Node) -> [u8; 32] {
    channel_of(&cordelia_crypto::derive::personal_secret(&person_secret_of(n)).unwrap())
}

/// Turn sync on for `n`, with a folder `notes` of its own mapped to the
/// name `name`: the device holds the name once it follows a recovery
/// phrase. Returns the memory folder that Claude Code keeps for the
/// folder.
fn syncs_notes_as(n: &Node, name: &str) -> PathBuf {
    let notes = n.home().join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    let memory = claude_folder(&n.home(), &notes);
    let claude_dir = n.home().join(".claude");
    n.cli(&["sync", "claude", "--dir", claude_dir.to_str().unwrap()]);
    n.cli(&["sync", "map", notes.to_str().unwrap(), name]);
    memory
}

/// Ask a node's local API for something that it may refuse: the status
/// of its answer, and what it says.
fn asks(n: &Node, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    n.post_told(path, &body)
}

/// Publish the text `text` under `key` in the name `name`, through the
/// local API of the device `n`. What it answers: the revision, what the
/// entry is named by, and what it was published over.
fn publishes(n: &Node, name: &str, key: &str, text: &str) -> serde_json::Value {
    n.post(
        "/api/v1/channels/publish",
        serde_json::json!({ "channel": name, "key": key, "content": text }),
    )
}

/// What the device `n` reads under each key of the name `name`: its
/// text, or `None` once it is deleted. Nothing where the device does not
/// hold the name.
fn reads(n: &Node, name: &str) -> BTreeMap<String, Option<String>> {
    let (status, answer) = asks(
        n,
        "/api/v1/channels/entries",
        serde_json::json!({ "channel": name }),
    );
    if status != 200 {
        return BTreeMap::new();
    }
    answer["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let text = e["content"].as_str().map(String::from);
            Some((e["key"].as_str()?.to_string(), text))
        })
        .collect()
}

/// Whether the device `n` holds the name `name`: its local API lists
/// what the name holds.
fn holds_name(n: &Node, name: &str) -> Option<()> {
    let body = serde_json::json!({ "channel": name });
    (asks(n, "/api/v1/channels/entries", body).0 == 200).then_some(())
}

/// How many entries the node `n` holds that the key `author` signed, in
/// channels from their secrets.
fn entries_by(n: &Node, author: &[u8; 32]) -> i64 {
    store_of(n)
        .query_row(
            "SELECT COUNT(*) FROM entries WHERE author = ?1",
            [author.as_slice()],
            |row| row.get(0),
        )
        .unwrap()
}

/// T1. A relay holds nothing it can read. Two devices of one person sync
/// a folder under a name through a relay, and exchange a named entry.
/// Afterwards nothing the relay wrote to disk (its database, the
/// write-ahead log beside it, its own log) contains the entry's name, its
/// content, the name the folder syncs under, or the label one device gave
/// the other. The relay did carry the entry: the channel's ID is there.
#[test]
fn t01_a_relay_holds_nothing_it_can_read() {
    const PROJECT: &str = "t01-canary-project";
    const NAME: &str = "t01-canary-name.md";
    const CONTENT: &str = "t01 canary content: prefers short answers";
    const LABEL: &str = "t01-canary-label";

    let mut relay = relay_started();
    let mut a = device_started("a", &relay);
    let b = device_started("b", &relay);
    let all = [&relay, &a, &b];
    let memory = syncs_notes_as(&a, PROJECT);
    syncs_notes_as(&b, PROJECT);
    pair(&a, &b, LABEL, &all);
    for n in [&a, &b] {
        wait_for("the device holds the name", &all, 60, || {
            holds_name(n, PROJECT)
        });
    }

    publishes(&a, PROJECT, NAME, CONTENT);
    // B reads it, so it went through the relay: the two devices have no
    // other path to each other.
    wait_for("b reads a's entry", &all, 90, || {
        (reads(&b, PROJECT).get(NAME)? == &Some(CONTENT.to_string())).then_some(())
    });
    // And A's own folder takes it, as a memory file.
    wait_for("a's folder takes the entry", &all, 90, || {
        (std::fs::read_to_string(memory.join(NAME)).ok()? == CONTENT).then_some(())
    });
    let channel = channel_of(&name_secret_of(&a, PROJECT));

    // Stop the relay as a service manager would, so everything it holds
    // is on disk.
    relay.stop();
    let dir = relay.dir.path();
    assert!(
        !files_containing(dir, channel).is_empty(),
        "the relay carried the channel, so its ID should be on its disk"
    );
    for (what, needle) in [
        ("name", NAME),
        ("content", CONTENT),
        ("label", LABEL),
        ("folder's name", PROJECT),
    ] {
        let found = files_containing(dir, needle);
        assert!(
            found.is_empty(),
            "the relay's disk holds an entry's {what} in {found:?}"
        );
    }
    // The same search does find them where they are allowed to be: on the
    // device that wrote them. So an empty result above means something.
    a.stop();
    for (what, needle) in [
        ("name", NAME),
        ("content", CONTENT),
        ("label", LABEL),
        ("folder's name", PROJECT),
    ] {
        assert!(
            !files_containing(a.dir.path(), needle).is_empty(),
            "the {what} should be on the device that gave it"
        );
    }
}

/// `cordelia msg` with `args` on `n`, in its folder `notes`, given `body`
/// on its input: what it said.
fn msg_in_notes(n: &Node, args: &[&str], body: &str) -> std::process::Output {
    use std::io::Write;
    let mut child = n
        .command_for(&[], &[&["msg"], args].concat())
        .current_dir(n.home().join("notes"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(body.as_bytes());
    child.wait_with_output().unwrap()
}

/// T1. A relay holds no message it can read (decision 2026-10-09 §1,
/// property 7, §10). Two devices of one person map a folder under a name,
/// and one sends the other a message with a link, which the other reads
/// through the relay. Afterwards nothing the relay wrote to disk holds the
/// message's subject, the rest of its body, the name it is from and to, or
/// its link; it did carry the messages channel, whose ID is there. The same
/// search finds each of them on the device that sent it.
#[test]
fn t01_a_relay_holds_no_message_it_can_read() {
    const NAME: &str = "t01-canary-agent";
    const SUBJECT: &str = "t01 canary subject of a message";
    const REST: &str = "t01 canary body that nothing else says";
    const LINK: &str = "t01canaryowner/t01-canary-repo#4242";

    let mut relay = relay_started();
    let mut a = device_started("a", &relay);
    let b = device_started("b", &relay);
    let all = [&relay, &a, &b];
    syncs_notes_as(&a, NAME);
    syncs_notes_as(&b, NAME);
    pair(&a, &b, "laptop", &all);
    let body = format!("{SUBJECT}\n{REST}\n");
    let said = wait_for("a sends", &all, 120, || {
        let said = msg_in_notes(&a, &["send", "--to", NAME, "--ask", "--re", LINK], &body);
        said.status.success().then_some(said)
    });
    let sent = String::from_utf8_lossy(&said.stdout).into_owned();
    let id = sent.split_whitespace().nth(1).unwrap().to_string();
    // B reads it, so it went through the relay: the two devices have no
    // other path to each other.
    let read = wait_for("b reads a's message", &all, 120, || {
        let said = msg_in_notes(&b, &["read", &id], "");
        said.status.success().then_some(said)
    });
    let read = String::from_utf8_lossy(&read.stdout).into_owned();
    assert!(read.contains(&body) && read.contains(LINK), "{read}");
    let channel =
        channel_of(&cordelia_crypto::derive::messages_secret(&person_secret_of(&a)).unwrap());

    relay.stop();
    let dir = relay.dir.path();
    assert!(
        !files_containing(dir, channel).is_empty(),
        "the relay carried the messages channel, so its ID should be on its disk"
    );
    let canaries = [
        ("subject", SUBJECT),
        ("body", REST),
        ("agent's name", NAME),
        ("link", LINK),
    ];
    for (what, needle) in canaries {
        let found = files_containing(dir, needle);
        assert!(
            found.is_empty(),
            "the relay's disk holds a message's {what} in {found:?}"
        );
    }
    // The same search finds them on the device that sent it, so an empty
    // result above means something.
    a.stop();
    for (what, needle) in canaries {
        assert!(
            !files_containing(a.dir.path(), needle).is_empty(),
            "the {what} should be on the device that sent it"
        );
    }
}

/// Whether the device `n` has nothing left to send to the relays it
/// reaches: of no channel of its own, and of no name.
fn has_sent_everything(n: &Node) -> Option<()> {
    let seen = person_of(n);
    let waiting = seen["waiting"].as_array()?;
    let sent = seen["names"]["to_go"].as_array()?.is_empty()
        && waiting.iter().all(|relay| relay["waits"] == 0);
    (!waiting.is_empty() && sent).then_some(())
}

/// T1. A device tells a relay a channel's ID and nothing else about it. A
/// real node that follows a recovery phrase, with its personal channel
/// and a folder mapped under a name, connects to a stand-in relay that
/// records every request. Each names a channel by its ID alone, and each
/// entry in one is an entry that a relay accepts: none carries the name,
/// a file's name or text, or a label, and none carries anything beyond
/// what its form has. The device announces no channel at all: it opens no
/// stream of the older kind (decision 2026-10-04 §2.3, §2.4). The channels
/// it names are its own: its messages channel among them, since sync is
/// on (decision 2026-10-09 §2.1), and its key channel, which holds its
/// ML-KEM key (decision 2026-12-16 (post-quantum seals), rule 7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t01_a_device_tells_a_relay_only_a_channels_id() {
    const PROJECT: &str = "t01-canary-project-name";
    const FILE: &str = "t01-canary-file.md";
    const TEXT: &str = "t01 canary text: a thought.\n";
    const LABEL: &str = "t01-canary-label";

    let relay = stand_in_relay();
    let mut a = node("a", "personal", Some(relay.port));
    a.start();
    wait_for("node healthy", &[&a], 30, || healthy(&a));
    wait_for("connected to the relay", &[&a], 60, || has_hot_peer(&a));

    // Sync on, one folder mapped under a name, and a recovery phrase: the
    // node now has its personal channel and a channel for the name.
    let memory = syncs_notes_as(&a, PROJECT);
    std::fs::write(memory.join(FILE), TEXT).unwrap();
    makes_a_phrase(&a, LABEL);
    wait_for("the node publishes its folder", &[&a], 90, || {
        (reads(&a, PROJECT).get(FILE)? == &Some(TEXT.to_string())).then_some(())
    });
    let (personal, named) = (
        personal_channel_of(&a),
        channel_of(&name_secret_of(&a, PROJECT)),
    );
    let change = cordelia_api::at_relays::to_show(&store_of(&a))
        .unwrap()
        .expect("the node keeps a change entry")
        .entry
        .channel;
    // With sync on it has its messages channel too (decision 2026-10-09
    // §2.1), last in each pass.
    let messages =
        channel_of(&cordelia_crypto::derive::messages_secret(&person_secret_of(&a)).unwrap());
    let its_key = cordelia_crypto::bech32::decode_public_key(&key_of(&a)).unwrap();
    let key_channel = cordelia_crypto::key_channel::id(&its_key).unwrap();
    // And the channel of the names of its person's secrets, which every device
    // proves, with secrets on or off (decision 2026-12-22 (secrets), rule 8).
    let of_secrets = cordelia_core::protocol::SECRETS_CHANNEL_NAME;
    let secrets = channel_of(&name_secret_of(&a, of_secrets));
    let own = [change, personal, named, messages, secrets, key_channel];

    // The relay hears of each of them: it is sent what the node holds of
    // each.
    fn entry_of(bytes: &[u8]) -> cordelia_crypto::entry::CheckedEntry {
        Entry::from_wire(bytes)
            .expect("what the node sent as an entry is one")
            .check()
            .expect("a relay accepts the entry")
    }
    let channels_of = |heard: &HeardOnAStream| -> Vec<[u8; 32]> {
        match &heard.request {
            Some(WireMessage::EntryShow(show)) => vec![entry_of(&show.entry).channel],
            Some(WireMessage::EntryShowShort(short)) => vec![short.channel],
            Some(WireMessage::ChannelProve(prove)) => vec![prove.channel],
            Some(WireMessage::EntryPull(pull)) => vec![pull.channel],
            Some(WireMessage::EntryPush(push)) => push
                .entries
                .iter()
                .map(|bytes| entry_of(bytes).channel)
                .collect(),
            other => panic!("the node told its relay something else: {other:?}"),
        }
    };
    let heard = wait_for("the relay is told of both channels", &[&a], 90, || {
        has_sent_everything(&a)?;
        let heard = relay.heard();
        let pushed: BTreeSet<[u8; 32]> = heard
            .iter()
            .filter(|heard| heard.protocol == Protocol::EntryPush)
            .flat_map(&channels_of)
            .collect();
        (pushed.contains(&personal) && pushed.contains(&named)).then_some(heard)
    });
    assert!(
        heard.iter().any(|heard| channels_of(heard) == [change]),
        "the relay was not shown the change entry"
    );

    for one in &heard {
        let what = format!("a request on a stream of {:?}", one.protocol);
        // It speaks of the node's own channels, each by its ID.
        for channel in channels_of(one) {
            assert!(own.contains(&channel), "{what} names another channel");
        }
        // It carries what its form has, and nothing else.
        let request = one.request.as_ref().expect("it is a request");
        assert_eq!(
            cordelia_network::codec::encode_message(request).unwrap(),
            one.bytes,
            "{what} carries more than its form has"
        );
        // Whatever the fields are called, no name is anywhere in it.
        for needle in [PROJECT, FILE, TEXT, LABEL, "personal", "notes"] {
            assert!(
                !one.bytes
                    .windows(needle.len())
                    .any(|w| w == needle.as_bytes()),
                "{what} contains {needle:?}"
            );
        }
    }
    // And it announced no channel, under any name: a personal node opens
    // no stream of the older kind.
    let opened = relay.streams.lock().unwrap().clone();
    for older in [
        Protocol::ChannelAnnounce,
        Protocol::ItemPush,
        Protocol::ItemSync,
    ] {
        assert!(
            !opened.contains(&older),
            "the node opened a stream of {older:?} to its relay"
        );
    }
}

/// T19. A device knows its relays by key. When another key answers at a
/// relay's address, the device refuses it, stays without that relay, and
/// says why. With the right key configured the same relay is accepted.
#[test]
fn t19_a_device_refuses_another_key_at_its_relays_address() {
    let mut real = node("real", "relay", None);
    let mut other = node("other", "relay", None);
    real.start();
    other.start();
    wait_for("relays healthy", &[&real, &other], 30, || {
        healthy(&real).and(healthy(&other))
    });
    let key_of = |n: &Node| n.cli(&["id"]).trim().to_string();
    let at_other = format!("127.0.0.1:{}", other.p2p);

    // This device was told that the relay at `other`'s address has `real`'s
    // key: what it would see if someone else answered for its relay's name.
    let mut fooled = node_with_relays(
        "fooled",
        "personal",
        &[(at_other.clone(), Some(key_of(&real)))],
    );
    fooled.start();
    let all = [&real, &other, &fooled];
    wait_for("node healthy", &all, 30, || healthy(&fooled));
    let relay = wait_for("the device refuses the key that answered", &all, 60, || {
        relays_of(&fooled)
            .into_iter()
            .find(|r| r["state"] == "wrong key")
    });
    assert_eq!(relay["host"], at_other.as_str(), "{relay}");
    assert!(
        relay["error"]
            .as_str()
            .unwrap()
            .contains("another key answered"),
        "{relay}"
    );
    assert!(
        has_hot_peer(&fooled).is_none(),
        "it must not use that relay"
    );
    let said = fooled.cli(&["peers"]);
    assert!(said.contains("No peers are connected."), "{said}");
    assert!(said.contains("wrong key"), "{said}");

    // With the key that really is at that address, the relay is accepted.
    let mut told_right = node_with_relays("right", "personal", &[(at_other, Some(key_of(&other)))]);
    told_right.start();
    let all = [&real, &other, &told_right];
    wait_for("node healthy", &all, 30, || healthy(&told_right));
    wait_for("the device connects to its relay", &all, 60, || {
        has_hot_peer(&told_right)
    });
    wait_for("it reports the relay connected", &all, 30, || {
        (relays_of(&told_right)[0]["state"] == "connected").then_some(())
    });
}

/// T19. A device's network is the relays it was configured with. It does
/// not ask a relay for the addresses of other peers, so a relay cannot send
/// it anywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t19_a_device_asks_no_peer_for_addresses_to_dial() {
    let relay = stand_in_relay();
    let mut a = node_with_relays(
        "a",
        "personal",
        &[(format!("127.0.0.1:{}", relay.port), Some(relay.key.clone()))],
    );
    a.start();
    wait_for("node healthy", &[&a], 30, || healthy(&a));
    wait_for("connected to the relay", &[&a], 60, || has_hot_peer(&a));
    // The device is at work with this relay: it follows a recovery
    // phrase, and opens streams to it.
    makes_a_phrase(&a, "laptop");
    wait_for("the device talks to the relay", &[&a], 60, || {
        (!relay.streams.lock().unwrap().is_empty()).then_some(())
    });

    // Long enough for several of the rounds in which it used to ask.
    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
    let opened = relay.streams.lock().unwrap().clone();
    assert!(
        !opened.contains(&Protocol::PeerSharing),
        "the device asked its relay for other peers' addresses: {opened:?}"
    );
}

/// T19. A device tells no relay which other relays it uses. A device set
/// up with three relays of the test's own, two of them real ones, is asked
/// for peers by the third over the connection that the device made to it,
/// as a relay may ask a peer. It answers, and the answer is empty
/// (decision 2026-10-14).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t19_a_device_tells_no_relay_of_its_other_relays() {
    use cordelia_network::messages::PeerShareRequest;

    let mut one = node("relay-one", "relay", None);
    let mut two = node("relay-two", "relay", None);
    one.start();
    two.start();
    wait_for("relays healthy", &[&one, &two], 30, || {
        healthy(&one).and(healthy(&two))
    });
    let asker = stand_in_relay();
    let at = |port: u16| format!("127.0.0.1:{port}");
    let mut a = node_with_relays(
        "laptop",
        "personal",
        &[
            (at(one.p2p), Some(key_of(&one))),
            (at(two.p2p), Some(key_of(&two))),
            (at(asker.port), Some(asker.key.clone())),
        ],
    );
    a.start();
    let all = [&one, &two, &a];
    wait_for("node healthy", &all, 30, || healthy(&a));
    wait_for(
        "the device is connected to its three relays",
        &all,
        60,
        || {
            let relays = relays_of(&a);
            (relays.len() == 3 && relays.iter().all(|r| r["state"] == "connected")).then_some(())
        },
    );
    let conn = asker.connections.lock().unwrap().last().cloned();
    let conn = conn.expect("the device connected to the relay that asks");

    let ask = WireMessage::PeerShareRequest(PeerShareRequest { max_peers: 20 });
    match ask_on(&conn, Protocol::PeerSharing, ask).await {
        Ok(WireMessage::PeerShareResponse(answer)) => assert!(
            answer.peers.is_empty(),
            "the device told a relay of the relays it uses: {:?}",
            answer.peers
        ),
        other => panic!("the device did not answer a request for peers: {other:?}"),
    }
}

/// T19. Being a relay is a property of configuration. A stranger that
/// connects to a relay and says it is a relay is treated as an ordinary
/// peer: the relay does not tell it which channels it holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t19_a_stranger_that_says_it_is_a_relay_is_not_treated_as_one() {
    use cordelia_crypto::entry::{Inside, Value};
    use cordelia_network::messages::{EntryPush, PeerShareRequest, PushAnswer, RelayChannelsAsk};
    use cordelia_network::{connection, transport};

    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let relay_addr = format!("127.0.0.1:{}", relay.p2p);
    let all = [&relay];

    // A client gives the relay something to hold: an entry of a channel
    // from its secret.
    let holder = client_of(&relay).await.expect("the holder connects");
    let inside = Inside {
        name: "idea.md".into(),
        value: Value::Text("A thought.\n".into()),
        chain: Some(Vec::new()),
    };
    let entry = Entry::seal(&[0x19; 32], &holder.identity, 1, &inside).unwrap();
    let push = WireMessage::EntryPush(EntryPush {
        entries: vec![entry.to_wire().into()],
    });
    match holder.ask(Protocol::EntryPush, push).await.unwrap() {
        WireMessage::EntryPushed(pushed) => assert_eq!(pushed.answers, [PushAnswer::Stored]),
        other => panic!("not an answer to a push: {other:?}"),
    }
    assert_eq!(entries_by(&relay, &holder.identity.public_key()), 1);

    // The stranger: its own key, and "relay" in its handshake.
    let identity = Arc::new(NodeIdentity::generate().unwrap());
    let stranger_key = cordelia_crypto::bech32::encode_public_key(&identity.public_key()).unwrap();
    let endpoint = transport::create_endpoint(&identity, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let mut manager =
        connection::ConnectionManager::new(identity, endpoint, vec!["relay".into()], port);
    let relay_id = manager
        .connect_to(relay_addr.parse().unwrap())
        .await
        .expect("the stranger connects, as any node may");
    let conn = manager.get_connection(&relay_id).unwrap().clone();
    // The control: the relay answers it on a stream that any peer may use.
    wait_for("the relay answers the stranger", &all, 30, || {
        let ask = WireMessage::PeerShareRequest(PeerShareRequest { max_peers: 8 });
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(ask_on(&conn, Protocol::PeerSharing, ask))
                .ok()
        })
    });

    // It asks which channels the relay holds, as a relay asks one that it
    // works with: that is answered to nobody but a relay that the operator
    // lists by key.
    let ask = WireMessage::RelayChannelsAsk(RelayChannelsAsk {
        after: [0; 32],
        limit: 100,
    });
    let answered = ask_on(&conn, Protocol::RelayEntries, ask).await;
    assert!(
        answered.is_err(),
        "the relay answered a stranger that asked as a relay it works with: {answered:?}"
    );

    // And the relay does not count it as a relay.
    let seen = wait_for("the relay lists the stranger", &all, 30, || {
        let peers: serde_json::Value =
            serde_json::from_str(&relay.cli(&["peers", "--json"])).ok()?;
        peers["peers"]
            .as_array()?
            .iter()
            .find(|p| p["key"] == stranger_key.as_str())
            .cloned()
    });
    assert_eq!(seen["role"], "node", "{seen}");
}

/// The newest entry that the key `author` signed in `channel`, as the
/// node `n` holds it: as it travels, and as anyone who carries it sees
/// it.
fn newest_entry_by(n: &Node, channel: &[u8; 32], author: &[u8; 32]) -> Entry {
    cordelia_storage::entries::channel_entries_after(&store_of(n), channel, 0, 10_000)
        .unwrap()
        .into_iter()
        .rev()
        .find(|held| held.entry.author == *author)
        .unwrap_or_else(|| panic!("{} holds no entry by that key in the channel", n.name))
        .entry
}

/// The node key of `n`, as its bytes.
fn key_bytes_of(n: &Node) -> [u8; 32] {
    cordelia_crypto::bech32::decode_public_key(&key_of(n)).expect("a node prints its key")
}

/// A device says nothing to its relay of a channel of the older kind
/// (decision 2026-11-10 (older kind), rule 7): no node carries one. It
/// follows a phrase, so it does talk to its relay: of its own channels,
/// on the streams of entries. Started again, it announces no channel,
/// asks for none, and pushes no item, however long the relay listens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_says_nothing_to_its_relay_of_a_channel_of_the_older_kind() {
    let relay = stand_in_relay();
    let mut a = node("a", "personal", Some(relay.port));
    a.start();
    wait_for("node healthy", &[&a], 30, || healthy(&a));
    wait_for("connected to the relay", &[&a], 60, || has_hot_peer(&a));
    makes_a_phrase(&a, "desktop");
    wait_for("the device talks to its relay", &[&a], 60, || {
        (!relay.heard().is_empty()).then_some(())
    });
    a.stop();
    let before = relay.streams.lock().unwrap().len();
    a.start();
    wait_for("node healthy again", &[&a], 30, || healthy(&a));
    wait_for("connected to the relay again", &[&a], 60, || {
        has_hot_peer(&a)
    });
    wait_for("the device talks to its relay again", &[&a], 60, || {
        (relay.streams.lock().unwrap().len() > before).then_some(())
    });

    // Long enough for each of the three: an announcement goes when a
    // peer is promoted and when a node connects, a fetch is made every
    // ten seconds, and the outbox was flushed every two.
    tokio::time::sleep(std::time::Duration::from_secs(25)).await;
    let opened = relay.streams.lock().unwrap()[before..].to_vec();
    assert!(!opened.is_empty());
    for older in [
        Protocol::ChannelAnnounce,
        Protocol::ItemSync,
        Protocol::ItemPush,
    ] {
        assert!(
            !opened.contains(&older),
            "the device opened a stream of {older:?} to its relay"
        );
    }
    // What waits to be sent is of its own channels alone.
    wait_for("nothing waits to be sent", &[&a], 60, || {
        let status = a.get("/api/v1/status")?;
        (status["outbox_waiting"] == 0).then_some(())
    });
}

/// T2. A stranger who knows a channel's ID and has seen one of its entries
/// in transit makes a copy of it: the same ciphertext, in the same slot,
/// under the stranger's own key and with the highest revision there is.
/// The channel's own signature the stranger cannot make, so the relay
/// stores no copy, whichever signature the copy carries in its place
/// (decision 2026-10-04 §2.4, item 1). The relay stores the entry itself
/// when it arrives, the channel's other device reads it, and both devices
/// go on writing that name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t02_a_strangers_copy_at_a_relay_changes_nothing_for_a_channels_devices() {
    use cordelia_core::protocol::{LABEL_ENTRY_AUTHOR, LABEL_ENTRY_CHANNEL};
    use cordelia_network::messages::{EntryPush, EntryRefused, EntryShow, PushAnswer, ShowAnswer};
    const PROJECT: &str = "t02";
    const NAME: &str = "t02-notes.md";

    let mut relay = relay_started();
    let mut a = device_started("a", &relay);
    let mut b = device_started("b", &relay);
    for n in [&a, &b] {
        syncs_notes_as(n, PROJECT);
    }
    pair(&a, &b, "b", &[&relay, &a, &b]);
    for n in [&a, &b] {
        wait_for("the device holds the name", &[&relay, &a, &b], 60, || {
            holds_name(n, PROJECT)
        });
    }
    let reads_text = |n: &Node, text: &str| {
        (reads(n, PROJECT).get(NAME)? == &Some(text.to_string())).then_some(())
    };
    let a_key = key_bytes_of(&a);

    // A writes an entry while the relay is away, so the entry waits on A.
    // A then stops, so that the stranger gets to the relay first.
    relay.stop();
    let published = publishes(&a, PROJECT, NAME, "one");
    assert_eq!(published["rev"], 1, "{published}");
    a.stop();
    let channel = channel_of(&name_secret_of(&a, PROJECT));
    let entry = newest_entry_by(&a, &channel, &a_key);
    assert_eq!(entry.rev, 1);
    assert_eq!(published["entry"], hex::encode(entry.id()), "{published}");

    // The copy: the stranger's key and signature on the same ciphertext.
    // In the place of the channel's signature it has the one it saw, or
    // one that it makes with its own key.
    let stranger = Arc::new(NodeIdentity::generate().unwrap());
    let copy = |by_channel: Option<&NodeIdentity>| -> Vec<u8> {
        let mut copy = Entry {
            author: stranger.public_key(),
            rev: cordelia_core::protocol::MAX_REV,
            ..entry.clone()
        };
        let form = copy.signed_bytes();
        let under = |label: &[u8]| [label, form.as_slice()].concat();
        copy.author_signature = stranger.sign(&under(LABEL_ENTRY_AUTHOR));
        if let Some(key) = by_channel {
            copy.channel_signature = key.sign(&under(LABEL_ENTRY_CHANNEL));
        }
        copy.to_wire()
    };
    let copies = [copy(None), copy(Some(&stranger))];

    relay.start();
    wait_for("relay healthy again", &[&relay, &b], 30, || healthy(&relay));
    let client = client_as(stranger.clone(), &relay)
        .await
        .expect("the stranger connects, as any node may");
    let push = WireMessage::EntryPush(EntryPush {
        entries: copies.iter().map(|copy| copy.clone().into()).collect(),
    });
    let refused = EntryRefused::NotSigned;
    match client.ask(Protocol::EntryPush, push).await.unwrap() {
        WireMessage::EntryPushed(pushed) => assert_eq!(
            pushed.answers,
            [PushAnswer::Refused(refused), PushAnswer::Refused(refused)],
            "the relay took a stranger's copy"
        ),
        other => panic!("not an answer to a push: {other:?}"),
    }
    for copy in &copies {
        let show = WireMessage::EntryShow(EntryShow {
            entry: copy.clone(),
        });
        match client.ask(Protocol::EntryShow, show).await.unwrap() {
            WireMessage::EntryShown(shown) => {
                assert_eq!(shown.answer, ShowAnswer::Refused(refused))
            }
            other => panic!("not an answer to a show: {other:?}"),
        }
    }

    // A comes back and sends the entry itself. B reads it, so the relay
    // stored it and passed it on.
    a.start();
    let all = [&relay, &a, &b];
    wait_for("a healthy again", &all, 30, || healthy(&a));
    wait_for("b reads a's entry", &all, 120, || reads_text(&b, "one"));

    // The name is not out of reach: B writes it again as the next revision,
    // and A reads that.
    let published = publishes(&b, PROJECT, NAME, "two");
    assert_eq!(published["rev"], 2, "{published}");
    wait_for("a reads b's edit", &all, 120, || reads_text(&a, "two"));

    // Nobody holds anything that the stranger signed: not the relay, which
    // holds the channel's entries without its secret, and not a device.
    let stranger_key = stranger.public_key();
    let held_by = |n: &mut Node, author: &[u8; 32]| -> i64 {
        n.stop();
        entries_by(n, author)
    };
    assert_eq!(
        held_by(&mut relay, &stranger_key),
        0,
        "the relay stored what a stranger wrote"
    );
    assert_eq!(
        held_by(&mut a, &stranger_key),
        0,
        "a stored what a stranger wrote"
    );
    assert_eq!(
        held_by(&mut b, &stranger_key),
        0,
        "b stored what a stranger wrote"
    );
    // The same count does find what a device of the channel signed, at
    // each of the three.
    for n in [&mut relay, &mut a, &mut b] {
        assert!(
            held_by(n, &a_key) > 0,
            "{} holds nothing that a signed",
            n.name
        );
    }
}

/// Every list in which a node shows a key of its person's: the devices of
/// the change it has applied, those added since, the keys removed and
/// left out, the keys typed at `cordelia accept`, and its notices; with
/// where the device stands.
fn keys_shown_by(n: &Node) -> serde_json::Value {
    let seen = person_of(n);
    let devices: Vec<&serde_json::Value> = seen["devices"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|device| &device["key"])
        .collect();
    serde_json::json!({
        "state": seen["state"],
        "change": seen["change"],
        "devices": devices,
        "added": seen["added"],
        "removed": seen["removed"],
        "left_out": seen["left_out"],
        "accepting": seen["accepting"],
        "notices": seen["notices"],
    })
}

/// T20. A key that is no device's key (a point of small order, under
/// which anyone can sign and the secret is one anyone can work out) is
/// never one of this person's devices. `add-device` refuses it, `accept`
/// refuses it on a device that follows no phrase, and `remove-device`
/// refuses it. Nothing is kept of it, and no command shows anything
/// about it afterwards. A real device is added as it always is (decision
/// 2026-10-04 §2.2, §6).
#[test]
fn t20_a_key_that_is_no_devices_is_not_added_accepted_or_removed() {
    let relay = relay_started();
    let a = device_started("a", &relay);
    let b = device_started("b", &relay);
    let all = [&relay, &a, &b];
    makes_a_phrase(&a, "desktop");

    // The identity of the curve: a point of small order.
    let mut nobody = [0u8; 32];
    nobody[0] = 1;
    let listed_as = cordelia_crypto::bech32::encode_public_key(&nobody).unwrap();
    let (a_before, b_before) = (keys_shown_by(&a), keys_shown_by(&b));

    // It is not added: the device that is in refuses it before it asks
    // its yes, and writes nothing.
    let no_devices_key = "that is the ID of this device, or of no device";
    let said = a
        .at_terminal(&["add-device", &listed_as, "--name", "laptop"])
        .refused();
    assert!(said.contains(no_devices_key), "{said}");
    // It is not accepted: after its yes, a device that follows no phrase
    // keeps no such key to ask its relays with.
    let mut at = b.at_terminal(&["accept", &listed_as]);
    at.says("Type yes to go on").types("yes");
    let said = at.refused();
    assert!(said.contains(no_devices_key), "{said}");
    // And it is not removed: it is no device of this person's.
    let said = a.at_terminal(&["remove-device", &listed_as]).refused();
    assert!(said.contains("not one of your devices"), "{said}");

    // Nothing is kept of it, and nothing is said of it: not where the
    // person looks at their devices, and not in the status that panels
    // read.
    assert_eq!(keys_shown_by(&a), a_before);
    assert_eq!(keys_shown_by(&b), b_before);
    let commands: [&[&str]; 3] = [&["devices"], &["status"], &["status", "--json"]];
    for n in [&a, &b] {
        for command in commands {
            let said = n.cli(command);
            assert!(!said.contains(&listed_as), "{said}");
        }
    }

    // A real device is added as it always is.
    pair(&a, &b, "laptop", &all);
    let seen = person_of(&a);
    let added: Vec<&str> = seen["added"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|device| device["key"].as_str())
        .collect();
    assert_eq!(added, [key_of(&b).as_str()], "{seen}");
}

/// The keys that the device `n` counts as its person's devices: those of
/// the change it has applied, and those added since that count.
fn devices_of(n: &Node) -> BTreeSet<String> {
    let seen = person_of(n);
    ["devices", "added"]
        .iter()
        .flat_map(|list| seen[*list].as_array().cloned().unwrap_or_default())
        .filter(|device| device["counted"] != false)
        .filter_map(|device| device["key"].as_str().map(String::from))
        .collect()
}

/// The number of the change that the device `n` has heard the device
/// whose key is `key` say it has applied.
fn applied_as_heard_by(n: &Node, key: &str) -> Option<u64> {
    let seen = person_of(n);
    ["devices", "added"]
        .iter()
        .flat_map(|list| seen[*list].as_array().cloned().unwrap_or_default())
        .find(|device| device["key"] == key)?["applied"]
        .as_u64()
}

/// An entry of `file` in the channel whose secret is `secret`, at `rev`, that
/// `author` and the channel signed, and that no device of this version can
/// read: whoever has a device's key, and what that device holds, can make
/// one. `later`: it opens, and holds a kind of value that a later version of
/// Cordelia could write. Otherwise it does not open.
fn unreadable(
    secret: &[u8; 32],
    author: &NodeIdentity,
    file: &str,
    rev: u64,
    later: bool,
) -> Entry {
    use cordelia_core::protocol::{
        ITEM_SEAL_OVERHEAD_BYTES, LABEL_ENTRY_AUTHOR, LABEL_ENTRY_CHANNEL, LABEL_ENTRY_CONTENT,
        MIN_ENTRY_CONTENT_BYTES,
    };
    use cordelia_crypto::{derive, slots::slot_id};
    let channel = channel_of(secret);
    let slot = slot_id(&derive::slot_key(secret).unwrap(), file);
    let mut said = (file.len() as u16).to_be_bytes().to_vec();
    said.extend_from_slice(file.as_bytes());
    said.push(9);
    said.resize(MIN_ENTRY_CONTENT_BYTES - ITEM_SEAL_OVERHEAD_BYTES, 0);
    let bound = [LABEL_ENTRY_CONTENT, &channel, &slot, &rev.to_be_bytes()].concat();
    let key = match later {
        true => derive::entry_key(secret).unwrap(),
        false => [7; 32],
    };
    let mut entry = Entry {
        channel,
        slot,
        author: author.public_key(),
        rev,
        delete: false,
        content: cordelia_crypto::item_encrypt(&key, &said, &bound).unwrap(),
        author_signature: [0; 64],
        channel_signature: [0; 64],
    };
    let form = entry.signed_bytes();
    let under = |label: &[u8]| [label, form.as_slice()].concat();
    entry.author_signature = author.sign(&under(LABEL_ENTRY_AUTHOR));
    let of_the_channel = derive::signing_key(secret).unwrap();
    entry.channel_signature = of_the_channel.sign(&under(LABEL_ENTRY_CHANNEL));
    let checked = entry.clone().check().unwrap();
    assert!(checked.open(secret).is_err());
    entry
}

/// `entries` are pushed to `relay` under the key `by`, and it stores each.
async fn relay_stores(relay: &Node, by: &Arc<NodeIdentity>, entries: Vec<Entry>) {
    use cordelia_network::messages::{EntryPush, PushAnswer};
    let client = client_as(by.clone(), relay)
        .await
        .expect("the key connects");
    let stored = vec![PushAnswer::Stored; entries.len()];
    let entries = entries.iter().map(|entry| entry.to_wire().into()).collect();
    let push = WireMessage::EntryPush(EntryPush { entries });
    match client.ask(Protocol::EntryPush, push).await.unwrap() {
        WireMessage::EntryPushed(pushed) => assert_eq!(pushed.answers, stored),
        other => panic!("not an answer to a push: {other:?}"),
    }
}

/// T20. **A device that is taken over keeps no other device's writing from
/// the relays with an entry that nobody can read** (decision 2026-10-04 §2.3,
/// §7.3). Device C is off, with an edit and a delete that nobody else has,
/// when the devices change. The device B, taken over, then puts such an entry
/// in both slots of the new channel, far above. C comes back, and its edit and
/// its delete reach the relay, A, and a device that is added afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t20_an_entry_that_nobody_can_read_keeps_no_devices_writing_from_a_relay() {
    const PROJECT: &str = "t20-carried";
    let mut relay = relay_started();
    let a = device_started("a", &relay);
    let mut b = device_started("b", &relay);
    let mut c = device_started("c", &relay);
    let d = device_started("d", &relay);
    for n in [&a, &b, &c, &d] {
        syncs_notes_as(n, PROJECT);
    }
    let words = pair(&a, &b, "b", &[&relay, &a, &b]).expect("a makes the phrase");
    pair(&a, &c, "c", &[&relay, &a, &c]);
    for n in [&a, &b, &c] {
        let all = [&relay, &a, &b, &c];
        wait_for("the device holds the name", &all, 60, || {
            holds_name(n, PROJECT)
        });
    }
    publishes(&a, PROJECT, "edited.md", "by a");
    publishes(&a, PROJECT, "deleted.md", "by a");
    for n in [&b, &c] {
        wait_for(
            "the device reads a's files",
            &[&relay, &a, &b, &c],
            90,
            || (reads(n, PROJECT).len() == 2).then_some(()),
        );
    }

    // C writes with no relay to send to, and is off when the devices change.
    relay.stop();
    publishes(&c, PROJECT, "edited.md", "by c");
    c.post(
        "/api/v1/channels/delete-key",
        serde_json::json!({ "channel": PROJECT, "key": "deleted.md" }),
    );
    let written: BTreeMap<String, Option<String>> = [
        ("deleted.md".to_string(), None),
        ("edited.md".to_string(), Some("by c".to_string())),
    ]
    .into();
    assert_eq!(reads(&c, PROJECT), written);
    c.stop();
    relay.start();
    for n in [&a, &b] {
        wait_for(
            "the device is connected again",
            &[&relay, &a, &b],
            120,
            || has_hot_peer(n),
        );
    }
    let mut at = renews(&a, &["stays", "stays"], &words);
    at.says("The change is made (change 2)");
    has_applied(&b, 2, &[&relay, &a, &b]);

    b.stop();
    let taken_over = NodeIdentity::from_file(&b.data_dir().join("identity.key")).unwrap();
    let taken_over = Arc::new(taken_over);
    let secret = name_secret_of(&b, PROJECT);
    let planted = |file: &str| unreadable(&secret, &taken_over, file, 1_000, false);
    let both = vec![planted("edited.md"), planted("deleted.md")];
    relay_stores(&relay, &taken_over, both).await;

    c.start();
    wait_for(
        "a reads what c wrote while off",
        &[&relay, &a, &c],
        180,
        || (reads(&a, PROJECT) == written).then_some(()),
    );
    pair(&a, &d, "d", &[&relay, &a, &c, &d]);
    wait_for(
        "a new device reads it too",
        &[&relay, &a, &c, &d],
        120,
        || (reads(&d, PROJECT) == written).then_some(()),
    );
}

/// The status of `n`, as a program reads it.
fn status_of(n: &Node) -> serde_json::Value {
    serde_json::from_str(&n.cli(&["status", "--json"])).unwrap()
}

/// Whether the first thing that the status of `n` says is that somebody else
/// may have a device's key, in red.
fn is_red_for_a_device(n: &Node) -> Option<()> {
    let status = status_of(n);
    let first = &status["holds"][0];
    (status["level"] == "red" && first["what"] == "planted").then_some(())
}

/// T20. **A device that is taken over is named, and its removal repairs what
/// it did** (decision 2026-10-04 §2.3, §7.3). B's key signs an entry that nobody
/// can read over each file.
///
/// A sends the copies that it has, and is red, across a restart too: its
/// notice names B and the files. Its folder is as it was. Once B is removed, A
/// is red no more, and a device that is added has every file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t20_a_device_that_plants_over_the_relays_copies_is_named_and_removed() {
    plants_and_is_named_and_removed("t20-planted", 1_000).await;
}

/// T20. **So it is where B's key signs at a revision that no entry may have
/// there,** in a band above the change's (decision 2026-10-04 §2.3). The other
/// devices refuse such an entry, and their stores still hold what B wrote. The
/// relay cannot tell, and keeps it in the place of that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t20_a_device_that_plants_above_the_changes_band_is_named_and_removed() {
    plants_and_is_named_and_removed("t20-above", in_band(3)).await;
}

/// The first revision but one in `band`.
fn in_band(band: u64) -> u64 {
    (band << cordelia_core::protocol::REV_COUNT_BITS) + 1
}

/// The two tests above, in the project `project`: B's key signs at `rev`.
async fn plants_and_is_named_and_removed(project: &str, rev: u64) {
    let relay = relay_started();
    let mut a = device_started("a", &relay);
    let mut b = device_started("b", &relay);
    let d = device_started("d", &relay);
    let memory = syncs_notes_as(&a, project);
    let of_b = syncs_notes_as(&b, project);
    syncs_notes_as(&d, project);
    let words = pair(&a, &b, "tablet", &[&relay, &a, &b]).expect("a makes the phrase");
    for n in [&a, &b] {
        wait_for("the device holds the name", &[&relay, &a, &b], 60, || {
            holds_name(n, project)
        });
    }
    std::fs::create_dir_all(&memory).unwrap();
    let files = ["note0.md", "note1.md", "note2.md"];
    for file in files {
        std::fs::write(memory.join(file), format!("what a wrote in {file}")).unwrap();
    }
    let has_all = |memory: &Path| files.iter().all(|file| memory.join(file).exists());
    wait_for("b has the files", &[&relay, &a, &b], 90, || {
        has_all(&of_b).then_some(())
    });

    // A is off while B makes a change, and sends what it carried.
    a.stop();
    let mut at = b.at_terminal(&["renew"]);
    at.says("Type list to list this machine").types("list");
    at.says("Type yes to go on").types("yes");
    at.says(ASKS_THE_PHRASE).types(&words);
    at.says("The change is made (change 2)");
    has_applied(&b, 2, &[&relay, &b]);
    let secret = name_secret_of(&b, project);
    let at_the_relay = |by: [u8; 32], from: u64| -> Option<()> {
        let held =
            cordelia_storage::entries::channel_stored(&store_of(&relay), &channel_of(&secret));
        let of_it = held.unwrap().into_iter().map(|held| held.entry);
        let of_it = of_it.filter(|entry| entry.author == by && entry.rev >= from);
        (of_it.count() == files.len()).then_some(())
    };
    let (key_a, key_b) = (key_bytes_of(&a), key_bytes_of(&b));
    wait_for("the relay has what b carried", &[&relay, &b], 90, || {
        at_the_relay(key_b, 1)
    });
    a.start();
    wait_for("a runs again", &[&a], 60, || healthy(&a));
    has_applied(&a, 2, &[&relay, &a, &b]);
    wait_for(
        "a has sent what it is to send",
        &[&relay, &a, &b],
        90,
        || has_sent_everything(&a),
    );
    assert_eq!(at_the_relay(key_a, 1), None, "a held its copies back");

    b.stop();
    let taken_over = NodeIdentity::from_file(&b.data_dir().join("identity.key")).unwrap();
    let taken_over = Arc::new(taken_over);
    let planted = files.map(|file| unreadable(&secret, &taken_over, file, rev, false));
    relay_stores(&relay, &taken_over, planted.to_vec()).await;
    wait_for("the relay has a's copies", &[&relay, &a], 90, || {
        at_the_relay(key_a, 1)
    });
    wait_for("a is red for b", &[&relay, &a], 30, || {
        is_red_for_a_device(&a)
    });
    a.stop();
    a.start();
    wait_for("a runs again", &[&a], 60, || healthy(&a));
    wait_for("a is red for b after a restart", &[&relay, &a], 60, || {
        is_red_for_a_device(&a)
    });
    let line = a.cli(&["status", "--line"]);
    assert!(
        line.contains("someone else may use") && line.contains("tablet"),
        "{line}"
    );
    let said = a.cli(&["devices"]);
    assert!(
        said.contains(&format!("for 3 files: \"note0.md\" in {project}")),
        "{said}"
    );
    assert!(
        said.contains(&format!("cordelia remove-device {}", key_of(&b))),
        "{said}"
    );
    for file in files {
        let read = std::fs::read_to_string(memory.join(file)).unwrap();
        assert_eq!(read, format!("what a wrote in {file}"));
    }
    assert_eq!(std::fs::read_dir(&memory).unwrap().count(), files.len());

    let mut at = removes(&a, &key_of(&b), &[], &words);
    at.says("The change is made (change 3)");
    at.done();
    let holds = status_of(&a)["holds"].to_string();
    assert!(!holds.contains("planted"), "{holds}");
    pair(&a, &d, "d", &[&relay, &a, &d]);
    wait_for(
        "a new device has every file",
        &[&relay, &a, &d],
        120,
        || {
            let read = reads(&d, project);
            let has = |file: &str| {
                read.get(file).cloned().flatten() == Some(format!("what a wrote in {file}"))
            };
            files.iter().all(|file| has(file)).then_some(())
        },
    );
}

/// T28. **Whoever has a copy of a device's data directory cannot take its
/// memory files from it in silence** (decision 2026-10-04 §2.3). An entry that
/// nobody can read, signed with that device's own key, stands over the file
/// that it wrote. Its folder keeps the file, and the device is red and says
/// that there may be a copy of it, until a person clears that.
///
/// An entry that a later version of Cordelia may have written accuses nobody:
/// the status is amber, and `cordelia sync status` names the file and says to
/// update.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t28_a_copy_of_a_device_that_signs_what_nobody_can_read_is_said() {
    const PROJECT: &str = "t28-planted";
    let relay = relay_started();
    let a = device_started("a", &relay);
    let memory = syncs_notes_as(&a, PROJECT);
    makes_a_phrase(&a, "a");
    wait_for("the device holds the name", &[&relay, &a], 60, || {
        holds_name(&a, PROJECT)
    });
    std::fs::create_dir_all(&memory).unwrap();
    std::fs::write(memory.join("note.md"), "what a wrote").unwrap();
    let mine = key_bytes_of(&a);
    wait_for("the relay has the file", &[&relay, &a], 90, || {
        (reads(&a, PROJECT).len() == 1 && entries_by(&relay, &mine) > 0).then_some(())?;
        has_sent_everything(&a)
    });
    let secret = name_secret_of(&a, PROJECT);
    let copy = NodeIdentity::from_file(&a.data_dir().join("identity.key")).unwrap();
    let copy = Arc::new(copy);
    let entry = unreadable(&secret, &copy, "note.md", 40, false);
    relay_stores(&relay, &copy, vec![entry]).await;
    wait_for("the device is red", &[&relay, &a], 90, || {
        is_red_for_a_device(&a)
    });
    let said = a.cli(&["devices"]);
    assert!(said.contains("may have a copy of this device"), "{said}");
    clears_what_it_tells(&a);
    assert_eq!(is_red_for_a_device(&a), None);

    let entry = unreadable(&secret, &copy, "note.md", 60, true);
    relay_stores(&relay, &copy, vec![entry]).await;
    wait_for(
        "the status is amber and says why",
        &[&relay, &a],
        90,
        || {
            let status = status_of(&a);
            let holds = status["holds"].as_array()?;
            let hold = holds.iter().find(|hold| hold["what"] == "unread_files")?;
            assert_eq!(
                (&status["level"], &hold["level"]),
                (&"amber".into(), &"amber".into())
            );
            Some(())
        },
    );
    let said = a.cli(&["sync", "status"]);
    assert!(
        said.contains("not readable here (update Cordelia on this device)"),
        "{said}"
    );
    assert!(said.contains("note.md"), "{said}");
    // Two cycles and more: the file is as it was.
    tokio::time::sleep(std::time::Duration::from_secs(12)).await;
    let read = std::fs::read_to_string(memory.join("note.md")).unwrap();
    assert_eq!(read, "what a wrote");
}

/// T28. **A copy of a device that stands above all that the device writes is
/// said, and a new key ends it** (decision 2026-10-04 §2.3). An entry under A's
/// key, in a band above the change's, has the relay refuse each later edit of
/// that file by A, and B gets none. A is red, and says so.
///
/// A change of the devices brings other channels, and A's edit arrives there. But
/// the copy holds the key that the change is sealed to, and does it again. Once B
/// removes A, and A has a new key and is added again, what A writes arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t28_a_copy_that_stands_above_what_its_device_writes_is_ended_by_a_new_key() {
    const PROJECT: &str = "t28-above";
    const NO_RELAY: &str =
        "What this device writes in that file reaches no relay. A new device ID ends that.";
    let relay = relay_started();
    let mut a = device_started("a", &relay);
    let b = device_started("b", &relay);
    let of_a = syncs_notes_as(&a, PROJECT);
    let of_b = syncs_notes_as(&b, PROJECT);
    let words = pair(&a, &b, "b", &[&relay, &a, &b]).expect("a makes the phrase");
    for n in [&a, &b] {
        wait_for("the device holds the name", &[&relay, &a, &b], 60, || {
            holds_name(n, PROJECT)
        });
    }
    std::fs::create_dir_all(&of_a).unwrap();
    let writes = |file: &str, text: &str| std::fs::write(of_a.join(file), text).unwrap();
    let b_reads = |file: &str| std::fs::read_to_string(of_b.join(file)).ok();
    let arrives = |a: &Node, file: &str, text: &str| {
        wait_for("b has what a wrote", &[&relay, a, &b], 120, || {
            (b_reads(file).as_deref() == Some(text)).then_some(())
        });
    };
    writes("note.md", "what a wrote");
    arrives(&a, "note.md", "what a wrote");

    let copy = NodeIdentity::from_file(&a.data_dir().join("identity.key")).unwrap();
    let copy = Arc::new(copy);
    for (change, before, later) in [
        (1, "what a wrote", "a's second text"),
        (2, "a's second text", "a's third text"),
    ] {
        wait_for("a has sent it", &[&relay, &a, &b], 90, || {
            has_sent_everything(&a)
        });
        // The copy has the secret of the change that A follows, as A has it.
        let secret = name_secret_of(&a, PROJECT);
        let above = unreadable(&secret, &copy, "note.md", in_band(change + 1), false);
        relay_stores(&relay, &copy, vec![above]).await;
        wait_for("a says so", &[&relay, &a, &b], 90, || {
            is_red_for_a_device(&a)?;
            a.cli(&["devices"]).contains(NO_RELAY).then_some(())
        });
        wait_for("b is red for a", &[&relay, &a, &b], 90, || {
            is_red_for_a_device(&b)
        });
        // Another file, written after it, arrives. The edit does not.
        writes("note.md", later);
        wait_for("a took its edit", &[&relay, &a], 60, || {
            let read = reads(&a, PROJECT);
            (read.get("note.md").cloned().flatten().as_deref() == Some(later)).then_some(())
        });
        let other = format!("other{change}.md");
        writes(&other, "another file");
        arrives(&a, &other, "another file");
        assert_eq!(b_reads("note.md").as_deref(), Some(before));
        if change == 1 {
            let mut at = renews(&a, &["stays"], &words);
            at.says("The change is made (change 2)");
            at.done();
            has_applied(&b, 2, &[&relay, &a, &b]);
            arrives(&a, "note.md", later);
            let said = a.cli(&["devices"]);
            assert!(
                said.contains("may have a copy of this device") && !said.contains(NO_RELAY),
                "{said}"
            );
        }
    }

    let mut at = removes(&b, &key_of(&a), &[], &words);
    at.says("The change is made (change 3)");
    at.done();
    let mut at = a.at_terminal(&["init", "--new-key"]);
    at.says("Type yes to go on").types("yes");
    at.done();
    a.stop();
    a.start();
    wait_for("a runs under its new key", &[&a], 60, || healthy(&a));
    wait_for("a is connected", &[&relay, &a], 60, || has_hot_peer(&a));
    assert_ne!(key_bytes_of(&a), copy.public_key());
    pair(&b, &a, "a", &[&relay, &a, &b]);
    wait_for("a holds the name again", &[&relay, &a, &b], 60, || {
        holds_name(&a, PROJECT)
    });
    // Its folder meets the channel first, as at any first sync.
    wait_for("a reads the name", &[&relay, &a, &b], 90, || {
        reads(&a, PROJECT).contains_key("note.md").then_some(())?;
        has_sent_everything(&a)
    });
    writes("note.md", "under a new key");
    arrives(&a, "note.md", "under a new key");
    for n in [&a, &b] {
        let holds = status_of(n)["holds"].to_string();
        assert!(!holds.contains("planted"), "{holds}");
    }
}

/// T16. A device is removed. What it wrote within ten minutes before the
/// removal was made is after its cut time, and is not carried (decision
/// 2026-10-24 (removal), rules 2 and 7): for the device that removed it
/// and for one added afterwards, a file it edited goes back to the version
/// before its edit, a file it created is not there, and a file it deleted
/// is there again. What it writes after its removal reaches nobody, and
/// the names it wrote stay writable.
///
/// The removed device stops once it hears, and its own node then
/// publishes nothing. A removed device that does not stop still holds its
/// key and the secret of the channel that the others have left: what it
/// writes there, a relay stores, and nobody reads. In the channel that
/// the others moved to it can sign nothing (decision 2026-10-04 §7.3,
/// §7.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t16_a_removed_devices_last_entries_are_kept_and_its_later_ones_are_not() {
    use cordelia_core::protocol::{LABEL_ENTRY_AUTHOR, LABEL_ENTRY_CHANNEL, MAX_REV};
    use cordelia_crypto::entry::{Inside, Value};
    use cordelia_network::messages::{EntryPush, EntryRefused, PushAnswer};
    const PROJECT: &str = "t16";

    let relay = relay_started();
    let a = device_started("a", &relay);
    let mut r = device_started("r", &relay);
    let d = device_started("d", &relay);
    for n in [&a, &r, &d] {
        syncs_notes_as(n, PROJECT);
    }
    let words = pair(&a, &r, "r", &[&relay, &a, &r, &d]).expect("a makes the phrase");
    for n in [&a, &r] {
        wait_for("the device holds the name", &[&relay, &a, &r], 60, || {
            holds_name(n, PROJECT)
        });
    }

    let text = |s: &str| Some(s.to_string());
    let held: BTreeMap<String, Option<String>> = [
        ("created.md".to_string(), text("by r")),
        ("deleted.md".to_string(), None),
        ("edited.md".to_string(), text("by r")),
    ]
    .into();

    // A writes two files. R edits one, deletes the other and creates a third.
    publishes(&a, PROJECT, "edited.md", "by a");
    publishes(&a, PROJECT, "deleted.md", "by a");
    wait_for("r reads a's files", &[&relay, &a, &r], 90, || {
        (reads(&r, PROJECT).len() == 2).then_some(())
    });
    publishes(&r, PROJECT, "edited.md", "by r");
    r.post(
        "/api/v1/channels/delete-key",
        serde_json::json!({ "channel": PROJECT, "key": "deleted.md" }),
    );
    publishes(&r, PROJECT, "created.md", "by r");
    wait_for("a reads what r wrote", &[&relay, &a, &r], 90, || {
        (reads(&a, PROJECT) == held).then_some(())
    });
    let left = name_secret_of(&a, PROJECT);

    // A removes R, with the phrase. A carried into the channel that the
    // name moved to what it held before R's writing: R wrote within the
    // margin of ten minutes, so all it wrote is left out.
    let r_key = key_of(&r);
    let mut at = removes(&a, &r_key, &[], &words);
    at.says("The change is made (change 2)");
    let held: BTreeMap<String, Option<String>> = [
        ("deleted.md".to_string(), text("by a")),
        ("edited.md".to_string(), text("by a")),
    ]
    .into();
    assert_eq!(
        reads(&a, PROJECT),
        held,
        "a carried what r wrote after its cut time"
    );
    let moved_to = name_secret_of(&a, PROJECT);
    assert_ne!(channel_of(&left), channel_of(&moved_to));
    let said = at.done();
    assert!(
        said.contains("has sent all that it has to send. You can close this machine"),
        "{said}"
    );

    // R hears that it was removed, and stops: what it writes now, its own
    // node refuses, and writes nowhere.
    wait_for("r hears that it was removed", &[&relay, &a, &r], 90, || {
        (person_of(&r)["state"] == "removed").then_some(())
    });
    for key in ["edited.md", "created.md"] {
        let (status, said) = asks(
            &r,
            "/api/v1/channels/publish",
            serde_json::json!({ "channel": PROJECT, "key": key, "content": "after removal" }),
        );
        assert_eq!(status, 400, "{said}");
        let why = said["error"]["message"].as_str().unwrap_or_default();
        assert!(why.contains("has stopped, and publishes nothing"), "{said}");
    }

    // A removed device that does not stop writes on with its key, in the
    // channel that the others have left: above everything there, and as
    // high as a revision goes. That is at the relay.
    r.stop();
    let rogue = Arc::new(NodeIdentity::from_file(&r.data_dir().join("identity.key")).unwrap());
    assert_eq!(rogue.public_key(), key_bytes_of(&r));
    let later = |key: &str, rev: u64| -> Entry {
        let inside = Inside {
            name: key.to_string(),
            value: Value::Text("after removal".into()),
            chain: Some(Vec::new()),
        };
        Entry::seal(&left, &rogue, rev, &inside).unwrap()
    };
    // In the channel that the others moved to it can make no entry: it
    // signs as the author, and for the channel with the key of the one
    // it still holds.
    let mut in_the_new = Entry {
        channel: channel_of(&moved_to),
        ..later("edited.md", 3)
    };
    let form = in_the_new.signed_bytes();
    let under = |label: &[u8]| [label, form.as_slice()].concat();
    in_the_new.author_signature = rogue.sign(&under(LABEL_ENTRY_AUTHOR));
    in_the_new.channel_signature = cordelia_crypto::derive::signing_key(&left)
        .unwrap()
        .sign(&under(LABEL_ENTRY_CHANNEL));
    let client = client_as(rogue.clone(), &relay)
        .await
        .expect("the removed device's key still connects");
    let push = WireMessage::EntryPush(EntryPush {
        entries: vec![
            later("edited.md", MAX_REV).to_wire().into(),
            later("created.md", 2).to_wire().into(),
            in_the_new.to_wire().into(),
        ],
    });
    match client.ask(Protocol::EntryPush, push).await.unwrap() {
        WireMessage::EntryPushed(pushed) => assert_eq!(
            pushed.answers,
            [
                PushAnswer::Stored,
                PushAnswer::Stored,
                PushAnswer::Refused(EntryRefused::NotSigned)
            ]
        ),
        other => panic!("not an answer to a push: {other:?}"),
    }

    // A device added afterwards gets what the channel held.
    let all = [&relay, &a, &d];
    pair(&a, &d, "d", &all);
    wait_for(
        "the new device reads what the channel held",
        &all,
        120,
        || (reads(&d, PROJECT) == held).then_some(()),
    );
    // Long enough for what R wrote afterwards to have reached both, were
    // it to: it is at the relay, and they fetch from it every ten seconds.
    tokio::time::sleep(std::time::Duration::from_secs(25)).await;
    assert_eq!(
        reads(&a, PROJECT),
        held,
        "a shows what r wrote after its removal"
    );
    assert_eq!(
        reads(&d, PROJECT),
        held,
        "d shows what r wrote after its removal"
    );

    // The names stay writable, at the next revision above what was
    // carried: what R wrote counts for nothing, on the device that knew it
    // either.
    let published = publishes(&a, PROJECT, "edited.md", "by a again");
    assert_eq!(published["rev"], 2, "{published}");
    wait_for("d reads a's edit", &all, 90, || {
        (reads(&d, PROJECT).get("edited.md") == Some(&text("by a again"))).then_some(())
    });
}

/// T16. A relay's refusal is not delivery. A device's relay has no room:
/// it refuses the device's change entry, and each entry that the device
/// sends it; and its first answer to a push says nothing of any entry.
/// Each time, what was refused is kept and offered again, and the device
/// says that its relay does not hold the change and that something waits
/// there. Only when the relay stores it does nothing wait (decision
/// 2026-10-04 §4.6, §16).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t16_a_relays_refusal_is_not_taken_for_delivery() {
    const PROJECT: &str = "t16-refused";

    let relay = stand_in_relay();
    relay.has_room(false);
    relay.script.lock().unwrap().says_nothing_of = 1;
    let mut a = node_with_relays(
        "a",
        "personal",
        &[(format!("127.0.0.1:{}", relay.port), Some(relay.key.clone()))],
    );
    a.start();
    wait_for("node healthy", &[&a], 30, || healthy(&a));
    wait_for("connected to the relay", &[&a], 60, || has_hot_peer(&a));
    let status = |n: &Node| n.get("/api/v1/status").unwrap_or_default();
    let at_its_relay = |n: &Node| person_of(n)["relays"][0].clone();

    // A phrase, and an entry under a name: the device has its change
    // entry to show its relay, and entries of its own channels to send.
    syncs_notes_as(&a, PROJECT);
    makes_a_phrase(&a, "desktop");
    wait_for("the device holds the name", &[&a], 60, || {
        holds_name(&a, PROJECT)
    });
    let published = publishes(&a, PROJECT, "note.md", "a note");
    let item = published["entry"].as_str().unwrap().to_string();
    let change = cordelia_api::at_relays::to_show(&store_of(&a))
        .unwrap()
        .expect("the device keeps a change entry")
        .entry
        .id();

    // Refused, and refused again: the entry is still waiting, and the
    // device says that its relay refused for room and does not hold the
    // change.
    let refused = wait_for("the device says what its relay refused", &[&a], 90, || {
        let shown = relay.shown_whole();
        let shown = shown.iter().filter(|id| **id == change).count();
        (relay.pushes_of(&item) >= 3 && shown >= 2).then(|| at_its_relay(&a))
    });
    assert_eq!(refused["holds_latest"], false, "{refused}");
    let why = refused["no_room"].as_str().unwrap_or_default();
    assert!(
        why.contains("had no room for") && why.contains("is full"),
        "{refused}"
    );
    assert!(status(&a)["outbox_waiting"].as_u64().unwrap() >= 1);
    let waiting = person_of(&a)["waiting"][0]["waits"].as_u64();
    assert!(waiting.unwrap() >= 1, "{}", person_of(&a));
    let said = a.cli(&["devices"]);
    assert!(
        said.contains("does not have the latest change to your devices yet"),
        "{said}"
    );
    let offered_while_refused = relay.pushes_of(&item);

    // The relay has room: what was refused is offered once more, and
    // stored. Nothing waits any more, and the relay holds the change.
    relay.has_room(true);
    wait_for(
        "nothing waits once the relay stores what it refused",
        &[&a],
        120,
        || {
            let s = status(&a);
            let held = at_its_relay(&a)["holds_latest"] == true;
            has_sent_everything(&a)?;
            (held && s["outbox_waiting"] == 0).then_some(())
        },
    );
    assert!(relay.pushes_of(&item) > offered_while_refused);
    // The first push of all was answered with an answer that said nothing
    // of any entry: each entry of it was offered again, or a later one
    // that the device wrote in its place.
    let pushes = relay.pushes();
    for first in &pushes[0] {
        let again = |later: &Entry| {
            (later.channel, later.slot, later.author) == (first.channel, first.slot, first.author)
                && later.rev >= first.rev
        };
        assert!(
            pushes[1..].iter().flatten().any(again),
            "an entry that the relay said nothing of was not offered again"
        );
    }
    assert!(relay.script.lock().unwrap().holds.contains(&change));
    let shown = relay.shown_whole();
    assert!(
        shown.iter().filter(|id| **id == change).count() >= 3,
        "the change was not shown again"
    );
}

/// T16. A removal reaches the devices that remain even when the relay loses
/// it. One device is away while another removes a third, and the relay then
/// loses everything it held. The device that removed goes on showing the
/// change, the one that was away applies it when it is back, and says so;
/// until then `cordelia devices` on the remover shows it as not having
/// applied the change (decision 2026-10-04 §4.6, §8).
#[test]
fn t16_a_removal_is_offered_again_when_the_relay_loses_it() {
    let mut relay = relay_started();
    let a = device_started("a", &relay);
    let mut b = device_started("b", &relay);
    let r = device_started("r", &relay);
    let (b_key, r_key) = (key_of(&b), key_of(&r));

    let words = pair(&a, &b, "b", &[&relay, &a, &b, &r]).expect("a makes the phrase");
    pair(&a, &r, "r", &[&relay, &a, &b, &r]);
    wait_for("b knows r as a device", &[&relay, &a, &b, &r], 90, || {
        devices_of(&b).contains(&r_key).then_some(())
    });
    wait_for(
        "b and r have said to a that they applied",
        &[&relay, &a, &b, &r],
        90,
        || {
            [&b_key, &r_key]
                .iter()
                .all(|key| applied_as_heard_by(&a, key) == Some(1))
                .then_some(())
        },
    );

    // B goes away. A removes R, and the relay has it: the command stays
    // until it does, and says of B that it has not applied the change.
    b.stop();
    let mut at = removes(&a, &r_key, &["stays"], &words);
    at.says("The change is made (change 2)");
    let said = at.done();
    assert!(said.contains("has the change"), "{said}");
    assert!(said.contains("is not on the change yet"), "{said}");
    // The relay loses everything it held.
    relay.stop();
    for file in ["cordelia.db", "cordelia.db-wal", "cordelia.db-shm"] {
        let _ = std::fs::remove_file(relay.data_dir().join(file));
    }

    // B is back, and has not heard: it still counts R as a device. A shows
    // that B has not applied the change.
    b.start();
    wait_for("b healthy again", &[&a, &b, &r], 30, || healthy(&b));
    assert_eq!(person_of(&b)["change"], 1, "b heard of the removal");
    assert!(devices_of(&b).contains(&r_key), "b heard of the removal");
    assert_ne!(
        applied_as_heard_by(&a, &b_key),
        Some(2),
        "a does not show b as waiting: {}",
        person_of(&a)
    );
    let said = a.cli(&["devices"]);
    assert!(said.contains("is not on the last change yet"), "{said}");

    // The relay is back, with nothing. A shows it the removal again. B
    // applies it and says so.
    relay.start();
    let all = [&relay, &a, &b, &r];
    wait_for("relay healthy again", &all, 30, || healthy(&relay));
    wait_for("b drops r", &all, 240, || {
        (person_of(&b)["change"] == 2 && !devices_of(&b).contains(&r_key)).then_some(())
    });
    wait_for("a hears that b holds it", &all, 120, || {
        (applied_as_heard_by(&a, &b_key) == Some(2)).then_some(())
    });
    let said = a.cli(&["devices"]);
    assert!(
        said.contains("is up to date") || said.contains("is on the last change, and"),
        "{said}"
    );
    assert!(!said.contains("is not on the last change yet"), "{said}");
}

/// A client of a relay that is not a node: it connects as any node may, and
/// pushes whatever the test gives it.
struct Client {
    identity: Arc<cordelia_crypto::identity::NodeIdentity>,
    conn: quinn::Connection,
    _manager: cordelia_network::connection::ConnectionManager,
}

/// Connect a new client, with a key of its own, to `relay`.
async fn client_of(relay: &Node) -> Result<Client, String> {
    client_as(Arc::new(NodeIdentity::generate().unwrap()), relay).await
}

/// Connect a client with the key `identity` to `relay`.
async fn client_as(identity: Arc<NodeIdentity>, relay: &Node) -> Result<Client, String> {
    use cordelia_network::{connection, transport};
    let endpoint = transport::create_endpoint(&identity, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let mut manager = connection::ConnectionManager::new(
        identity.clone(),
        endpoint,
        vec!["personal".into()],
        port,
    );
    let relay_id = manager
        .connect_to(format!("127.0.0.1:{}", relay.p2p).parse().unwrap())
        .await
        .map_err(|e| e.to_string())?;
    let conn = manager.get_connection(&relay_id).unwrap().clone();
    Ok(Client {
        identity,
        conn,
        _manager: manager,
    })
}

/// Ask one thing on a new stream of `protocol` on `conn`, and read the
/// answer. `Err` where the stream was refused, or nothing was answered.
async fn ask_on(
    conn: &quinn::Connection,
    protocol: Protocol,
    request: WireMessage,
) -> Result<WireMessage, String> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    let mut stream = tokio::io::join(&mut recv, &mut send);
    let answer = cordelia_network::codec::send_request(&mut stream, protocol, &request)
        .await
        .map_err(|e| e.to_string());
    let _ = send.finish();
    answer
}

impl Client {
    /// Ask one thing on a new stream of `protocol`, and read the answer.
    async fn ask(&self, protocol: Protocol, request: WireMessage) -> Result<WireMessage, String> {
        ask_on(&self.conn, protocol, request).await
    }
}

/// T3. An address has its share of connections, and the next one is turned
/// away as it arrives, before the cost of a handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t03_an_address_is_turned_away_once_it_has_its_share_of_connections() {
    use cordelia_core::protocol::MAX_CONNECTIONS_PER_IP;

    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));

    let mut clients = Vec::new();
    for n in 0..MAX_CONNECTIONS_PER_IP {
        clients.push(
            client_of(&relay)
                .await
                .unwrap_or_else(|e| panic!("connection {n} was refused: {e}")),
        );
    }
    assert!(
        client_of(&relay).await.is_err(),
        "one more connection than an address's share was accepted"
    );
    // It was turned away as it arrived: the relay did no handshake with it.
    let log = std::fs::read_to_string(relay.log()).unwrap_or_default();
    assert!(
        log.contains("turning an inbound connection away before the handshake"),
        "the relay did not turn it away on arrival"
    );
    assert!(
        !log.contains("rejecting: connection limit exceeded"),
        "the relay shook hands with it first"
    );
    // When one goes, there is room again.
    let gone = clients.pop().unwrap();
    gone.conn.close(0u32.into(), b"done");
    drop(gone);
    let again = wait_for("room for another connection", &[&relay], 30, || {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(client_of(&relay))
                .ok()
        })
    });
    drop(again);
}

/// A node answers each request of the older kind with nothing, as a device
/// that holds no channel of that kind would (decision 2026-10-04 §10.1;
/// decision 2026-11-10 (older kind), rule 7): a device and a relay alike.
/// A relay of alpha.19 asks each of its devices, and each relay it lists,
/// which channels it holds, and for a page of each that it holds. Answered,
/// it asks again at its usual pace; refused, it would take that for a
/// failure and ask again within the minute. So each is asked three times,
/// on three streams of one connection, and answers each at once: no
/// channel, and nothing in the channel asked for. The connection stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_answers_each_request_of_the_older_kind_with_nothing() {
    let asks_three_times = |conn: quinn::Connection, who: &'static str| async move {
        for time in 1..=3 {
            let answered = asks_a_sync_of_the_older_kind(&conn, OLDER_GROUP).await;
            let Some((listed, page)) = answered else {
                panic!("{who} did not answer request {time} of the older kind at once");
            };
            assert!(listed.is_empty(), "{who} listed {listed:?}");
            assert!(
                page.items.is_empty() && !page.has_more,
                "{who} served a page of the older kind: {page:?}"
            );
        }
        assert!(conn.close_reason().is_none(), "{who} closed the connection");
    };

    // A device, asked by what stands in for its relay.
    let asker = stand_in_relay();
    let mut a = node("a", "personal", Some(asker.port));
    a.start();
    wait_for("node healthy", &[&a], 30, || healthy(&a));
    wait_for("connected to the relay", &[&a], 60, || has_hot_peer(&a));
    let conn = asker.connections.lock().unwrap().last().cloned();
    asks_three_times(conn.expect("the device connected"), "the device").await;

    // A relay, asked by a client.
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let client = client_of(&relay).await.expect("the client connects");
    asks_three_times(client.conn.clone(), "the relay").await;
    assert_eq!(older_items_held(&relay), 0);
    // And it says so, for debugging, once for each stream: it was asked
    // three times, and answered three.
    wait_for(
        "the relay says it answered with nothing",
        &[&relay],
        30,
        || {
            let log = std::fs::read_to_string(relay.log()).ok()?;
            let answered = log.matches("answered a sync of the older kind with nothing");
            (answered.count() == 3).then_some(())
        },
    );
}

/// What `cordelia status --json` says of how sync stands, and its line:
/// what messages never change (decision 2026-10-09 §8). The notes too: a
/// note is bound by the same properties as a hold (decision 2026-12-19 (one
/// model), rule 6).
fn how_it_stands(n: &Node) -> (serde_json::Value, String) {
    let status: serde_json::Value = serde_json::from_str(&n.cli(&["status", "--json"])).unwrap();
    let kept: serde_json::Map<String, serde_json::Value> =
        ["state", "level", "summary", "holds", "notes"]
            .iter()
            .map(|key| (key.to_string(), status[*key].clone()))
            .collect();
    (
        serde_json::Value::Object(kept),
        n.cli(&["status", "--line"]),
    )
}

/// A relay that has no room for the messages channel refuses a message
/// pushed there; the status's level, holds and line are what they were
/// before, and the next `send` says that a relay has no room, and which
/// signer's entries fill the channel (decision 2026-10-09 §4.1, §8, §10,
/// C13, C15).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_that_a_relay_refuses_for_room_leaves_the_level_and_the_line() {
    use std::io::Write;
    let relay = stand_in_relay();
    let mut a = node("a", "personal", Some(relay.port));
    a.start();
    wait_for("node healthy", &[&a], 30, || healthy(&a));
    wait_for("connected to the relay", &[&a], 60, || has_hot_peer(&a));
    syncs_notes_as(&a, "notes");
    makes_a_phrase(&a, "laptop");
    let messages =
        channel_of(&cordelia_crypto::derive::messages_secret(&person_secret_of(&a)).unwrap());
    relay.has_no_room_in(messages);
    let before = wait_for("the status settles", &[&a], 90, || {
        let first = how_it_stands(&a);
        (first.0["state"] == "synced").then_some(())?;
        std::thread::sleep(std::time::Duration::from_secs(3));
        (how_it_stands(&a) == first).then_some(first)
    });
    let sends = |body: &str| {
        let mut child = a
            .command_for(&[], &["msg", "send", "--to", "notes"])
            .current_dir(a.home().join("notes"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let first = wait_for("the first message is sent", &[&a], 120, || {
        let said = sends("the first\n");
        said.status.success().then_some(said)
    });
    assert!(!String::from_utf8_lossy(&first.stdout).contains("no room"));
    wait_for(
        "the relay is pushed the messages channel",
        &[&a],
        90,
        || {
            relay
                .pushes()
                .iter()
                .flatten()
                .any(|entry| entry.channel == messages)
                .then_some(())
        },
    );
    // Each send that goes is counted, whether or not it says so.
    let said_no_room = std::cell::Cell::new(0u64);
    let said = wait_for("send says a relay has no room", &[&a], 90, || {
        let output = sends("the next\n");
        said_no_room.set(said_no_room.get() + u64::from(output.status.success()));
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        said.contains("no room").then_some(said)
    });
    assert!(
        said.lines().nth(1).is_some_and(|line| line.starts_with(
            "A relay has no room for more of your messages since the last change of your \
             devices. \"laptop\" fills that room with "
        ) && line
            .ends_with(" entries. This message waits, and that relay may never receive it.")),
        "{said}"
    );
    // Passes go on, and what was refused is offered again.
    std::thread::sleep(std::time::Duration::from_secs(10));
    assert_eq!(how_it_stands(&a), before);

    // The `messages` object counts what was refused, each message once,
    // and names who fills the channel; nothing of it is in what the level
    // is worked out from, and nothing waits to be sent.
    let sent = 1 + said_no_room.get();
    let status = wait_for("the status counts every message refused", &[&a], 60, || {
        let status: serde_json::Value =
            serde_json::from_str(&a.cli(&["status", "--json"])).unwrap();
        (status["messages"]["refused_for_room"] == sent).then_some(status)
    });
    let messages = &status["messages"];
    assert_eq!(messages["waiting"], sent, "{messages}");
    assert_eq!(messages["filled_by"]["label"], "laptop", "{messages}");
    assert_eq!(messages["filled_by"]["entries"], sent, "{messages}");
    assert_eq!(messages["no_place"], false, "{messages}");
    assert_eq!(status["outbox_waiting"], 0, "{status}");
    assert_eq!(how_it_stands(&a), before);
}
