//! The menu of a real device (cordelia-node#50): what `cordelia menu
//! --json` gives, and what comes of each row that a bar would run. Real
//! processes, with a relay of the test's own on this machine. A busy node
//! is in `api_socket_e2e.rs`.

mod common;

use std::path::Path;

use common::*;
use serde_json::{Value, json};

fn path(p: &Path) -> String {
    p.to_str().unwrap().to_string()
}

fn menu(n: &Node) -> Value {
    serde_json::from_str(&n.cli(&["menu", "--json"])).unwrap()
}

/// Every row of the menu, those that a row opens after it.
fn rows(rows: &Value) -> Vec<Value> {
    let each = rows.as_array().into_iter().flatten();
    each.flat_map(|row| {
        let mut all = vec![row.clone()];
        all.extend(rows_in(row));
        all
    })
    .collect()
}

fn rows_in(row: &Value) -> Vec<Value> {
    rows(&row["rows"])
}

/// The row whose title is `title`, where there is one.
fn row(n: &Node, title: &str) -> Option<Value> {
    let rows = rows(&menu(n)["rows"]);
    rows.into_iter().find(|row| row["title"] == title)
}

/// The row whose title is `title`, once the node's cycle has come to show
/// it.
fn shown(n: &Node, title: &str) -> Value {
    wait_for(title, &[n], 30, || row(n, title))
}

fn strings(list: &Value) -> Vec<String> {
    let list = list.as_array().unwrap_or_else(|| panic!("{list}"));
    list.iter().map(|s| s.as_str().unwrap().into()).collect()
}

/// Click the row whose title is `title`, as a bar does: run what it says,
/// with no terminal, after its question where it has one.
fn clicks(n: &Node, title: &str, asks: bool) -> String {
    let row = shown(n, title);
    assert_eq!(row["do"]["ask"].is_object(), asks, "{row}");
    let run = strings(&row["do"]["run"]);
    n.cli(&run.iter().map(String::as_str).collect::<Vec<_>>())
}

fn is_checked(n: &Node, title: &str) -> Option<bool> {
    row(n, title)?["checked"].as_bool()
}

/// A device from before it is set up to a folder that syncs, by its menu:
/// each row that a bar would run does what it says, and the menu then shows
/// it. What the bar opens in a terminal is a command that answers. What a
/// person has to put a name in is copied, quoted so that a shell reads the
/// folder as one word. And `status --json` stays as it was.
#[test]
fn each_row_that_a_bar_runs_does_what_it_says() {
    let relay = relay_started();
    let mut n = node("laptop", "personal", Some(relay.p2p));
    let home = n.home();
    const SWITCH: &str = "Sync memory on this device";
    const HOME: &str = "Home memory";

    // Not set up, and then stopped: neither is an error.
    let empty = home.join("no-node-here");
    std::fs::create_dir_all(&empty).unwrap();
    let out = n.command_given(&[("CORDELIA_DATA_DIR", &path(&empty))], &["menu", "--json"]);
    assert!(out.status.success(), "{out:?}");
    let not_set_up: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(not_set_up["tip"], "Cordelia is not set up on this device");
    // A slip in the configuration is said, and is not a device that is not set
    // up.
    let config = std::fs::read_to_string(n.config()).unwrap();
    std::fs::write(n.config(), format!("{config}\n[a slip\n")).unwrap();
    let slip = menu(&n);
    assert_eq!(slip["icon"], "red", "{slip:#}");
    assert_eq!(slip["tip"], "Cordelia cannot read its configuration");
    std::fs::write(n.config(), config).unwrap();
    let stopped = menu(&n);
    assert_eq!(stopped["icon"], "stopped", "{stopped:#}");
    let start = row(&n, "Start Cordelia").unwrap();
    assert_eq!(start["do"], json!({ "start": true }));

    n.start();
    wait_for("laptop healthy", &[&n], 30, || healthy(&n));
    makes_a_phrase(&n, "laptop");
    let memory_of = |rel: &str| {
        let folder = home.join(rel);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(claude_folder(&home, &folder).join("a.md"), "a\n").unwrap();
        folder
    };
    let (notes, odd) = (memory_of("notes"), memory_of("東 '京"));

    // The switch, and home memory, on and off.
    assert_eq!(is_checked(&n, SWITCH), Some(false));
    clicks(&n, SWITCH, false);
    assert_eq!(is_checked(&n, SWITCH), Some(true));
    clicks(&n, HOME, true);
    assert_eq!(is_checked(&n, HOME), Some(true));
    clicks(&n, HOME, true);
    assert_eq!(is_checked(&n, HOME), Some(false));

    // A folder that was found, under its own name, and off again.
    assert!(row(&n, "~/notes").is_none_or(|row| row["checked"].is_null()));
    let said = clicks(&n, "~/notes", true);
    assert!(said.starts_with("Mapped ~/notes to notes."), "{said}");
    assert_eq!(is_checked(&n, "~/notes"), Some(true));
    let said = clicks(&n, "~/notes", true);
    assert!(said.contains("no longer syncs ~/notes"), "{said}");

    // One whose name makes no name: the command is copied. A shell reads
    // the folder in it as one word.
    let copied = shown(&n, "~/東 '京")["do"]["copy"].clone();
    let copied = copied.as_str().unwrap();
    let words = copied.strip_prefix("cordelia ").unwrap();
    let words = words.strip_suffix(" <name>").unwrap();
    let read = std::process::Command::new("sh")
        .args(["-c", &format!("printf '%s\\n' {words}")])
        .output()
        .unwrap();
    let read = String::from_utf8(read.stdout).unwrap();
    let read: Vec<&str> = read.lines().collect();
    assert_eq!(read, ["sync", "map", &path(&odd)], "{copied}");

    // Mapped, and then put on the never-sync list with sync off: the menu says
    // that it does not sync, and its row unmaps it, and leaves sync off.
    clicks(&n, "~/notes", true);
    clicks(&n, SWITCH, false);
    n.cli(&["sync", "never", "~/notes"]);
    let held = shown(&n, "~/notes");
    let says = "Does not sync: your never-sync list has ~/notes";
    assert_eq!(held["detail"], says, "{held}");
    clicks(&n, "~/notes", true);
    assert_eq!(row(&n, "~/notes").unwrap()["do"], Value::Null);
    assert_eq!(is_checked(&n, SWITCH), Some(false));
    clicks(&n, SWITCH, false);

    // On the never-sync list, neither is offered, and the list is there to
    // read.
    n.cli(&["sync", "never", "~/notes", "~/東 '京"]);
    wait_for("the list in the menu", &[&n], 30, || {
        row(&n, "Never synced here: 2")
    });
    for row in rows(&menu(&n)["rows"]) {
        let run = row["do"]["run"].to_string() + &row["do"]["copy"].to_string();
        assert!(!run.contains(&path(&notes)) && !run.contains("京"), "{row}");
    }

    // What opens in a terminal is a command that answers.
    for row in rows(&menu(&n)["rows"]) {
        if row["do"]["terminal"].is_array() {
            let command = strings(&row["do"]["terminal"]);
            n.cli(&command.iter().map(String::as_str).collect::<Vec<_>>());
        }
    }

    // And so are those that only a list of over 50 rows opens.
    for command in [&["devices"][..], &["peers"], &["shared", "list"]] {
        n.cli(command);
    }

    // Emptied, the list is in no row, and both are offered again.
    let mut at = n.at_terminal(&["sync", "never", "--clear"]);
    at.says("Type yes to go on").types("yes");
    at.done();
    wait_for("both are offered again", &[&n], 30, || {
        let offered = |title: &str| row(&n, title).is_some_and(|row| row["do"].is_object());
        (offered("~/notes") && offered("~/東 '京")).then_some(())
    });
    assert!(row(&n, "Never synced here: 2").is_none());

    // `status --json` says of the list what a hold says, and has no field
    // for it.
    let status: Value = serde_json::from_str(&n.cli(&["status", "--json"])).unwrap();
    assert!(status["sync"]["mappings"].is_array(), "{status}");
    assert!(status["sync"].get("never").is_none(), "{status}");
}
