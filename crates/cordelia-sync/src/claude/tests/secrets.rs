//! The leak check in a cycle (decision 2026-12-22 (secrets), rule 7): a file
//! that holds a value which ran here is not published, and nothing of it is
//! lost. Every value here is invented.

use std::time::Duration;

use super::*;
use crate::memory_md::INDEX_FILE as INDEX;
use cordelia_api::leaks::{Given, Known, Whose};
use cordelia_crypto::leak::{CheckKey, Row};

const TOKEN: &str = "ghx_1b9Zk3vQe7RtYw2MnP5sLd8Hf0JcAuXg4TiO";
/// Too short for a row on disk: a restart forgets it.
const PIN: &str = "invented-pin-7319";

fn key() -> CheckKey {
    CheckKey::of([7; 32])
}

/// The node of `st` starts, with what it keeps on disk alone.
fn starts(st: &AppState) {
    let db = st.db.lock().unwrap();
    st.secrets.leaks.open(&db, Some(key())).unwrap();
}

/// `value` runs on `st` as the secret `name`.
fn ran(st: &AppState, name: &str, value: &str) {
    let db = st.db.lock().unwrap();
    let known = Known {
        whose: Whose::read(name).unwrap(),
        row: Row::of(&key(), value.as_bytes()).unwrap(),
        ran_at: now(),
        in_memory_alone: false,
    };
    let given = st.secrets.leaks.given(&db, &key().id(), &[known]);
    assert_eq!(given.unwrap(), Given::Taken);
}

fn pair() -> Pair {
    let p = Pair::new();
    starts(&p.st);
    p
}

/// The files that a cycle says a secret stops, each with whose value it is.
fn stopped(report: &FolderReport) -> Vec<(&str, &str)> {
    let each = report.holds_a_secret.iter();
    each.map(|one| (one.file.as_str(), one.whose.as_str()))
        .collect()
}

/// A person lets `file` go.
fn clears(p: &Pair, file: &str, whose: &str) {
    let db = p.st.db.lock().unwrap();
    let path = p.mem.join(file).display().to_string();
    let whose = Whose::read(whose).unwrap();
    let cleared = p.st.secrets.leaks.clear(&db, &path, &whose).unwrap();
    assert!(cleared.is_some());
}

/// The conflict copies in the folder, each with its text.
fn copies(p: &Pair) -> Vec<(String, String)> {
    let mut copies = files_in(&p.mem);
    copies.retain(|(name, _)| name.contains(".conflict-"));
    copies
}

/// No entry that the device holds of the folder has `value` in it.
fn nothing_holds(p: &Pair, value: &str) {
    for entry in held(&p.st, NAME) {
        let inside = entry.open(&name_secret(&p.st, NAME)).unwrap();
        let bytes = String::from_utf8_lossy(inside.value.bytes()).into_owned();
        assert!(!bytes.contains(value), "{inside:?}");
    }
}

/// What the other device has of `file`.
fn other_has(p: &Pair, file: &str) -> Option<Value> {
    deliver(&p.st, &p.other, NAME);
    let db = p.other.db.lock().unwrap();
    let slot = publish::read(&db, NAME, file).unwrap().slot;
    slot.current.map(|version| version.value)
}

/// **A file with a value that ran here is not published, and is not lost:** it
/// stays as it is, the report says whose value stops it in each cycle and
/// after a restart, and the other device keeps the last version. Once the
/// value is out of it, it syncs.
#[test]
fn a_file_with_a_secret_stays_here_until_the_value_is_out() {
    let p = pair();
    p.file("notes.md", "one\n");
    p.file("other.md", "ordinary\n");
    assert_eq!(p.cycle().published, 2);
    ran(&p.st, "github-token", TOKEN);

    let holds = format!("one\nthe token is {TOKEN}\n");
    p.file("notes.md", &holds);
    p.file("other.md", "ordinary, and an edit\n");
    p.file("new.md", TOKEN);
    let first = p.cycle();
    assert_eq!(first.published, 1, "the rest of the folder goes on");
    let both = [("new.md", "github-token"), ("notes.md", "github-token")];
    assert_eq!(stopped(&first), both);
    assert!(first.failed.is_empty(), "{first:?}");
    for _ in 0..2 {
        assert_eq!(stopped(&p.cycle()), both);
        starts(&p.st);
    }
    assert_eq!(p.read("notes.md").as_deref(), Some(holds.as_str()));
    assert_eq!(other_has(&p, "notes.md"), Some(text("one\n")));
    assert_eq!(other_has(&p, "new.md"), None);

    p.file("notes.md", "one\nthe token is github-token\n");
    let after = p.cycle();
    assert_eq!((after.published, stopped(&after)), (1, both[..1].to_vec()));
    let edited = Some(text("one\nthe token is github-token\n"));
    assert_eq!(other_has(&p, "notes.md"), edited);
    assert!(stopped(&p.cycle()).contains(&both[0]));
}

/// What a person does about it: to let the file go publishes it as it is, and
/// to delete it deletes it on every device.
#[test]
fn a_stopped_file_is_let_go_or_deleted() {
    let p = pair();
    for file in ["go.md", "gone.md"] {
        p.file(file, "one\n");
    }
    assert_eq!(p.cycle().published, 2);
    ran(&p.st, "github-token", TOKEN);
    for file in ["go.md", "gone.md"] {
        p.file(file, TOKEN);
    }
    assert_eq!(stopped(&p.cycle()).len(), 2);
    clears(&p, "go.md", "github-token");
    std::fs::remove_file(p.mem.join("gone.md")).unwrap();
    let after = p.cycle();
    assert_eq!((after.published, stopped(&after)), (2, vec![]));
    assert_eq!(other_has(&p, "go.md"), Some(text(TOKEN)));
    assert_eq!(other_has(&p, "gone.md"), Some(Value::Delete));
}

/// The index is checked as it is merged, and a conflict copy as any file: a
/// value goes out by neither. The other device's edit still arrives.
#[test]
fn a_secret_goes_out_by_no_merge_and_no_conflict_copy() {
    let p = pair();
    p.file(INDEX, "- [A](a.md) one\n");
    p.file("notes.md", "one\n");
    assert_eq!(p.cycle().published, 2);
    deliver(&p.st, &p.other, NAME);
    ran(&p.st, "github-token", TOKEN);
    let index = format!("- [A](a.md) one\n- {TOKEN}\n");
    p.file(INDEX, &index);
    p.file("notes.md", TOKEN);
    p.other_writes(INDEX, Some("- [A](a.md) one\n- [B](b.md) two\n"));
    p.other_writes("notes.md", Some("theirs\n"));
    for _ in 0..3 {
        let report = p.cycle();
        assert_eq!(report.published, 0, "{report:?}");
    }
    assert_eq!(p.read(INDEX).as_deref(), Some(index.as_str()));
    assert_eq!(p.read("notes.md").as_deref(), Some("theirs\n"));
    let copies = copies(&p);
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert_eq!(copies[0].1, TOKEN, "nothing of it is lost");
    let report = p.cycle();
    let mut both = [(INDEX, "github-token"), (&copies[0].0, "github-token")];
    both.sort();
    let mut says = stopped(&report);
    says.sort();
    assert_eq!(says, both);
    nothing_holds(&p, TOKEN);
}

/// **A conflict copy of a stopped file is stopped too** (rule 7), also where
/// the value is forgotten: a restart, and then another device's edit, bring it
/// to no other device. The file that it came from has the other device's text,
/// and is judged by that: its next edit syncs, and the copy waits for a person.
#[test]
fn a_conflict_copy_of_a_forgotten_value_is_stopped_too() {
    let p = pair();
    p.file("notes.md", "one\n");
    assert_eq!(p.cycle().published, 1);
    ran(&p.st, "pin", PIN);
    let holds = format!("the pin is {PIN}\n");
    p.file("notes.md", &holds);
    assert_eq!(stopped(&p.cycle()), [("notes.md", "pin")]);
    starts(&p.st);
    p.other_writes("notes.md", Some("theirs\n"));
    let report = p.cycle();
    assert_eq!((report.published, stopped(&report)), (0, vec![]));
    let copy = &copies(&p)[0];
    assert_eq!(copy.1, holds, "nothing of it is lost");
    for _ in 0..2 {
        let report = p.cycle();
        assert_eq!(stopped(&report), [(copy.0.as_str(), "pin")]);
        assert!(report.holds_a_secret[0].needs_clear);
        assert_eq!(report.published, 0);
        starts(&p.st);
    }
    nothing_holds(&p, PIN);

    p.file("notes.md", "theirs\nand an edit\n");
    p.file(&copy.0, "the pin is written down\n");
    let report = p.cycle();
    assert_eq!((report.published, stopped(&report).len()), (1, 1));
    assert_eq!(
        other_has(&p, "notes.md"),
        Some(text("theirs\nand an edit\n"))
    );
    clears(&p, &copy.0, "pin");
    let report = p.cycle();
    assert_eq!((report.published, stopped(&report)), (1, vec![]));
}

/// A file that went back to the channel's text, or that is gone, is stopped no
/// more: after a restart an ordinary edit of it syncs. So it is of one that
/// was never published, and of one that the other device deleted.
#[test]
fn a_file_that_is_as_the_channel_has_it_is_stopped_no_more() {
    let p = pair();
    p.file("back.md", "one\n");
    p.file("theirs.md", "one\n");
    assert_eq!(p.cycle().published, 2);
    ran(&p.st, "pin", PIN);
    for file in ["back.md", "new.md", "theirs.md"] {
        p.file(file, PIN);
    }
    assert_eq!(stopped(&p.cycle()).len(), 3);
    p.file("back.md", "one\n");
    std::fs::remove_file(p.mem.join("new.md")).unwrap();
    p.file("theirs.md", "two\n");
    p.other_writes("theirs.md", Some("two\n"));
    assert_eq!(stopped(&p.cycle()), [("", ""); 0]);
    assert_eq!(p.st.secrets.leaks.stopped(), []);
    starts(&p.st);
    for file in ["back.md", "new.md", "theirs.md"] {
        p.file(file, "an ordinary edit\n");
    }
    let report = p.cycle();
    assert_eq!((report.published, stopped(&report)), (3, vec![]));
}

/// A stopped file that takes no part in a cycle is still there, and stays
/// stopped: here it is no text for a while.
#[test]
fn a_stopped_file_that_takes_no_part_stays_stopped() {
    let p = pair();
    ran(&p.st, "pin", PIN);
    p.file("notes.md", PIN);
    assert_eq!(stopped(&p.cycle()), [("notes.md", "pin")]);
    starts(&p.st);
    std::fs::write(p.mem.join("notes.md"), [0xff, 0xfe]).unwrap();
    assert_eq!(p.cycle().skipped, ["notes.md"]);
    p.file("notes.md", PIN);
    assert_eq!(stopped(&p.cycle()), [("notes.md", "pin")]);
}

/// **Nothing is let go while its folder is away** (rule 7): a folder that never
/// agreed a file goes for a cycle, or while a cycle lists it, and comes back
/// with a value that a restart forgot. The file is stopped still. Once the
/// folder is there without the file, it is stopped no more: also where the node
/// makes the folder, for another device's file.
#[test]
fn a_stopped_file_stays_so_while_its_folder_is_away() {
    let p = pair();
    ran(&p.st, "pin", PIN);
    p.file("notes.md", PIN);
    assert_eq!(stopped(&p.cycle()), [("notes.md", "pin")]);
    starts(&p.st);
    let away = p.mem.with_file_name("memory-away");
    let goes = || std::fs::rename(&p.mem, &away).unwrap();
    let comes_back = || {
        std::fs::rename(&away, &p.mem).unwrap();
        for _ in 0..2 {
            let report = p.cycle();
            assert_eq!(stopped(&report), [("notes.md", "pin")]);
            assert_eq!(report.published, 0);
        }
    };
    goes();
    for _ in 0..2 {
        assert_eq!(stopped(&p.cycle()), [("", ""); 0]);
        starts(&p.st);
    }
    comes_back();
    // It goes as it is listed, with every name in it.
    std::fs::rename(p.mem.join("notes.md"), p.mem.with_file_name("kept")).unwrap();
    p.cycle_with(&goes);
    std::fs::rename(p.mem.with_file_name("kept"), away.join("notes.md")).unwrap();
    comes_back();
    nothing_holds(&p, PIN);

    goes();
    p.other_writes("theirs.md", Some("theirs\n"));
    assert_eq!(p.cycle().pulled, 1);
    assert_eq!(p.read("theirs.md").as_deref(), Some("theirs\n"));
    assert_eq!(p.st.secrets.leaks.stopped(), []);
}

/// **A merge of the index looks at this device's own text** (rule 7). A value
/// that only the channel's version has was sealed before, so it stops nothing
/// here, and this device's lines go out. The next edit here is stopped, and
/// then the file has the value.
#[test]
fn a_value_that_only_the_channel_has_stops_no_merge() {
    let p = pair();
    p.file(INDEX, "- [A](a.md) one\n");
    assert_eq!(p.cycle().published, 1);
    ran(&p.st, "github-token", TOKEN);
    p.file(INDEX, "- [A](a.md) one\n- mine\n");
    p.other_writes(INDEX, Some(&format!("- [A](a.md) one\n- {TOKEN}\n")));
    let report = p.cycle();
    assert_eq!((report.published, stopped(&report)), (1, vec![]));
    let here = p.read(INDEX).unwrap();
    assert!(here.contains("- mine") && here.contains(TOKEN), "{here}");
    assert_eq!(other_has(&p, INDEX), Some(text(&here)));
    assert_eq!(stopped(&p.cycle()), [("", ""); 0]);
    p.file(INDEX, &format!("{here}- more\n"));
    assert_eq!(stopped(&p.cycle()), [(INDEX, "github-token")]);
}

/// The row of a value whose file took another device's text goes 30 days after
/// the value last ran, as any other.
#[test]
fn no_row_stays_for_a_file_that_was_replaced() {
    let p = pair();
    p.file("notes.md", "one\n");
    assert_eq!(p.cycle().published, 1);
    ran(&p.st, "github-token", TOKEN);
    p.file("notes.md", TOKEN);
    p.cycle();
    p.other_writes("notes.md", Some("theirs\n"));
    p.cycle();
    let copy = &copies(&p)[0].0;
    assert_eq!(stopped(&p.cycle()), [(copy.as_str(), "github-token")]);
    let db = p.st.db.lock().unwrap();
    let later = now() + 31 * 86_400;
    p.st.secrets.leaks.sweep(&db, Some(later)).unwrap();
    assert_eq!(cordelia_storage::leaks::rows(&db).unwrap(), []);
    let refused = cordelia_storage::leaks::refused(&db).unwrap();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].1.hash, None);
}

/// **A carry is not checked, on purpose:** a text that was sealed before its
/// value ran here is sealed again at a change of devices, so that no secret
/// can stop a removal from finishing.
#[test]
fn a_carry_passes_unchecked() {
    let p = pair();
    let holds = format!("the token is {TOKEN}\n");
    p.file("notes.md", &holds);
    assert_eq!(p.cycle().published, 1);
    ran(&p.st, "github-token", TOKEN);
    renews(&p.st, &p.phrase);
    let report = cycle_of(&p.st, &p.mem, "abcd");
    assert_eq!(stopped(&report), [("", ""); 0]);
    let (_, value, _, _) = slot_of(&p.st, "notes.md");
    assert_eq!(value, text(&holds));
    // The next edit of it is one that is checked.
    p.file("notes.md", &format!("{holds}more\n"));
    let report = cycle_of(&p.st, &p.mem, "abcd");
    assert_eq!(stopped(&report), [("notes.md", "github-token")]);
}

/// The check runs with the database's lock let go: another takes it while a
/// long check runs in a cycle. And the status does not take such a cycle for
/// one that has stalled.
#[test]
fn a_long_check_holds_no_lock() {
    let p = pair();
    ran(&p.st, "site", "https://an-invented-user@errors.example.com");
    let page: String = (0..1200)
        .map(|n| format!("- a link to a page of https://{n:06}.example.com\n"))
        .collect();
    p.file("links.md", &page);
    let leaks = &p.st.secrets.leaks;
    assert_eq!(leaks.since_a_check(), None);
    std::thread::scope(|scope| {
        let cycle = scope.spawn(|| {
            let generation = p.st.sync_control.generation();
            sync_folder(&p.st, &p.mem, &p.channel, NAME, "abcd", generation).unwrap()
        });
        let began = Instant::now();
        while leaks.since_a_check() != Some(Duration::ZERO) {
            assert!(began.elapsed() < Duration::from_secs(30), "no check began");
            std::thread::sleep(Duration::from_millis(1));
        }
        let taken = p.st.db.lock().unwrap();
        assert_eq!(leaks.since_a_check(), Some(Duration::ZERO), "it still runs");
        drop(taken);
        let report = cycle.join().unwrap();
        assert!(report.holds_a_secret[0].took_too_long, "{report:?}");
    });
}

/// A file that a secret's value stops is said so from the first cycle, also while the folder
/// publishes nothing: its channel was not fetched since the node started.
#[test]
fn a_file_with_a_secret_is_said_before_the_channel_was_fetched() {
    let p = pair();
    p.file("notes.md", "one\n");
    assert_eq!(p.cycle().published, 1);
    ran(&p.st, "github-token", TOKEN);
    p.st.own_channels.set_up_with(1);
    p.file("notes.md", TOKEN);
    p.file("other.md", "ordinary\n");
    let report = p.cycle();
    assert_eq!(stopped(&report), [("notes.md", "github-token")]);
    assert_eq!((report.published, report.waiting), (0, true));
}
