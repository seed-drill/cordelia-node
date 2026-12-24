//! The leak check in a cycle (decision 2026-12-22 (secrets), rule 7): a file
//! that holds a value which ran here is not published, and nothing of it is
//! lost. Every value here is invented.

use std::time::Duration;

use super::*;
use crate::memory_md::INDEX_FILE as INDEX;
use cordelia_api::leaks::{Given, Whose};
use cordelia_crypto::leak::{CheckKey, Row};

const TOKEN: &str = "ghx_1b9Zk3vQe7RtYw2MnP5sLd8Hf0JcAuXg4TiO";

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
    let rows = [(
        Whose::read(name).unwrap(),
        Row::of(&key(), value.as_bytes()).unwrap(),
    )];
    let given = st.secrets.leaks.given(&db, &key().id(), &rows, now());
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
    {
        let db = p.st.db.lock().unwrap();
        let path = p.mem.join("go.md").display().to_string();
        let whose = Whose::read("github-token").unwrap();
        let cleared = p.st.secrets.leaks.clear(&db, &path, &whose).unwrap();
        assert!(cleared.is_some());
    }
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
    let copies: Vec<(String, String)> = files_in(&p.mem)
        .into_iter()
        .filter(|(name, _)| name.contains(".conflict-"))
        .collect();
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert_eq!(copies[0].1, TOKEN, "nothing of it is lost");
    let report = p.cycle();
    let mut both = [(INDEX, "github-token"), (&copies[0].0, "github-token")];
    both.sort();
    let mut says = stopped(&report);
    says.sort();
    assert_eq!(says, both);
    for entry in held(&p.st, NAME) {
        let inside = entry.open(&name_secret(&p.st, NAME)).unwrap();
        let bytes = String::from_utf8_lossy(inside.value.bytes()).into_owned();
        assert!(!bytes.contains(TOKEN), "{inside:?}");
    }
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
