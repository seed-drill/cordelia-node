//! The tests of the node's leak check. Every value here is invented.

use super::*;

const TOKEN: &str = "ghx_1b9Zk3vQe7RtYw2MnP5sLd8Hf0JcAuXg4TiO";
const LATER: &str = "ghx_9kPq2WmZx7LtVb4NcR8sYd1Jh6GfEuA3Ti5O";
/// Too short for a row on disk.
const PIN: &str = "invented-pin-7319";
const NOW: i64 = 1_800_000_000;
const DAY: i64 = 24 * 60 * 60;

/// A node's leak check over a database of its own, which outlives it.
struct Node {
    db: TimedLock<Connection>,
    leaks: Leaks,
    dir: tempfile::TempDir,
}

fn key_of(byte: u8) -> CheckKey {
    CheckKey::of([byte; 32])
}

fn row(value: &str) -> Row {
    Row::of(&key_of(7), value.as_bytes()).unwrap()
}

fn whose(kept: &str) -> Whose {
    Whose::read(kept).unwrap()
}

/// A row that a run gives, of a value that is in a vault.
fn gives(name: &str, value: &str, now: i64) -> Known {
    Known {
        whose: whose(name),
        row: row(value),
        ran_at: now,
        in_memory_alone: false,
    }
}

impl Node {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let conn = Connection::open(dir.path().join("cordelia.db")).unwrap();
        cordelia_storage::schema::init_db(&conn).unwrap();
        let node = Self {
            db: TimedLock::new(conn),
            leaks: Leaks::default(),
            dir,
        };
        node.starts();
        node
    }

    fn starts(&self) {
        let conn = self.db.lock().unwrap();
        self.leaks.open(&conn, Some(key_of(7))).unwrap();
    }

    fn given(&self, known: Known) {
        let conn = self.db.lock().unwrap();
        let given = self.leaks.given(&conn, &key_of(7).id(), &[known]);
        assert_eq!(given.unwrap(), Given::Taken);
    }

    fn ran_at(&self, name: &str, value: &str, now: i64) {
        self.given(gives(name, value, now));
    }

    /// `value` is given for `name`, as one that Cordelia keeps itself.
    fn is_kept(&self, name: &str, value: &str) {
        self.given(Known {
            in_memory_alone: true,
            ..gives(name, value, NOW)
        });
    }

    /// How many rows, and how many hashes of one, the tables on disk have.
    fn hashes_on_disk(&self) -> [i64; 3] {
        let conn = self.db.lock().unwrap();
        ["secret_rows", "secret_refused", "secret_cleared"].map(|table| {
            let asked = format!("SELECT COUNT(hash) FROM {table}");
            conn.query_row(&asked, [], |row| row.get(0)).unwrap()
        })
    }

    fn ran(&self, name: &str, value: &str) {
        self.ran_at(name, value, NOW);
    }

    fn at(&self, name: &str) -> File {
        File::of(&self.dir.path().display().to_string(), name)
    }

    fn path(&self, name: &str) -> String {
        self.dir.path().join(name).display().to_string()
    }

    /// Whose value stops the file `name` with this text.
    fn stops(&self, name: &str, text: &str) -> Option<String> {
        let refused = self.leaks.file(&self.db, &self.at(name), text).unwrap();
        refused.map(|refused| refused.whose.kept())
    }

    /// A person lets the file go, whatever stops it.
    fn clears(&self, name: &str) -> bool {
        let stops = self.leaks.stopped().into_iter();
        let mut stops = stops.filter(|(file, _)| file.name == name);
        let conn = self.db.lock().unwrap();
        stops.next().is_some_and(|(_, refused)| {
            let path = self.path(name);
            let another = whose("another");
            assert_eq!(self.leaks.clear(&conn, &path, &another).unwrap(), None);
            let cleared = self.leaks.clear(&conn, &path, &refused.whose);
            cleared.unwrap() == Some(refused)
        })
    }

    /// Whether the row of what stops the file `name` is forgotten. No hash is
    /// on disk whose row is not.
    fn is_forgotten(&self, name: &str) -> bool {
        let conn = self.db.lock().unwrap();
        let rows: Vec<_> = kept::rows(&conn).unwrap();
        let on_disk = kept::refused(&conn).unwrap().into_iter();
        for hash in on_disk.filter_map(|(_, refused)| refused.hash) {
            assert!(rows.iter().any(|known| known.row.hash == hash));
        }
        let mut stopped = self.leaks.stopped().into_iter();
        let (_, refused) = stopped.find(|(file, _)| file.name == name).unwrap();
        refused.hash.is_none()
    }

    fn sweeps(&self, by_age: Option<i64>) {
        self.leaks.sweep(&self.db.lock().unwrap(), by_age).unwrap();
    }

    /// Every byte of the database's file and of its log, free pages and all.
    fn on_disk(&self) -> Vec<u8> {
        let read = |name: &str| std::fs::read(self.dir.path().join(name)).unwrap();
        [read("cordelia.db"), read("cordelia.db-wal")].concat()
    }
}

/// A value that ran is found in a file's text, in its name and in a message,
/// and a file that holds none passes. A login's value is one like any other.
#[test]
fn a_value_that_ran_is_found_in_a_file_and_in_a_message() {
    let node = Node::new();
    let holds = format!("the token is {TOKEN}, as it is");
    assert_eq!(node.stops("a.md", &holds), None, "it has not run here");
    node.ran("github", TOKEN);
    node.ran("login/work", LATER);
    assert_eq!(node.stops("a.md", &holds).as_deref(), Some("github"));
    assert_eq!(node.stops("b.md", LATER).as_deref(), Some("login/work"));
    let name = format!("{TOKEN}.md");
    assert_eq!(node.stops(&name, "nothing").as_deref(), Some("github"));
    assert_eq!(node.stops("c.md", "ordinary text of a memory"), None);
    let found = node.leaks.texts(&[b"laptop", holds.as_bytes()]);
    assert_eq!(found, Some((whose("github"), Why::Holds)));
    assert_eq!(node.leaks.texts(&[b"laptop", b"ordinary"]), None);
    let stopped = node.leaks.stopped();
    let stopped: Vec<&str> = stopped.iter().map(|(file, _)| file.name.as_str()).collect();
    assert_eq!(stopped, ["a.md", "b.md", name.as_str()]);
}

/// **No row of a value under 24 bytes reaches the disk** (rule 7), and no
/// value at all does: not when it runs, not when it stops a file, and not
/// when a person lets that file go.
#[test]
fn neither_a_value_nor_the_row_of_a_short_one_is_on_disk() {
    let node = Node::new();
    let short = "invented-value-of-23-by";
    assert_eq!(short.len(), 23);
    let long = "invented-value-of-24-byt";
    for value in [short, long, TOKEN] {
        node.ran("one", value);
        for (name, clears) in [("a.md", false), ("b.md", true)] {
            assert_eq!(node.stops(name, value).as_deref(), Some("one"));
            assert!(!clears || node.clears(name));
        }
    }
    let on_disk = node.on_disk();
    let has = |bytes: &[u8]| on_disk.windows(bytes.len()).any(|window| window == bytes);
    for value in [short, long, TOKEN] {
        assert!(!has(value.as_bytes()), "{value}");
        assert!(!has(&value.as_bytes()[..8]), "{value}");
    }
    assert!(!has(&row(short).hash), "a short value's row");
    // The look sees a row that is there.
    assert!(has(&row(long).hash));
}

/// **A file that is stopped stays so across a restart** (rule 7), also for a
/// value whose row the restart forgot. One whose row came back passes once the
/// value is out of it.
#[test]
fn a_stopped_file_stays_stopped_across_a_restart() {
    let node = Node::new();
    node.ran("github", TOKEN);
    node.ran("pin", PIN);
    let texts = [("long.md", TOKEN, "github"), ("short.md", PIN, "pin")];
    for (name, holds, of) in texts {
        assert_eq!(node.stops(name, holds).as_deref(), Some(of));
    }
    node.starts();
    assert_eq!(node.leaks.stopped().len(), 2);
    for (name, holds, of) in texts {
        assert_eq!(node.stops(name, holds).as_deref(), Some(of));
    }
    assert_eq!(node.stops("long.md", "it is gone"), None);
    assert_eq!(node.stops("short.md", "it is gone").as_deref(), Some("pin"));
    // Another file with the short value passes until the next run: the cost
    // that the record says.
    assert_eq!(node.stops("other.md", PIN), None);
    node.ran("pin", PIN);
    assert_eq!(node.stops("other.md", PIN).as_deref(), Some("pin"));
}

/// **A file whose value is forgotten waits for a person** (rule 7), however it
/// was forgotten: no text of it passes, and no run lets it go, of the value
/// itself or of another one of the secret. A person's `clear` does, and then
/// the file is checked as any other.
#[test]
fn a_file_whose_value_is_forgotten_waits_for_a_person() {
    type Forgets = fn(&Node);
    let ways: [(&str, &str, Forgets); 6] = [
        ("a restart", PIN, |node| node.starts()),
        ("30 days", TOKEN, |node| {
            node.sweeps(Some(NOW + 30 * DAY + 1))
        }),
        ("a ninth value", TOKEN, |node| {
            for n in 1..9 {
                node.ran_at("one", &format!("an-invented-value-number-{n:02}"), NOW + n);
            }
        }),
        ("the secret is removed", TOKEN, |node| {
            let conn = node.db.lock().unwrap();
            node.leaks.forget(&conn, &whose("one")).unwrap();
        }),
        ("another key, and the first again", TOKEN, |node| {
            let conn = node.db.lock().unwrap();
            node.leaks.open(&conn, Some(key_of(8))).unwrap();
            node.leaks.open(&conn, Some(key_of(7))).unwrap();
        }),
        ("no key", TOKEN, |node| {
            let conn = node.db.lock().unwrap();
            node.leaks.open(&conn, None).unwrap();
        }),
    ];
    for (way, value, forgets) in ways {
        let node = Node::new();
        node.ran_at("one", value, NOW);
        assert_eq!(node.stops("a.md", value).as_deref(), Some("one"));
        assert!(!node.is_forgotten("a.md"));
        forgets(&node);
        let waits = |text: &str| {
            assert_eq!(node.stops("a.md", text).as_deref(), Some("one"), "{way}");
            assert!(node.is_forgotten("a.md"), "{way}");
        };
        waits(value);
        waits("it is gone");
        if way != "no key" {
            node.ran("one", LATER);
            waits(value);
            node.ran("one", value);
            waits("it is gone");
            // Another value in it does not take the place of what stops it.
            waits(&format!("{value} and {LATER}"));
        }
        assert!(node.clears("a.md"), "{way}");
        assert_eq!(node.stops("a.md", "it is gone"), None, "{way}");
        let known = (way != "no key").then_some("one");
        assert_eq!(node.stops("a.md", value).as_deref(), known, "{way}");
    }
}

/// A file that is as the channel has it, or is gone, is stopped no more, after
/// a restart too. And the text of one that is stopped is stopped under another
/// name, where the node writes it there itself: also for a value that is
/// forgotten.
#[test]
fn what_stops_a_file_goes_with_it_and_to_its_copy() {
    let node = Node::new();
    node.ran("pin", PIN);
    assert_eq!(node.stops("a.md", PIN).as_deref(), Some("pin"));
    let copied = |to: &str| {
        let conn = node.db.lock().unwrap();
        node.leaks.copied(&conn, &node.at("a.md"), to).unwrap();
        let ordinary = node.at("ordinary.md");
        node.leaks.copied(&conn, &ordinary, "no.md").unwrap();
    };
    copied("known.md");
    assert_eq!(node.stops("known.md", "it is gone"), None);
    node.starts();
    copied("copy.md");
    node.leaks.agrees(&node.db, &node.at("a.md")).unwrap();
    for restarts in [false, true] {
        if restarts {
            node.starts();
        }
        assert_eq!(node.stops("a.md", "an ordinary edit"), None);
        assert_eq!(node.stops("copy.md", PIN).as_deref(), Some("pin"));
        assert_eq!(node.leaks.stopped().len(), 1);
    }
}

/// A node that knew values and has no key says so, since it looks for nothing:
/// by its rows, or by what is stopped. One that knew none does not, nor one
/// that has its key again.
#[test]
fn a_node_with_rows_and_no_key_says_so() {
    let node = Node::new();
    let has_no_key = || node.leaks.has_no_key(&node.db.lock().unwrap()).unwrap();
    let opens = |key| node.leaks.open(&node.db.lock().unwrap(), key).unwrap();
    opens(None);
    assert!(!has_no_key(), "it knew nothing");
    opens(Some(key_of(7)));
    node.ran("one", TOKEN);
    assert!(!has_no_key());
    opens(None);
    assert!(has_no_key());
    assert_eq!(node.stops("a.md", TOKEN), None, "it looks for nothing");
    opens(Some(key_of(7)));
    assert!(!has_no_key());
    assert_eq!(node.stops("a.md", TOKEN).as_deref(), Some("one"));
    // The row is gone from the disk also where there is no key.
    opens(None);
    let forget = |whose: &Whose| node.leaks.forget(&node.db.lock().unwrap(), whose).unwrap();
    forget(&whose("one"));
    assert!(!kept::any(&node.db.lock().unwrap()).unwrap());
    assert!(has_no_key(), "a file is stopped");
    assert!(node.clears("a.md"));
    assert!(!has_no_key());
}

/// **A person lets a file go,** and the value that stopped it is not looked
/// for in it any more: after the next edit, and after a restart. It is still
/// looked for in every other file, and so is the secret's next value.
#[test]
fn a_file_that_was_let_go_stays_so_until_the_value_changes() {
    let node = Node::new();
    node.ran("github", TOKEN);
    assert!(!node.clears("a.md"), "nothing stops it");
    assert_eq!(node.stops("a.md", TOKEN).as_deref(), Some("github"));
    assert_eq!(node.stops("b.md", TOKEN).as_deref(), Some("github"));
    assert!(node.clears("a.md"));
    assert!(!node.clears("a.md"));
    for text in [TOKEN.to_string(), format!("{TOKEN}, and an edit")] {
        assert_eq!(node.stops("a.md", &text), None);
        node.starts();
        assert_eq!(node.stops("a.md", &text), None);
    }
    assert_eq!(node.stops("b.md", TOKEN).as_deref(), Some("github"));
    node.ran("github", LATER);
    assert_eq!(node.stops("a.md", TOKEN), None);
    let both = format!("{TOKEN} and {LATER}");
    assert_eq!(node.stops("a.md", &both).as_deref(), Some("github"));
}

/// Each secret keeps 8 values, and its ninth pushes out the one that ran
/// longest ago: never another's (rule 7).
#[test]
fn a_new_value_pushes_out_its_own_secrets_oldest() {
    let node = Node::new();
    let value = |of: &str, n: i64| format!("{of}-an-invented-value-number-{n}");
    node.ran_at("other", &value("other", 0), NOW - 100);
    for n in 0..8 {
        node.ran_at("one", &value("one", n), NOW + n);
    }
    // The first runs again: the second is the oldest now.
    node.ran_at("one", &value("one", 0), NOW + 8);
    node.ran_at("one", &value("one", 8), NOW + 9);
    for restarts in [false, true] {
        if restarts {
            node.starts();
        }
        for n in 0..9 {
            let known = (n != 1).then_some("one");
            let text = format!("{}, {restarts}", value("one", n));
            assert_eq!(node.stops("a.md", &text).as_deref(), known, "{n}");
        }
        let other = format!("{}, {restarts}", value("other", 0));
        assert_eq!(node.stops("b.md", &other).as_deref(), Some("other"));
    }
}

/// A value is forgotten 30 days after it last ran, by a time that another node
/// agreed to, whatever it stopped: no stopped file keeps a row longer.
#[test]
fn a_value_is_forgotten_30_days_after_it_last_ran() {
    let node = Node::new();
    node.ran_at("one", TOKEN, NOW);
    node.ran_at("two", LATER, NOW + 1);
    node.ran_at("pin", PIN, NOW);
    assert_eq!(node.stops("a.md", TOKEN).as_deref(), Some("one"));
    let known = || {
        let inner = node.leaks.inner();
        let mut known: Vec<String> = inner.known.iter().map(|one| one.whose.kept()).collect();
        known.sort();
        known
    };
    node.sweeps(None);
    node.sweeps(Some(NOW + 30 * DAY));
    assert_eq!(known(), ["one", "pin", "two"]);
    assert!(!node.is_forgotten("a.md"));
    node.sweeps(Some(NOW + 30 * DAY + 1));
    assert_eq!(known(), ["two"]);
    assert!(node.is_forgotten("a.md"));
    node.starts();
    assert_eq!(known(), ["two"]);
}

/// Rows of another key find nothing: a run that has one is told, and those on
/// disk are deleted when the node starts with a new key.
#[test]
fn rows_of_another_key_are_not_taken() {
    let node = Node::new();
    node.ran("one", TOKEN);
    let conn = node.db.lock().unwrap();
    let given = |byte| {
        let (key, rows) = (key_of(byte).id(), [gives("one", TOKEN, NOW)]);
        node.leaks.given(&conn, &key, &rows).unwrap()
    };
    assert_eq!(given(8), Given::OfAnotherKey);
    node.leaks.open(&conn, Some(key_of(8))).unwrap();
    assert_eq!(kept::rows(&conn).unwrap(), []);
    assert_eq!(given(7), Given::OfAnotherKey);
    node.leaks.open(&conn, None).unwrap();
    assert_eq!(given(8), Given::OfAnotherKey);
}

/// **Nothing of a value that Cordelia keeps itself reaches the disk** (decision
/// 2026-12-22 (native lock), rule 5), however long it is: not its row, and not its hash
/// where it stops a file, or the copy of one, or where a person lets one go. It is looked
/// for all the same. After a restart the node does not know it, and a file that it stopped
/// waits for a person.
#[test]
fn a_value_that_cordelia_keeps_is_known_in_memory_alone() {
    let node = Node::new();
    node.is_kept("github", TOKEN);
    node.is_kept("github", LATER);
    for (name, value) in [("a.md", TOKEN), ("b.md", LATER), ("c.md", TOKEN)] {
        assert_eq!(node.stops(name, value).as_deref(), Some("github"));
    }
    {
        let conn = node.db.lock().unwrap();
        node.leaks.copied(&conn, &node.at("c.md"), "d.md").unwrap();
    }
    assert!(node.clears("b.md"));
    assert_eq!(node.stops("b.md", LATER), None);
    // The value is out of this one: a check says so, since the row is known.
    assert_eq!(node.stops("c.md", "ordinary"), None);
    assert_eq!(node.hashes_on_disk(), [0; 3]);
    let on_disk = node.on_disk();
    for value in [TOKEN, LATER] {
        let hash = row(value).hash;
        assert!(!on_disk.windows(32).any(|bytes| bytes == hash));
    }

    node.starts();
    assert_eq!(node.leaks.looks_for(), []);
    assert!(node.is_forgotten("a.md"));
    assert_eq!(node.stops("a.md", "ordinary").as_deref(), Some("github"));
    assert_eq!(node.stops("e.md", TOKEN), None);
}

/// **Where a name was a vault's before, its old rows go from the disk** as Cordelia has a
/// value of that name: the old value can be the very same. With them go their hashes, where
/// they stop a file or a person let one go, and the copy of the database from before an
/// upgrade, which has them too. In memory all of them are known until the node starts again,
/// and another name's stay as they are.
#[test]
fn what_was_known_of_a_vaults_value_goes_from_the_disk() {
    let node = Node::new();
    let copy = node.dir.path().join("cordelia.db.before-9.9.9");
    let (same, older) = (TOKEN, LATER);
    for value in [same, older] {
        node.ran("github", value);
    }
    node.ran("another", "a-value-of-another-name-in-a-vault");
    assert_eq!(node.stops("a.md", same).as_deref(), Some("github"));
    assert_eq!(node.stops("b.md", older).as_deref(), Some("github"));
    assert!(node.clears("b.md"));
    assert_eq!(node.hashes_on_disk(), [3, 1, 1]);

    std::fs::write(&copy, "what it had").unwrap();
    node.is_kept("github", same);
    assert!(!copy.exists());
    assert_eq!(node.hashes_on_disk(), [1, 0, 0]);
    let kept_on_disk = || {
        let conn = node.db.lock().unwrap();
        let rows = kept::rows(&conn).unwrap().into_iter();
        rows.map(|one| one.whose.kept()).collect::<Vec<_>>()
    };
    assert_eq!(kept_on_disk(), ["another"]);

    // All of it is known still, and nothing of it is written again.
    assert!(!node.is_forgotten("a.md"));
    for (name, value) in [("c.md", same), ("d.md", older)] {
        assert_eq!(node.stops(name, value).as_deref(), Some("github"));
        assert!(node.clears(name));
    }
    assert_eq!(node.hashes_on_disk(), [1, 0, 0]);

    // There is nothing of it on the disk now, so the copy stays.
    std::fs::write(&copy, "what it had").unwrap();
    node.is_kept("github", same);
    assert!(copy.exists());
    node.starts();
    assert_eq!(node.leaks.looks_for(), [whose("another")]);
}

/// An unchanged text is not checked again, until a value is added: seen by
/// when the last check ended.
#[test]
fn an_unchanged_text_is_not_checked_again() {
    let node = Node::new();
    node.ran("one", TOKEN);
    let checked = || node.leaks.inner().checked_at;
    for (name, text, stops) in [("a.md", TOKEN, Some("one")), ("b.md", "ordinary", None)] {
        let before = checked();
        assert_eq!(node.stops(name, text).as_deref(), stops);
        let once = checked();
        assert_ne!(once, before);
        assert_eq!(node.stops(name, text).as_deref(), stops);
        assert_eq!(checked(), once, "{name}");
    }
    let once = checked();
    // The same value again adds nothing.
    node.ran("one", TOKEN);
    assert_eq!(node.stops("a.md", TOKEN).as_deref(), Some("one"));
    assert_eq!(checked(), once);
    node.ran("two", LATER);
    assert_eq!(node.stops("a.md", TOKEN).as_deref(), Some("one"));
    assert_ne!(checked(), once, "checked again with the new value");
    node.leaks.agrees(&node.db, &node.at("a.md")).unwrap();
    assert!(!node.leaks.inner().looked.contains_key(&node.at("a.md")));
}

/// A value that is added while a file is checked for those before it is looked
/// for too: the file does not pass by a check that began without it.
#[test]
fn a_value_that_is_added_during_a_check_is_looked_for() {
    let node = Node::new();
    node.ran("site", "https://an-invented-user@errors.example.com");
    // Not so many that the check ends by its cap.
    let page: String = (0..900)
        .map(|n| format!("- a link to a page of https://{n:06}.example.com\n"))
        .collect();
    assert_eq!(node.stops("before.md", &page), None);
    let text = format!("{page}{TOKEN}\n");
    let last = node.leaks.inner().checked_at;
    std::thread::scope(|scope| {
        let stops = scope.spawn(|| node.stops("a.md", &text));
        while node.leaks.inner().checking.is_none() {
            assert_eq!(node.leaks.inner().checked_at, last, "the check was missed");
            std::thread::yield_now();
        }
        node.ran("github", TOKEN);
        assert_eq!(node.leaks.inner().checked_at, last, "the check still ran");
        assert_eq!(stops.join().unwrap().as_deref(), Some("github"));
    });
}

/// A text that takes too long is stopped as one that holds a value is, for
/// the value that took the most of it, and a person can let it go.
#[test]
fn a_text_that_takes_too_long_is_stopped_and_can_be_let_go() {
    let node = Node::new();
    node.ran("site", "https://an-invented-user@errors.example.com");
    let page: String = (0..1200)
        .map(|n| format!("- a link to a page of https://{n:06}.example.com\n"))
        .collect();
    let refused = node.leaks.file(&node.db, &node.at("a.md"), &page).unwrap();
    let refused = refused.unwrap();
    assert_eq!(refused.whose, whose("site"));
    assert_eq!(refused.why, Why::TookTooLong);
    assert!(node.clears("a.md"));
    assert_eq!(node.stops("a.md", &page), None);
}

/// Where the check of a text takes too long for each of a secret's values, one
/// `clear` lets it go for all of them. Another secret's value still stops it.
#[test]
fn one_clear_lets_a_text_go_that_takes_too_long_for_each_value() {
    let node = Node::new();
    for n in 0..5 {
        node.ran(
            "site",
            &format!("https://invented-user-{n}{n}@errors.example.com"),
        );
    }
    let page: String = (0..1200)
        .map(|n| format!("- a link to a page of https://{n:06}.example.com\n"))
        .collect();
    assert_eq!(node.stops("a.md", &page).as_deref(), Some("site"));
    assert!(node.clears("a.md"));
    assert_eq!(node.stops("a.md", &page), None);
    node.starts();
    assert_eq!(node.stops("a.md", &page), None);
    node.ran("github", TOKEN);
    let holds = format!("{page}{TOKEN}");
    assert_eq!(node.stops("a.md", &holds).as_deref(), Some("github"));
}

/// Ask `path` of a node where `TOKEN` ran as `github`: its status and answer.
async fn asks(path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    use actix_web::{App, test};
    let conn = cordelia_storage::db::open_in_memory().unwrap();
    let state = AppState {
        load: Default::default(),
        db: TimedLock::new(conn),
        identity: cordelia_crypto::identity::NodeIdentity::from_seed([7; 32]).unwrap(),
        home_dir: std::path::PathBuf::from("/nowhere"),
        started_at: Instant::now(),
        sync_errors: Default::default(),
        peers_hot: Default::default(),
        peers_warm: Default::default(),
        networked: false,
        peers: Default::default(),
        relays: Default::default(),
        sync_control: Default::default(),
        history: Default::default(),
        own_channels: Default::default(),
        secrets: Default::default(),
        held: Default::default(),
    };
    {
        let db = state.db.lock().unwrap();
        let leaks = &state.secrets.leaks;
        leaks.open(&db, Some(key_of(7))).unwrap();
        let rows = [gives("github", TOKEN, NOW)];
        let given = leaks.given(&db, &key_of(7).id(), &rows);
        assert_eq!(given.unwrap(), Given::Taken);
    }
    let app = App::new()
        .app_data(web::Data::new(state))
        .configure(crate::configure_device_routes);
    let app = test::init_service(app).await;
    let asked = test::TestRequest::post()
        .uri(&format!("/api/v1/{path}"))
        .set_json(body);
    let answer = test::call_service(&app, asked.to_request()).await;
    let status = answer.status().as_u16();
    let body = test::read_body(answer).await;
    (status, serde_json::from_slice(&body).unwrap_or_default())
}

/// **A message that holds a value is not sent,** to the person's own agents
/// or in a shared channel, nor is a text that a program publishes: by its
/// body, by its other parts, and in base64. The answer names the secret and
/// not the value. What holds none goes on to the next check.
#[actix_rt::test]
async fn each_route_that_seals_text_refuses_a_value() {
    use serde_json::json;
    // `user:` and the token, by `base64`.
    let encoded = "dXNlcjpnaHhfMWI5WmszdlFlN1J0WXcyTW5QNXNMZDhIZjBKY0F1WGc0VGlP";
    let own = |to: &str, body: &str| {
        let asked =
            json!({ "folder": "/work", "to": to, "reply": null, "link": null, "body": body });
        ("messages/send", asked)
    };
    let shared = |body: &str| {
        let asked = json!({ "folder": "/work", "channel": "team", "body": body });
        ("shared/send", asked)
    };
    let entry = |key: &str, content: &str| {
        let asked = json!({ "channel": "work", "key": key, "content": content });
        ("channels/publish", asked)
    };
    let holds = format!("use {TOKEN} for it");
    for (path, body) in [
        own("laptop", &holds),
        own("laptop", encoded),
        own(TOKEN, "a word"),
        shared(&holds),
        shared(encoded),
        entry("a", &holds),
        entry(TOKEN, "a word"),
    ] {
        let (status, answer) = asks(path, body).await;
        let says = answer["error"]["message"].as_str().unwrap().to_string();
        assert_eq!(status, 409, "{path}: {answer}");
        assert!(
            says.contains("has the value of the secret github in it"),
            "{says}"
        );
        assert!(!answer.to_string().contains(TOKEN), "{answer}");
        if path != "channels/publish" {
            assert_eq!(answer["error"]["code"], HOLDS_A_SECRET);
        }
    }
    for (path, body) in [
        own("laptop", "a word"),
        shared("a word"),
        entry("a", "a word"),
    ] {
        let (_, answer) = asks(path, body).await;
        assert!(
            answer["error"].is_object(),
            "this node follows no phrase: {answer}"
        );
        assert!(!answer.to_string().contains("the value of"), "{answer}");
    }
}

/// Every `.rs` file of the program's crates, by its path from `crates/`, with
/// what it has beside comments and the modules for tests alone.
fn sources() -> Vec<(String, String)> {
    fn all(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                all(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut paths = Vec::new();
    for each in std::fs::read_dir(crates).unwrap() {
        all(&each.unwrap().path().join("src"), &mut paths);
    }
    let mut sources = Vec::new();
    for path in paths {
        let name = path.strip_prefix(crates).unwrap().display().to_string();
        let source = std::fs::read_to_string(&path).unwrap();
        sources.push((name, runs(&source)));
    }
    sources
}

/// What of `source` runs in the program. rustfmt puts `#[cfg(test)]` before a
/// module at a line's start, and closes that module with a `}` at one.
fn runs(source: &str) -> String {
    let (mut runs, mut test, mut within) = (String::new(), false, false);
    for line in source.lines() {
        if within {
            within = line != "}";
        } else if line == "#[cfg(test)]" {
            test = true;
        } else if test && line.starts_with("#[") {
        } else if test && line.contains("mod ") {
            (test, within) = (false, line.ends_with('{'));
        } else {
            test = false;
            if !line.trim_start().starts_with("//") {
                runs.push_str(line);
                runs.push('\n');
            }
        }
    }
    runs
}

/// A file of the program that is compiled for tests alone, by the module that
/// names it.
fn is_for_tests(name: &str) -> bool {
    name.ends_with("tests.rs")
        || name.contains("/tests/")
        || ["several.rs", "vectors.rs", "sequences.rs"]
            .iter()
            .any(|of_tests| name.ends_with(of_tests))
}

/// The files that have `call` in what runs, less the one that defines it.
fn files_with(call: &str) -> Vec<String> {
    let calls = |source: &str| {
        source.lines().any(|line| {
            line.match_indices(call).any(|(at, _)| {
                let before = line[..at].chars().next_back();
                !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                    && !line[..at].trim_end().ends_with("fn")
            })
        })
    };
    let mut files: Vec<String> = sources()
        .into_iter()
        .filter(|(name, source)| !is_for_tests(name) && calls(source))
        .map(|(name, _)| name)
        .collect();
    files.sort();
    files
}

/// **Every place that seals an entry is on this list, with why its text needs
/// no check or where it was checked** (rule 7): so a new one cannot miss the
/// check by a slip. Where this fails, check the text before it is sealed, and
/// add the file with its reason.
#[test]
fn each_place_that_seals_text_checks_it_or_says_why_not() {
    const SEALS: &[(&str, &str)] = &[
        (
            "cordelia-api/src/adding.rs",
            "a device that is added: keys, and a label that a person typed",
        ),
        (
            "cordelia-api/src/at_relays.rs",
            "how far this device sent what it carried",
        ),
        ("cordelia-api/src/kem.rs", "a key"),
        (
            "cordelia-api/src/leaving.rs",
            "that this device left the phrase",
        ),
        (
            "cordelia-api/src/lists.rs",
            "the shared channels: keys, and names that a person typed",
        ),
        (
            "cordelia-api/src/marks.rs",
            "which messages were read, by their IDs",
        ),
        (
            "cordelia-api/src/names.rs",
            "a name that a folder is mapped to: a person typed it",
        ),
        (
            "cordelia-api/src/person.rs",
            "a carry, on purpose, and which statement is applied",
        ),
        (
            "cordelia-api/src/publish.rs",
            "A MEMORY FILE: checked by who calls it, below",
        ),
        (
            "cordelia-api/src/secret_devices.rs",
            "a device's word of what it used at a vault: names, and accessors of logins, each of \
             its set",
        ),
        (
            "cordelia-api/src/sender.rs",
            "A MESSAGE: checked by who calls it, below",
        ),
        (
            "cordelia-api/src/shared.rs",
            "that this device made a shared channel",
        ),
        (
            "cordelia-api/src/shared_anew.rs",
            "an offer of a reset: keys",
        ),
        (
            "cordelia-api/src/shared_pass.rs",
            "an offer of a reset that is sealed again as it was",
        ),
        (
            "cordelia-api/src/shared_sender.rs",
            "A MESSAGE: checked by who calls it, below",
        ),
        (
            "cordelia-api/src/sharing.rs",
            "a share: keys, and a name that a person typed",
        ),
        ("cordelia-crypto/src/key_channel.rs", "a key"),
    ];
    /// Who calls the three, and where each checks first.
    const CALLS: &[(&str, &[(&str, &str)])] = &[
        (
            "publish::publish(",
            &[
                (
                    "cordelia-api/src/local.rs",
                    "the local API: `Leaks::texts`, before the lock",
                ),
                (
                    "cordelia-api/src/secret_names.rs",
                    "a secret's name and where its value lives, on purpose: a person gave both \
                     at a terminal, and `secret add` read the vault there first. A reference is \
                     not read as a value, so a path may be a common word that is one",
                ),
                (
                    "cordelia-sync/src/claude.rs",
                    "sync: `Leaks::file` in a folder's cycle, before anything is applied. A line \
                     of the index that is put back is not checked: it was sealed before",
                ),
            ],
        ),
        (
            "sender::send(",
            &[
                (
                    "cordelia-api/src/messages.rs",
                    "`msg send`: `Leaks::texts`, before the lock",
                ),
                (
                    "cordelia-api/src/shared_routes.rs",
                    "the same, in a shared channel",
                ),
            ],
        ),
        (
            "shared_sender::sends(",
            &[("cordelia-api/src/sender.rs", "from `sender::send`")],
        ),
    ];
    let named = |list: &[(&str, &str)]| -> Vec<String> {
        assert!(list.iter().all(|(_, reason)| !reason.is_empty()));
        list.iter().map(|(file, _)| file.to_string()).collect()
    };
    assert_eq!(files_with("Entry::seal("), named(SEALS));
    for (call, files) in CALLS {
        assert_eq!(files_with(call), named(files), "{call}");
    }
    // Each caller names the check.
    let all = sources();
    for file in ["local.rs", "messages.rs", "shared_routes.rs"] {
        let name = format!("cordelia-api/src/{file}");
        let (_, source) = all.iter().find(|(at, _)| *at == name).unwrap();
        assert!(source.contains("holds_a_value("), "{file}");
    }
    let sync = all
        .iter()
        .find(|(at, _)| at == "cordelia-sync/src/claude.rs");
    assert!(sync.unwrap().1.contains("leaks.file("));
}

/// What the test above reads by: a call in a comment, or in a module for
/// tests, is none, and one in what runs is.
#[test]
fn what_runs_is_read_and_tests_are_not() {
    let source = "// Entry::seal(\nfn a() {}\n#[cfg(test)]\nmod tests {\n    Entry::seal(\n}\n";
    assert_eq!(runs(source), "fn a() {}\n");
    let after =
        format!("{source}fn b() {{ Entry::seal( }}\n#[cfg(test)]\nmod more;\nfn c() {{}}\n");
    assert_eq!(
        runs(&after),
        "fn a() {}\nfn b() { Entry::seal( }\nfn c() {}\n"
    );
}
