//! alpha.19's schema as this build's baseline, as alpha.23 made a new
//! database (decision 2026-11-10 (older kind), rule 5, test (b)), and
//! the switch: a person's devices and a relay of alpha.23 updated in place
//! (decision 2026-12-16 (post-quantum seals), rules 10, 12 and 14); and the
//! way back to alpha.23 (decision 2026-12-24 (a copy before a step)).
//!
//! Each runs the binary of alpha.23 (`CORDELIA_TEST_BINARY_BEFORE`):
//! without it, each passes without running, but in CI.

mod common;

use std::path::Path;

use common::*;
use rusqlite::Connection;

fn path(p: &Path) -> String {
    p.display().to_string()
}

fn read(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

/// The database at `file`, opened for reading only.
fn reading(file: &Path) -> Connection {
    let conn =
        Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    conn.busy_timeout(std::time::Duration::from_secs(10))
        .unwrap();
    conn
}

fn version(conn: &Connection) -> u32 {
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}

/// Each definition a database holds, as its type, name, table and text,
/// sorted: the schema as a set.
fn definitions(conn: &Connection) -> Vec<String> {
    let mut found: Vec<String> = conn
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_master")
        .unwrap()
        .query_map([], |row| {
            Ok(format!(
                "{}|{}|{}|{}",
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?.unwrap_or_default()
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    found.sort();
    found
}

/// Every row of every table a database holds, the tables SQLite keeps for
/// itself and for the search index among them, as text, by table: but
/// the random mark of `person_clear_mark`, which is given by its length.
fn rows(conn: &Connection) -> Vec<String> {
    let tables: Vec<String> = conn
        .prepare(
            "SELECT name FROM pragma_table_list WHERE schema = 'main' \
             AND type IN ('table', 'shadow') \
             AND name NOT IN ('sqlite_schema', 'sqlite_temp_schema') ORDER BY name",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut found = Vec::new();
    for table in tables {
        let mut of_table: Vec<String> = conn
            .prepare(&format!("SELECT * FROM \"{table}\""))
            .unwrap()
            .query_map([], |row| {
                use rusqlite::types::ValueRef;
                let mut cells = Vec::new();
                for at in 0..row.as_ref().column_count() {
                    let cell = row.get_ref(at)?;
                    cells.push(match (table.as_str(), at, cell) {
                        ("person_clear_mark", 1, ValueRef::Blob(mark)) => {
                            format!("a mark of {} bytes", mark.len())
                        }
                        (_, _, ValueRef::Text(text)) => {
                            format!("{:?}", String::from_utf8_lossy(text))
                        }
                        (_, _, other) => format!("{other:?}"),
                    });
                }
                Ok(format!("{table}: {}", cells.join(", ")))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        of_table.sort();
        found.extend(of_table);
    }
    found
}

/// Test (b). alpha.23's own `init` makes a database; this build's
/// baseline and step 34 make the same: the same definitions, as a set,
/// text for text, with what `ALTER TABLE` left; the same schema version;
/// and the same rows, but the random mark (decision 2026-11-10 (older
/// kind), rule 5). So the baseline is still alpha.19's schema, and step
/// 34 is the one alpha.23 ran.
#[test]
fn a_new_database_of_alpha_23_is_the_baseline_and_step_34() {
    let Some(before) = binary_before() else {
        return;
    };
    // Its `init` made the database.
    let older = relay_made_by(before);
    let theirs = reading(&older.data_dir().join("cordelia.db"));

    let dir = tempfile::tempdir().unwrap();
    let ours = Connection::open(dir.path().join("cordelia.db")).unwrap();
    cordelia_storage::schema::init_db_as_alpha_23(&ours).unwrap();

    assert_eq!(definitions(&ours), definitions(&theirs));
    assert_eq!(
        (version(&ours), version(&theirs)),
        (
            cordelia_storage::schema::ALPHA_23_VERSION,
            cordelia_storage::schema::ALPHA_23_VERSION
        )
    );
    assert_eq!(rows(&ours), rows(&theirs));
    assert!(rows(&ours).contains(&"person_clear_mark: Integer(1), a mark of 16 bytes".into()));
}

/// What `cordelia status --json` on `n` says holds, each by its word and
/// what it says.
fn holds_of(n: &Node) -> Vec<(String, String)> {
    let status: serde_json::Value = serde_json::from_str(&n.cli(&["status", "--json"])).unwrap();
    status["holds"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|holds| {
            let text = |key: &str| holds[key].as_str().unwrap_or_default().to_string();
            (text("what"), text("says"))
        })
        .collect()
}

/// Test (c), the switch in place (decision 2026-12-16 (post-quantum
/// seals), rules 10, 12 and 14). A person's desktop and laptop and a relay
/// run alpha.23: the desktop makes the phrase and adds the laptop, and a
/// file goes each way. With the laptop stopped, the desktop renews under
/// alpha.23, so the relay holds change 2, of the old layout of 32 KiB,
/// sealed with X25519 alone. All three stop, and start on this build: the
/// relay and the desktop take their databases over (steps 35 and 36), and
/// the laptop, still on change 1, opens change 2 by the old opener, as a
/// device on a change of the old layout may (rule 14). Each device is red
/// until the person renews: `memory: finish the update: run cordelia
/// renew` (rule 12). The desktop renews: change 3 is hybrid, both apply
/// it, neither is red, every file is still there, and a file goes each way
/// again. How long the steps take on a copy of the relay's database is
/// said.
#[test]
fn a_persons_devices_and_a_relay_of_alpha_23_are_updated_in_place() {
    const NOTES: &str = "lab";
    let Some(before) = binary_before() else {
        return;
    };
    let mut relay = relay_made_by(before.clone());
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let mut laptop = node_run_by(before.clone(), "laptop", relay.p2p);
    let mut desktop = node_run_by(before, "desktop", relay.p2p);
    laptop.start();
    desktop.start();
    for n in [&laptop, &desktop] {
        wait_for("device healthy", &[&relay, n], 30, || healthy(n));
        wait_for("the device reaches its relay", &[&relay, n], 60, || {
            has_hot_peer(n)
        });
    }

    // One person's two devices, each with its notes folder mapped under
    // one name, and a file each way.
    let words = makes_a_phrase(&desktop, "desktop");
    adds(&desktop, &laptop, "laptop");
    has_applied(&laptop, 1, &[&relay, &laptop, &desktop]);
    let memory_of = |n: &Node| {
        let notes = n.home().join("notes");
        std::fs::create_dir_all(&notes).unwrap();
        n.cli(&["sync", "claude", "--dir", &path(&n.home().join(".claude"))]);
        n.cli(&["sync", "map", &path(&notes), NOTES]);
        claude_folder(&n.home(), &notes)
    };
    let (laptop_memory, desktop_memory) = (memory_of(&laptop), memory_of(&desktop));
    let mut written: Vec<(std::path::PathBuf, String)> = Vec::new();
    let mut a_file_each_way = |all: &[&Node], round: &str| {
        for (from, to, file) in [
            (&laptop_memory, &desktop_memory, "from-the-laptop"),
            (&desktop_memory, &laptop_memory, "from-the-desktop"),
        ] {
            let file = format!("{file}-{round}.md");
            let text = format!("{file}: a thought.\n");
            std::fs::write(from.join(&file), &text).unwrap();
            wait_for("the file reaches the other device", all, 180, || {
                (read(&to.join(&file))? == text).then_some(())
            });
            written.push((from.join(&file), text.clone()));
            written.push((to.join(&file), text));
        }
    };
    a_file_each_way(&[&relay, &laptop, &desktop], "alpha-23");

    // With the laptop stopped, the desktop renews under alpha.23: change 2
    // waits at the relay for the laptop, in the old layout.
    laptop.stop();
    let mut at = renews(&desktop, &["stays"], &words);
    at.says("The change is made (change 2).");
    drop(at);
    has_applied(&desktop, 2, &[&relay, &desktop]);
    desktop.stop();
    relay.stop();

    // How long steps 35 and 36 take on a copy of the relay's database.
    let copy = tempfile::tempdir().unwrap();
    for ending in ["", "-wal", "-shm"] {
        let file = format!("cordelia.db{ending}");
        if relay.data_dir().join(&file).exists() {
            std::fs::copy(relay.data_dir().join(&file), copy.path().join(&file)).unwrap();
        }
    }
    assert_eq!(
        version(&reading(&copy.path().join("cordelia.db"))),
        cordelia_storage::schema::ALPHA_23_VERSION
    );
    let bytes = std::fs::metadata(copy.path().join("cordelia.db"))
        .unwrap()
        .len();
    let began = std::time::Instant::now();
    drop(cordelia_storage::db::open_as(&copy.path().join("cordelia.db"), false).unwrap());
    eprintln!(
        "steps 35 and 36 on a copy of the relay's database ({bytes} bytes): {} ms",
        began.elapsed().as_millis()
    );

    // Each starts on this build.
    relay.bin = None;
    laptop.bin = None;
    desktop.bin = None;
    relay.start();
    wait_for("relay healthy on this build", &[&relay], 30, || {
        healthy(&relay)
    });
    laptop.start();
    desktop.start();
    let all = [&relay, &laptop, &desktop];
    for n in [&laptop, &desktop] {
        wait_for("device healthy on this build", &all, 30, || healthy(n));
    }
    for n in [&relay, &laptop, &desktop] {
        let db = reading(&n.data_dir().join("cordelia.db"));
        assert_eq!(
            version(&db),
            cordelia_storage::schema::SCHEMA_VERSION,
            "{}",
            n.name
        );
    }
    // The laptop opens change 2, of the old layout, by the old opener: it
    // stands on change 1, of that layout too.
    has_applied(&laptop, 2, &all);
    // Each is red until the person renews.
    for n in [&laptop, &desktop] {
        wait_for("the device is red until renew", &all, 60, || {
            holds_of(n)
                .contains(&(
                    "update".to_string(),
                    "memory: to finish the update, run cordelia renew".to_string(),
                ))
                .then_some(())
        });
        assert_eq!(person_of(n)["finish_update"], true, "{}", n.name);
    }

    // The desktop renews, once it holds the laptop's new key: change 3 is
    // hybrid, and neither is red.
    wait_for("the desktop holds the laptop's new key", &all, 180, || {
        holds_the_kem_keys_of(&desktop, &[&laptop])
    });
    let mut at = renews(&desktop, &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    has_applied(&laptop, 3, &all);
    for n in [&laptop, &desktop] {
        wait_for("the red is gone", &all, 60, || {
            (person_of(n)["finish_update"] == false
                && holds_of(n).iter().all(|(what, _)| what != "update"))
            .then_some(())
        });
    }
    let latest = person_of(&desktop)["latest"].as_str().unwrap().to_string();
    assert_eq!(person_of(&laptop)["latest"], latest.as_str());

    // Memory syncs on, and is intact: every file written on alpha.23 is
    // still there.
    a_file_each_way(&all, "this-build");
    assert_eq!(written.len(), 8);
    for (file, text) in &written {
        assert_eq!(read(file).as_ref(), Some(text), "{}", file.display());
    }

    // And it came through the databases and the relay, not only the
    // disks: a phone added now, on this build, holds nothing of its own,
    // and is handed every file, those written on alpha.23 among them.
    let phone = device_started("phone", &relay);
    let all = [&relay, &laptop, &desktop, &phone];
    adds(&desktop, &phone, "phone");
    wait_for("the phone stands applied", &all, 120, || {
        (person_of(&phone)["state"] == "applied").then_some(())
    });
    let phone_memory = memory_of(&phone);
    for (file, text) in written.iter().step_by(2) {
        let name = file.file_name().unwrap();
        wait_for("the phone is handed each file", &all, 180, || {
            (read(&phone_memory.join(name))? == *text).then_some(())
        });
    }
}

/// An upgrade that changes the database keeps a copy of it first, and the
/// version before goes on from that copy (decision 2026-12-24 (a copy before
/// a step), rules 1 and 4). A laptop, a desktop and a relay run alpha.23, and
/// a file goes each way. The laptop starts on this build, whose status says
/// that the copy is there. Its 7 days do not begin: the relay refuses this
/// build, and a refusal says no time. A person then goes back as the README
/// says. The laptop follows its phrase as before, has what it had, and a file
/// goes each way again. No copy is left.
#[test]
fn the_version_before_goes_on_from_the_copy_that_an_upgrade_keeps() {
    use cordelia_storage::schema::{ALPHA_23_VERSION, SCHEMA_VERSION};
    let Some(before) = binary_before() else {
        return;
    };
    let relay = relay_run_by(before.clone());
    let mut laptop = node_run_by(before.clone(), "laptop", relay.p2p);
    let mut desktop = node_run_by(before.clone(), "desktop", relay.p2p);
    laptop.start();
    desktop.start();
    for n in [&laptop, &desktop] {
        wait_for("device healthy", &[&relay, n], 30, || healthy(n));
        wait_for("the device reaches its relay", &[&relay, n], 60, || {
            has_hot_peer(n)
        });
    }
    makes_a_phrase(&desktop, "desktop");
    adds(&desktop, &laptop, "laptop");
    has_applied(&laptop, 1, &[&relay, &laptop, &desktop]);
    let memory_of = |n: &Node| {
        let notes = n.home().join("notes");
        std::fs::create_dir_all(&notes).unwrap();
        n.cli(&["sync", "claude", "--dir", &path(&n.home().join(".claude"))]);
        n.cli(&["sync", "map", &path(&notes), "lab"]);
        claude_folder(&n.home(), &notes)
    };
    let (laptop_memory, desktop_memory) = (memory_of(&laptop), memory_of(&desktop));
    let a_file_each_way = |all: &[&Node], round: &str| {
        for (from, to, name) in [
            (&laptop_memory, &desktop_memory, "from-the-laptop"),
            (&desktop_memory, &laptop_memory, "from-the-desktop"),
        ] {
            let file = format!("{name}-{round}.md");
            std::fs::write(from.join(&file), &file).unwrap();
            wait_for("the file reaches the other device", all, 180, || {
                (read(&to.join(&file))? == file).then_some(())
            });
        }
    };
    a_file_each_way(&[&relay, &laptop, &desktop], "before");
    laptop.stop();
    let database = laptop.data_dir().join("cordelia.db");
    let had = rows(&reading(&database));

    // The upgrade.
    laptop.bin = None;
    laptop.start();
    wait_for("laptop healthy on this build", &[&laptop], 30, || {
        healthy(&laptop)
    });
    let version_now = env!("CARGO_PKG_VERSION");
    let copy = laptop
        .data_dir()
        .join(format!("cordelia.db.before-{version_now}"));
    let says = format!(
        "  Copy:      the database from before version {version_now}, kept for 7 days from the next \
         connection. The README says how to go back."
    );
    let said = laptop.cli(&["status"]);
    assert!(said.lines().any(|line| line == says), "{said}");
    laptop.stop();
    assert_eq!(version(&reading(&database)), SCHEMA_VERSION);
    assert_eq!(version(&reading(&copy)), ALPHA_23_VERSION);
    assert_eq!(rows(&reading(&copy)), had);

    // And back, with the commands of the README.
    let back = std::process::Command::new("sh")
        .arg("-c")
        .arg("rm -f cordelia.db-wal cordelia.db-shm && mv cordelia.db.before-* cordelia.db")
        .current_dir(laptop.data_dir())
        .status()
        .unwrap();
    assert!(back.success());
    // The harness asks a node at its socket where one is there, and alpha.23
    // has none: it goes by its port.
    let _ = std::fs::remove_file(cordelia_node::api_socket::path_of(&laptop.data_dir()));
    laptop.bin = Some(before);
    laptop.start();
    let all = [&relay, &laptop, &desktop];
    wait_for("laptop healthy on alpha.23", &all, 30, || healthy(&laptop));
    wait_for("the laptop reaches its relay again", &all, 60, || {
        has_hot_peer(&laptop)
    });
    has_applied(&laptop, 1, &all);
    a_file_each_way(&all, "after");
    assert!(!copy.exists());
}
