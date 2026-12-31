//! A node's start, with real processes: the socket of its local API, the
//! lock and the mode of its data directory, and the refusal of a
//! database from a later version or from before alpha.19 (decision
//! 2026-10-04 §10.1; decision 2026-11-10 (older kind), rule 6).
//!
//! Every node is a process of its own, started through the harness on
//! this machine.

mod common;

use std::path::Path;

use common::*;
use rusqlite::Connection;

/// The version of the node that these tests start: their own.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Put a database as alpha.19 left one, at schema step 33, in the place
/// of the database that `cordelia init` made for `node`, which has not
/// been started (decision 2026-11-10 (older kind), rule 4). Its key, its
/// token and its configuration stay. Sync is on there for the Claude Code
/// directory of the node's own home, which is the test's.
fn as_alpha_19_left_it(node: &Node) {
    use cordelia_storage::meta;
    let data = node.data_dir();
    for file in ["cordelia.db", "cordelia.db-wal", "cordelia.db-shm"] {
        let _ = std::fs::remove_file(data.join(file));
    }
    let conn = Connection::open(data.join("cordelia.db")).unwrap();
    cordelia_storage::schema::init_db_as_alpha_19(&conn).unwrap();
    let dir = node.home().join(".claude").display().to_string();
    meta::set(&conn, meta::SYNC_CLAUDE_DIR, &dir).unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
}

/// The node's database, opened beside the node for reading: no step of
/// the schema is run on it.
fn database_of(node: &Node) -> Connection {
    let conn = Connection::open_with_flags(
        node.data_dir().join("cordelia.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    conn.busy_timeout(std::time::Duration::from_secs(10))
        .unwrap();
    conn
}

fn schema_version(conn: &Connection) -> u32 {
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}

/// Wait for `node`, started, to end by itself, and say how it ended.
fn ends_by_itself(node: &mut Node) -> std::process::ExitStatus {
    let mut child = node.child.take().unwrap();
    let began = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if began.elapsed() > std::time::Duration::from_secs(30) {
            let _ = child.kill();
            panic!("the node went on:\n{}", node.log_tail());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// A node that cannot make the socket of its local API, because something
/// that is no socket is in its place, removes nothing and changes nothing
/// of its data (decision 2026-12-23 (socket), rule 4): the database is as
/// alpha.19 left it, byte for byte, at its schema step; step 34 is not
/// taken. It says what is in the way.
#[test]
fn a_node_that_cannot_make_its_socket_changes_nothing() {
    let mut device = node("laptop", "personal", None);
    as_alpha_19_left_it(&device);
    let database = std::fs::read(device.data_dir().join("cordelia.db")).unwrap();
    // A file of somebody's is in the socket's place; and then a link that
    // leads to it.
    let socket = cordelia_node::api_socket::path_of(&device.data_dir());
    let file = device.dir.path().join("a-file");
    std::fs::write(&file, "kept").unwrap();
    for with_a_link in [false, true] {
        match with_a_link {
            false => std::fs::write(&socket, "kept").unwrap(),
            true => std::os::unix::fs::symlink(&file, &socket).unwrap(),
        }
        device.start();
        let ended = ends_by_itself(&mut device);
        assert!(!ended.success());
        let log = std::fs::read_to_string(device.log()).unwrap();
        assert!(
            log.contains(&format!(
                "needs the path {} for its socket",
                socket.display()
            )) && log.contains("Move it away, then start the node again."),
            "{log}"
        );
        assert_eq!(std::fs::read_to_string(&socket).unwrap(), "kept");
        std::fs::remove_file(&socket).unwrap();
    }

    assert_eq!(
        std::fs::read(device.data_dir().join("cordelia.db")).unwrap(),
        database
    );
    assert_eq!(
        schema_version(&database_of(&device)),
        cordelia_storage::schema::ALPHA_19_VERSION
    );
}

/// The mode of what is at `path`, as far as who may read, write and
/// enter it.
#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// What a node's log says where it set its data directory to its owner's
/// alone.
#[cfg(unix)]
const MADE_PRIVATE: &str = "could be read, written or entered by others than its owner and its \
                            group: it is now its owner's alone (mode 0700)";

/// `cordelia init` makes the data directory its owner's alone. A node
/// that is started on one that others can read, write or enter, as an
/// earlier version made it, sets it to mode 0700 and says so once in its
/// log: at its next start there is nothing to set, and nothing is said.
/// One shared with its group, and with nobody else, is left as it is.
/// The key and the database are 0600 as they were, and the
/// configuration file, which the harness keeps beside the data directory
/// and not in it, is left as it is.
#[cfg(unix)]
#[test]
fn a_node_that_starts_makes_its_data_directory_its_owners_alone() {
    let mut device = node("laptop", "personal", None);
    let data = device.data_dir();
    assert_eq!(mode_of(&data), 0o700, "as `cordelia init` made it");

    set_mode(&data, 0o775);
    set_mode(&device.config(), 0o664);
    device.start();
    wait_for("the device is up", &[&device], 30, || healthy(&device));
    assert_eq!(mode_of(&data), 0o700);
    assert_eq!(mode_of(&device.config()), 0o664);
    for file in ["identity.key", "cordelia.db"] {
        assert_eq!(mode_of(&data.join(file)), 0o600, "{file}");
    }
    let log = std::fs::read_to_string(device.log()).unwrap();
    assert_eq!(log.matches(MADE_PRIVATE).count(), 1, "{log}");

    // Started again: it is its owner's alone already.
    device.stop();
    device.start();
    wait_for("the device is up again", &[&device], 30, || {
        healthy(&device)
    });
    assert_eq!(mode_of(&data), 0o700);
    let log = std::fs::read_to_string(device.log()).unwrap();
    assert_eq!(log.matches(MADE_PRIVATE).count(), 0, "{log}");

    // Shared with its group on purpose, and open to nobody else: it is
    // left as it is, at every start, and nothing is said.
    device.stop();
    set_mode(&data, 0o750);
    device.start();
    wait_for("the device is up a third time", &[&device], 30, || {
        healthy(&device)
    });
    assert_eq!(mode_of(&data), 0o750);
    let log = std::fs::read_to_string(device.log()).unwrap();
    assert_eq!(log.matches(MADE_PRIVATE).count(), 0, "{log}");
    assert!(
        !log.contains("could be read, written or entered by others"),
        "{log}"
    );
}

/// A node whose output is the log's file in its data directory, as launchd
/// writes it on macOS, cuts that file once it is full (issue #394). Here
/// an earlier version left it full: when the node starts it is kept whole
/// as `cordelia.log.1`, and the node's lines go to a new `cordelia.log`,
/// through the output launchd gave it. The node goes on.
#[cfg(unix)]
#[test]
fn a_node_whose_output_is_its_full_log_file_cuts_it() {
    use cordelia_core::protocol::LOG_CUT_BYTES;
    let mut device = node("laptop", "personal", None);
    let logs = device.data_dir().join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    let (file, kept) = (logs.join("cordelia.log"), logs.join("cordelia.log.1"));
    let line = "a line that an earlier version wrote\n";
    let full = line.repeat(usize::try_from(LOG_CUT_BYTES).unwrap() / line.len() + 1);
    std::fs::write(&file, &full).unwrap();
    let out = std::fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .unwrap();
    device.start_writing_to(out);
    wait_for("the device is up", &[&device], 30, || healthy(&device));
    wait_for("the node writes on in a new file", &[&device], 30, || {
        let new = std::fs::metadata(&file).ok()?.len();
        (kept.exists() && new > 0).then_some(())
    });
    let was = std::fs::read_to_string(&kept).unwrap();
    assert!(was.starts_with(&full), "the full file is kept whole");
    assert!(was.len() - full.len() < 64 * 1024, "{}", &was[full.len()..]);
    let now = std::fs::read_to_string(&file).unwrap();
    assert!(!now.contains(line) && now.len() < 1024 * 1024, "{now}");
    healthy(&device).expect("the node goes on");
}

/// A node whose output takes nothing, as a log on a full disk, goes on: it
/// loses the lines, and answers. macOS writes the node's output and errors
/// into one file in the data directory, so what cannot be logged cannot be
/// reported there either. (`/dev/full` takes no write, on Linux.)
#[cfg(target_os = "linux")]
#[test]
fn a_node_whose_log_takes_no_write_goes_on() {
    let mut n = node("laptop", "personal", None);
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    n.start_writing_to(full);
    wait_for("the node is up", &[&n], 30, || healthy(&n));
    // It writes a line for each of these, and is there after them.
    for _ in 0..5 {
        n.cli(&["status"]);
    }
    assert_eq!(status_of(&n)["running"], true);
    n.stop();
}

/// A second node started on the data directory of one that runs says so
/// and changes nothing (decision 2026-10-04 §10.1): the first holds the
/// lock for as long as it runs, and goes on. Once the first has stopped,
/// a node starts there as any does.
#[test]
fn a_second_node_on_the_same_data_directory_says_so_and_changes_nothing() {
    let mut device = node("laptop", "personal", None);
    device.start();
    wait_for("device healthy", &[&device], 30, || healthy(&device));
    let (ended, said) = device.second_on_its_data_dir();
    assert_eq!(ended, Some(false), "{said}");
    assert!(
        said.contains("another node runs on the data directory"),
        "{said}"
    );
    assert!(said.contains("Nothing was changed."), "{said}");
    // It says what the likely reason is, and the way on.
    let restart = cordelia_api::commands::restart_command(std::env::consts::OS);
    assert!(
        said.contains(&format!(
            "That node is probably the service. Run cordelia status to see. To restart it:\n  \
             {restart}\n"
        )),
        "{said}"
    );
    wait_for("the first goes on", &[&device], 30, || healthy(&device));

    // With the first stopped, the directory is free again.
    device.stop();
    device.start();
    wait_for("device healthy again", &[&device], 30, || healthy(&device));
}

/// What a node says of itself to `cordelia status --json`.
fn status_of(node: &Node) -> serde_json::Value {
    serde_json::from_str(&node.cli(&["status", "--json"])).unwrap()
}

/// A node that is held up is red whatever sync says (decision 2026-10-04
/// §10.1): `cordelia status` gives the level red and the state
/// `attention`, with `says` in the line, which is drawn in red, and the
/// bar is `active`.
fn held_up_is_red(node: &Node, says: &str) {
    let status = status_of(node);
    assert_eq!(
        (&status["level"], &status["state"]),
        (&serde_json::json!("red"), &serde_json::json!("attention")),
        "{status}"
    );
    assert_eq!(status["summary"], says, "{status}");
    assert_eq!(status["holds"][0]["what"], "held", "{status}");
    let line = node.cli(&["status", "--line"]);
    assert!(line.contains(&format!("▲ {says}")), "{line}");
    let bar: serde_json::Value = serde_json::from_str(&node.cli(&["status", "--waybar"])).unwrap();
    assert_eq!(
        bar["class"],
        serde_json::json!(["attention", "red", "active"]),
        "{bar}"
    );
}

/// Leave `node`'s database as a later version of the program would: with
/// a table that this version does not know, at a schema version above
/// this one's. Returns that version, and the bytes of the file.
fn as_a_later_version_left_it(node: &Node) -> (u32, Vec<u8>) {
    let later = cordelia_storage::schema::SCHEMA_VERSION + 3;
    let path = node.data_dir().join("cordelia.db");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE of_a_later_version (what TEXT);
             INSERT INTO of_a_later_version VALUES ('kept');",
        )
        .unwrap();
        cordelia_storage::meta::set(&conn, cordelia_storage::meta::SYNC_CLAUDE_DIR, "/a/dir")
            .unwrap();
        conn.pragma_update(None, "user_version", later).unwrap();
    }
    (later, std::fs::read(&path).unwrap())
}

/// A database from a later version is refused by the node, which stays
/// up and says so, and by each command that opens the database itself
/// (decision 2026-10-04 §10.1): both versions are named, and nothing is
/// changed. A node of a role that carries what others hand it does not
/// start without its database: it says the same, and stops.
#[test]
fn a_database_from_a_later_version_is_refused_by_the_node_and_by_each_command() {
    let mut device = node("laptop", "personal", None);
    let (later, database) = as_a_later_version_left_it(&device);
    let own = cordelia_storage::schema::SCHEMA_VERSION;
    let named = |said: &str| {
        for words in [
            format!("is from a later version of Cordelia. It is at schema version {later}."),
            format!("This is Cordelia {VERSION}, which knows schema version {own} and none after."),
            "Nothing was changed.".to_string(),
        ] {
            assert!(said.contains(&words), "{words:?} is not in:\n{said}");
        }
    };
    let unchanged = |device: &Node| {
        assert_eq!(
            std::fs::read(device.data_dir().join("cordelia.db")).unwrap(),
            database
        );
    };

    // Each command that opens the database itself.
    named(&device.refused(&["channels"]));
    named(&device.refused(&["stats"]));
    named(&device.refused(&["init", "--force"]));
    // `cordelia status` says so where it would have read the database,
    // and goes on.
    let said = device.cli(&["status"]);
    named(&said);
    assert!(said.contains("Not read:"), "{said}");
    assert!(said.contains("Running:   no"), "{said}");
    unchanged(&device);

    // The node stays up, and says so. It takes no request but those of
    // its status: turning sync off is refused too.
    device.start();
    wait_for("device healthy", &[&device], 30, || healthy(&device));
    let status = status_of(&device);
    assert_eq!(status["state"], "attention", "{status}");
    assert_eq!(
        status["summary"], "memory sync stopped: the database is from a later version",
        "{status}"
    );
    assert_eq!(status["held"]["by"], "later_database", "{status}");
    named(status["held"]["why"].as_str().unwrap());
    // It is red, though the node refuses the request that would say
    // whether sync is on.
    held_up_is_red(
        &device,
        "memory sync stopped: the database is from a later version",
    );
    let said = device.cli(&["status"]);
    assert!(
        said.contains("Problem:   the node cannot go on: the database at"),
        "{said}"
    );
    for refused in [
        &["sync", "off"][..],
        &["sync", "claude"],
        &["devices"],
        &["sync", "status"],
    ] {
        named(&device.refused(refused));
    }
    // A cycle would have run by now: none has, and nothing was tried.
    std::thread::sleep(std::time::Duration::from_secs(
        cordelia_sync::claude::CYCLE_SECS + 1,
    ));
    assert_eq!(status_of(&device)["held"]["by"], "later_database");
    device.stop();
    unchanged(&device);

    // A relay does not start on one: it says why, and stops.
    let mut relay = node("relay", "relay", None);
    let (_, database) = as_a_later_version_left_it(&relay);
    relay.start();
    assert!(!ends_by_itself(&mut relay).success());
    named(&std::fs::read_to_string(relay.log()).unwrap());
    assert_eq!(
        std::fs::read(relay.data_dir().join("cordelia.db")).unwrap(),
        database
    );
}

/// Leave `node`'s database as alpha.18 left one: at schema step 32. Returns
/// the bytes of the file.
fn as_alpha_18_left_it(node: &Node) -> Vec<u8> {
    as_alpha_19_left_it(node);
    let path = node.data_dir().join("cordelia.db");
    {
        let conn = Connection::open(&path).unwrap();
        conn.pragma_update(None, "user_version", 32).unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    std::fs::read(&path).unwrap()
}

/// A database from a Cordelia before alpha.19 is refused by the node, which
/// stays up, held, and says so, and by each command that opens the
/// database itself, in the words of decision 2026-11-10 (older kind), rule
/// 6: this version cannot open it and changed nothing, and the two ways
/// on, with the data directory. Nothing is changed. The log names the
/// step. A node of a role that carries what others hand it does not start
/// without its database: it says the same, and stops.
#[test]
fn a_database_from_before_alpha_19_is_refused_by_the_node_and_by_each_command() {
    let mut device = node("laptop", "personal", None);
    let database = as_alpha_18_left_it(&device);
    let named = |said: &str, data: &Path| {
        for words in [
            "This database is from a Cordelia before 0.2.0-alpha.19. This version cannot open \
             it, and changed nothing."
                .to_string(),
            "To keep it, install 0.2.0-alpha.19 (CORDELIA_VERSION=v0.2.0-alpha.19, for the \
             install command or a relay's image). Start it once. Then install this version again."
                .to_string(),
            format!(
                "Or start again with no data. Move {} to another place, and run cordelia init. \
                 Then run cordelia phrase on your first device. Or add this device from another \
                 device of yours. Or run cordelia recover.",
                data.display()
            ),
        ] {
            assert!(said.contains(&words), "{words:?} is not in:\n{said}");
        }
    };
    let data = device.data_dir();
    let unchanged = |device: &Node| {
        assert_eq!(
            std::fs::read(device.data_dir().join("cordelia.db")).unwrap(),
            database
        );
    };

    // Each command that opens the database itself.
    named(&device.refused(&["channels"]), &data);
    named(&device.refused(&["stats"]), &data);
    named(&device.refused(&["init", "--force"]), &data);
    // `cordelia status` says so where it would have read the database,
    // and goes on.
    let said = device.cli(&["status"]);
    named(&said, &data);
    assert!(said.contains("Not read:"), "{said}");
    unchanged(&device);

    // The node stays up, held, and says so. It takes no request but those
    // of its status. Its log names the step.
    device.start();
    wait_for("device healthy", &[&device], 30, || healthy(&device));
    let says = "memory sync stopped: the database is from before 0.2.0-alpha.19";
    let status = status_of(&device);
    assert_eq!(status["held"]["by"], "earlier_database", "{status}");
    named(status["held"]["why"].as_str().unwrap(), &data);
    held_up_is_red(&device, says);
    let log = std::fs::read_to_string(device.log()).unwrap();
    assert!(log.contains("the database is at schema step 32"), "{log}");
    for refused in [
        &["sync", "off"][..],
        &["sync", "claude"],
        &["devices"],
        &["sync", "status"],
    ] {
        named(&device.refused(refused), &data);
    }
    // With the node running, a command says the same.
    named(&device.refused(&["stats"]), &data);
    // A cycle would have run by now: none has, and nothing was tried.
    std::thread::sleep(std::time::Duration::from_secs(
        cordelia_sync::claude::CYCLE_SECS + 1,
    ));
    assert_eq!(status_of(&device)["held"]["by"], "earlier_database");
    device.stop();
    unchanged(&device);

    // A relay does not start on one: it says why, names the step in its
    // log, and stops.
    let mut relay = node("relay", "relay", None);
    let database = as_alpha_18_left_it(&relay);
    relay.start();
    assert!(!ends_by_itself(&mut relay).success());
    let log = std::fs::read_to_string(relay.log()).unwrap();
    named(&log, &relay.data_dir());
    assert!(log.contains("the database is at schema step 32"), "{log}");
    assert_eq!(
        std::fs::read(relay.data_dir().join("cordelia.db")).unwrap(),
        database
    );
}

/// Put in `node`'s database, as alpha.19 left it, an item of the older
/// kind of 4 MB: step 34, on a personal node, writes zeros over it into
/// the log, which needs room of about that size.
fn alpha_19_with_a_large_item(node: &Node) {
    as_alpha_19_left_it(node);
    let conn = Connection::open(node.data_dir().join("cordelia.db")).unwrap();
    conn.execute_batch(
        "INSERT INTO channels (channel_id, channel_type, mode, access, creator_id,
                               created_at, updated_at)
             VALUES ('grp_x', 'group', 'batch', 'open', zeroblob(32), 't', 't');
         INSERT INTO items (item_id, channel_id, author_id, item_type, published_at,
                            content_hash, signature, encrypted_blob, content_length)
             VALUES ('ci_x', 'grp_x', zeroblob(32), 'memory', 't', zeroblob(32),
                     zeroblob(64), randomblob(4000000), 4000000);
         PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .unwrap();
}

/// Start `node` as a process whose files may not grow past one megabyte,
/// as on a disk that is full: a write past it fails, and is not a signal
/// that ends the process.
fn start_on_a_full_disk(node: &mut Node) {
    use std::os::unix::process::CommandExt;
    let log = std::fs::File::create(node.log()).unwrap();
    std::fs::create_dir_all(node.home()).unwrap();
    let mut start = node.command_for(&[], &["start"]);
    start
        .stdout(std::process::Stdio::from(log.try_clone().unwrap()))
        .stderr(std::process::Stdio::from(log));
    // SAFETY: between fork and exec this calls only signal(2) and
    // setrlimit(2), each safe there; a disposition of "ignore" and the
    // limit pass to the program that is run.
    unsafe {
        start.pre_exec(|| {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let limit = libc::rlimit {
                rlim_cur: 1_000_000,
                rlim_max: 1_000_000,
            };
            match libc::setrlimit(libc::RLIMIT_FSIZE, &limit) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    }
    node.child = Some(start.spawn().unwrap());
}

/// A step of the schema that does not finish for want of room on the disk
/// leaves a personal node up and held, with words that say so, and the
/// database at step 33 (decision 2026-11-10 (older kind), rule 9). Here
/// the node's files may not grow past a megabyte, and step 34 needs more
/// in the log. `cordelia status` and a command say the same, and not
/// SQLite's words alone. With the room there, the next start takes the
/// step.
#[cfg(unix)]
#[test]
fn a_step_that_does_not_finish_holds_the_node_and_is_tried_at_the_next_start() {
    let mut device = node("laptop", "personal", None);
    alpha_19_with_a_large_item(&device);
    let path = device.data_dir().join("cordelia.db");
    let says =
        |said: &str| {
            for words in [
            format!("the database at {} could not move to this version", path.display()),
            "Schema step 34 did not finish (".to_string(),
            "Nothing was changed. The step needs free space on the disk of about the size of the \
             database"
                .to_string(),
            "then start the node again. It tries again when it starts.".to_string(),
        ] {
            assert!(said.contains(&words), "{words:?} is not in:\n{said}");
        }
        };

    start_on_a_full_disk(&mut device);
    wait_for("device healthy", &[&device], 30, || healthy(&device));
    let status = status_of(&device);
    assert_eq!(status["held"]["by"], "step_failed", "{status}");
    says(status["held"]["why"].as_str().unwrap());
    held_up_is_red(
        &device,
        "memory sync stopped: a step of the database did not finish",
    );
    let said = device.cli(&["status"]);
    says(&said);
    assert!(said.contains("Not read:"), "{said}");
    says(&device.refused(&["stats"]));
    says(&std::fs::read_to_string(device.log()).unwrap());
    device.stop();
    assert_eq!(
        schema_version(&database_of(&device)),
        cordelia_storage::schema::ALPHA_19_VERSION
    );

    // With the room there, the next start takes the step.
    device.start();
    wait_for("device healthy again", &[&device], 30, || healthy(&device));
    assert_eq!(status_of(&device)["held"], serde_json::Value::Null);
    assert_eq!(
        schema_version(&database_of(&device)),
        cordelia_storage::schema::SCHEMA_VERSION
    );
}

// ── The copy from before an upgrade ──────────────────────────────────

/// Put a database as alpha.23 left one, at schema step 34, in the place of
/// `node`'s, with settings of `megabytes` in it. Gives back its path.
fn as_alpha_23_left_it(node: &Node, megabytes: usize) -> std::path::PathBuf {
    let path = node.data_dir().join("cordelia.db");
    for ending in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{ending}", path.display()));
    }
    let conn = Connection::open(&path).unwrap();
    cordelia_storage::schema::init_db_as_alpha_23(&conn).unwrap();
    conn.execute_batch(&format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {megabytes})
         INSERT INTO node_meta (key, value) SELECT 'filler.' || i, hex(randomblob(500000)) FROM n;
         PRAGMA wal_checkpoint(TRUNCATE);"
    ))
    .unwrap();
    path
}

/// The copy that this version makes of the database at `path`, by its name.
fn copy_of(path: &Path) -> std::path::PathBuf {
    path.with_file_name(format!("cordelia.db.before-{VERSION}"))
}

/// The step that the database at `path` is at, once it is seen to be whole
/// and to have every one of its `megabytes` ([`as_alpha_23_left_it`]).
fn step_of_whole(path: &Path, megabytes: i64) -> u32 {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
    let conn = Connection::open_with_flags(path, flags).unwrap();
    let of = |sql: &str| -> String { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
    assert_eq!(of("PRAGMA integrity_check"), "ok");
    let held = of("SELECT CAST(SUM(length(value)) AS TEXT) FROM node_meta
                   WHERE key GLOB 'filler.*'");
    assert_eq!(held, (megabytes * 1_000_000).to_string());
    schema_version(&conn)
}

/// A node that is killed at any point, as it makes the copy or as it commits
/// the steps, has its old database or the new one, and nothing between them.
/// Where it has the new one, the copy is there and whole. **What the status
/// names is a whole copy, or it names none,** whatever SQLite left of one: a
/// person puts what it names in the place of the database. The next start ends
/// with the new database and a whole copy of the old, and with nothing else
/// (decision 2026-12-24 (a copy before a step), rule 1).
#[test]
fn a_node_that_is_killed_as_it_copies_or_steps_ends_with_a_whole_copy() {
    use cordelia_storage::schema::{ALPHA_23_VERSION, SCHEMA_VERSION};
    use std::time::{Duration, Instant};
    const MB: usize = 40;
    let mut relay = node("relay", "relay", None);
    let path = as_alpha_23_left_it(&relay, MB);
    let older = std::fs::read(&path).unwrap();
    let copy = copy_of(&path);
    let part = copy.with_file_name(format!("cordelia.db.before-{VERSION}.part"));
    let journal = copy.with_file_name(format!("cordelia.db.before-{VERSION}.part-journal"));
    let mut left_a_journal = false;
    let mut killed_at = std::collections::BTreeSet::new();
    // The first is killed once the journal is seen, which stands beside the
    // part for as long as it is written. On a fast machine the part can be
    // whole before the next delay is over.
    for (seen, ms) in [
        (&journal, 0),
        (&part, 0),
        (&part, 15),
        (&part, 60),
        (&copy, 0),
        (&copy, 2),
        (&copy, 30),
    ] {
        for ending in ["", "-wal", "-shm", &format!(".before-{VERSION}")] {
            let _ = std::fs::remove_file(format!("{}{ending}", path.display()));
        }
        std::fs::write(&path, &older).unwrap();
        relay.start();
        let until = Instant::now() + Duration::from_secs(60);
        while !seen.exists() {
            assert!(Instant::now() < until, "{}", relay.log_tail());
            std::thread::sleep(Duration::from_micros(200));
        }
        std::thread::sleep(Duration::from_millis(ms));
        relay.crash();
        let step = step_of_whole(&path, MB as i64);
        assert!([ALPHA_23_VERSION, SCHEMA_VERSION].contains(&step), "{step}");
        match copy.exists() {
            true => assert_eq!(step_of_whole(&copy, MB as i64), ALPHA_23_VERSION),
            false => assert_eq!(step, ALPHA_23_VERSION, "stepped, with no copy"),
        }
        killed_at.insert((copy.exists(), step));
        left_a_journal |= journal.exists();
        let named = &status_of(&relay)["database_copy"]["path"];
        assert_eq!(named.as_str().is_some(), copy.exists(), "{named}");
        if let Some(named) = named.as_str() {
            assert_eq!(step_of_whole(Path::new(named), MB as i64), ALPHA_23_VERSION);
        }

        relay.start();
        wait_for("relay healthy", &[&relay], 60, || healthy(&relay));
        relay.stop();
        assert_eq!(step_of_whole(&path, MB as i64), SCHEMA_VERSION);
        assert_eq!(step_of_whole(&copy, MB as i64), ALPHA_23_VERSION);
        assert!(!part.exists() && !journal.exists());
    }
    assert!(
        left_a_journal,
        "no kill left what SQLite keeps beside a part"
    );
    eprintln!("killed with (a whole copy, the database at step): {killed_at:?}");
    assert!(
        killed_at.contains(&(false, ALPHA_23_VERSION)),
        "{killed_at:?}"
    );
}

/// `cordelia init --force` writes a configuration again that does not read, also
/// where the node did not start since an upgrade: the database is the node's to
/// change, and is left as it was (decision 2026-12-24 (a copy before a step),
/// rule 1).
#[test]
fn init_force_repairs_a_configuration_beside_a_database_of_an_earlier_version() {
    let device = node("laptop", "personal", None);
    let path = as_alpha_23_left_it(&device, 1);
    let as_it_was = std::fs::read(&path).unwrap();
    std::fs::write(device.config(), "[node\nthis does not read").unwrap();
    device.cli(&["init", "--force", "--non-interactive"]);
    cordelia_core::config::Config::load(&device.config()).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), as_it_was);
    assert_eq!(cordelia_storage::before_step::copy(&path), None);
}

/// With no room for the copy, a relay and a device take the steps and start
/// all the same, and the log says that there is no copy (decision 2026-12-24
/// (a copy before a step), rule 1). Here no file may grow past a megabyte,
/// and the database has four. The status then has no line of it.
#[cfg(unix)]
#[test]
fn with_no_room_for_a_copy_the_node_starts_and_says_that_there_is_none() {
    for (name, role) in [("relay", "relay"), ("laptop", "personal")] {
        let mut node = node(name, role, None);
        let path = as_alpha_23_left_it(&node, 4);
        start_on_a_full_disk(&mut node);
        wait_for("the node is healthy", &[&node], 30, || healthy(&node));
        assert_eq!(status_of(&node)["held"], serde_json::Value::Null);
        let log = without_colour(&std::fs::read_to_string(node.log()).unwrap());
        assert!(
            log.contains(
                "could not make a copy of the database from before this version: there is none, \
                 and the upgrade goes on"
            ),
            "{log}"
        );
        assert!(!node.cli(&["status"]).contains("Copy:"));
        node.stop();
        assert_eq!(cordelia_storage::before_step::copy(&path), None);
        assert_eq!(
            step_of_whole(&path, 4),
            cordelia_storage::schema::SCHEMA_VERSION
        );
        let beside = std::fs::read_dir(node.data_dir()).unwrap();
        let names: Vec<_> = beside.map(|file| file.unwrap().file_name()).collect();
        let left = |name: &std::ffi::OsString| name.to_string_lossy().contains(".before-");
        assert!(!names.iter().any(left), "{names:?}");
    }
}
