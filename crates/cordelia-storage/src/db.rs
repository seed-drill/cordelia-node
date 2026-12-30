//! Database connection management.

use cordelia_core::protocol::STATEMENTS_KEPT_PREPARED;
use rusqlite::{Connection, Params, Row, TransactionState};
use std::path::Path;

use crate::StorageError;
use crate::{meta, schema};

/// Reads and writes by a statement that the connection keeps prepared, by
/// its text, for the next that asks the same
/// (`docs/specs/parameter-rationale.md` §16). SQLite works a statement's
/// text out in more time than most of the store's reads then take.
///
/// It is for a text that comes again: a value goes in as a parameter, and a
/// time never in the text, or each asking would leave a statement that is
/// not used again. Two texts hold the public keys of the person's devices
/// that count (`messages::pair_counts` and `messages::pairs_with`), and
/// change only when those do. Where the schema changes, SQLite works a kept
/// statement out again by itself. What a statement was given is cleared
/// before it is kept.
pub(crate) trait Prepared {
    /// [`Connection::query_row`], by a statement that is kept.
    fn one_row<T, P, F>(&self, sql: &str, params: P, read: F) -> rusqlite::Result<T>
    where
        P: Params,
        F: FnOnce(&Row<'_>) -> rusqlite::Result<T>;

    /// [`Connection::execute`], by a statement that is kept.
    fn run<P: Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize>;
}

impl Prepared for Connection {
    fn one_row<T, P, F>(&self, sql: &str, params: P, read: F) -> rusqlite::Result<T>
    where
        P: Params,
        F: FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    {
        self.prepare_cached(sql)?.query_row(params, read)
    }

    fn run<P: Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        self.prepare_cached(sql)?.execute(params)
    }
}

/// End the savepoint `name`, whose work was `done` or failed: what it wrote is
/// kept, or undone. Where it cannot be kept, it is undone too, and no
/// transaction is left open on the connection.
///
/// **What failed work says is why it failed.** On a full disk SQLite can undo
/// the whole transaction by itself, the savepoint with it. There is nothing
/// left to undo then, and that is no error of its own.
pub(crate) fn end_savepoint(conn: &Connection, name: &str, done: bool) -> rusqlite::Result<()> {
    let kept = match done {
        true => conn.execute_batch(&format!("RELEASE {name}")),
        false => Ok(()),
    };
    if !done || kept.is_err() {
        let _ = conn.execute_batch(&format!("ROLLBACK TO {name}; RELEASE {name}"));
    }
    kept
}

/// A number that differs from the last one asked on `conn` where another
/// connection has committed to the database since, in this process or in
/// another (SQLite's `data_version`). What `conn` itself wrote does not move
/// it: `Connection::total_changes` counts that.
pub fn written_by_others(conn: &Connection) -> Result<i64, StorageError> {
    Ok(conn.one_row("PRAGMA data_version", [], |row| row.get(0))?)
}

/// While this lives, what is read on the connection is read in one transaction
/// ([`one_read`]).
#[must_use = "the reads are of one transaction only while this lives"]
pub struct OneRead<'a>(Option<&'a Connection>);

/// Read in one transaction what one hold of the node's lock reads on `conn`,
/// until what this returns is dropped (decision 2026-12-26 (what was found
/// stands), rule 6). SQLite then takes its lock on the file and lets it go
/// once, and not for each statement, and all that is read is of one moment. In
/// a transaction of the caller's it does nothing: that one goes on.
///
/// **It goes round what reads, and round no write.** The transaction ends as
/// this is dropped, where an error has nobody to go to: a write in it could be
/// undone, and whoever made it was told that it was made. So SQLite is asked,
/// as it ends, whether it came to write. Where it did, a debug build panics,
/// and the tests are such builds. A released build says it in the log, with
/// whether what was written is kept.
pub fn one_read(conn: &Connection) -> OneRead<'_> {
    let begun = conn.is_autocommit() && conn.run("BEGIN", []).is_ok();
    OneRead(begun.then_some(conn))
}

impl Drop for OneRead<'_> {
    fn drop(&mut self) {
        let Some(conn) = self.0 else {
            return;
        };
        let wrote = matches!(conn.transaction_state(None), Ok(TransactionState::Write));
        let kept = conn.run("COMMIT", []).is_ok();
        if !kept {
            // Nothing can be done where this fails: the connection is the
            // caller's, and says so at its next use.
            let _ = conn.execute_batch("ROLLBACK");
        }
        if wrote {
            tracing::error!(kept, "a write was made where only reads may be");
            // Not where it is dropped by a panic: a second one ends the
            // program.
            debug_assert!(
                std::thread::panicking(),
                "a write was made where only reads may be"
            );
        }
    }
}

/// Open (or create) the Cordelia database and run migrations.
pub fn open(path: &Path) -> Result<Connection, StorageError> {
    open_as(path, false)
}

/// Open (or create) the Cordelia database and run migrations. Where it is
/// a `personal` node's, `secure_delete` ([`secure_delete_on`]) and the full
/// flush ([`full_flush_on`]) are set on the connection first: a step that
/// rewrites a table then writes zeros over what it frees (decision
/// 2026-10-09 §7.1), and each step is on the disk once it is done.
///
/// **The file is its owner's alone** (mode 0600; decision 2026-12-23
/// (forgetting), rule 5), whoever makes it: a personal node's holds the
/// person's secret. One that is open to others already is set so once it
/// was taken, with its log beside it.
pub fn open_as(path: &Path, personal: bool) -> Result<Connection, StorageError> {
    open_with(path, personal, schema::init_db)
}

/// [`open_as`], as the node of `version` opens its database when it starts:
/// where a step changes it, a copy of it is made (decision 2026-12-24 (a copy
/// before a step), rule 1).
pub fn open_at_start(
    path: &Path,
    personal: bool,
    version: &str,
) -> Result<Connection, StorageError> {
    open_with(path, personal, |conn| {
        crate::before_step::init_db(conn, version, schema::init_db_with)
    })
}

/// Whether a step of this version is to change the database at `path`. The
/// node alone makes the copy, so it alone takes the step, and a command asks
/// this before it opens the database. Nothing is changed.
pub fn waits_for_a_step(path: &Path) -> bool {
    let asked = |conn: Connection| schema::step_to_come(&conn).ok().flatten();
    path.exists() && Connection::open(path).ok().and_then(asked).is_some()
}

fn open_with(
    path: &Path,
    personal: bool,
    init_db: impl FnOnce(&Connection) -> Result<(), StorageError>,
) -> Result<Connection, StorageError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    make_private(path)?;
    let conn = Connection::open(path)?;
    conn.set_prepared_statement_cache_capacity(STATEMENTS_KEPT_PREPARED);
    if personal {
        secure_delete_on(&conn)?;
        full_flush_on(&conn)?;
    }
    init_db(&conn)?;
    keep_private(path);
    Ok(conn)
}

/// Make the database's file, where there is none, for its owner alone,
/// before SQLite would make it for others to read. SQLite gives the log
/// beside it the same mode.
pub(crate) fn make_private(path: &Path) -> Result<(), StorageError> {
    let mut made = std::fs::OpenOptions::new();
    made.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut made, 0o600);
    match made.open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Set the database's file, and its log's files, to their owner alone,
/// where one is open to others. A mode that cannot be set keeps no node
/// from starting.
#[cfg(unix)]
fn keep_private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for beside in ["", "-wal", "-shm"] {
        let mut file = path.as_os_str().to_owned();
        file.push(beside);
        let Ok(is) = std::fs::metadata(&file) else {
            continue;
        };
        if is.permissions().mode() & 0o077 != 0
            && let Err(e) = std::fs::set_permissions(&file, PermissionsExt::from_mode(0o600))
        {
            tracing::warn!(error = %e, "could not set the database to its owner alone");
        }
    }
}

#[cfg(not(unix))]
fn keep_private(_path: &Path) {}

/// Write over what the database's free pages hold, once for a database
/// (decision 2026-12-23 (forgetting), rule 5): an early version freed pages
/// before `secure_delete` was on, and SQLite writes over none that is free
/// already. The database is written afresh without them (`VACUUM`), with
/// its working copy in memory, so that none is left in a temporary file;
/// and the log is truncated after, also where the rewrite failed for want
/// of room: what it had written there goes. Returns whether it was done
/// now. Where it could not be, it is tried again at the next start.
pub fn free_pages_written_over(conn: &Connection) -> Result<bool, StorageError> {
    let stored = |e: cordelia_core::CordeliaError| StorageError::Migration(e.to_string());
    if meta::get(conn, meta::FREE_PAGES_WRITTEN_OVER)
        .map_err(stored)?
        .is_some()
    {
        return Ok(false);
    }
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    let afresh = conn.execute_batch("VACUUM");
    conn.pragma_update(None, "temp_store", "DEFAULT")?;
    let truncated = checkpoint_truncating(conn);
    afresh?;
    if !truncated? {
        return Ok(false);
    }
    meta::set(conn, meta::FREE_PAGES_WRITTEN_OVER, "1").map_err(stored)?;
    Ok(true)
}

/// Have SQLite write zeros over the content of every row this connection
/// deletes or moves, in every table (decision 2026-10-09 §7.1, D10). The
/// node sets it on a personal node's connection where it opens its store,
/// and on no relay's: it is a pragma of the connection and not a step of
/// the schema, so a relay pays nothing for it.
pub fn secure_delete_on(conn: &Connection) -> Result<(), StorageError> {
    conn.pragma_update(None, "secure_delete", true)?;
    Ok(())
}

/// Have a Mac write what is flushed to the disk itself. An ordinary flush
/// there can end while the data is still in the disk's own memory, and a
/// power cut then loses what was committed, or leaves the database with
/// part of a checkpoint. This one pragma covers a commit and a checkpoint.
/// On a volume that has no such flush SQLite makes the ordinary one, and on
/// Linux the pragma changes nothing.
///
/// A relay does not set it: it commits many times a second, and its
/// devices hold what it holds.
pub fn full_flush_on(conn: &Connection) -> Result<(), StorageError> {
    conn.pragma_update(None, "fullfsync", true)?;
    Ok(())
}

/// Write the write-ahead log back into the database file and truncate it
/// (decision 2026-10-09 §7.1): a personal node runs it after each hourly
/// clearing, so that a body overwritten in its row does not stand in the
/// log for longer than an hour. Returns whether the log was written back
/// whole: a reader that holds the database open can keep a part of it,
/// which the next checkpoint writes back.
pub fn checkpoint_truncating(conn: &Connection) -> Result<bool, StorageError> {
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
    Ok(busy == 0)
}

/// Turn SQLite's automatic checkpoint off on this connection, and keep
/// its log's file at RELAY_LOG_KEPT_BYTES once the log starts again
/// (issue #224): a relay's node sets it where it opens its store.
/// Otherwise the checkpoint runs inside whichever commit crosses about
/// 1,000 pages of log, and the request that made that commit pays for it
/// with the lock held. A connection with it off checkpoints on a timer of
/// its own ([`checkpoint_passive`]).
pub fn automatic_checkpoint_off(conn: &Connection) -> Result<(), StorageError> {
    conn.pragma_update(None, "wal_autocheckpoint", 0)?;
    conn.pragma_update(
        None,
        "journal_size_limit",
        cordelia_core::protocol::RELAY_LOG_KEPT_BYTES,
    )?;
    Ok(())
}

/// The pages this connection has written to its write-ahead log since the
/// count was last cleared, clearing it where `clear` (issue #224): SQLite's
/// own count of the pages a connection writes, which in write-ahead mode
/// are the log's frames (SQLITE_DBSTATUS_CACHE_WRITE). A relay's timer
/// reads it to checkpoint only once the log holds
/// RELAY_CHECKPOINT_LOG_PAGES, and clears it when a checkpoint writes the
/// log back whole: the next commit starts the log again.
pub fn log_pages_written(conn: &Connection, clear: bool) -> Result<u64, StorageError> {
    use rusqlite::ffi;
    let (mut now, mut most) = (0, 0);
    // SAFETY: the handle is this connection's, open for as long as `conn`
    // is borrowed; sqlite3_db_status writes the two integers it is given
    // and nothing else.
    let rc = unsafe {
        ffi::sqlite3_db_status(
            conn.handle(),
            ffi::SQLITE_DBSTATUS_CACHE_WRITE,
            &mut now,
            &mut most,
            i32::from(clear),
        )
    };
    if rc != ffi::SQLITE_OK {
        return Err(rusqlite::Error::SqliteFailure(ffi::Error::new(rc), None).into());
    }
    Ok(u64::try_from(now).unwrap_or(0))
}

/// Write the write-ahead log back into the database file, as much of it
/// as no reader holds, without waiting for a reader (issue #224): SQLite's
/// passive checkpoint, which calls no busy handler. Returns whether the
/// log was written back whole. The log's file is not truncated here: the
/// next commit after a whole one starts the log again from its start,
/// over what the file holds, and cuts the file to RELAY_LOG_KEPT_BYTES
/// where it is longer ([`automatic_checkpoint_off`]). Where a reader in
/// another process holds a part of the log, the rest is written back, and
/// the next checkpoint, once the reader is gone, writes back what is
/// left.
pub fn checkpoint_passive(conn: &Connection) -> Result<bool, StorageError> {
    let (busy, log, written): (i64, i64, i64) =
        conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    Ok(busy == 0 && log == written)
}

/// Open an in-memory database with schema initialised: for testing, and
/// for what a command reads in its own process and keeps in no file.
pub fn open_in_memory() -> Result<Connection, StorageError> {
    let conn = Connection::open_in_memory()?;
    conn.set_prepared_statement_cache_capacity(STATEMENTS_KEPT_PREPARED);
    schema::init_db(&conn)?;
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_open_file_db() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let conn = open(&path).unwrap();

        let version: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);
    }

    /// Two connections to one database, and how many rows a table of it holds,
    /// as each reads it.
    fn two_connections() -> (tempfile::TempDir, Connection, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let (one, other) = (open(&path).unwrap(), open(&path).unwrap());
        (dir, one, other)
    }

    fn rows(conn: &Connection) -> i64 {
        conn.one_row("SELECT COUNT(*) FROM node_meta", [], |row| row.get(0))
            .unwrap()
    }

    fn writes(conn: &Connection, key: &str) {
        let sql = "INSERT INTO node_meta (key, value) VALUES (?1, '1')";
        assert_eq!(conn.run(sql, [key]).unwrap(), 1);
    }

    /// What one hold reads in one transaction is of one moment: what another
    /// connection writes between two reads is in neither, and is in the first
    /// one after.
    #[test]
    fn what_one_hold_reads_is_of_one_moment() {
        let (_dir, conn, other) = two_connections();
        let before = rows(&conn);
        {
            let _one = one_read(&conn);
            assert_eq!(rows(&conn), before);
            writes(&other, "between");
            assert_eq!(rows(&conn), before);
        }
        assert_eq!(rows(&conn), before + 1);
    }

    /// In a transaction of the caller's it begins nothing and ends nothing: what
    /// the caller wrote before is undone with the caller's.
    #[test]
    fn a_read_in_a_callers_transaction_leaves_it_open() {
        let (_dir, conn, other) = two_connections();
        let before = rows(&conn);
        for caller in ["BEGIN IMMEDIATE", "SAVEPOINT caller"] {
            conn.execute_batch(caller).unwrap();
            writes(&conn, "of the caller");
            drop(one_read(&conn));
            assert!(!conn.is_autocommit(), "{caller}");
            assert_eq!(rows(&other), before, "{caller}");
            conn.execute_batch(match caller {
                "BEGIN IMMEDIATE" => "ROLLBACK",
                _ => "ROLLBACK TO caller; RELEASE caller",
            })
            .unwrap();
            assert_eq!(rows(&conn), before, "{caller}");
        }
        // Nor does one within another end that one.
        let outer = one_read(&conn);
        assert_eq!(rows(&conn), before);
        drop(one_read(&conn));
        writes(&other, "between");
        assert_eq!(rows(&conn), before);
        drop(outer);
        assert!(conn.is_autocommit());
        assert_eq!(rows(&conn), before + 1);
    }

    /// A write where only reads may be is caught as the transaction ends: a
    /// debug build panics there. What was written is kept, and no transaction is
    /// left open. A read alone, and one that a panic ends, are not that.
    #[test]
    #[cfg(debug_assertions)]
    fn a_write_in_a_read_transaction_is_caught() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let (_dir, conn, _) = two_connections();
        let before = rows(&conn);
        let ends = |wrote: bool, panics: bool| {
            let ended = catch_unwind(AssertUnwindSafe(|| {
                let _one = one_read(&conn);
                rows(&conn);
                if wrote {
                    writes(&conn, &format!("{panics}"));
                }
                assert!(!panics, "the work itself");
            }));
            assert!(conn.is_autocommit());
            ended.err().map(|why| *why.downcast::<&str>().unwrap())
        };
        assert_eq!(ends(false, false), None);
        assert_eq!(
            ends(true, false),
            Some("a write was made where only reads may be")
        );
        assert_eq!(ends(false, true), Some("the work itself"));
        assert_eq!(ends(true, true), Some("the work itself"));
        assert_eq!(rows(&conn), before + 2);
    }

    /// A personal node's store asks for the full flush each time it is
    /// opened, and flushes each commit, without which the pragma would do
    /// nothing for one. A relay's does not ask for it.
    #[test]
    fn a_personal_nodes_store_is_flushed_to_the_disk_itself() {
        let dir = tempfile::tempdir().unwrap();
        let of = |conn: &Connection, pragma: &str| -> i64 {
            conn.pragma_query_value(None, pragma, |row| row.get(0))
                .unwrap()
        };
        for (name, personal) in [("personal.db", true), ("relay.db", false)] {
            for _ in 0..2 {
                let conn = open_as(&dir.path().join(name), personal).unwrap();
                assert_eq!(of(&conn, "fullfsync"), i64::from(personal), "{name}");
                assert_eq!(of(&conn, "synchronous"), 2, "{name}: FULL");
            }
        }
    }

    /// Work in a savepoint that a full disk ends says that the disk is full,
    /// whether SQLite undid the statement alone or the whole transaction, and
    /// where it is the end itself that cannot be written. Nothing of the work
    /// stays, and no transaction is left open.
    #[test]
    fn a_savepoint_that_a_full_disk_ends_says_so_and_leaves_nothing_open() {
        let dir = tempfile::tempdir().unwrap();
        let conn = open(&dir.path().join("cordelia.db")).unwrap();
        let rows = || -> i64 {
            conn.query_row("SELECT COUNT(*) FROM node_meta", [], |row| row.get(0))
                .unwrap()
        };
        let before = rows();
        let works = || -> rusqlite::Result<()> {
            conn.execute_batch("SAVEPOINT one")?;
            let done = conn.execute_batch(
                "INSERT INTO node_meta (key, value) VALUES ('first', '1');
                 INSERT INTO node_meta (key, value) VALUES ('second', '2');",
            );
            end_savepoint(&conn, "one", done.is_ok())?;
            done
        };
        for how in ["ABORT", "ROLLBACK"] {
            conn.execute_batch(&format!(
                "CREATE TEMP TRIGGER is_full BEFORE INSERT ON node_meta WHEN NEW.key = 'second'
                 BEGIN SELECT RAISE({how}, 'database or disk is full'); END"
            ))
            .unwrap();
            let why = works().unwrap_err().to_string();
            assert!(why.contains("disk is full"), "{how}: {why}");
            assert!(conn.is_autocommit(), "{how}");
            assert_eq!(rows(), before, "{how}");
            conn.execute_batch("DROP TRIGGER is_full").unwrap();
        }
        // The end cannot be written.
        conn.execute_batch(
            "CREATE TEMP TABLE of (id INTEGER PRIMARY KEY);
             CREATE TEMP TABLE late (id INTEGER REFERENCES of (id) DEFERRABLE INITIALLY DEFERRED);
             CREATE TEMP TRIGGER is_late AFTER INSERT ON node_meta WHEN NEW.key = 'second'
             BEGIN INSERT INTO late VALUES (1); END",
        )
        .unwrap();
        assert!(works().is_err());
        assert!(conn.is_autocommit());
        assert_eq!(rows(), before);
        conn.execute_batch("DROP TRIGGER is_late").unwrap();
        works().unwrap();
        assert_eq!(rows(), before + 2);
    }

    /// What a page held before it was free, and before `secure_delete` was
    /// on, goes from the file once, with every row kept (decision 2026-12-23
    /// (forgetting), rule 5); and it is done once.
    #[test]
    fn what_free_pages_held_goes_from_the_file_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let text = b"a text of memory that an early version freed";
        // As an early version left it: a table dropped with nothing written
        // over.
        {
            let conn = open_as(&path, false).unwrap();
            conn.execute_batch("BEGIN; CREATE TABLE early (body BLOB)")
                .unwrap();
            for _ in 0..500 {
                conn.execute("INSERT INTO early VALUES (?1)", [&text[..]])
                    .unwrap();
            }
            conn.execute_batch("COMMIT; DROP TABLE early").unwrap();
            meta::set(&conn, "kept", "yes").unwrap();
            checkpoint_truncating(&conn).unwrap();
        }
        let in_the_file = || {
            let bytes = std::fs::read(&path).unwrap();
            bytes.windows(text.len()).any(|at| at == text)
        };
        let conn = open_as(&path, true).unwrap();
        assert!(in_the_file(), "an open alone writes over nothing");
        assert!(free_pages_written_over(&conn).unwrap());
        assert!(!in_the_file());
        assert_eq!(meta::get(&conn, "kept").unwrap().as_deref(), Some("yes"));
        assert!(!free_pages_written_over(&conn).unwrap(), "once");
    }

    /// The database's file, and its log's, are their owner's alone, whoever
    /// makes them, and one made open to others is set so when it is opened
    /// (decision 2026-12-23 (forgetting), rule 5).
    #[cfg(unix)]
    #[test]
    fn a_database_is_its_owners_alone_whoever_makes_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let modes = || -> Vec<u32> {
            ["cordelia.db", "cordelia.db-wal", "cordelia.db-shm"]
                .iter()
                .map(|name| std::fs::metadata(dir.path().join(name)).unwrap())
                .map(|is| is.permissions().mode() & 0o777)
                .collect()
        };
        // Its own before SQLite opens it, and whatever this process's files
        // are made with.
        make_private(&path).unwrap();
        let made = std::fs::metadata(&path).unwrap();
        assert_eq!((made.len(), made.permissions().mode() & 0o777), (0, 0o600));
        let conn = open(&path).unwrap();
        assert_eq!(modes(), [0o600; 3]);
        drop(conn);
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o664)).unwrap();
        let _conn = open(&path).unwrap();
        assert_eq!(modes(), [0o600; 3]);
    }

    #[test]
    fn test_open_creates_parent_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("dir").join("cordelia.db");
        let _conn = open(&path).unwrap();
        assert!(path.exists());
    }

    #[test]
    fn test_open_in_memory() {
        let _conn = open_in_memory().unwrap();
    }

    /// The truncating checkpoint answers whether it wrote the log back
    /// whole and truncated it (decision 2026-10-09 §7.1): while a reader
    /// on another connection holds a read transaction, it cannot, and
    /// says so; once that reader is gone, it does.
    #[test]
    fn the_truncating_checkpoint_answers_false_while_a_reader_holds_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let conn = open(&path).unwrap();
        conn.busy_timeout(std::time::Duration::ZERO).unwrap();
        conn.execute(
            "INSERT INTO node_meta (key, value) VALUES ('a.setting', 'one')",
            [],
        )
        .unwrap();

        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let read: String = reader
            .query_row(
                "SELECT value FROM node_meta WHERE key = 'a.setting'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(read, "one");
        conn.execute(
            "UPDATE node_meta SET value = 'two' WHERE key = 'a.setting'",
            [],
        )
        .unwrap();
        assert!(!checkpoint_truncating(&conn).unwrap(), "a reader holds it");

        reader.execute_batch("COMMIT").unwrap();
        drop(reader);
        assert!(checkpoint_truncating(&conn).unwrap(), "the reader is gone");
        assert_eq!(
            std::fs::metadata(path.with_extension("db-wal"))
                .unwrap()
                .len(),
            0
        );
    }

    fn wal_bytes(path: &Path) -> u64 {
        std::fs::metadata(path.with_extension("db-wal")).map_or(0, |file| file.len())
    }

    /// With the automatic checkpoint off (issue #224), the log grows past
    /// the 1,000 pages at which SQLite would have checkpointed inside a
    /// commit; with it on, as a store is opened, it does not. A passive
    /// checkpoint then writes it back whole, and the next commit starts the
    /// log again over its file, which is shorter than RELAY_LOG_KEPT_BYTES
    /// and so kept.
    #[test]
    fn with_the_automatic_checkpoint_off_no_commit_checkpoints() {
        use cordelia_core::protocol::RELAY_LOG_KEPT_BYTES;
        let dir = tempfile::tempdir().unwrap();
        let insert = |conn: &Connection, i: usize, value: &str| {
            conn.execute(
                "INSERT INTO node_meta (key, value) VALUES (?1, ?2)",
                rusqlite::params![format!("k{i}"), value],
            )
            .unwrap();
        };
        let grown = |off: bool| -> (i64, i64, u64, Connection, std::path::PathBuf) {
            let path = dir.path().join(format!("{off}.db"));
            let conn = open(&path).unwrap();
            if off {
                automatic_checkpoint_off(&conn).unwrap();
            }
            let pragma = |name: &str| -> i64 {
                conn.pragma_query_value(None, name, |row| row.get(0))
                    .unwrap()
            };
            let (every, kept, page) = (
                pragma("wal_autocheckpoint"),
                pragma("journal_size_limit"),
                pragma("page_size") as u64,
            );
            let value = "v".repeat(page as usize);
            for i in 0..1_500 {
                insert(&conn, i, &value);
            }
            (every, kept, wal_bytes(&path) / page, conn, path)
        };
        let (every, kept, pages, _, _) = grown(false);
        assert_eq!((every, kept), (1000, -1));
        assert!(pages < 1_500, "the automatic checkpoint ran: {pages}");
        let (every, kept, pages, conn, path) = grown(true);
        assert_eq!((every, kept), (0, RELAY_LOG_KEPT_BYTES));
        assert!(pages > 3_000, "a commit checkpointed: {pages} pages");
        let before = wal_bytes(&path);
        assert!(checkpoint_passive(&conn).unwrap());
        assert_eq!(
            wal_bytes(&path),
            before,
            "a passive checkpoint cuts nothing"
        );
        insert(&conn, 1_500, "w");
        assert!(before < RELAY_LOG_KEPT_BYTES as u64);
        assert_eq!(wal_bytes(&path), before, "the log starts again in place");
    }

    /// Writes `bytes` of log in one transaction, in rows of a page each,
    /// with keys from `from`.
    fn log_of(conn: &Connection, from: usize, bytes: u64) {
        let page: u64 = conn
            .pragma_query_value(None, "page_size", |row| row.get(0))
            .unwrap();
        let value = "v".repeat(page as usize);
        conn.execute_batch("BEGIN").unwrap();
        for i in 0..bytes / page {
            conn.execute(
                "INSERT INTO node_meta (key, value) VALUES (?1, ?2)",
                rusqlite::params![format!("k{}", from as u64 + i), value],
            )
            .unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
    }

    /// A log as long as a second's at a thousand pushes a second (27 MiB,
    /// issue #224), written back whole, keeps its file when the next commit
    /// starts it again: the next second's commits write over it and do not
    /// grow it. A log longer than RELAY_LOG_KEPT_BYTES, as one a reader
    /// held for long, is cut back to it.
    #[test]
    fn a_seconds_log_keeps_its_file_and_a_longer_one_is_cut() {
        use cordelia_core::protocol::RELAY_LOG_KEPT_BYTES;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let conn = open(&path).unwrap();
        automatic_checkpoint_off(&conn).unwrap();
        let one = |key: &str| {
            conn.execute("INSERT INTO node_meta (key, value) VALUES (?1, 'w')", [key])
                .unwrap();
        };
        log_of(&conn, 0, 27 << 20);
        let second = wal_bytes(&path);
        assert!(second > 27 << 20);
        assert!(checkpoint_passive(&conn).unwrap());
        one("after the second");
        assert_eq!(wal_bytes(&path), second, "the log's file was cut");

        log_of(&conn, 1 << 20, RELAY_LOG_KEPT_BYTES as u64 + (8 << 20));
        assert!(wal_bytes(&path) > RELAY_LOG_KEPT_BYTES as u64);
        assert!(checkpoint_passive(&conn).unwrap());
        one("after the long one");
        assert!(wal_bytes(&path) <= RELAY_LOG_KEPT_BYTES as u64);
    }

    /// The pages written to the log are counted from the connection's
    /// start, as the log's frames are: a commit of a row a page long adds
    /// at least a page, a read adds none, and a clear starts the count
    /// again (issue #224).
    #[test]
    fn the_pages_written_to_the_log_are_counted_and_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let conn = open(&path).unwrap();
        automatic_checkpoint_off(&conn).unwrap();
        assert!(checkpoint_truncating(&conn).unwrap());
        log_pages_written(&conn, true).unwrap();
        assert_eq!(log_pages_written(&conn, false).unwrap(), 0);
        log_of(&conn, 0, 400 * 4096);
        let page: u64 = conn
            .pragma_query_value(None, "page_size", |row| row.get(0))
            .unwrap();
        let frames = (wal_bytes(&path) - 32) / (page + 24);
        let written = log_pages_written(&conn, false).unwrap();
        assert!(written >= 400, "{written}");
        assert_eq!(written, frames, "the count is the log's frames");
        let _: i64 = conn
            .query_row("SELECT count(*) FROM node_meta", [], |row| row.get(0))
            .unwrap();
        assert_eq!(log_pages_written(&conn, true).unwrap(), written);
        assert_eq!(log_pages_written(&conn, false).unwrap(), 0);
    }

    /// A passive checkpoint answers at once where a reader holds the log,
    /// whatever the busy timeout (issue #224); once the reader is gone,
    /// the next writes it back whole.
    #[test]
    fn a_passive_checkpoint_answers_at_once_while_a_reader_holds_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cordelia.db");
        let conn = open(&path).unwrap();
        automatic_checkpoint_off(&conn).unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        conn.execute(
            "INSERT INTO node_meta (key, value) VALUES ('a.setting', 'one')",
            [],
        )
        .unwrap();
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: String = reader
            .query_row("SELECT value FROM node_meta", [], |row| row.get(0))
            .unwrap();
        conn.execute("UPDATE node_meta SET value = 'two'", [])
            .unwrap();

        let started = std::time::Instant::now();
        assert!(!checkpoint_passive(&conn).unwrap(), "a reader holds it");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "it waited {:?}",
            started.elapsed()
        );
        reader.execute_batch("COMMIT").unwrap();
        drop(reader);
        assert!(checkpoint_passive(&conn).unwrap(), "the reader is gone");
    }

    fn secure_delete(conn: &Connection) -> i64 {
        conn.pragma_query_value(None, "secure_delete", |row| row.get(0))
            .unwrap()
    }

    /// A store opened by its schema alone, as a relay's is, has no
    /// `secure_delete` (decision 2026-10-09 §7.1): it is not a step. Set
    /// on, it writes zeros over a row deleted from any table, not the
    /// index's alone, and the truncating checkpoint leaves nothing of it
    /// in the file or the log. Without it a deleted row's text stays in
    /// the file.
    #[test]
    fn a_store_has_secure_delete_only_where_it_is_set_and_then_in_every_table() {
        let words = "the value of a setting, petrel-anchovy-saffron";
        let dir = tempfile::tempdir().unwrap();
        let in_file = |path: &Path| -> bool {
            let bytes = std::fs::read(path).unwrap();
            bytes.windows(words.len()).any(|at| at == words.as_bytes())
        };
        let deleted = |conn: &Connection, path: &Path| -> bool {
            conn.execute(
                "INSERT INTO node_meta (key, value) VALUES ('a.setting', ?1)",
                [words],
            )
            .unwrap();
            assert!(checkpoint_truncating(conn).unwrap());
            assert!(in_file(path));
            conn.execute("DELETE FROM node_meta WHERE key = 'a.setting'", [])
                .unwrap();
            assert!(checkpoint_truncating(conn).unwrap());
            assert_eq!(
                std::fs::metadata(path.with_extension("db-wal"))
                    .unwrap()
                    .len(),
                0
            );
            in_file(path)
        };

        let relay = dir.path().join("relay.db");
        let conn = open(&relay).unwrap();
        assert_eq!(secure_delete(&conn), 0);
        assert!(deleted(&conn, &relay), "a delete leaves the text");
        drop(conn);
        assert_eq!(secure_delete(&open(&relay).unwrap()), 0);

        let personal = dir.path().join("personal.db");
        let conn = open(&personal).unwrap();
        secure_delete_on(&conn).unwrap();
        assert_eq!(secure_delete(&conn), 1);
        assert!(!deleted(&conn, &personal), "a delete leaves nothing");
    }
}
