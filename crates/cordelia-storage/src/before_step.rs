//! One copy of the database before an upgrade changes it (decision
//! 2026-12-24 (a copy before a step)).
//!
//! An older version refuses a database that a newer one has changed. So the
//! node, and no command, keeps a copy from just before the schema's steps
//! ([`init_db`]), and a person can go back with it.
//!
//! - **One file beside the database,** `cordelia.db.before-<version>`: the
//!   version is the one that took the steps. No device knows which version
//!   ran there before it.
//! - **It has that name only while it is whole.** While it is made, and once
//!   it is to go, `.part` stands after the name. What a node that was stopped
//!   leaves so is no copy, and goes at the next start.
//! - **The file's own time says when its 7 days began** ([`by_age`]). It is
//!   the start of 1970 until another node has agreed to a time, so a clock
//!   that was wrong when the copy was made counts for nothing.
//! - **What takes something away deletes it** ([`taken_away`], rule 3).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cordelia_core::flush::{flush, flush_names};
use cordelia_core::protocol::COPY_BEFORE_A_STEP_SECS;
use rusqlite::{Connection, OpenFlags};

use crate::{StorageError, schema};

/// What stands after the name of a copy that is not whole.
const PART: &str = ".part";

/// The copy beside a database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copy {
    pub path: PathBuf,
    /// The version that changed the database: the copy is from before it.
    pub before: String,
    /// When its 7 days began, in seconds; `None` until another node has
    /// agreed to a time.
    pub since: Option<i64>,
}

impl Copy {
    /// When it goes, in seconds, where that is known.
    pub fn until(&self) -> Option<i64> {
        self.since.map(|since| since + COPY_BEFORE_A_STEP_SECS)
    }
}

/// The copy beside the database at `db`, where there is one.
pub fn copy(db: &Path) -> Option<Copy> {
    let whole = |(_, before): &(PathBuf, String)| !before.ends_with(PART);
    let (path, before) = beside(db).into_iter().find(whole)?;
    let time = path.metadata().and_then(|is| is.modified()).ok()?;
    let secs = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let since = i64::try_from(secs).ok().filter(|secs| *secs > 0);
    Some(Copy {
        path,
        before,
        since,
    })
}

/// Each file beside the database at `db` with a copy's name, whole or not,
/// and what stands after `before-` in it: a version, which starts with a
/// digit. One that a person named in another way is theirs. A part comes
/// before a whole file of its name, which takes that name as it goes.
fn beside(db: &Path) -> Vec<(PathBuf, String)> {
    let Ok(db) = db.canonicalize() else {
        return Vec::new();
    };
    let (Some(dir), Some(name)) = (db.parent(), db.file_name()) else {
        return Vec::new();
    };
    let begins = format!("{}.before-", name.to_string_lossy());
    let files = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let mut found: Vec<(PathBuf, String)> = files
        .filter_map(|file| {
            let name = file.file_name();
            let before = name.to_str()?.strip_prefix(&begins)?;
            let is_a_version = before.starts_with(|c: char| c.is_ascii_digit());
            is_a_version.then(|| (file.path(), before.to_string()))
        })
        .collect();
    found.sort_by(|a, b| b.cmp(a));
    found
}

/// Write zeros over each of `files`, and delete it.
fn delete(files: Vec<(PathBuf, String)>) {
    for (path, before) in files {
        let gone = || -> std::io::Result<()> {
            let mut part = path.clone();
            if !before.ends_with(PART) {
                part.as_mut_os_string().push(PART);
                std::fs::rename(&path, &part)?;
            }
            let zeros = || -> std::io::Result<()> {
                let mut file = std::fs::OpenOptions::new().write(true).open(&part)?;
                let bytes = file.metadata()?.len();
                std::io::copy(
                    &mut std::io::Read::take(std::io::repeat(0), bytes),
                    &mut file,
                )?;
                flush(&file)
            };
            let written = zeros();
            std::fs::remove_file(&part)?;
            written
        };
        if let Err(e) = gone() {
            tracing::warn!(error = %e, "the copy of the database from before {before} did not go as it should");
        }
    }
}

/// Rule 3: something is taken away from this device, on a person's word or
/// by a change of their devices, so the copy that still has it goes, at once
/// and before that act is committed. Each act that takes something away
/// calls this, as `what_takes_something_away_is_listed` (cordelia-api) lists
/// them. Nothing is done where there is no copy.
pub fn taken_away(conn: &Connection) {
    let copies = database_of(conn).map(|db| beside(&db)).unwrap_or_default();
    if !copies.is_empty() {
        delete(copies);
        tracing::info!(
            "the copy of the database from before the upgrade went: something was taken away"
        );
    }
}

/// Rule 2: the copy beside the database at `db` goes 7 days after `now`
/// first came, which is the time that another node agreed to (decision
/// 2026-12-23 (forgetting), rule 1). With none, it stays.
pub fn by_age(db: &Path, now: Option<i64>) {
    let (Some(now), Some(copy)) = (now, copy(db)) else {
        return;
    };
    // Its days begin now where they have not, and again where they began at a
    // later time than this: a node with a wrong clock had agreed to that one.
    match copy.since.filter(|since| *since <= now) {
        Some(since) if now - since >= COPY_BEFORE_A_STEP_SECS => {
            delete(beside(db));
            tracing::info!(
                "the copy of the database from before {} went: its 7 days are up",
                copy.before
            );
        }
        Some(_) => {}
        None => {
            let at = UNIX_EPOCH + Duration::from_secs(now.unsigned_abs());
            if let Err(e) = dated(&copy.path, at) {
                tracing::warn!(error = %e, "could not date the copy of the database: it stays");
            }
        }
    }
}

/// Give the file at `path` the time `at`, on the disk.
fn dated(path: &Path, at: SystemTime) -> std::io::Result<()> {
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.set_modified(at)?;
    flush(&file)
}

/// The file that `conn` has open: none for a database in memory.
fn database_of(conn: &Connection) -> Option<PathBuf> {
    conn.path()
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

/// [`schema::init_db`], as the node of `version` runs it when it starts: with
/// a copy of the database made first, where a step is to change it (rule 1).
pub(crate) fn init_db(conn: &Connection, version: &str) -> Result<(), StorageError> {
    init_db_by(conn, version, schema::init_db)
}

/// [`init_db`], given what runs the steps.
///
/// **The upgrade does not wait for a copy.** Where none can be made, the log
/// says so. Where a step then has no room beside the copy, the copy goes and
/// the steps are run again (decision 2026-12-24 (a copy before a step), §2).
fn init_db_by(
    conn: &Connection,
    version: &str,
    steps: impl Fn(&Connection) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    let Some(db) = database_of(conn) else {
        return steps(conn);
    };
    let mut parts = beside(&db);
    parts.retain(|(_, before)| before.ends_with(PART));
    delete(parts);
    let Some(step) = schema::step_to_come(conn)? else {
        return steps(conn);
    };
    // One that this version made at a start that was cut short stays: the
    // steps are one transaction, so the database is still as it was.
    let mut kept = copy(&db).is_some_and(|copy| copy.before == version && copy.since.is_none());
    if !kept {
        delete(beside(&db));
        let began = Instant::now();
        match make(conn, &db, version, step) {
            Ok(bytes) => {
                kept = true;
                tracing::info!(
                    bytes,
                    ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "made a copy of the database from before this version"
                );
            }
            Err(e) => {
                delete(beside(&db));
                tracing::warn!(
                    error = %e,
                    "could not make a copy of the database from before this version: there is none, \
                     and the upgrade goes on"
                );
            }
        }
    }
    match steps(conn) {
        Err(StorageError::StepFailed { step, why }) if kept => {
            delete(beside(&db));
            tracing::warn!(
                step,
                why,
                "a step had no room beside the copy of the database: there is no copy now, and the \
                 steps are run again"
            );
            steps(conn)
        }
        done => done,
    }
}

/// Make the copy of the database `conn`, at `db` and at `step`, and say how
/// many bytes it has: its owner's alone from its first byte, read back whole,
/// and on the disk before it has its name.
fn make(conn: &Connection, db: &Path, version: &str, step: u32) -> Result<u64, StorageError> {
    let mut path = db.to_path_buf();
    path.as_mut_os_string().push(format!(".before-{version}"));
    let mut part = path.clone();
    part.as_mut_os_string().push(PART);
    let to = part
        .to_str()
        .ok_or_else(|| std::io::Error::other("the path of the data directory is not in UTF-8"))?;
    crate::db::make_private(&part)?;
    conn.execute("VACUUM INTO ?1", [to])?;
    {
        let made = Connection::open_with_flags(&part, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let says: String = made.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        if says != "ok" || schema::version_of(&made)? != step {
            return Err(std::io::Error::other(format!("the copy is not whole: {says}")).into());
        }
    }
    dated(&part, UNIX_EPOCH)?;
    std::fs::rename(&part, &path)?;
    flush_names(db.parent().unwrap_or(db))?;
    Ok(path.metadata()?.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{open, open_as, open_at_start, open_for_a_command};
    use crate::meta;
    use crate::schema::{ALPHA_23_VERSION, SCHEMA_VERSION, init_db_as_alpha_23, version_of};

    const DAY: i64 = 24 * 60 * 60;
    const NOW: i64 = 1_798_000_000;

    /// A database as alpha.23 left it, with a setting `kept` of `value`.
    fn as_alpha_23(dir: &Path, value: &str) -> PathBuf {
        let db = dir.join("cordelia.db");
        let conn = Connection::open(&db).unwrap();
        init_db_as_alpha_23(&conn).unwrap();
        meta::set(&conn, "kept", value).unwrap();
        db
    }

    /// The step a database is at, and its setting `kept`.
    fn holds(db: &Path) -> (u32, Option<String>) {
        let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        (
            version_of(&conn).unwrap(),
            meta::get(&conn, "kept").unwrap(),
        )
    }

    /// Every file in `dir` with a copy's name, whole or not.
    fn names(dir: &Path) -> Vec<String> {
        let all = std::fs::read_dir(dir).unwrap();
        let mut found: Vec<String> = all
            .map(|file| file.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.contains(".before-"))
            .collect();
        found.sort();
        found
    }

    /// A copy planted beside `db`, as this version leaves one, and a second
    /// name for its file, which shows what became of it.
    fn planted(db: &Path) -> PathBuf {
        let copy = db.with_file_name("cordelia.db.before-9.9.9");
        std::fs::write(&copy, "what the device had").unwrap();
        dated(&copy, UNIX_EPOCH).unwrap();
        let other = db.with_file_name("another-name");
        let _ = std::fs::remove_file(&other);
        std::fs::hard_link(&copy, &other).unwrap();
        other
    }

    /// Rule 1: a start that steps the database makes one copy of it first,
    /// whole and its owner's alone, in the place of any before. One that
    /// steps nothing makes none, and neither does a new database, a relay's
    /// or a person's, nor a command, which takes no step.
    #[test]
    fn a_step_makes_one_copy_and_a_start_with_no_step_makes_none() {
        let dir = tempfile::tempdir().unwrap();
        for personal in [true, false] {
            let dir = dir.path().join(format!("{personal}"));
            std::fs::create_dir(&dir).unwrap();
            let db = as_alpha_23(&dir, "from before");
            for older in ["1.0.0", "1.0.0.part", "i-tried"] {
                std::fs::write(dir.join(format!("cordelia.db.before-{older}")), "older").unwrap();
            }
            let refused = open_for_a_command(&db, personal).unwrap_err();
            assert!(
                matches!(refused, StorageError::StepToCome { found } if found == ALPHA_23_VERSION)
            );
            assert_eq!((holds(&db).0, names(&dir).len()), (ALPHA_23_VERSION, 3));

            let conn = open_at_start(&db, personal, "9.9.9").unwrap();
            meta::set(&conn, "kept", "from after").unwrap();
            // A person's own file, which has no version in its name, stays.
            let there = ["cordelia.db.before-9.9.9", "cordelia.db.before-i-tried"];
            assert_eq!(names(&dir), there);
            let made = copy(&db).unwrap();
            assert_eq!((made.before.as_str(), made.since), ("9.9.9", None));
            let before = Some("from before".to_string());
            assert_eq!(holds(&made.path), (ALPHA_23_VERSION, before));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = made.path.metadata().unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
            drop(conn);

            // With no step to come: no copy, and no other of the one there.
            delete(beside(&db));
            for _ in 0..2 {
                drop(open_at_start(&db, personal, "9.9.10").unwrap());
                drop(open_for_a_command(&db, personal).unwrap());
                assert_eq!(names(&dir), there[1..]);
            }
            drop(open_at_start(&dir.join("new.db"), personal, "9.9.9").unwrap());
            assert_eq!(names(&dir), there[1..]);
        }
    }

    /// Rule 1: a node that was stopped at any point of the copy, or before the
    /// steps were committed, ends with a whole copy at its next start. What was
    /// cut short goes, also where there is no step to come any more. A copy
    /// that this version finished is not made again; one that a version before
    /// left, or that a node has run on since, is.
    #[test]
    fn a_start_that_was_cut_short_ends_with_a_whole_copy() {
        let dir = tempfile::tempdir().unwrap();
        let db = as_alpha_23(dir.path(), "from before");
        let part = dir.path().join("cordelia.db.before-9.9.9.part");
        let before = || (ALPHA_23_VERSION, Some("from before".to_string()));

        // Stopped as the copy was made: a part of it is there.
        std::fs::write(&part, "SQLite format 3").unwrap();
        assert_eq!(copy(&db), None);
        // And then as the steps ran: the copy is whole, and they did nothing.
        let conn = open_as_far_as_the_steps(&db);
        assert_eq!(names(dir.path()), ["cordelia.db.before-9.9.9"]);
        assert_eq!(
            (holds(&copy(&db).unwrap().path), holds(&db)),
            (before(), before())
        );
        drop(conn);

        // Started again, it has the copy that it made.
        let made = |db: &Path| copy(db).unwrap().path.metadata().unwrap().len();
        let first = planted_length(&db);
        drop(open_as_far_as_the_steps(&db));
        assert_eq!(made(&db), first, "it was made again");
        // But not one that a node ran on since: the database went on.
        by_age(&db, Some(NOW));
        drop(open_as_far_as_the_steps(&db));
        assert_ne!(made(&db), first);
        assert_eq!(
            (holds(&copy(&db).unwrap().path), copy(&db).unwrap().since),
            (before(), None)
        );

        // The steps are taken, and the copy goes: stopped as it went.
        drop(open_at_start(&db, true, "9.9.9").unwrap());
        std::fs::rename(copy(&db).unwrap().path, &part).unwrap();
        assert_eq!((copy(&db), holds(&db).0), (None, SCHEMA_VERSION));
        drop(open_at_start(&db, true, "9.9.9").unwrap());
        assert!(names(dir.path()).is_empty());
    }

    /// Open the database as a node that is stopped as the steps run.
    fn open_as_far_as_the_steps(db: &Path) -> Connection {
        let conn = Connection::open(db).unwrap();
        let stopped = |_: &Connection| Err(StorageError::Migration("stopped".into()));
        assert!(init_db_by(&conn, "9.9.9", stopped).is_err());
        conn
    }

    /// Make the copy beside `db` one byte longer, so that it is known again,
    /// and say how long it is.
    fn planted_length(db: &Path) -> u64 {
        let path = copy(db).unwrap().path;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut file, b"!").unwrap();
        dated(&path, UNIX_EPOCH).unwrap();
        path.metadata().unwrap().len()
    }

    /// Rule 1: the upgrade does not wait for a copy. Where none can be made,
    /// and where a step has room only without it, the steps are taken and no
    /// copy is there. A step that has no room without one either did not
    /// finish, as before.
    #[test]
    fn an_upgrade_goes_on_without_a_copy_where_there_is_no_room_for_one() {
        let dir = tempfile::tempdir().unwrap();
        let db = as_alpha_23(dir.path(), "from before");
        let conn = Connection::open(&db).unwrap();
        let full = |step| {
            Err(StorageError::StepFailed {
                step,
                why: "database or disk is full".into(),
            })
        };
        let tried = std::cell::Cell::new(0);
        let none = init_db_by(&conn, "9.9.9", |_| {
            tried.set(tried.get() + 1);
            full(tried.get())
        });
        assert!(matches!(
            none,
            Err(StorageError::StepFailed { step: 2, .. })
        ));
        assert!(names(dir.path()).is_empty());

        // Room for one of the two.
        init_db_by(&conn, "9.9.9", |conn| match copy(&db) {
            Some(_) => full(35),
            None => schema::init_db(conn),
        })
        .unwrap();
        assert_eq!(holds(&db).0, SCHEMA_VERSION);
        assert!(names(dir.path()).is_empty());
        drop(conn);

        // No room for the copy: here something is in its place.
        let other = tempfile::tempdir().unwrap();
        let db = as_alpha_23(other.path(), "from before");
        std::fs::create_dir_all(other.path().join("cordelia.db.before-9.9.9.part/x")).unwrap();
        drop(open_at_start(&db, true, "9.9.9").unwrap());
        assert_eq!((holds(&db).0, copy(&db)), (SCHEMA_VERSION, None));
    }

    /// Rule 2: the 7 days begin at the first time that another node agrees to,
    /// whatever the clock said as the copy was made, and go by such a time
    /// alone. With none, the copy stays.
    #[test]
    fn the_copy_goes_after_7_days_by_a_time_that_another_node_agreed_to() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cordelia.db");
        drop(open(&db).unwrap());
        let other = planted(&db);
        let since = |now: Option<i64>| {
            by_age(&db, now);
            copy(&db).map(|copy| copy.since)
        };
        assert_eq!(since(None), Some(None));
        assert_eq!(copy(&db).unwrap().until(), None);
        assert_eq!(since(Some(NOW)), Some(Some(NOW)));
        assert_eq!(copy(&db).unwrap().until(), Some(NOW + 7 * DAY));
        // Whatever this device's own clock says: it is not asked.
        assert_eq!(since(None), Some(Some(NOW)));
        assert_eq!(since(Some(NOW + 7 * DAY - 1)), Some(Some(NOW)));
        // A node with a clock that is years ahead had agreed: it counts again.
        assert_eq!(since(Some(NOW - 900 * DAY)), Some(Some(NOW - 900 * DAY)));
        assert_eq!(
            since(Some(NOW - 893 * DAY - 1)),
            Some(Some(NOW - 900 * DAY))
        );
        assert_eq!(since(Some(NOW - 893 * DAY)), None);
        assert!(names(dir.path()).is_empty());
        assert!(std::fs::read(other).unwrap().iter().all(|byte| *byte == 0));
    }

    /// Rule 3, where each act comes through: a change of the person's devices
    /// that the device applies, a phrase that it leaves, a name that it holds
    /// no longer, and a shared channel that was dropped or moved from. Zeros
    /// stand over all of the copy, a part of one too. What takes nothing away
    /// leaves it.
    #[test]
    fn what_takes_something_away_writes_zeros_over_the_copy_and_deletes_it() {
        use crate::person::{apply_secret, drop_name, forget_secrets, hold_name};
        use crate::shared::{Came, State, hold, set_state};
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cordelia.db");
        let conn = open_as(&db, true).unwrap();
        hold_name(&conn, "lab", &[1; 32], NOW).unwrap();
        let id = hold(&conn, &[2; 32], &[3; 65], "review", Came::Made, NOW).unwrap();

        type Act<'a> = (&'a str, bool, &'a dyn Fn());
        let acts: [Act; 9] = [
            ("nothing", false, &|| {}),
            ("a change applied", true, &|| {
                apply_secret(&conn, 1, &[4; 32], NOW).unwrap()
            }),
            ("a phrase left", true, &|| {
                forget_secrets(&conn).unwrap();
            }),
            ("no such name", false, &|| {
                assert!(!drop_name(&conn, "x").unwrap())
            }),
            ("a name let go", true, &|| {
                assert!(drop_name(&conn, "lab").unwrap())
            }),
            ("past a bound", false, &|| {
                set_state(&conn, id, State::NotInForce, NOW).unwrap()
            }),
            ("held again", false, &|| {
                set_state(&conn, id, State::Held, NOW).unwrap()
            }),
            ("moved from", true, &|| {
                set_state(&conn, id, State::Moved, NOW).unwrap()
            }),
            ("dropped", true, &|| {
                set_state(&conn, id, State::Dropped, NOW).unwrap()
            }),
        ];
        for (what, goes, act) in acts {
            let other = planted(&db);
            let part = dir.path().join("cordelia.db.before-9.9.9.part");
            std::fs::write(&part, "a part").unwrap();
            act();
            assert_eq!(names(dir.path()).is_empty(), goes, "{what}");
            let zeros = std::fs::read(&other).unwrap().iter().all(|byte| *byte == 0);
            assert_eq!(zeros, goes, "{what}");
        }
        // A database in memory has none, and is no path to look beside.
        taken_away(&crate::db::open_in_memory().unwrap());
    }
}
